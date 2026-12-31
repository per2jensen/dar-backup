# SPDX-License-Identifier: GPL-3.0-or-later
"""Standalone per-second CPU, RSS, and host memory monitor for dar-backup runs.

The monitor follows either one ``dar-backup`` process or an opaque scope root
and its descendants, grouping selected tool processes into separate
measurements. It writes a pretty-printed JSON document with one sample per
second, including host ``MemAvailable``, and a final summary.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import FrameType
from typing import Any, Sequence, TextIO

from dar_backup import __about__ as about
from dar_backup.environment import build_child_environment


SCHEMA_VERSION = 2
TOOL_NAME = "dar-backup-resource-monitor"
ROOT_TOOL = "dar-backup"
MONITORED_TOOLS = (ROOT_TOOL, "dar", "par2")
MANAGER_TOOL = "manager"
SAMPLE_INTERVAL_SECONDS = 1.0
PROCESS_POLL_INTERVAL_SECONDS = 0.1
KIB = 1024
MIB = 1024 * 1024

_LOGGER = logging.getLogger(__name__)
_LOGGER.addHandler(logging.NullHandler())


class ResourceMonitorError(RuntimeError):
    """Raised when resource monitoring cannot continue safely."""


@dataclass(frozen=True)
class ProcessSnapshot:
    """Point-in-time process data read from Linux ``/proc``.

    Attributes:
        pid: Process identifier.
        parent_pid: Parent process identifier.
        name: Kernel process command name.
        state: One-character Linux process state.
        cpu_ticks: Accumulated user plus system CPU time in clock ticks.
        rss_bytes: Resident set size in bytes.
        start_time_ticks: Process start time in clock ticks since boot.
    """

    pid: int
    parent_pid: int
    name: str
    state: str
    cpu_ticks: int
    rss_bytes: int
    start_time_ticks: int


@dataclass(frozen=True)
class RootIdentity:
    """Stable identity for the monitored root process.

    Attributes:
        pid: Process identifier.
        start_time_ticks: Start time used to detect PID reuse.
    """

    pid: int
    start_time_ticks: int


@dataclass
class _ToolAggregate:
    """Running resource totals for one monitored tool.

    Attributes:
        active_samples: Samples in which at least one matching process existed.
        active_duration_s: Sum of sampling-window durations while active.
        cpu_seconds: Summed CPU-seconds consumed by matching processes.
        rss_mib_seconds: Time-weighted sum of RSS in MiB-seconds.
        peak_cpu_pct: Highest sampled CPU percentage.
        peak_rss_mib: Highest sampled summed RSS.
    """

    active_samples: int = 0
    active_duration_s: float = 0.0
    cpu_seconds: float = 0.0
    rss_mib_seconds: float = 0.0
    peak_cpu_pct: float = 0.0
    peak_rss_mib: float = 0.0


@dataclass(frozen=True)
class _LoopOutcome:
    """Result of the monitoring loop.

    Attributes:
        status: Document status: ``completed`` or ``interrupted``.
        termination_reason: Stable reason describing why monitoring ended.
        target_exit_code: Shell-compatible target exit code when applicable.
        target_signal: Target termination signal name when applicable.
        exit_code: Exit code the monitor command should return.
    """

    status: str
    termination_reason: str
    target_exit_code: int | None
    target_signal: str | None
    exit_code: int


class _SignalController:
    """Track termination signals and temporarily install handlers.

    Each monitor invocation creates a fresh controller, so signal state is not
    shared between monitoring operations.
    """

    def __init__(self) -> None:
        """Initialize empty signal tracking state."""
        self._event = threading.Event()
        self._pending: deque[int] = deque()
        self._previous_handlers: dict[int, Any] = {}

    def install(self) -> None:
        """Install ``SIGINT`` and ``SIGTERM`` handlers.

        Raises:
            ValueError: If called outside the main thread.
            OSError: If a signal handler cannot be installed.
        """
        for signum in (signal.SIGINT, signal.SIGTERM):
            self._previous_handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, self._handle_signal)

    def close(self) -> None:
        """Restore the signal handlers replaced by :meth:`install`.

        Raises:
            OSError: If a previous signal handler cannot be restored.
        """
        for signum, previous_handler in self._previous_handlers.items():
            signal.signal(signum, previous_handler)
        self._previous_handlers.clear()

    def _handle_signal(self, signum: int, _frame: FrameType | None) -> None:
        """Record a signal without performing I/O inside the handler.

        Args:
            signum: Received signal number.
            _frame: Current stack frame supplied by Python.
        """
        self._pending.append(signum)
        self._event.set()

    def take_pending(self) -> list[int]:
        """Return and clear signals received since the previous call.

        Returns:
            Pending signal numbers in arrival order.
        """
        self._event.clear()
        pending: list[int] = []
        while self._pending:
            pending.append(self._pending.popleft())
        return pending

    def wait(self, timeout: float) -> None:
        """Wait for a signal or a short polling interval.

        Args:
            timeout: Maximum wait in seconds.
        """
        self._event.wait(timeout)


class _JsonDocumentWriter:
    """Stream a pretty-printed JSON measurement document.

    Samples are written incrementally so a 16-hour run does not retain every
    sample in memory. The document is completed by :meth:`finalize`.
    """

    def __init__(self, path: Path) -> None:
        """Create a new output file without overwriting an existing path.

        Args:
            path: Destination file path.

        Raises:
            ResourceMonitorError: If the file already exists or cannot be created.
        """
        if not isinstance(path, Path):
            raise ValueError(  # noqa: TRY004 -- project input-validation convention
                "path must be a pathlib.Path"
            )
        self.path = path
        try:
            self._stream = path.open("x", encoding="utf-8")
        except FileExistsError as exc:
            raise ResourceMonitorError(
                f"Refusing to overwrite existing output file: {path}"
            ) from exc
        except OSError as exc:
            raise ResourceMonitorError(
                f"Could not create output file {path}: {exc}"
            ) from exc
        self._begun = False
        self._finalized = False
        self._sample_count = 0

    def begin(self, metadata: dict[str, Any]) -> None:
        """Write the opening document fields and samples array delimiter.

        Args:
            metadata: Static information describing the monitoring session.

        Raises:
            RuntimeError: If the document has already begun.
            OSError: If writing fails.
        """
        if self._begun:
            raise RuntimeError("JSON document has already begun")
        self._stream.write("{\n")
        self._stream.write(f'  "schema_version": {SCHEMA_VERSION},\n')
        self._stream.write('  "metadata": ')
        _write_json_block(self._stream, metadata, indent=2)
        self._stream.write(',\n  "samples": [')
        self._stream.flush()
        self._begun = True

    def write_sample(self, sample: dict[str, Any]) -> None:
        """Append and flush one measurement sample.

        Args:
            sample: One completed sampling-window record.

        Raises:
            RuntimeError: If the document is not open for samples.
            OSError: If writing fails.
        """
        if not self._begun or self._finalized:
            raise RuntimeError("JSON document is not open for samples")
        if self._sample_count:
            self._stream.write(",")
        self._stream.write("\n")
        self._stream.write("    ")
        _write_json_block(self._stream, sample, indent=4)
        self._stream.flush()
        self._sample_count += 1

    def finalize(self, summary: dict[str, Any]) -> None:
        """Append the final summary, close the document, and sync it to disk.

        Args:
            summary: Final aggregate measurements and termination details.

        Raises:
            RuntimeError: If the document has already been finalized.
            OSError: If writing or syncing fails.
        """
        if not self._begun or self._finalized:
            raise RuntimeError("JSON document is not open for finalization")
        try:
            if self._sample_count:
                self._stream.write("\n  ],\n")
            else:
                self._stream.write("],\n")
            self._stream.write('  "summary": ')
            _write_json_block(self._stream, summary, indent=2)
            self._stream.write("\n}\n")
            self._stream.flush()
            os.fsync(self._stream.fileno())
            self._finalized = True
        finally:
            self._stream.close()


def _write_json_block(stream: TextIO, value: Any, indent: int) -> None:
    """Write a JSON value whose opening line is already positioned by caller.

    Args:
        stream: Open text stream receiving the JSON.
        value: JSON-serializable value to write.
        indent: Number of leading spaces for continuation lines.

    Raises:
        TypeError: If the value is not JSON serializable.
        OSError: If writing fails.
    """
    rendered = json.dumps(value, indent=2, ensure_ascii=False)
    prefix = " " * indent
    first_line, separator, remaining = rendered.partition("\n")
    stream.write(first_line)
    if separator:
        stream.write(separator)
        indented_remaining = remaining.replace("\n", f"\n{prefix}")
        stream.write(prefix)
        stream.write(indented_remaining)


def _utc_timestamp(value: datetime) -> str:
    """Format an aware UTC timestamp consistently for JSON output.

    Args:
        value: UTC datetime to format.

    Returns:
        ISO-8601 timestamp with millisecond precision.
    """
    return value.isoformat(timespec="milliseconds")


def _positive_sysconf(name: str) -> int:
    """Read and validate a positive system configuration value.

    Args:
        name: ``os.sysconf`` setting name.

    Returns:
        Positive integer setting value.

    Raises:
        ResourceMonitorError: If the setting is unavailable or invalid.
    """
    try:
        value = os.sysconf(name)
    except (ValueError, OSError) as exc:
        raise ResourceMonitorError(
            f"Required Linux system setting {name} is unavailable: {exc}"
        ) from exc
    if not isinstance(value, int) or value <= 0:
        raise ResourceMonitorError(
            f"Required Linux system setting {name} is invalid: {value!r}"
        )
    return value


def _parse_meminfo(text: str) -> tuple[int, int]:
    """Parse ``MemTotal`` and ``MemAvailable`` from Linux ``/proc/meminfo``.

    Args:
        text: Complete ``/proc/meminfo`` text.

    Returns:
        Tuple of ``(MemTotal, MemAvailable)`` in KiB.

    Raises:
        ValueError: If either field is missing, duplicated, malformed,
            negative, or if ``MemAvailable`` exceeds ``MemTotal``.
    """
    if not isinstance(text, str) or not text:
        raise ValueError("/proc/meminfo content must be a non-empty string")
    values: dict[str, int] = {}
    required = {"MemTotal", "MemAvailable"}
    for line_number, line in enumerate(text.splitlines(), start=1):
        if ":" not in line:
            continue
        key, raw_value = line.split(":", 1)
        key = key.strip()
        if key not in required:
            continue
        if key in values:
            raise ValueError(
                f"Duplicate {key} entry on line {line_number} of /proc/meminfo"
            )
        fields = raw_value.split()
        if not fields:
            raise ValueError(
                f"Missing value for {key} on line {line_number} of /proc/meminfo"
            )
        if len(fields) != 2 or fields[1] != "kB":
            raise ValueError(
                f"Malformed value for {key} on line {line_number} of /proc/meminfo"
            )
        try:
            value = int(fields[0])
        except ValueError as exc:
            raise ValueError(
                f"Non-integer value for {key} on line {line_number} of /proc/meminfo"
            ) from exc
        if value < 0:
            raise ValueError(
                f"Negative value for {key} on line {line_number} of /proc/meminfo"
            )
        values[key] = value

    missing = sorted(required - values.keys())
    if missing:
        raise ValueError(
            f"Missing required /proc/meminfo field(s): {', '.join(missing)}"
        )
    memory_total_kib = values["MemTotal"]
    memory_available_kib = values["MemAvailable"]
    if memory_total_kib <= 0:
        raise ValueError("MemTotal must be greater than zero")
    if memory_available_kib > memory_total_kib:
        raise ValueError("MemAvailable must not exceed MemTotal")
    return memory_total_kib, memory_available_kib


def _read_host_memory() -> tuple[int, int]:
    """Read host ``MemTotal`` and ``MemAvailable`` from ``/proc/meminfo``.

    Returns:
        Tuple of ``(MemTotal, MemAvailable)`` in KiB.

    Raises:
        ResourceMonitorError: If ``/proc/meminfo`` cannot be read or contains
            invalid required fields.
    """
    try:
        text = Path("/proc/meminfo").read_text(encoding="ascii")
    except OSError as exc:
        raise ResourceMonitorError(
            f"Could not read host memory data from /proc/meminfo: {exc}"
        ) from exc
    try:
        return _parse_meminfo(text)
    except ValueError as exc:
        raise ResourceMonitorError(
            f"Invalid host memory data in /proc/meminfo: {exc}"
        ) from exc


def _require_linux_proc() -> None:
    """Fail fast when the Linux proc filesystem is unavailable.

    Raises:
        ResourceMonitorError: If the platform is not Linux or ``/proc`` is absent.
    """
    if sys.platform != "linux":
        raise ResourceMonitorError(
            f"{TOOL_NAME} requires Linux /proc; current platform is {sys.platform}"
        )
    if not Path("/proc").is_dir():
        raise ResourceMonitorError(
            f"{TOOL_NAME} requires a mounted /proc filesystem"
        )


def _read_process_snapshot(
    pid: int,
    clock_ticks: int,
    page_size: int,
) -> ProcessSnapshot:
    """Read one process snapshot from Linux ``/proc``.

    Args:
        pid: Positive process identifier.
        clock_ticks: Positive system clock ticks per second.
        page_size: Positive system memory page size in bytes.

    Returns:
        Parsed process state, CPU time, and resident memory.

    Raises:
        ValueError: If inputs or proc data are invalid.
        FileNotFoundError: If the process no longer exists.
        ProcessLookupError: If the process exits while being read.
        PermissionError: If proc data cannot be read.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("pid must be a positive integer")
    if isinstance(clock_ticks, bool) or not isinstance(clock_ticks, int) or clock_ticks <= 0:
        raise ValueError("clock_ticks must be a positive integer")
    if isinstance(page_size, bool) or not isinstance(page_size, int) or page_size <= 0:
        raise ValueError("page_size must be a positive integer")

    proc_dir = Path("/proc") / str(pid)
    stat_text = proc_dir.joinpath("stat").read_bytes().decode(
        "utf-8",
        errors="replace",
    )
    left_paren = stat_text.find("(")
    right_paren = stat_text.rfind(")")
    if left_paren < 0 or right_paren <= left_paren:
        raise ValueError(f"Malformed /proc/{pid}/stat content")
    name = stat_text[left_paren + 1 : right_paren]
    fields = stat_text[right_paren + 1 :].split()
    if len(fields) < 20:
        raise ValueError(f"Truncated /proc/{pid}/stat content")

    state = fields[0]
    try:
        parent_pid = int(fields[1])
        user_ticks = int(fields[11])
        system_ticks = int(fields[12])
        start_time_ticks = int(fields[19])
    except ValueError as exc:
        raise ValueError(f"Non-numeric fields in /proc/{pid}/stat") from exc

    if parent_pid < 0 or user_ticks < 0 or system_ticks < 0 or start_time_ticks < 0:
        raise ValueError(f"Negative process counters in /proc/{pid}/stat")

    rss_bytes = 0
    if state not in {"X", "Z", "x"}:
        statm_fields = proc_dir.joinpath("statm").read_text(
            encoding="ascii"
        ).split()
        if len(statm_fields) < 2:
            raise ValueError(f"Truncated /proc/{pid}/statm content")
        try:
            resident_pages = int(statm_fields[1])
        except ValueError as exc:
            raise ValueError(f"Non-numeric RSS in /proc/{pid}/statm") from exc
        if resident_pages < 0:
            raise ValueError(f"Negative RSS in /proc/{pid}/statm")
        rss_bytes = resident_pages * page_size

    return ProcessSnapshot(
        pid=pid,
        parent_pid=parent_pid,
        name=name,
        state=state,
        cpu_ticks=user_ticks + system_ticks,
        rss_bytes=rss_bytes,
        start_time_ticks=start_time_ticks,
    )


def _scan_processes(
    clock_ticks: int,
    page_size: int,
) -> dict[int, ProcessSnapshot]:
    """Read snapshots for all currently readable Linux processes.

    Processes commonly vanish between directory enumeration and proc reads.
    Those expected races, and unreadable processes belonging to other users,
    are skipped with debug logging.

    Args:
        clock_ticks: Positive system clock ticks per second.
        page_size: Positive system memory page size in bytes.

    Returns:
        Current process snapshots keyed by PID.

    Raises:
        ResourceMonitorError: If ``/proc`` cannot be enumerated.
        ValueError: If readable proc data is malformed.
    """
    snapshots: dict[int, ProcessSnapshot] = {}
    try:
        entries = list(os.scandir("/proc"))
    except OSError as exc:
        raise ResourceMonitorError(f"Could not scan /proc: {exc}") from exc

    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            snapshot = _read_process_snapshot(pid, clock_ticks, page_size)
        except (FileNotFoundError, ProcessLookupError) as exc:
            _LOGGER.debug(
                "Skipping process PID %s that exited during /proc scan: %s",
                pid,
                exc,
            )
            continue
        except PermissionError as exc:
            _LOGGER.debug("Skipping unreadable process PID %s: %s", pid, exc)
            continue
        snapshots[pid] = snapshot
    return snapshots


def _read_command_line(pid: int) -> list[str]:
    """Read a process command line with replacement for undecodable bytes.

    Args:
        pid: Process identifier.

    Returns:
        Command-line arguments, or an empty list if the process vanished.

    Raises:
        ValueError: If the PID is not positive.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("pid must be a positive integer")
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except (FileNotFoundError, ProcessLookupError) as exc:
        _LOGGER.debug("Could not read command line for PID %s: %s", pid, exc)
        return []
    except PermissionError as exc:
        _LOGGER.debug("Permission denied reading command line for PID %s: %s", pid, exc)
        return []
    return [
        chunk.decode("utf-8", errors="replace")
        for chunk in raw.split(b"\0")
        if chunk
    ]


def _looks_like_dar_backup(pid: int, snapshot: ProcessSnapshot) -> bool:
    """Return whether a process appears to be the dar-backup entry point.

    Args:
        pid: Process identifier.
        snapshot: Already-read process snapshot.

    Returns:
        True when the process name or interpreter script path is ``dar-backup``.
    """
    if snapshot.name == "dar-backup":
        return True
    command_line = _read_command_line(pid)
    for argument in command_line[:2]:
        if Path(argument).name == "dar-backup":
            return True
    return False


def _read_root_identity(
    pid: int,
    clock_ticks: int,
    page_size: int,
    *,
    require_dar_backup_name: bool,
) -> RootIdentity:
    """Read and validate the monitored root process identity.

    Args:
        pid: Root process identifier.
        clock_ticks: Positive system clock ticks per second.
        page_size: Positive system memory page size in bytes.
        require_dar_backup_name: When true, reject processes that do not look
            like the ``dar-backup`` command.

    Returns:
        Stable root process identity.

    Raises:
        ResourceMonitorError: If the process is absent, dead, inaccessible, or
            is not a dar-backup process when validation is requested.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ResourceMonitorError("PID must be a positive integer")
    try:
        snapshot = _read_process_snapshot(pid, clock_ticks, page_size)
    except (FileNotFoundError, ProcessLookupError) as exc:
        raise ResourceMonitorError(f"Process PID {pid} does not exist") from exc
    except PermissionError as exc:
        raise ResourceMonitorError(
            f"Permission denied reading process PID {pid}: {exc}"
        ) from exc
    except ValueError as exc:
        raise ResourceMonitorError(
            f"Malformed proc data for process PID {pid}: {exc}"
        ) from exc

    if snapshot.state in {"X", "Z", "x"}:
        raise ResourceMonitorError(f"Process PID {pid} has already exited")
    if require_dar_backup_name and not _looks_like_dar_backup(pid, snapshot):
        raise ResourceMonitorError(
            f"Process PID {pid} is not a dar-backup process "
            f"(process name: {snapshot.name!r})"
        )
    return RootIdentity(pid=pid, start_time_ticks=snapshot.start_time_ticks)


def _process_is_alive(snapshot: ProcessSnapshot) -> bool:
    """Return whether a snapshot represents a live, non-zombie process.

    Args:
        snapshot: Process snapshot to inspect.

    Returns:
        True for a live process.
    """
    return snapshot.state not in {"X", "Z", "x"}


def _collect_scoped_processes(
    root_identity: RootIdentity,
    snapshots: dict[int, ProcessSnapshot],
) -> dict[int, ProcessSnapshot] | None:
    """Collect the root process and all live descendants.

    Args:
        root_identity: Expected root PID and start time.
        snapshots: Current system-wide process snapshot.

    Returns:
        Scoped process snapshots keyed by PID, or ``None`` when the root exited
        or its PID was reused.
    """
    root = snapshots.get(root_identity.pid)
    if root is None:
        return None
    if root.start_time_ticks != root_identity.start_time_ticks:
        return None
    if not _process_is_alive(root):
        return None

    children: dict[int, list[ProcessSnapshot]] = {}
    for process in snapshots.values():
        if process.pid == root.pid or not _process_is_alive(process):
            continue
        children.setdefault(process.parent_pid, []).append(process)

    scoped: dict[int, ProcessSnapshot] = {}
    pending = [root]
    while pending:
        process = pending.pop()
        if process.pid in scoped:
            continue
        scoped[process.pid] = process
        pending.extend(children.get(process.pid, ()))
    return scoped


def _bucket_processes(
    scoped: dict[int, ProcessSnapshot],
    root_pid: int,
    *,
    root_is_dar_backup: bool,
    monitored_tools: tuple[str, ...],
) -> dict[str, list[ProcessSnapshot]]:
    """Group scoped processes into the selected monitored tool buckets.

    Args:
        scoped: Root and descendant process snapshots.
        root_pid: Scope root process identifier.
        root_is_dar_backup: Whether to count the root itself as ``dar-backup``.
        monitored_tools: Tool names selected for this monitoring session.

    Returns:
        Mapping from monitored tool name to matching processes.
    """
    buckets: dict[str, list[ProcessSnapshot]] = {
        tool: [] for tool in monitored_tools
    }
    selected = set(monitored_tools)
    for pid, process in scoped.items():
        if root_is_dar_backup and pid == root_pid:
            tool: str | None = ROOT_TOOL
        elif process.name == ROOT_TOOL:
            tool = ROOT_TOOL
        elif process.name == "dar":
            tool = "dar"
        elif process.name in {"par2", "par2cmdline"}:
            tool = "par2"
        elif process.name == MANAGER_TOOL:
            tool = MANAGER_TOOL
        else:
            tool = None
        if tool is not None and tool in selected:
            buckets[tool].append(process)
    return buckets


def _sample_cpu_ticks(
    buckets: dict[str, list[ProcessSnapshot]],
    previous_scoped: dict[int, ProcessSnapshot],
) -> dict[str, int]:
    """Calculate CPU-time deltas for each monitored tool.

    A newly observed child is charged its accumulated CPU time because it did
    not exist in the previous scoped snapshot and therefore began within the
    current interval. A known child is charged only the difference since the
    previous sample.

    Args:
        buckets: Current processes grouped by tool.
        previous_scoped: Scoped processes from the previous sample.

    Returns:
        CPU clock-tick deltas keyed by monitored tool name.
    """
    deltas: dict[str, int] = {tool: 0 for tool in buckets}
    for tool, processes in buckets.items():
        for process in processes:
            previous = previous_scoped.get(process.pid)
            if (
                previous is not None
                and previous.start_time_ticks == process.start_time_ticks
            ):
                delta = max(0, process.cpu_ticks - previous.cpu_ticks)
            else:
                delta = max(0, process.cpu_ticks)
            deltas[tool] += delta
    return deltas


def _empty_tool_summary() -> dict[str, Any]:
    """Create the summary fields for a tool that was never observed.

    Returns:
        Tool summary with explicit unavailable averages and peaks.
    """
    return {
        "active_samples": 0,
        "active_duration_s": 0.0,
        "avg_cpu_pct": None,
        "peak_cpu_pct": None,
        "cpu_seconds": 0.0,
        "full_window_cpu_pct": 0.0,
        "avg_rss_mib": None,
        "peak_rss_mib": None,
    }


def _tool_summary(
    aggregate: _ToolAggregate,
    total_duration_s: float,
) -> dict[str, Any]:
    """Build one tool's final aggregate summary.

    Args:
        aggregate: Running aggregate for the tool.
        total_duration_s: Complete monitoring duration in seconds.

    Returns:
        JSON-serializable summary values with 1024-based MiB units.
    """
    if aggregate.active_samples == 0:
        return _empty_tool_summary()

    average_cpu_pct = (
        aggregate.cpu_seconds / aggregate.active_duration_s * 100
        if aggregate.active_duration_s > 0
        else 0.0
    )
    average_rss_mib = (
        aggregate.rss_mib_seconds / aggregate.active_duration_s
        if aggregate.active_duration_s > 0
        else 0.0
    )
    full_window_cpu_pct = (
        aggregate.cpu_seconds / total_duration_s * 100
        if total_duration_s > 0
        else 0.0
    )
    return {
        "active_samples": aggregate.active_samples,
        "active_duration_s": round(aggregate.active_duration_s, 3),
        "avg_cpu_pct": round(average_cpu_pct, 2),
        "peak_cpu_pct": round(aggregate.peak_cpu_pct, 2),
        "cpu_seconds": round(aggregate.cpu_seconds, 3),
        "full_window_cpu_pct": round(full_window_cpu_pct, 2),
        "avg_rss_mib": round(average_rss_mib, 2),
        "peak_rss_mib": round(aggregate.peak_rss_mib, 2),
    }


def _empty_host_memory_summary(memory_total_kib: int) -> dict[str, Any]:
    """Create host-memory summary fields for a session with no samples.

    Args:
        memory_total_kib: Host ``MemTotal`` in KiB.

    Returns:
        JSON-serializable host-memory summary with unavailable observations.
    """
    return {
        "total_mib": round(memory_total_kib / KIB, 2),
        "available_start_mib": None,
        "available_end_mib": None,
        "available_avg_mib": None,
        "available_min_mib": None,
        "available_min_pct": None,
        "available_min_sequence": None,
        "available_min_timestamp": None,
    }


class _ResourceMonitor:
    """Collect and summarize one-scoped monitoring session.

    This object owns only per-session state and is created fresh for every
    invocation.
    """

    def __init__(
        self,
        writer: _JsonDocumentWriter,
        root_identity: RootIdentity,
        baseline_scoped: dict[int, ProcessSnapshot],
        clock_ticks: int,
        page_size: int,
        memory_total_kib: int,
        monitored_tools: tuple[str, ...],
        root_is_dar_backup: bool,
        started_at: datetime,
        started_monotonic: float,
    ) -> None:
        """Initialize a monitoring session from a validated baseline.

        Args:
            writer: Open JSON document writer.
            root_identity: Validated root process identity.
            baseline_scoped: Initial scoped process snapshot.
            clock_ticks: Positive system clock ticks per second.
            page_size: Positive system memory page size in bytes.
            memory_total_kib: Positive host ``MemTotal`` in KiB.
            monitored_tools: Non-empty tuple of tool names to collect.
            root_is_dar_backup: Whether the root process is itself the
                ``dar-backup`` tool rather than an opaque scope root.
            started_at: Aware UTC start time.
            started_monotonic: Monotonic start time from ``time.monotonic()``.

        Raises:
            ValueError: If baseline or timing inputs are invalid.
        """
        if root_identity.pid not in baseline_scoped:
            raise ValueError("baseline process scope does not include the root PID")
        if not started_at.tzinfo:
            raise ValueError("started_at must be timezone-aware")
        if clock_ticks <= 0 or page_size <= 0:
            raise ValueError("clock_ticks and page_size must be positive")
        if (
            isinstance(memory_total_kib, bool)
            or not isinstance(memory_total_kib, int)
            or memory_total_kib <= 0
        ):
            raise ValueError("memory_total_kib must be a positive integer")
        if (
            not isinstance(monitored_tools, tuple)
            or not monitored_tools
            or any(not isinstance(tool, str) or not tool for tool in monitored_tools)
            or len(set(monitored_tools)) != len(monitored_tools)
        ):
            raise ValueError(
                "monitored_tools must contain unique non-empty tool names"
            )
        self._writer = writer
        self._root_identity = root_identity
        self._previous_scoped = dict(baseline_scoped)
        self._clock_ticks = clock_ticks
        self._page_size = page_size
        self._memory_total_kib = memory_total_kib
        self._monitored_tools = monitored_tools
        self._root_is_dar_backup = root_is_dar_backup
        self.started_at = started_at
        self.started_monotonic = started_monotonic
        self._last_sample_monotonic = started_monotonic
        self._sample_count = 0
        self._finalized = False
        self._memory_available_start_kib: int | None = None
        self._memory_available_end_kib: int | None = None
        self._memory_available_min_kib: int | None = None
        self._memory_available_min_sequence: int | None = None
        self._memory_available_min_timestamp: str | None = None
        self._memory_available_weighted_kib_seconds = 0.0
        self._memory_available_weighted_duration_s = 0.0
        self._aggregates = {
            tool: _ToolAggregate() for tool in monitored_tools
        }

    def sample_once(self, now_monotonic: float) -> bool:
        """Collect and write one sampling-window record.

        Args:
            now_monotonic: Monotonic timestamp for the end of the window.

        Returns:
            True while the root process remains alive; False when it has exited.

        Raises:
            ResourceMonitorError: If monitoring inputs or elapsed time are invalid.
            ValueError: If readable process data is malformed.
            OSError: If writing the sample fails.
        """
        if now_monotonic <= self._last_sample_monotonic:
            raise ResourceMonitorError(
                "Monotonic sampling time did not advance"
            )
        snapshots = _scan_processes(self._clock_ticks, self._page_size)
        scoped = _collect_scoped_processes(self._root_identity, snapshots)
        if scoped is None:
            current_root = snapshots.get(self._root_identity.pid)
            if (
                current_root is not None
                and current_root.start_time_ticks
                != self._root_identity.start_time_ticks
            ):
                raise ResourceMonitorError(
                    f"Root PID {self._root_identity.pid} was reused by another "
                    "process; monitoring stopped without collecting it"
                )
            return False

        elapsed_s = now_monotonic - self._last_sample_monotonic
        _, memory_available_kib = _read_host_memory()
        buckets = _bucket_processes(
            scoped,
            self._root_identity.pid,
            root_is_dar_backup=self._root_is_dar_backup,
            monitored_tools=self._monitored_tools,
        )
        cpu_ticks = _sample_cpu_ticks(buckets, self._previous_scoped)
        sample_tools: dict[str, dict[str, Any]] = {}

        for tool in self._monitored_tools:
            processes = buckets[tool]
            process_count = len(processes)
            cpu_seconds = cpu_ticks[tool] / self._clock_ticks
            cpu_pct = cpu_seconds / elapsed_s * 100
            rss_mib = sum(process.rss_bytes for process in processes) / MIB
            sample_tools[tool] = {
                "process_count": process_count,
                "cpu_pct": round(cpu_pct, 2),
                "rss_mib": round(rss_mib, 2),
            }
            if process_count > 0:
                aggregate = self._aggregates[tool]
                aggregate.active_samples += 1
                aggregate.active_duration_s += elapsed_s
                aggregate.cpu_seconds += cpu_seconds
                aggregate.rss_mib_seconds += rss_mib * elapsed_s
                aggregate.peak_cpu_pct = max(aggregate.peak_cpu_pct, cpu_pct)
                aggregate.peak_rss_mib = max(aggregate.peak_rss_mib, rss_mib)

        sample_sequence = self._sample_count + 1
        sample_timestamp = _utc_timestamp(datetime.now(UTC))
        memory_available_mib = memory_available_kib / KIB
        memory_available_pct = (
            memory_available_kib / self._memory_total_kib * 100
        )
        sample = {
            "sequence": sample_sequence,
            "timestamp": sample_timestamp,
            "elapsed_s": round(now_monotonic - self.started_monotonic, 3),
            "window_s": round(elapsed_s, 3),
            "host_memory": {
                "mem_available_mib": round(memory_available_mib, 2),
                "mem_available_pct": round(memory_available_pct, 2),
            },
            "tools": sample_tools,
        }
        self._writer.write_sample(sample)
        self._sample_count = sample_sequence
        if self._memory_available_start_kib is None:
            self._memory_available_start_kib = memory_available_kib
        self._memory_available_end_kib = memory_available_kib
        self._memory_available_weighted_kib_seconds += (
            memory_available_kib * elapsed_s
        )
        self._memory_available_weighted_duration_s += elapsed_s
        if (
            self._memory_available_min_kib is None
            or memory_available_kib < self._memory_available_min_kib
        ):
            self._memory_available_min_kib = memory_available_kib
            self._memory_available_min_sequence = sample_sequence
            self._memory_available_min_timestamp = sample_timestamp
        self._previous_scoped = scoped
        self._last_sample_monotonic = now_monotonic
        return True

    def _host_memory_summary(self) -> dict[str, Any]:
        """Build the final host-memory summary for this session.

        Returns:
            JSON-serializable host-memory summary in 1024-based MiB.
        """
        if (
            self._sample_count == 0
            or self._memory_available_start_kib is None
            or self._memory_available_end_kib is None
            or self._memory_available_min_kib is None
            or self._memory_available_min_sequence is None
            or self._memory_available_min_timestamp is None
            or self._memory_available_weighted_duration_s <= 0
        ):
            return _empty_host_memory_summary(self._memory_total_kib)

        average_available_kib = (
            self._memory_available_weighted_kib_seconds
            / self._memory_available_weighted_duration_s
        )
        minimum_available_pct = (
            self._memory_available_min_kib / self._memory_total_kib * 100
        )
        return {
            "total_mib": round(self._memory_total_kib / KIB, 2),
            "available_start_mib": round(
                self._memory_available_start_kib / KIB,
                2,
            ),
            "available_end_mib": round(
                self._memory_available_end_kib / KIB,
                2,
            ),
            "available_avg_mib": round(average_available_kib / KIB, 2),
            "available_min_mib": round(
                self._memory_available_min_kib / KIB,
                2,
            ),
            "available_min_pct": round(minimum_available_pct, 2),
            "available_min_sequence": self._memory_available_min_sequence,
            "available_min_timestamp": self._memory_available_min_timestamp,
        }

    def finalize(
        self,
        *,
        status: str,
        termination_reason: str,
        target_exit_code: int | None,
        target_signal: str | None,
        ended_monotonic: float,
    ) -> dict[str, Any]:
        """Write and return the final summary for this session.

        Args:
            status: ``completed``, ``interrupted``, or ``failed``.
            termination_reason: Stable reason monitoring ended.
            target_exit_code: Shell-compatible supervised target exit code.
            target_signal: Target termination signal name, if any.
            ended_monotonic: Monotonic timestamp when monitoring ended.

        Returns:
            Final summary object written to the JSON document.

        Raises:
            RuntimeError: If finalized more than once.
            OSError: If writing or syncing the JSON document fails.
        """
        if self._finalized:
            raise RuntimeError("Monitoring session has already been finalized")
        total_duration_s = max(0.0, ended_monotonic - self.started_monotonic)
        summary = {
            "status": status,
            "termination_reason": termination_reason,
            "target_exit_code": target_exit_code,
            "target_signal": target_signal,
            "monitoring_ended_at": _utc_timestamp(datetime.now(UTC)),
            "monitoring_duration_s": round(total_duration_s, 3),
            "sample_count": self._sample_count,
            "host_memory": self._host_memory_summary(),
            "tools": {
                tool: _tool_summary(self._aggregates[tool], total_duration_s)
                for tool in self._monitored_tools
            },
        }
        self._writer.finalize(summary)
        self._finalized = True
        return summary


def _session_metadata(
    *,
    mode: str,
    root_pid: int,
    root_start_time_ticks: int | None,
    target_command: list[str] | None,
    memory_total_kib: int,
    monitored_tools: tuple[str, ...],
    started_at: datetime,
) -> dict[str, Any]:
    """Build static metadata for the measurement document.

    Args:
        mode: ``attach``, ``scope``, or ``supervise``.
        root_pid: Monitored root process identifier.
        root_start_time_ticks: Root start time, or ``None`` if unavailable.
        target_command: Supervised command arguments, if any.
        memory_total_kib: Positive host ``MemTotal`` in KiB.
        monitored_tools: Tool names selected for this monitoring session.
        started_at: Aware UTC monitoring start time.

    Returns:
        JSON-serializable metadata object.
    """
    return {
        "tool": TOOL_NAME,
        "tool_version": about.__version__,
        "mode": mode,
        "root_pid": root_pid,
        "root_start_time_ticks": root_start_time_ticks,
        "target_command": target_command,
        "host_memory_total_mib": round(memory_total_kib / KIB, 2),
        "host_memory_unit": (
            "MiB; MemTotal and MemAvailable from Linux /proc/meminfo"
        ),
        "started_at": _utc_timestamp(started_at),
        "sample_interval_s": SAMPLE_INTERVAL_SECONDS,
        "tools": list(monitored_tools),
        "cpu_unit": (
            "percent of one logical CPU, averaged over each one-second "
            "sampling interval; values above 100 indicate multiple cores"
        ),
        "rss_unit": (
            "MiB RSS summed across matching processes, sampled at the end "
            "of each interval"
        ),
    }


def _validate_output_path(path: Path) -> None:
    """Validate that an output path is absent and ready for creation.

    Args:
        path: Requested JSON output path.

    Raises:
        ResourceMonitorError: If the path is invalid, exists, or its parent is
            not a directory.
    """
    if not isinstance(path, Path):
        raise ResourceMonitorError("Output path must be a pathlib.Path")
    if path.exists() or path.is_symlink():
        raise ResourceMonitorError(
            f"Refusing to overwrite existing output file: {path}"
        )
    if not path.parent.is_dir():
        raise ResourceMonitorError(
            f"Output parent directory does not exist: {path.parent}"
        )


def _signal_name(signum: int) -> str:
    """Return a stable signal name for output and tests.

    Args:
        signum: Signal number.

    Returns:
        Symbolic signal name, or ``SIG<number>`` when unknown.
    """
    try:
        return signal.Signals(signum).name
    except ValueError:
        return f"SIG{signum}"


def _process_exit_outcome(process: subprocess.Popen[Any]) -> _LoopOutcome | None:
    """Build a loop outcome when a supervised process has exited.

    Args:
        process: Supervised subprocess.

    Returns:
        Completed outcome when the process exited, otherwise ``None``.
    """
    returncode = process.poll()
    if returncode is None:
        return None
    if returncode < 0:
        signum = -returncode
        shell_code = 128 + signum
        return _LoopOutcome(
            status="completed",
            termination_reason="target_exit",
            target_exit_code=shell_code,
            target_signal=_signal_name(signum),
            exit_code=shell_code,
        )
    return _LoopOutcome(
        status="completed",
        termination_reason="target_exit",
        target_exit_code=returncode,
        target_signal=None,
        exit_code=returncode,
    )


def _wait_for_supervised_exit(process: subprocess.Popen[Any]) -> _LoopOutcome:
    """Wait briefly for an exited process and construct its outcome.

    Args:
        process: Supervised subprocess.

    Returns:
        Completed outcome describing target termination.

    Raises:
        ResourceMonitorError: If the process cannot be reaped promptly.
    """
    existing = _process_exit_outcome(process)
    if existing is not None:
        return existing
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired as exc:
        raise ResourceMonitorError(
            f"Root process PID {process.pid} disappeared but could not be reaped"
        ) from exc
    outcome = _process_exit_outcome(process)
    if outcome is None:
        raise ResourceMonitorError(
            f"Could not determine exit status for PID {process.pid}"
        )
    return outcome


def _send_signal_to_process_group(pid: int, signum: int) -> None:
    """Send a signal to a supervised process group.

    Args:
        pid: Process-group leader PID.
        signum: Signal number to send.

    Raises:
        PermissionError: If the signal cannot be sent.
        OSError: If sending the signal fails unexpectedly.
    """
    try:
        os.killpg(pid, signum)
    except ProcessLookupError:
        _LOGGER.debug(
            "Process group %s exited before signal %s could be forwarded",
            pid,
            _signal_name(signum),
        )


def _terminate_supervised_process(process: subprocess.Popen[Any]) -> None:
    """Terminate a supervised target when monitoring fails after startup.

    Args:
        process: Running or completed supervised process.

    Raises:
        ResourceMonitorError: If the process cannot be terminated and reaped.
    """
    if process.poll() is not None:
        return
    _send_signal_to_process_group(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=5)
        return
    except subprocess.TimeoutExpired:
        _LOGGER.warning(
            "Supervised process PID %s did not exit after SIGTERM; sending SIGKILL",
            process.pid,
        )
        _send_signal_to_process_group(process.pid, signal.SIGKILL)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired as exc:
        raise ResourceMonitorError(
            f"Supervised process PID {process.pid} did not exit after SIGKILL"
        ) from exc


def _run_monitoring_loop(
    monitor: _ResourceMonitor,
    signals: _SignalController,
    supervised_process: subprocess.Popen[Any] | None,
) -> _LoopOutcome:
    """Run the one-second collection loop until completion or interruption.

    Args:
        monitor: Per-session resource monitor.
        signals: Installed termination signal controller.
        supervised_process: Child process when supervising a command, or
            ``None`` when attached to an existing PID.

    Returns:
        Outcome describing how monitoring ended.

    Raises:
        ResourceMonitorError: If timing or process reaping becomes invalid.
        OSError: If proc access or JSON writing fails.
        ValueError: If readable proc data is malformed.
    """
    next_sample = monitor.started_monotonic + SAMPLE_INTERVAL_SECONDS
    forwarded_signals = 0

    while True:
        pending_signals = signals.take_pending()
        if supervised_process is None and pending_signals:
            signum = pending_signals[-1]
            return _LoopOutcome(
                status="interrupted",
                termination_reason=f"signal:{_signal_name(signum)}",
                target_exit_code=None,
                target_signal=None,
                exit_code=128 + signum,
            )

        if supervised_process is not None:
            exit_outcome = _process_exit_outcome(supervised_process)
            if exit_outcome is not None:
                return exit_outcome
            for signum in pending_signals:
                forwarded_signals += 1
                forwarded = signum if forwarded_signals == 1 else signal.SIGKILL
                _LOGGER.info(
                    "Forwarding %s to supervised process group PID %s",
                    _signal_name(forwarded),
                    supervised_process.pid,
                )
                _send_signal_to_process_group(supervised_process.pid, forwarded)

        now = time.monotonic()
        if supervised_process is not None:
            exit_outcome = _process_exit_outcome(supervised_process)
            if exit_outcome is not None:
                return exit_outcome

        if now >= next_sample:
            if not monitor.sample_once(now):
                if supervised_process is None:
                    return _LoopOutcome(
                        status="completed",
                        termination_reason="target_exit",
                        target_exit_code=None,
                        target_signal=None,
                        exit_code=0,
                    )
                return _wait_for_supervised_exit(supervised_process)
            next_sample += SAMPLE_INTERVAL_SECONDS
            if next_sample <= now:
                next_sample = now + SAMPLE_INTERVAL_SECONDS

        wait_seconds = max(
            0.0,
            min(
                next_sample - time.monotonic(),
                PROCESS_POLL_INTERVAL_SECONDS,
            ),
        )
        signals.wait(wait_seconds)


def _finalize_after_failure(
    monitor: _ResourceMonitor,
    error: BaseException,
) -> None:
    """Attempt to leave a valid JSON document when monitoring fails mid-run.

    Args:
        monitor: Monitor holding the current document and aggregates.
        error: Exception that caused the monitoring failure.
    """
    try:
        monitor.finalize(
            status="failed",
            termination_reason=f"error:{type(error).__name__}",
            target_exit_code=None,
            target_signal=None,
            ended_monotonic=time.monotonic(),
        )
    except (OSError, RuntimeError) as finalize_error:
        _LOGGER.error(
            "Could not finalize resource monitor JSON after failure: %s",
            finalize_error,
            exc_info=True,
        )


def _run_pid_scope(
    pid: int,
    output: Path,
    *,
    scope_mode: bool,
    monitored_tools: tuple[str, ...],
) -> int:
    """Monitor an existing PID and its descendants until the root exits.

    Args:
        pid: Existing root process identifier.
        output: Destination JSON document path.
        scope_mode: When true, treat the root as an opaque scope and classify
            descendants by process name. When false, the root is the
            ``dar-backup`` process itself.
        monitored_tools: Tool names selected for this monitoring session.

    Returns:
        Monitor process exit code.

    Raises:
        ResourceMonitorError: If inputs, proc access, or monitoring fail.
        OSError: If JSON output cannot be written.
        ValueError: If readable proc data is malformed.
    """
    _validate_output_path(output)
    clock_ticks = _positive_sysconf("SC_CLK_TCK")
    page_size = _positive_sysconf("SC_PAGE_SIZE")
    root_identity = _read_root_identity(
        pid,
        clock_ticks,
        page_size,
        require_dar_backup_name=not scope_mode,
    )
    memory_total_kib, _ = _read_host_memory()
    target_command = _read_command_line(pid)
    started_at = datetime.now(UTC)
    started_monotonic = time.monotonic()
    snapshots = _scan_processes(clock_ticks, page_size)
    baseline_scoped = _collect_scoped_processes(root_identity, snapshots)
    if baseline_scoped is None:
        raise ResourceMonitorError(
            f"Process PID {pid} exited before monitoring began"
        )

    writer = _JsonDocumentWriter(output)
    mode = "scope" if scope_mode else "attach"
    metadata = _session_metadata(
        mode=mode,
        root_pid=pid,
        root_start_time_ticks=root_identity.start_time_ticks,
        target_command=target_command,
        memory_total_kib=memory_total_kib,
        monitored_tools=monitored_tools,
        started_at=started_at,
    )
    writer.begin(metadata)
    monitor = _ResourceMonitor(
        writer=writer,
        root_identity=root_identity,
        baseline_scoped=baseline_scoped,
        clock_ticks=clock_ticks,
        page_size=page_size,
        memory_total_kib=memory_total_kib,
        monitored_tools=monitored_tools,
        root_is_dar_backup=not scope_mode,
        started_at=started_at,
        started_monotonic=started_monotonic,
    )
    signals = _SignalController()
    signals.install()
    try:
        outcome = _run_monitoring_loop(monitor, signals, None)
        summary = monitor.finalize(
            status=outcome.status,
            termination_reason=outcome.termination_reason,
            target_exit_code=outcome.target_exit_code,
            target_signal=outcome.target_signal,
            ended_monotonic=time.monotonic(),
        )
    except (OSError, ResourceMonitorError, ValueError) as exc:
        _finalize_after_failure(monitor, exc)
        raise
    finally:
        signals.close()

    _LOGGER.info(
        "Resource monitoring stopped (%s): %d samples in %.1f s; wrote %s",
        outcome.termination_reason,
        summary["sample_count"],
        summary["monitoring_duration_s"],
        output,
    )
    return outcome.exit_code


def _write_empty_supervised_result(
    *,
    output: Path,
    root_pid: int,
    target_command: list[str],
    memory_total_kib: int,
    monitored_tools: tuple[str, ...],
    started_at: datetime,
    started_monotonic: float,
    exit_outcome: _LoopOutcome,
) -> int:
    """Write a valid document for a command that exited before collection.

    Args:
        output: Destination JSON document path.
        root_pid: Spawned process identifier.
        target_command: Supervised command arguments.
        memory_total_kib: Positive host ``MemTotal`` in KiB.
        monitored_tools: Tool names selected for this monitoring session.
        started_at: Aware UTC start time.
        started_monotonic: Monotonic start time.
        exit_outcome: Known target termination outcome.

    Returns:
        Monitor process exit code.

    Raises:
        ResourceMonitorError: If output creation fails.
        OSError: If JSON writing fails.
    """
    writer = _JsonDocumentWriter(output)
    metadata = _session_metadata(
        mode="supervise",
        root_pid=root_pid,
        root_start_time_ticks=None,
        target_command=target_command,
        memory_total_kib=memory_total_kib,
        monitored_tools=monitored_tools,
        started_at=started_at,
    )
    writer.begin(metadata)
    total_duration_s = max(0.0, time.monotonic() - started_monotonic)
    summary = {
        "status": exit_outcome.status,
        "termination_reason": exit_outcome.termination_reason,
        "target_exit_code": exit_outcome.target_exit_code,
        "target_signal": exit_outcome.target_signal,
        "monitoring_ended_at": _utc_timestamp(datetime.now(UTC)),
        "monitoring_duration_s": round(total_duration_s, 3),
        "sample_count": 0,
        "host_memory": _empty_host_memory_summary(memory_total_kib),
        "tools": {
            tool: _empty_tool_summary()
            for tool in monitored_tools
        },
    }
    writer.finalize(summary)
    _LOGGER.info(
        "Supervised command exited before the first sample; wrote %s",
        output,
    )
    return exit_outcome.exit_code


def _run_supervised(
    command: list[str],
    output: Path,
    monitored_tools: tuple[str, ...],
) -> int:
    """Start and monitor a dar-backup command and its descendants.

    Args:
        command: Executable and arguments to supervise.
        output: Destination JSON document path.
        monitored_tools: Tool names selected for this monitoring session.

    Returns:
        Target exit code, or ``128 + signal`` when the target was signalled.

    Raises:
        ResourceMonitorError: If command startup, proc access, or monitoring
            fails.
        OSError: If a command cannot be started or JSON cannot be written.
        ValueError: If readable proc data is malformed.
    """
    if not command or not command[0]:
        raise ResourceMonitorError("A non-empty command is required after --")
    _validate_output_path(output)
    try:
        process = subprocess.Popen(  # noqa: S603 -- user-supplied supervised command, never shell=True
            command,
            start_new_session=True,
            env=build_child_environment(),
        )
    except FileNotFoundError as exc:
        raise ResourceMonitorError(
            f"Could not start supervised command {command[0]!r}: executable not found"
        ) from exc
    except OSError as exc:
        raise ResourceMonitorError(
            f"Could not start supervised command {command[0]!r}: {exc}"
        ) from exc

    started_at = datetime.now(UTC)
    started_monotonic = time.monotonic()
    try:
        clock_ticks = _positive_sysconf("SC_CLK_TCK")
        page_size = _positive_sysconf("SC_PAGE_SIZE")
        memory_total_kib, _ = _read_host_memory()
        try:
            root_identity = _read_root_identity(
                process.pid,
                clock_ticks,
                page_size,
                require_dar_backup_name=False,
            )
        except ResourceMonitorError:
            exit_outcome = _process_exit_outcome(process)
            if exit_outcome is not None:
                return _write_empty_supervised_result(
                    output=output,
                    root_pid=process.pid,
                    target_command=list(command),
                    memory_total_kib=memory_total_kib,
                    monitored_tools=monitored_tools,
                    started_at=started_at,
                    started_monotonic=started_monotonic,
                    exit_outcome=exit_outcome,
                )
            raise

        snapshots = _scan_processes(clock_ticks, page_size)
        baseline_scoped = _collect_scoped_processes(root_identity, snapshots)
        if baseline_scoped is None:
            exit_outcome = _process_exit_outcome(process)
            if exit_outcome is not None:
                return _write_empty_supervised_result(
                    output=output,
                    root_pid=process.pid,
                    target_command=list(command),
                    memory_total_kib=memory_total_kib,
                    monitored_tools=monitored_tools,
                    started_at=started_at,
                    started_monotonic=started_monotonic,
                    exit_outcome=exit_outcome,
                )
            raise ResourceMonitorError(
                f"Supervised process PID {process.pid} disappeared before monitoring began"
            )

        writer = _JsonDocumentWriter(output)
        metadata = _session_metadata(
            mode="supervise",
            root_pid=process.pid,
            root_start_time_ticks=root_identity.start_time_ticks,
            target_command=list(command),
            memory_total_kib=memory_total_kib,
            monitored_tools=monitored_tools,
            started_at=started_at,
        )
        writer.begin(metadata)
        monitor = _ResourceMonitor(
            writer=writer,
            root_identity=root_identity,
            baseline_scoped=baseline_scoped,
            clock_ticks=clock_ticks,
            page_size=page_size,
            memory_total_kib=memory_total_kib,
            monitored_tools=monitored_tools,
            root_is_dar_backup=True,
            started_at=started_at,
            started_monotonic=started_monotonic,
        )
        signals = _SignalController()
        signals.install()
        try:
            outcome = _run_monitoring_loop(monitor, signals, process)
            summary = monitor.finalize(
                status=outcome.status,
                termination_reason=outcome.termination_reason,
                target_exit_code=outcome.target_exit_code,
                target_signal=outcome.target_signal,
                ended_monotonic=time.monotonic(),
            )
        except (OSError, ResourceMonitorError, ValueError) as exc:
            _finalize_after_failure(monitor, exc)
            try:
                _terminate_supervised_process(process)
            except ResourceMonitorError as terminate_error:
                _LOGGER.error(
                    "Could not terminate supervised process after monitor failure: %s",
                    terminate_error,
                    exc_info=True,
                )
            raise
        finally:
            signals.close()

        _LOGGER.info(
            "Resource monitoring completed: %d samples in %.1f s; target exit %s; wrote %s",
            summary["sample_count"],
            summary["monitoring_duration_s"],
            outcome.target_exit_code,
            output,
        )
        return outcome.exit_code
    except (OSError, ResourceMonitorError, ValueError):
        _terminate_supervised_process(process)
        raise


def _positive_pid_argument(value: str) -> int:
    """Parse a positive PID for argparse.

    Args:
        value: Raw command-line value.

    Returns:
        Positive integer PID.

    Raises:
        argparse.ArgumentTypeError: If the value is not a positive integer.
    """
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("PID must be an integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("PID must be greater than zero")
    return parsed


def _selected_tools(include_manager: bool) -> tuple[str, ...]:
    """Return the ordered tool set selected by CLI options.

    Args:
        include_manager: Whether to add the optional ``manager`` tool.

    Returns:
        Tuple of monitored tool names.

    Raises:
        None.
    """
    if include_manager:
        return (*MONITORED_TOOLS, MANAGER_TOOL)
    return MONITORED_TOOLS


def build_parser() -> argparse.ArgumentParser:
    """Build the resource monitor command-line parser.

    Returns:
        Configured argument parser.
    """
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        allow_abbrev=False,
        usage=(
            f"{TOOL_NAME} --output FILE --pid PID\n"
            f"       {TOOL_NAME} --output FILE --scope-pid PID\n"
            f"       {TOOL_NAME} --output FILE -- COMMAND [ARGS ...]"
        ),
        description=(
            "Measure one-second CPU, RSS, and host memory usage for "
            "dar-backup, dar, par2, and optionally manager."
        ),
        epilog=(
            "Exit codes: 0 = monitoring and target succeeded, 1 = monitoring "
            "or startup failed, 2 = invalid arguments; in supervise mode, a "
            "nonzero target exit code is returned unchanged. Interactive "
            "PID-following mode interruption returns 128 plus the signal number."
        ),
    )
    parser.add_argument(
        "--pid",
        type=_positive_pid_argument,
        metavar="PID",
        help="Attach to an existing dar-backup process.",
    )
    parser.add_argument(
        "--scope-pid",
        type=_positive_pid_argument,
        metavar="PID",
        help=(
            "Follow an existing orchestrator PID and classify selected tool "
            "descendants by process name."
        ),
    )
    parser.add_argument(
        "--include-manager",
        action="store_true",
        help="Also collect resource usage for the manager command.",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        metavar="FILE",
        help="Write the pretty-printed measurement JSON to FILE; must not exist.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{TOOL_NAME} {about.__version__}",
    )
    return parser


def _split_command_arguments(
    argv: Sequence[str],
) -> tuple[list[str], list[str]]:
    """Split monitor options from a supervised command at the first ``--``.

    Args:
        argv: Raw CLI arguments without the program name.

    Returns:
        Tuple of monitor options and supervised command arguments.
    """
    arguments = list(argv)
    if "--" not in arguments:
        return arguments, []
    delimiter = arguments.index("--")
    return arguments[:delimiter], arguments[delimiter + 1 :]


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse and validate command-line arguments.

    Args:
        argv: Optional argument sequence. Defaults to ``sys.argv[1:]``.

    Returns:
        Parsed namespace containing target selection, output, command, and
        optional manager selection.

    Raises:
        SystemExit: For ``--help``, ``--version``, or invalid arguments.
    """
    raw_argv = sys.argv[1:] if argv is None else argv
    monitor_argv, command = _split_command_arguments(raw_argv)
    parser = build_parser()
    args = parser.parse_args(monitor_argv)

    selector_count = (
        int(args.pid is not None)
        + int(args.scope_pid is not None)
        + int(bool(command))
    )
    if selector_count > 1:
        parser.error(
            "--pid, --scope-pid, and -- COMMAND are mutually exclusive"
        )
    if selector_count == 0:
        parser.error(
            "either --pid PID, --scope-pid PID, or -- COMMAND is required"
        )
    if command and not command[0]:
        parser.error("command after -- must not be empty")
    args.command = command
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Run the standalone resource monitor command.

    Args:
        argv: Optional argument sequence. Defaults to ``sys.argv[1:]``.

    Returns:
        Process exit code.
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s: %(message)s",
    )
    args = parse_args(argv)
    try:
        _require_linux_proc()
        monitored_tools = _selected_tools(args.include_manager)
        if args.pid is not None:
            return _run_pid_scope(
                args.pid,
                args.output,
                scope_mode=False,
                monitored_tools=monitored_tools,
            )
        if args.scope_pid is not None:
            return _run_pid_scope(
                args.scope_pid,
                args.output,
                scope_mode=True,
                monitored_tools=monitored_tools,
            )
        return _run_supervised(
            args.command,
            args.output,
            monitored_tools=monitored_tools,
        )
    except (OSError, ResourceMonitorError, ValueError) as exc:
        _LOGGER.error(  # noqa: TRY400 -- expected CLI failure, not a traceback
            "Resource monitoring failed: %s",
            exc,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
