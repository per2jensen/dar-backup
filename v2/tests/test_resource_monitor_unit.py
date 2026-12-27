"""Unit tests for resource-monitor data parsing."""

# Ruff's S101 rule is inappropriate for pytest assertions.
# ruff: noqa: S101

from __future__ import annotations

import json
import signal
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import dar_backup.resource_monitor as resource_monitor
from dar_backup.resource_monitor import (
    ProcessSnapshot,
    ResourceMonitorError,
    RootIdentity,
    _JsonDocumentWriter,
    _SignalController,
    _collect_scoped_processes,
    _parse_meminfo,
    _read_host_memory,
)


pytestmark = pytest.mark.unit


def test_parse_meminfo_valid_content_returns_kib_values() -> None:
    """Parse MemTotal and MemAvailable while ignoring unrelated fields."""
    content = (
        "MemTotal:       64539820 kB\n"
        "MemFree:         1052628 kB\n"
        "MemAvailable:   52711960 kB\n"
        "Cached:         50455472 kB\n"
    )

    assert _parse_meminfo(content) == (64539820, 52711960)


def test_parse_meminfo_zero_available_returns_zero() -> None:
    """Accept zero MemAvailable because zero is a valid OOM-pressure reading."""
    content = "MemTotal: 1024 kB\nMemAvailable: 0 kB\n"

    assert _parse_meminfo(content) == (1024, 0)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "MemTotal: 1024 kB\n",
        "MemAvailable: 512 kB\n",
        "MemTotal: 1024 kB\nMemAvailable: 512 MB\n",
        "MemTotal: 1024\nMemAvailable: 512 kB\n",
        "MemTotal: many kB\nMemAvailable: 512 kB\n",
        "MemTotal: -1 kB\nMemAvailable: 512 kB\n",
        "MemTotal: 1024 kB\nMemAvailable: -1 kB\n",
        "MemTotal: 0 kB\nMemAvailable: 0 kB\n",
        "MemTotal: 1024 kB\nMemAvailable: 2048 kB\n",
        "MemTotal: 1024 kB\nMemTotal: 2048 kB\nMemAvailable: 512 kB\n",
    ],
)
def test_parse_meminfo_invalid_content_raises_value_error(content: str) -> None:
    """Reject missing, malformed, negative, or inconsistent memory fields."""
    with pytest.raises(ValueError):
        _parse_meminfo(content)


def test_collect_scoped_processes_detects_pid_reuse() -> None:
    """Abort process collection when the root PID start time has changed.

    The goal is to prove that a recycled PID is never mistaken for the original
    monitored process tree.

    Returns:
        None.

    Raises:
        AssertionError: If a reused PID is accepted.
    """
    original_identity = RootIdentity(pid=42, start_time_ticks=100)
    reused_snapshot = ProcessSnapshot(
        pid=42,
        parent_pid=1,
        name="python",
        state="R",
        cpu_ticks=0,
        rss_bytes=0,
        start_time_ticks=999,
    )

    scoped = _collect_scoped_processes(
        original_identity,
        {42: reused_snapshot},
    )

    assert scoped is None


def test_json_document_writer_streams_and_refuses_overwrite(
    tmp_path: Path,
) -> None:
    """Write an incremental JSON document and never overwrite an existing file.

    The goal is to prove samples are flushed one at a time, the summary is
    valid JSON, and a second writer cannot clobber an existing output.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If the document is malformed or overwrite is allowed.
    """
    output = tmp_path / "monitor.json"
    writer = _JsonDocumentWriter(output)
    writer.begin({"session": "test"})
    writer.write_sample({"elapsed": 1})
    writer.write_sample({"elapsed": 2})
    writer.finalize({"status": "complete"})

    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["metadata"]["session"] == "test"
    assert document["samples"] == [{"elapsed": 1}, {"elapsed": 2}]
    assert document["summary"]["status"] == "complete"

    with pytest.raises(ResourceMonitorError, match="Refusing to overwrite"):
        _JsonDocumentWriter(output)


def test_read_host_memory_missing_proc_reports_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report an unreadable /proc/meminfo instead of failing with an OSError.

    Args:
        monkeypatch: Pytest monkeypatch fixture.

    Returns:
        None.

    Raises:
        AssertionError: If the OS error escapes.
    """
    monkeypatch.setattr(
        resource_monitor.Path,
        "read_text",
        MagicMock(side_effect=OSError("proc unavailable")),
    )

    with pytest.raises(ResourceMonitorError, match="Could not read host memory"):
        _read_host_memory()


def test_read_host_memory_malformed_proc_reports_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report malformed /proc/meminfo contents as a monitor error.

    Args:
        monkeypatch: Pytest monkeypatch fixture.

    Returns:
        None.

    Raises:
        AssertionError: If malformed data is accepted or escapes as ValueError.
    """
    monkeypatch.setattr(
        resource_monitor.Path,
        "read_text",
        MagicMock(return_value="MemTotal: many kB\nMemAvailable: 1 kB\n"),
    )

    with pytest.raises(ResourceMonitorError, match="Invalid host memory"):
        _read_host_memory()


def test_signal_controller_restores_previous_handlers() -> None:
    """Restore the exact signal handlers replaced during monitoring.

    The goal is to ensure installing the monitor cannot permanently alter the
    caller's SIGINT and SIGTERM behavior.

    Returns:
        None.

    Raises:
        AssertionError: If a previous handler is not restored.
    """
    previous_int = signal.getsignal(signal.SIGINT)
    previous_term = signal.getsignal(signal.SIGTERM)
    controller = _SignalController()

    controller.install()
    try:
        assert signal.getsignal(signal.SIGINT) is not previous_int
        assert signal.getsignal(signal.SIGTERM) is not previous_term
    finally:
        controller.close()

    assert signal.getsignal(signal.SIGINT) is previous_int
    assert signal.getsignal(signal.SIGTERM) is previous_term
