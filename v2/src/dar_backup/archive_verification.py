# SPDX-License-Identifier: GPL-3.0-or-later
"""Standalone integrity and restore verification for DAR archives."""

from __future__ import annotations

import argparse
import json
import logging
import os
import random
import re
import stat
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional, Sequence

from dar_backup import __about__ as about
from dar_backup.command_runner import CommandResult, CommandRunner
from dar_backup.restore_target_safety import ExistingDataPolicy
from dar_backup.restore_target_safety import RestoreTargetError
from dar_backup.restore_target_safety import RestoreTargetHandle
from dar_backup.restore_target_safety import RestoreTargetPolicy
from dar_backup.restore_target_safety import prepare_restore_target
from dar_backup.restore_target_safety import validate_restore_target_identity
from dar_backup.restore_target_safety import validate_restore_target_location


SCHEMA_VERSION = 1
TOOL_NAME = "archive-verification"
DEFAULT_FILES = 5
DEFAULT_MIN_SIZE = 0
DEFAULT_MAX_SIZE = 20 * 1024 * 1024
COMMAND_TIMEOUT_SECS = 86400
RESTORE_BATCH_SIZE = 100
MAX_ERROR_DETAIL_CHARS = 4000

_USER_SIZE_UNITS: dict[str, int] = {
    "": 1,
    "b": 1,
    "kb": 1024,
    "kib": 1024,
    "mb": 1024 * 1024,
    "mib": 1024 * 1024,
    "gb": 1024 * 1024 * 1024,
    "gib": 1024 * 1024 * 1024,
}

_DAR_SIZE_UNITS: dict[str, int] = {
    "": 1,
    "b": 1,
    "o": 1,
    "kb": 1024,
    "kio": 1024,
    "mb": 1024 * 1024,
    "mio": 1024 * 1024,
    "gb": 1024 * 1024 * 1024,
    "gio": 1024 * 1024 * 1024,
    "tb": 1024 * 1024 * 1024 * 1024,
    "tio": 1024 * 1024 * 1024 * 1024,
    "pb": 1024 * 1024 * 1024 * 1024 * 1024,
    "pio": 1024 * 1024 * 1024 * 1024 * 1024,
}

_SIZE_PATTERN = re.compile(r"^\s*(\d+)\s*([A-Za-z]*)\s*$")
_DAR_SLICE_SUFFIX = re.compile(r"\.(\d+)\.dar$")
_PAR2_SUFFIX = re.compile(r"\.par2(?:\.|$)")
_PLAIN_DAR_SUFFIX = re.compile(r"\.dar(?:\.|$)")

_LOGGER = logging.getLogger(__name__)
_COMMAND_LOGGER = logging.getLogger(f"{__name__}.commands")
_LOGGER.addHandler(logging.NullHandler())
_COMMAND_LOGGER.addHandler(logging.NullHandler())


class ArchiveVerificationError(RuntimeError):
    """Raised when archive verification cannot continue safely."""


@dataclass(frozen=True)
class ArchiveEntry:
    """One saved file entry reported by DAR.

    Attributes:
        path: Safe archive-relative path using forward slashes.
        size_bytes: Original file size in bytes.
    """

    path: str
    size_bytes: int


@dataclass(frozen=True)
class SelectionResult:
    """Summary and selected files from a DAR archive listing.

    Attributes:
        saved_files: Number of saved files listed in the archive.
        eligible_files: Number of files within the configured size range.
        selected: Randomly selected eligible files.
        reason: Stable selection reason code.
    """

    saved_files: int
    eligible_files: int
    selected: tuple[ArchiveEntry, ...]
    reason: str


@dataclass(frozen=True)
class FileRestoreResult:
    """Outcome for one selected archive entry.

    Attributes:
        entry: Selected archive entry.
        status: ``RESTORED``, ``FAILED``, or ``NOT_ATTEMPTED``.
        error: Operator-facing error detail, or None.
    """

    entry: ArchiveEntry
    status: str
    error: Optional[str]


@dataclass(frozen=True)
class RestoreResult:
    """Outcome of restoring the selected archive entries.

    Attributes:
        status: ``COMPLETED``, ``FAILED``, or ``SKIPPED``.
        canonical_directory: Validated restore directory, or None.
        files: Per-file restore outcomes.
        errors: Restore-wide error details.
        duration_seconds: Restore phase duration.
    """

    status: str
    canonical_directory: Optional[str]
    files: tuple[FileRestoreResult, ...]
    errors: tuple[str, ...]
    duration_seconds: float


def parse_size(value: str, *, option_name: str = "size") -> int:
    """Parse a 1024-based size value into bytes.

    Args:
        value: Non-negative whole number with optional whitespace and unit.
        option_name: Operator-facing option label used in error messages.

    Returns:
        Size in bytes.

    Raises:
        ValueError: If *value* is empty, negative, fractional, or uses an
            unsupported unit.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{option_name} must be a non-empty size value")

    match = _SIZE_PATTERN.match(value)
    if match is None:
        raise ValueError(
            f"{option_name} must be a non-negative whole number with an optional "
            "B, kB, MB, GB, KiB, MiB, or GiB suffix"
        )

    amount = int(match.group(1))
    unit = match.group(2).lower()
    multiplier = _USER_SIZE_UNITS.get(unit)
    if multiplier is None:
        accepted = "B, kB, MB, GB, KiB, MiB, or GiB"
        raise ValueError(
            f"{option_name} uses unsupported unit '{match.group(2)}'; expected {accepted}"
        )
    return amount * multiplier


def _parse_dar_size(value: Optional[str], file_path: str) -> int:
    """Parse a DAR XML size attribute into bytes.

    Args:
        value: Raw DAR size string such as ``"42 o"`` or ``"2 kio"``.
        file_path: Archive path used in error messages.

    Returns:
        Size in bytes.

    Raises:
        ArchiveVerificationError: If the size is absent or cannot be parsed.
    """
    if value is None or not value.strip():
        raise ArchiveVerificationError(
            f"DAR listing omitted the size for archive entry '{file_path}'"
        )

    match = _SIZE_PATTERN.match(value)
    if match is None:
        raise ArchiveVerificationError(
            f"DAR reported an unrecognized size '{value}' for archive entry '{file_path}'"
        )

    unit = match.group(2).lower()
    multiplier = _DAR_SIZE_UNITS.get(unit)
    if multiplier is None:
        raise ArchiveVerificationError(
            f"DAR reported unsupported size unit '{match.group(2)}' for archive entry "
            f"'{file_path}'"
        )
    return int(match.group(1)) * multiplier


def _normalize_archive_path(raw_path: str) -> str:
    """Validate and normalize an archive-relative file path.

    Args:
        raw_path: Path assembled from DAR XML elements.

    Returns:
        Safe archive-relative path without a leading slash.

    Raises:
        ArchiveVerificationError: If the path is empty, absolute without a safe
            relative equivalent, contains path traversal, or normalizes away.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ArchiveVerificationError("DAR listing contained an empty file path")

    candidate = raw_path.lstrip("/")
    parts = candidate.split("/")
    if not candidate or ".." in parts:
        raise ArchiveVerificationError(
            f"DAR listing contained unsafe archive path '{raw_path}'"
        )

    normalized = os.path.normpath(candidate).replace(os.sep, "/")
    if normalized in ("", ".", "..") or normalized.startswith("../"):
        raise ArchiveVerificationError(
            f"DAR listing contained unsafe archive path '{raw_path}'"
        )
    return normalized


def resolve_archive_path(archive: str) -> tuple[str, str]:
    """Resolve an archive base path and its first DAR slice.

    Args:
        archive: Archive base path or ``.1.dar`` path at any filesystem location.

    Returns:
        Tuple of absolute archive base path and first-slice path.

    Raises:
        ValueError: If the argument is empty, names a non-first slice or PAR2
            file, or the first slice is missing or unreadable.
    """
    if not isinstance(archive, str) or not archive.strip():
        raise ValueError("archive path must not be empty")

    expanded = os.path.abspath(
        os.path.expanduser(os.path.expandvars(archive.strip()))
    )
    basename = os.path.basename(expanded)

    if _PAR2_SUFFIX.search(basename):
        raise ValueError(
            f"Expected a DAR archive base or .1.dar path, got PAR2 path: '{archive}'"
        )

    slice_match = _DAR_SLICE_SUFFIX.search(basename)
    if slice_match is not None:
        if slice_match.group(1) != "1":
            raise ValueError(
                f"Expected the archive base or first slice (.1.dar), got: '{archive}'"
            )
        archive_base = expanded[: -len(".1.dar")]
    elif _PLAIN_DAR_SUFFIX.search(basename):
        raise ValueError(
            f"Expected a DAR archive base or .1.dar path, got: '{archive}'"
        )
    else:
        archive_base = expanded

    first_slice = f"{archive_base}.1.dar"
    if not os.path.isfile(first_slice):
        raise ValueError(f"DAR first slice not found: '{first_slice}'")
    if not os.access(first_slice, os.R_OK):
        raise ValueError(f"DAR first slice is not readable: '{first_slice}'")
    return archive_base, first_slice


def _iter_xml_entries(xml_path: str) -> Iterator[ArchiveEntry]:
    """Yield saved archive entries from a DAR XML listing.

    Args:
        xml_path: Temporary XML file produced by DAR.

    Yields:
        Parsed archive entries.

    Raises:
        ArchiveVerificationError: If the XML listing is malformed or contains
            missing sizes or unsafe paths.
    """
    path_stack: list[str] = []
    try:
        with open(xml_path, encoding="utf-8") as xml_file:
            context = ET.iterparse(  # noqa: S314 -- DOCTYPE lines were stripped before parsing
                xml_file,
                events=("start", "end"),
            )
            for event, element in context:
                if event == "start" and element.tag == "Directory":
                    directory_name = element.get("name")
                    if directory_name:
                        path_stack.append(directory_name)
                elif event == "end" and element.tag == "File":
                    file_name = element.get("name")
                    if file_name:
                        raw_path = "/".join(path_stack + [file_name])
                        normalized_path = _normalize_archive_path(raw_path)
                        size_bytes = _parse_dar_size(element.get("size"), normalized_path)
                        yield ArchiveEntry(path=normalized_path, size_bytes=size_bytes)
                    element.clear()
                elif event == "end" and element.tag == "Directory":
                    if path_stack:
                        path_stack.pop()
                    element.clear()
    except ET.ParseError as exc:
        raise ArchiveVerificationError(
            f"Could not parse DAR XML listing '{xml_path}': {exc}"
        ) from exc


def _dar_error_detail(result: CommandResult, action: str) -> str:
    """Render a bounded operator-facing error from a failed DAR command.

    Args:
        result: Failed command result.
        action: Human-readable action label.

    Returns:
        Error detail suitable for logs and the JSON summary.
    """
    parts = [f"{action} failed with DAR exit code {result.returncode}"]
    if result.note:
        parts.append(str(result.note).strip())
    stderr_text = result.stderr.decode("utf-8", errors="replace") if isinstance(
        result.stderr, bytes
    ) else str(result.stderr)
    stderr_text = stderr_text.strip()
    if stderr_text:
        parts.append(stderr_text)

    detail = ": ".join(parts)
    return detail[:MAX_ERROR_DETAIL_CHARS]


def _open_dar_xml_listing(
    archive_base: str,
    runner: CommandRunner,
) -> str:
    """Create a temporary DAR XML listing and return its path.

    Args:
        archive_base: Archive base path.
        runner: Configured command runner.

    Returns:
        Temporary XML listing path.

    Raises:
        ArchiveVerificationError: If DAR cannot list the archive.
        OSError: If the temporary listing cannot be created.
    """
    temporary = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        prefix="archive-verification-",
        suffix=".xml",
        delete=False,
    )
    xml_path = temporary.name
    succeeded = False
    try:
        with temporary:
            command = [
                "dar",
                "-l",
                archive_base,
                "-N",
                "-am",
                "-as",
                "-Txml",
                "-Q",
                "-ay",
            ]

            def write_line(line: str) -> None:
                """Write one non-DOCTYPE DAR XML line.

                Args:
                    line: Output line from DAR.

                Returns:
                    None.

                Raises:
                    OSError: If writing to the temporary file fails.
                """
                if "<!DOCTYPE" not in line:
                    temporary.write(f"{line}\n")

            result = runner.stream_command(command, write_line)
        if result.returncode != 0:
            raise ArchiveVerificationError(
                _dar_error_detail(result, "DAR archive listing")
            )
        succeeded = True
        return xml_path
    finally:
        if not succeeded:
            try:
                os.unlink(xml_path)
            except FileNotFoundError:
                pass
            except OSError as cleanup_exc:
                _LOGGER.warning(
                    "Could not remove temporary DAR listing '%s': %s",
                    xml_path,
                    cleanup_exc,
                )


def select_random_entries(
    entries: Iterable[ArchiveEntry],
    *,
    min_size_bytes: int,
    max_size_bytes: int,
    requested_files: int,
    rng: random.Random,
) -> SelectionResult:
    """Filter entries by size and randomly select up to the requested count.

    Args:
        entries: Saved archive entries from DAR.
        min_size_bytes: Inclusive minimum file size.
        max_size_bytes: Inclusive maximum file size.
        requested_files: Maximum number of files to select.
        rng: Local random number generator used for reservoir sampling.

    Returns:
        Selection counts and randomly selected files.

    Raises:
        ValueError: If the size range or requested count is invalid.
    """
    if isinstance(requested_files, bool) or not isinstance(requested_files, int):
        raise ValueError("requested_files must be an integer")  # noqa: TRY004 -- project input-validation convention
    if requested_files < 1:
        raise ValueError("requested_files must be at least 1")
    if isinstance(min_size_bytes, bool) or not isinstance(min_size_bytes, int):
        raise ValueError("min_size_bytes must be an integer")  # noqa: TRY004 -- project input-validation convention
    if isinstance(max_size_bytes, bool) or not isinstance(max_size_bytes, int):
        raise ValueError("max_size_bytes must be an integer")  # noqa: TRY004 -- project input-validation convention
    if min_size_bytes < 0 or max_size_bytes < 0:
        raise ValueError("size limits must not be negative")
    if min_size_bytes > max_size_bytes:
        raise ValueError("min-size must not exceed max-size")

    reservoir: list[ArchiveEntry] = []
    saved_files = 0
    eligible_files = 0

    for entry in entries:
        saved_files += 1
        if not min_size_bytes <= entry.size_bytes <= max_size_bytes:
            continue

        eligible_files += 1
        if len(reservoir) < requested_files:
            reservoir.append(entry)
            continue

        replacement_index = rng.randrange(eligible_files)  # noqa: S311 -- non-security random sampling
        if replacement_index < requested_files:
            reservoir[replacement_index] = entry

    if eligible_files == 0:
        return SelectionResult(
            saved_files=saved_files,
            eligible_files=0,
            selected=(),
            reason="NO_ELIGIBLE_FILES",
        )

    selected = tuple(sorted(reservoir, key=lambda item: item.path))
    return SelectionResult(
        saved_files=saved_files,
        eligible_files=eligible_files,
        selected=selected,
        reason="COMPLETED",
    )


def _batch_entries(
    entries: Sequence[ArchiveEntry],
    batch_size: int,
) -> Iterator[tuple[ArchiveEntry, ...]]:
    """Yield archive entries in bounded batches.

    Args:
        entries: Entries to split.
        batch_size: Maximum entries per batch.

    Yields:
        Tuples containing one restore batch.

    Raises:
        ValueError: If *batch_size* is not positive.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    for offset in range(0, len(entries), batch_size):
        yield tuple(entries[offset : offset + batch_size])


def _restore_command(
    archive_base: str,
    target_handle: RestoreTargetHandle,
    entries: Sequence[ArchiveEntry],
) -> list[str]:
    """Build one DAR restore command for selected entries.

    Args:
        archive_base: Archive base path.
        target_handle: Validated, locked restore target.
        entries: Archive entries to restore.

    Returns:
        Command argument list.

    Raises:
        ValueError: If *entries* is empty.
    """
    if not entries:
        raise ValueError("entries must not be empty")

    command = [
        "dar",
        "-x",
        archive_base,
        "-wa",
        "-N",
        "-Q",
        "--deleted=ignore",
        "--comparison-field=ignore-owner",
    ]
    for entry in entries:
        command.extend(["-g", entry.path])
    command.extend(["-R", target_handle.dar_root])
    return command


def _verify_restored_file(
    target_handle: RestoreTargetHandle,
    entry: ArchiveEntry,
) -> FileRestoreResult:
    """Confirm one restored entry exists and has the expected regular-file size.

    Args:
        target_handle: Validated, locked restore target.
        entry: Entry expected below the target.

    Returns:
        Per-file restore result.

    Raises:
        None.
    """
    restored_path = os.path.join(target_handle.canonical_path, entry.path)
    try:
        restored_stat = os.lstat(restored_path)
    except OSError as exc:
        return FileRestoreResult(
            entry=entry,
            status="FAILED",
            error=f"restored path is unavailable: {exc}",
        )

    if not stat.S_ISREG(restored_stat.st_mode):
        return FileRestoreResult(
            entry=entry,
            status="FAILED",
            error="restored path is not a regular file",
        )

    if restored_stat.st_size != entry.size_bytes:
        return FileRestoreResult(
            entry=entry,
            status="FAILED",
            error=(
                f"restored file size is {restored_stat.st_size} bytes, "
                f"expected {entry.size_bytes}"
            ),
        )

    return FileRestoreResult(entry=entry, status="RESTORED", error=None)


def restore_selected_entries(
    *,
    archive_base: str,
    restore_dir: str,
    entries: Sequence[ArchiveEntry],
    runner: CommandRunner,
) -> RestoreResult:
    """Restore selected entries into a locked, safety-checked directory.

    Args:
        archive_base: Archive base path.
        restore_dir: Operator-selected restore directory.
        entries: Randomly selected entries to restore.
        runner: Configured command runner.

    Returns:
        Restore status and per-file outcomes.

    Raises:
        ValueError: If required inputs are empty.
    """
    if not archive_base:
        raise ValueError("archive_base must not be empty")
    if not restore_dir:
        raise ValueError("restore_dir must not be empty")
    if not entries:
        return RestoreResult(
            status="SKIPPED",
            canonical_directory=None,
            files=(),
            errors=(),
            duration_seconds=0.0,
        )

    started = time.monotonic()
    policy = RestoreTargetPolicy(
        existing_data=ExistingDataPolicy.REJECT_SELECTED_PATHS,
    )
    selected_paths = [entry.path for entry in entries]

    try:
        with prepare_restore_target(
            restore_dir,
            policy,
            selected_paths=selected_paths,
        ) as target_handle:
            validate_restore_target_identity(target_handle, "before starting DAR")
            command_results: dict[str, tuple[bool, Optional[str]]] = {}

            for batch in _batch_entries(entries, RESTORE_BATCH_SIZE):
                batch_result = runner.run(
                    _restore_command(archive_base, target_handle, batch),
                    pass_fds=target_handle.pass_fds,
                )
                if batch_result.returncode == 0:
                    for entry in batch:
                        command_results[entry.path] = (True, None)
                    continue

                for entry in batch:
                    single_result = runner.run(
                        _restore_command(archive_base, target_handle, (entry,)),
                        pass_fds=target_handle.pass_fds,
                    )
                    if single_result.returncode == 0:
                        command_results[entry.path] = (True, None)
                    else:
                        command_results[entry.path] = (
                            False,
                            _dar_error_detail(single_result, "DAR file restore"),
                        )

            validate_restore_target_identity(target_handle, "after DAR completed")

            file_results: list[FileRestoreResult] = []
            errors: list[str] = []
            for entry in entries:
                command_ok, command_error = command_results.get(
                    entry.path,
                    (False, "DAR did not report a result for this selected file"),
                )
                if not command_ok:
                    if command_error:
                        errors.append(command_error)
                    file_results.append(
                        FileRestoreResult(
                            entry=entry,
                            status="FAILED",
                            error=command_error,
                        )
                    )
                    continue

                verified = _verify_restored_file(target_handle, entry)
                file_results.append(verified)
                if verified.status != "RESTORED" and verified.error:
                    errors.append(verified.error)

            failed_count = sum(
                1 for result in file_results if result.status == "FAILED"
            )
            status = "COMPLETED" if failed_count == 0 else "FAILED"
            return RestoreResult(
                status=status,
                canonical_directory=target_handle.canonical_path,
                files=tuple(file_results),
                errors=tuple(errors),
                duration_seconds=time.monotonic() - started,
            )
    except RestoreTargetError as exc:
        message = str(exc)
        return RestoreResult(
            status="FAILED",
            canonical_directory=None,
            files=tuple(
                FileRestoreResult(
                    entry=entry,
                    status="NOT_ATTEMPTED",
                    error=message,
                )
                for entry in entries
            ),
            errors=(message,),
            duration_seconds=time.monotonic() - started,
        )


def _new_summary(
    args: argparse.Namespace,
    *,
    started_at: datetime,
    min_size_bytes: int,
    max_size_bytes: int,
) -> dict[str, Any]:
    """Create the versioned summary document before verification starts.

    Args:
        args: Parsed CLI arguments.
        started_at: Verification start timestamp.
        min_size_bytes: Parsed minimum file size.
        max_size_bytes: Parsed maximum file size.

    Returns:
        Mutable summary dictionary.

    Raises:
        None.
    """
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {
            "name": TOOL_NAME,
            "version": about.__version__,
        },
        "status": "FAILURE",
        "exit_code": 1,
        "started_at": started_at.isoformat(),
        "finished_at": None,
        "duration_seconds": None,
        "message": "",
        "archive": {
            "requested": args.archive,
            "base_path": None,
            "first_slice": None,
            "integrity": {
                "status": "NOT_RUN",
                "dar_exit_code": None,
                "duration_seconds": None,
                "error": None,
            },
        },
        "selection": {
            "requested_files": args.files,
            "saved_files": None,
            "eligible_files": None,
            "selected_files": 0,
            "min_size_bytes": min_size_bytes,
            "max_size_bytes": max_size_bytes,
            "reason": "NOT_RUN",
        },
        "restore": {
            "status": "NOT_RUN",
            "requested_directory": args.restore_dir,
            "canonical_directory": None,
            "restored_files": 0,
            "failed_files": 0,
            "duration_seconds": None,
            "reason": None,
        },
        "files": [],
        "errors": [],
        "summary_file": args.summary,
    }


def _append_error(summary: dict[str, Any], phase: str, message: str) -> None:
    """Append a structured error entry to the summary.

    Args:
        summary: Mutable summary document.
        phase: Stable failure phase name.
        message: Operator-facing error message.

    Returns:
        None.

    Raises:
        None.
    """
    errors = summary["errors"]
    if isinstance(errors, list):
        errors.append({"phase": phase, "message": message})


def _finish_summary(
    summary: dict[str, Any],
    *,
    status: str,
    exit_code: int,
    message: str,
    started_at: datetime,
) -> int:
    """Finalize status, timing, and human-readable message fields.

    Args:
        summary: Mutable summary document.
        status: ``SUCCESS`` or ``FAILURE``.
        exit_code: Process exit code.
        message: Human-readable outcome sentence.
        started_at: Verification start timestamp.

    Returns:
        The supplied exit code.

    Raises:
        None.
    """
    finished_at = datetime.now(UTC)
    summary["status"] = status
    summary["exit_code"] = exit_code
    summary["message"] = message
    summary["finished_at"] = finished_at.isoformat()
    summary["duration_seconds"] = (finished_at - started_at).total_seconds()
    return exit_code


def _run_verification(
    args: argparse.Namespace,
    *,
    min_size_bytes: int,
    max_size_bytes: int,
    started_at: datetime,
) -> tuple[dict[str, Any], int]:
    """Execute integrity and random restore verification.

    Args:
        args: Parsed CLI arguments.
        min_size_bytes: Inclusive minimum file size.
        max_size_bytes: Inclusive maximum file size.
        started_at: Verification start timestamp.

    Returns:
        Summary document and process exit code.

    Raises:
        None.
    """
    summary = _new_summary(
        args,
        started_at=started_at,
        min_size_bytes=min_size_bytes,
        max_size_bytes=max_size_bytes,
    )
    if min_size_bytes > max_size_bytes:
        message = "--min-size must not exceed --max-size"
        _append_error(summary, "ARGUMENT", message)
        return summary, _finish_summary(
            summary,
            status="FAILURE",
            exit_code=1,
            message=message,
            started_at=started_at,
        )

    try:
        archive_base, first_slice = resolve_archive_path(args.archive)
        summary["archive"]["base_path"] = archive_base
        summary["archive"]["first_slice"] = first_slice
    except (OSError, ValueError) as exc:
        message = str(exc)
        _append_error(summary, "ARCHIVE", message)
        return summary, _finish_summary(
            summary,
            status="FAILURE",
            exit_code=1,
            message=message,
            started_at=started_at,
        )

    restore_policy = RestoreTargetPolicy(
        existing_data=ExistingDataPolicy.REJECT_SELECTED_PATHS,
    )
    try:
        summary["restore"]["canonical_directory"] = validate_restore_target_location(
            args.restore_dir,
            restore_policy,
        )
    except (OSError, RestoreTargetError, ValueError) as exc:
        message = str(exc)
        _append_error(summary, "RESTORE_TARGET", message)
        return summary, _finish_summary(
            summary,
            status="FAILURE",
            exit_code=1,
            message=message,
            started_at=started_at,
        )

    runner = CommandRunner(
        logger=_LOGGER,
        command_logger=_COMMAND_LOGGER,
        default_timeout=COMMAND_TIMEOUT_SECS,
        default_capture_limit_bytes=102400,
    )

    integrity_started = time.monotonic()
    integrity_result = runner.run(["dar", "-t", archive_base, "-N", "-Q"])
    summary["archive"]["integrity"]["duration_seconds"] = (
        time.monotonic() - integrity_started
    )
    summary["archive"]["integrity"]["dar_exit_code"] = integrity_result.returncode
    if integrity_result.returncode != 0:
        integrity_error = _dar_error_detail(integrity_result, "DAR archive integrity test")
        summary["archive"]["integrity"]["status"] = "FAILED"
        summary["archive"]["integrity"]["error"] = integrity_error
        _append_error(summary, "INTEGRITY", integrity_error)
        return summary, _finish_summary(
            summary,
            status="FAILURE",
            exit_code=1,
            message=integrity_error,
            started_at=started_at,
        )
    summary["archive"]["integrity"]["status"] = "PASSED"

    xml_path = ""
    try:
        xml_path = _open_dar_xml_listing(archive_base, runner)
        selection = select_random_entries(
            _iter_xml_entries(xml_path),
            min_size_bytes=min_size_bytes,
            max_size_bytes=max_size_bytes,
            requested_files=args.files,
            rng=random.Random(),  # noqa: S311 -- non-security random file sampling
        )
    except (ArchiveVerificationError, OSError, ValueError) as exc:
        message = str(exc)
        summary["selection"]["reason"] = "LISTING_FAILED"
        _append_error(summary, "LISTING", message)
        return summary, _finish_summary(
            summary,
            status="FAILURE",
            exit_code=1,
            message=message,
            started_at=started_at,
        )
    finally:
        if xml_path:
            try:
                os.unlink(xml_path)
            except FileNotFoundError:
                pass
            except OSError as cleanup_exc:
                _LOGGER.warning(
                    "Could not remove temporary DAR listing '%s': %s",
                    xml_path,
                    cleanup_exc,
                )

    summary["selection"]["saved_files"] = selection.saved_files
    summary["selection"]["eligible_files"] = selection.eligible_files
    summary["selection"]["selected_files"] = len(selection.selected)
    summary["selection"]["reason"] = selection.reason

    if not selection.selected:
        message = "Archive integrity passed; no saved files matched the size limits."
        summary["restore"]["status"] = "SKIPPED"
        summary["restore"]["reason"] = "NO_ELIGIBLE_FILES"
        return summary, _finish_summary(
            summary,
            status="SUCCESS",
            exit_code=0,
            message=message,
            started_at=started_at,
        )

    restore_result = restore_selected_entries(
        archive_base=archive_base,
        restore_dir=args.restore_dir,
        entries=selection.selected,
        runner=runner,
    )
    summary["restore"]["status"] = restore_result.status
    if restore_result.canonical_directory is not None:
        summary["restore"]["canonical_directory"] = restore_result.canonical_directory
    summary["restore"]["duration_seconds"] = restore_result.duration_seconds
    summary["restore"]["restored_files"] = sum(
        1 for result in restore_result.files if result.status == "RESTORED"
    )
    summary["restore"]["failed_files"] = sum(
        1 for result in restore_result.files if result.status != "RESTORED"
    )
    summary["files"] = [
        {
            "path": result.entry.path,
            "size_bytes": result.entry.size_bytes,
            "status": result.status,
            "error": result.error,
        }
        for result in restore_result.files
    ]
    for restore_error in restore_result.errors:
        _append_error(summary, "RESTORE", restore_error)

    if restore_result.status != "COMPLETED":
        message = "Archive integrity passed, but one or more selected files failed to restore."
        return summary, _finish_summary(
            summary,
            status="FAILURE",
            exit_code=1,
            message=message,
            started_at=started_at,
        )

    message = (
        f"Archive integrity passed and {len(selection.selected)} selected file(s) "
        "were restored successfully."
    )
    return summary, _finish_summary(
        summary,
        status="SUCCESS",
        exit_code=0,
        message=message,
        started_at=started_at,
    )


def _write_summary_atomic(path: str, rendered: str) -> None:
    """Write a summary file atomically in the destination directory.

    Args:
        path: Operator-selected summary file path.
        rendered: Rendered JSON text including a trailing newline.

    Returns:
        None.

    Raises:
        ValueError: If *path* is empty.
        OSError: If the destination cannot be written or replaced.
    """
    if not isinstance(path, str) or not path.strip():
        raise ValueError("summary file path must not be empty")

    destination = Path(
        os.path.abspath(os.path.expanduser(os.path.expandvars(path.strip())))
    )
    if destination.exists() and destination.is_dir():
        raise OSError(f"summary path is a directory: '{destination}'")

    temporary_path = ""
    try:
        descriptor, temporary_path = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=str(destination.parent),
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as temp_file:
            temp_file.write(rendered)
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temporary_path, destination)
        temporary_path = ""
    finally:
        if temporary_path:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass
            except OSError as cleanup_exc:
                _LOGGER.warning(
                    "Could not remove temporary summary '%s': %s",
                    temporary_path,
                    cleanup_exc,
                )


def _render_summary(summary: dict[str, Any]) -> str:
    """Render the summary as human-readable JSON.

    Args:
        summary: Summary document.

    Returns:
        Indented JSON with a trailing newline.

    Raises:
        TypeError: If the summary contains a non-serializable value.
    """
    return json.dumps(summary, indent=2, ensure_ascii=False) + "\n"


def _non_negative_size_argument(value: str) -> int:
    """Parse one CLI size argument for argparse.

    Args:
        value: Raw command-line size value.

    Returns:
        Parsed size in bytes.

    Raises:
        argparse.ArgumentTypeError: If the value is invalid.
    """
    try:
        return parse_size(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _positive_count_argument(value: str) -> int:
    """Parse a positive integer CLI count for argparse.

    Args:
        value: Raw command-line value.

    Returns:
        Parsed integer.

    Raises:
        argparse.ArgumentTypeError: If the value is not an integer at least 1.
    """
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    """Build the standalone archive-verification argument parser.

    Args:
        None.

    Returns:
        Configured argument parser.

    Raises:
        None.
    """
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        allow_abbrev=False,
        description=(
            "Verify DAR archive integrity and restore a random set of saved files "
            "to an explicitly selected directory."
        ),
        epilog=(
            "Exit codes: 0 = verification succeeded, 1 = verification failed, "
            "2 = invalid command-line arguments."
        ),
    )
    parser.add_argument(
        "archive",
        metavar="ARCHIVE",
        help="DAR archive base path or its .1.dar slice; may be anywhere on disk.",
    )
    parser.add_argument(
        "--restore-dir",
        required=True,
        metavar="DIR",
        help=(
            "Mandatory directory for the random restore test. It is created when "
            "absent, locked, and checked with dar-backup restore-target safety."
        ),
    )
    parser.add_argument(
        "--files",
        type=_positive_count_argument,
        default=DEFAULT_FILES,
        metavar="N",
        help=(
            "Maximum number of random files to restore (default: 5). "
            "If fewer eligible files exist, all eligible files are restored."
        ),
    )
    parser.add_argument(
        "--min-size",
        type=_non_negative_size_argument,
        default=DEFAULT_MIN_SIZE,
        metavar="SIZE",
        help=(
            "Inclusive minimum file size (default: 0). Sizes use 1024-based units: "
            "B, kB, MB, GB, KiB, MiB, GiB; whitespace is optional; no unit means bytes."
        ),
    )
    parser.add_argument(
        "--max-size",
        type=_non_negative_size_argument,
        default=DEFAULT_MAX_SIZE,
        metavar="SIZE",
        help=(
            "Inclusive maximum file size (default: 20 MB). Sizes use 1024-based units: "
            "B, kB, MB, GB, KiB, MiB, GiB; whitespace is optional; no unit means bytes."
        ),
    )
    parser.add_argument(
        "--summary",
        metavar="FILE",
        help=(
            "Atomically write the same indented JSON summary that is printed to stdout "
            "to this file."
        ),
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the standalone archive-verification command.

    Args:
        argv: Optional argument list; None uses ``sys.argv[1:]``.

    Returns:
        Process exit code.

    Raises:
        None.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    started_at = datetime.now(UTC)
    min_size_bytes = args.min_size
    max_size_bytes = args.max_size

    try:
        summary, exit_code = _run_verification(
            args,
            min_size_bytes=min_size_bytes,
            max_size_bytes=max_size_bytes,
            started_at=started_at,
        )
    except KeyboardInterrupt as exc:
        summary = _new_summary(
            args,
            started_at=started_at,
            min_size_bytes=min_size_bytes,
            max_size_bytes=max_size_bytes,
        )
        message = f"Verification interrupted: {exc}"
        _append_error(summary, "INTERRUPTED", message)
        exit_code = _finish_summary(
            summary,
            status="FAILURE",
            exit_code=1,
            message=message,
            started_at=started_at,
        )
    except Exception as exc:  # noqa: BLE001 -- CLI boundary converts unexpected failures into a result summary
        _LOGGER.exception("Unexpected archive verification failure")
        summary = _new_summary(
            args,
            started_at=started_at,
            min_size_bytes=min_size_bytes,
            max_size_bytes=max_size_bytes,
        )
        message = f"Unexpected verification failure: {exc}"
        _append_error(summary, "UNEXPECTED", message)
        exit_code = _finish_summary(
            summary,
            status="FAILURE",
            exit_code=1,
            message=message,
            started_at=started_at,
        )

    if args.summary:
        try:
            rendered_for_file = _render_summary(summary)
            _write_summary_atomic(args.summary, rendered_for_file)
        except (OSError, TypeError, ValueError) as exc:
            summary_error = f"Could not write summary file '{args.summary}': {exc}"
            _append_error(summary, "SUMMARY", summary_error)
            if summary["status"] == "SUCCESS":
                final_message = summary_error
            else:
                final_message = f"{summary['message']} Additionally: {summary_error}"
            exit_code = _finish_summary(
                summary,
                status="FAILURE",
                exit_code=1,
                message=final_message,
                started_at=started_at,
            )

    if exit_code != 0:
        first_error = summary["errors"][0]["message"] if summary["errors"] else "verification failed"
        print(f"{TOOL_NAME}: {first_error}", file=sys.stderr)

    print(_render_summary(summary), end="")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
