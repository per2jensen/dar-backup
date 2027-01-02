#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""
installer.py source code is here: https://github.com/per2jensen/dar-backup/tree/main/v2/src/dar_backup/installer.py
This script is part of dar-backup, a backup solution for Linux using dar and systemd.

Licensed under GNU GENERAL PUBLIC LICENSE v3, see the supplied file "LICENSE" for details.

THERE IS NO WARRANTY FOR THE PROGRAM, TO THE EXTENT PERMITTED BY APPLICABLE LAW,
not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
See section 15 and section 16 in the supplied "LICENSE" file

This script can be used to control `dar` to backup parts of or the whole system.
"""
import argcomplete
import argparse
import filecmp

import glob
import math
import os
import platform
import random
import re
import shlex
import shutil
import signal
import sqlite3
import subprocess
import configparser
import json
import uuid
import xml.etree.ElementTree as ET
import tempfile

from datetime import UTC, datetime
from pathlib import Path
from sys import exit
from sys import stderr
from sys import version_info
from time import time
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, List, NamedTuple, Optional, Tuple, Union, cast

from . import __about__ as about
from dar_backup.config_settings import ConfigSettings
from dar_backup.util import list_backups
from dar_backup.util import init_logging
from dar_backup.util import get_logger
from dar_backup.util import BackupError
from dar_backup.util import RestoreError
from dar_backup.util import requirements
from dar_backup.util import show_version
from dar_backup.util import get_config_file
from dar_backup.util import get_invocation_command_line
from dar_backup.util import get_binary_info
from dar_backup.util import print_aligned_settings
from dar_backup.util import backup_definition_completer, list_archive_completer
from dar_backup.util import ArchiveName
from dar_backup.util import show_scriptname
from dar_backup.util import send_discord_message, render_discord_report
from dar_backup.util import write_metrics_row, update_postreq_status
from dar_backup.util import parse_dar_stats
from dar_backup.util import compare_metadata
from dar_backup.util import write_restore_test_samples
from dar_backup.util import write_verification_run
from dar_backup.util import validate_directory
from dar_backup.util import archive_exists
from dar_backup.util import inspect_archive_slices
from dar_backup.util import get_backup_definition_root
from dar_backup.util import validate_backup_definition_path_arguments
from dar_backup.util import resolve_ownership_flag
from dar_backup.util import (
    RESTORE_FAIL_CONTENT_MISMATCH,
    RESTORE_FAIL_METADATA_MISMATCH,
    RESTORE_FAIL_SOURCE_MISSING,
    RESTORE_FAIL_RESTORED_MISSING,
    RESTORE_FAIL_PERMISSION_ERROR,
    RESTORE_FAIL_UNKNOWN_ERROR,
)

from dar_backup.command_runner import CommandResult, CommandRunner
from dar_backup.environment import build_child_environment, log_child_environment_policy
from dar_backup.instance_lock import InstanceLock
from dar_backup.instance_lock import InstanceLockError
from dar_backup.instance_lock import InstanceLockHeldError
from dar_backup.instance_lock import acquire_instance_lock
from dar_backup.mounts import validate_expected_mount
from dar_backup.restore_target_safety import ExistingDataPolicy
from dar_backup.restore_target_safety import RestoreTargetError
from dar_backup.restore_target_safety import RestoreTargetPolicy
from dar_backup.restore_target_safety import prepare_restore_target
from dar_backup.restore_target_safety import validate_restore_target_identity
from dar_backup.restoretest_catalog import DarCatalogueError
from dar_backup.restoretest_catalog import RestoreTestCatalogIndex
from dar_backup.restoretest_catalog import parse_slicing_listing_line as _parse_slicing_listing_line
from dar_backup.restoretest_catalog import read_slicing_listing

# Module-level by design: tests inject real logger/runner objects via save/restore
# (see logger_runner_globals_accepted memory) — not a bug.
logger = get_logger()
runner: Optional[CommandRunner] = None

# Compatibility export for callers and tests that imported this helper from the
# original orchestration module before the DAR-format boundary was isolated.
parse_slicing_listing_line = _parse_slicing_listing_line


def _runner() -> CommandRunner:
    assert runner is not None, "CommandRunner not initialized; call main() first"  # noqa: S101 — internal invariant, not user input — module must be initialized by main()
    return runner


class ReportedRestoreTargetError(RestoreError):
    """Restore-target rejection already logged with operator-facing context."""


class BackupResult(NamedTuple):
    """Return the DAR-phase status and parsed inode statistics."""

    dar_exit_code: int  # raw dar return code; -1 if dar never ran
    dar_stats: dict[str, Optional[int]]


@dataclass
class VerifyResult:
    """Summarize archive and restore-test verification.

    Args:
        passed: Overall verification result.
        restore_test_passed: Restore comparison result, or None when skipped.
        files_verified: Number of files selected for restore testing.
        predicted_slices: Data slices predicted to be covered by selections.
        extracted_slices: Predicted slices whose selected file appeared after extraction.
        verified_slices: Predicted slices whose selected file passed comparison.
        predicted_slice_numbers: Exact data-slice numbers predicted to be covered.
        extracted_slice_numbers: Exact predicted slice numbers with extracted files.
        verified_slice_numbers: Exact predicted slice numbers with verified files.
        file_evidence: Per-selected-file extraction and comparison evidence.
        warning_message: Operator-facing warning when archive integrity passed
            but restore testing was not applicable or had partial slice
            coverage.
        restore_metrics: Structured restore-test coverage and file counts.
    """

    passed: bool                         # overall result; False if restore-compare failed
    restore_test_passed: Optional[bool]  # None = not attempted (do_not_compare or no eligible files)
    files_verified: int                  # number of files selected for restore testing
    predicted_slices: int = 0
    extracted_slices: int = 0
    verified_slices: int = 0
    predicted_slice_numbers: tuple[int, ...] = ()
    extracted_slice_numbers: tuple[int, ...] = ()
    verified_slice_numbers: tuple[int, ...] = ()
    file_evidence: tuple["RestoreTestFileEvidence", ...] = ()
    warning_message: Optional[str] = None
    restore_metrics: Optional["RestoreTestMetrics"] = None

    def __bool__(self) -> bool:
        """Return the overall verification result.

        Returns:
            True when archive and restore-test verification passed.
        """
        return self.passed


@dataclass(frozen=True)
class RestoreTestFileEvidence:
    """Record extraction and comparison evidence for one selected file.

    Args:
        path: Archive-relative selected path.
        predicted_slice_numbers: Slices DAR predicts contain the file payload.
        extraction_attempted: Whether at least one DAR extraction command included the file.
        extraction_succeeded: Whether a DAR extraction command for the file returned success.
        target_present: Whether a regular file appeared at the restore target.
        content_matched: Content comparison result, or None when not performed.
        metadata_matched: Metadata comparison result, or None when not performed.
    """

    path: str
    predicted_slice_numbers: tuple[int, ...]
    extraction_attempted: bool
    extraction_succeeded: bool
    target_present: bool
    content_matched: Optional[bool]
    metadata_matched: Optional[bool]


@dataclass(frozen=True)
class RestoreTestSamplingPlan:
    """Describe percentage-based restore-test sampling.

    Args:
        eligible_files: Number of files remaining after size and exclusion filters.
        percentage_target: Rounded-up percentage target before applying the cap.
        capped_target: Number of files to randomly sample after applying the cap.
    """

    eligible_files: int
    percentage_target: int
    capped_target: int


@dataclass(frozen=True)
class RestoreTestSamplingSelection:
    """Describe legacy fixed-count restore-test sampling.

    Args:
        files: Selected archive paths.
        eligible_files: Number of files remaining after size and exclusion
            filters.
    """

    files: tuple[str, ...]
    eligible_files: int


@dataclass(frozen=True)
class RestoreTestMetrics:
    """Summarize restore-test coverage and per-file outcomes for metrics.

    Args:
        eligible_files: Files passing restore-test filters, when evaluated.
        selected_files: Files selected for restore testing.
        passed_files: Files whose content and metadata comparison passed.
        failed_files: Files whose restore comparison failed.
        skipped_files: Files recorded as skipped.
        slices_total: Data-bearing slices, when slice coverage was evaluated.
        slices_predicted: Slices predicted to be covered by selected files.
        slices_extracted: Slices whose selected files appeared in the restore
            target.
        slices_verified: Slices whose selected files passed comparison.
        slices_unavailable: Data slices no eligible file could cover.
        unavailable_slice_numbers: Exact unavailable data-slice numbers.
        reason_code: Stable machine-readable summary of the restore-test
            outcome.
    """

    eligible_files: Optional[int] = None
    selected_files: int = 0
    passed_files: int = 0
    failed_files: int = 0
    skipped_files: int = 0
    slices_total: Optional[int] = None
    slices_predicted: Optional[int] = None
    slices_extracted: Optional[int] = None
    slices_verified: Optional[int] = None
    slices_unavailable: Optional[int] = None
    unavailable_slice_numbers: tuple[int, ...] = ()
    reason_code: str = "NOT_ATTEMPTED"


@dataclass(frozen=True)
class RestoreTestSliceCoverage:
    """Describe files added to exercise every eligible data-bearing slice.

    Args:
        additional_files: Files added beyond the random sample.
        data_slices: Slices containing saved regular-file data.
        covered_slices: Data-bearing slices covered by selected files.
        unavailable_slices: Data-bearing slices that no eligible file can cover.
    """

    additional_files: tuple[str, ...]
    data_slices: frozenset[int]
    covered_slices: frozenset[int]
    unavailable_slices: frozenset[int]


@dataclass(frozen=True)
class BatchedRestoreResult:
    """Record the outcome of opt-in batched restore-test extraction.

    Args:
        restored_files: Paths extracted successfully in a batch.
        cleanup_errors: Paths whose stale restore target could not be removed.
    """

    restored_files: frozenset[str]
    cleanup_errors: dict[str, str]


_BACKUP_DEFINITION_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9 \\-]*[A-Za-z0-9])?$")
_BACKUP_DEFINITION_RULES = (
    "must contain only letters, numbers, spaces, or hyphens (no underscores)"
)
_BACKUP_DEFINITION_OPT_OUT = "--allow-unsafe-definition-names"


def _normalize_backup_definition_name(raw_name: str, *, allow_unsafe: bool = False) -> Optional[str]:
    if not raw_name:
        return None
    base = os.path.basename(str(raw_name))
    stem = Path(base).stem
    if not stem:
        return None
    if allow_unsafe:
        return stem
    if not _BACKUP_DEFINITION_RE.fullmatch(stem):
        return None
    return stem


def _log_partial_backup_slices(backup_file: str, dar_exit_code: int) -> None:
    """Log any archive slices left behind by an unsuccessful DAR run.

    Args:
        backup_file: Archive base path without a slice suffix.
        dar_exit_code: Nonzero exit code returned by DAR.

    Returns:
        None.

    Raises:
        ValueError: If ``backup_file`` is empty or ``dar_exit_code`` is zero.
    """
    if not backup_file:
        raise ValueError("backup_file must not be empty")
    if dar_exit_code == 0:
        raise ValueError("dar_exit_code must be nonzero for a partial backup")

    partial_slices = sorted(glob.glob(f"{backup_file}.*.dar"))
    if not partial_slices:
        return
    logger.error(
        "PARTIAL BACKUP on disk — dar failed (exit code %d) but left %d slice(s) behind. "
        "These files are INCOMPLETE and must NOT be used for restore: %s",
        dar_exit_code,
        len(partial_slices),
        partial_slices,
    )


def _register_backup_catalog(
    backup_file: str,
    config_settings: ConfigSettings,
    args: argparse.Namespace,
) -> Tuple[bool, Optional[Tuple[str, int]]]:
    """Register a verified archive in its manager catalog.

    Args:
        backup_file: Verified archive base path without a slice suffix.
        config_settings: Configuration providing the command timeout.
        args: Parsed CLI arguments providing the config-file path.

    Returns:
        A pair of ``(catalog_updated, issue)``. ``issue`` is None on success;
        otherwise it is the error tuple consumed by the CLI result aggregator.

    Raises:
        ValueError: If ``backup_file`` or ``args.config_file`` is empty.
    """
    if not backup_file:
        raise ValueError("backup_file must not be empty")
    config_file = getattr(args, "config_file", None)
    if not config_file:
        raise ValueError("args.config_file must not be empty")

    add_catalog_command = [
        "manager",
        "--add-specific-archive",
        backup_file,
        "--config-file",
        config_file,
    ]
    command_result = _runner().run(
        add_catalog_command,
        timeout=config_settings.command_timeout_secs,
    )
    if command_result.returncode == 0:
        logger.info(
            "Catalog for verified archive '%s' added successfully to its manager.",
            backup_file,
        )
        return True, None

    msg = (
        f"Catalog entry not added for verified archive '{backup_file}' "
        f"(manager returncode={command_result.returncode}). "
        f"The verified archive is safely on disk. To register it manually: "
        f"manager --add-specific-archive '{backup_file}' "
        f"--config-file '{config_file}'"
    )
    logger.error(msg)
    return False, (msg, 1)


_DAR_SYNTAX_ERROR_MARKERS = (
    "parse error",
    "unknown option",
    "syntax error",
    "error in included file",
    "error while parsing",
    "command line",
)

_DAR_CONDITIONAL_TARGETS = ("compress-exclusion", "verbose")


def _command_result_text(value: Union[str, bytes]) -> str:
    """Decode a CommandResult text field with replacement for binary output."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def _dar_exit_code_1_hint(
    process: CommandResult,
    backup_definition: str,
) -> Optional[str]:
    """Build a targeted hint when dar exit code 1 looks like a syntax error.

    Exit code 1 means a command-line or -B included-file syntax error in dar's
    contract. Captured output is checked for stable markers before adding a
    hint so unrelated exit-code 1 failures keep their generic message.

    Args:
        process: The completed dar command result.
        backup_definition: Backup definition path shown in the hint.

    Returns:
        A hint string, or None when no recognized syntax marker is present.

    Raises:
        ValueError: If backup_definition is empty.
    """
    if not backup_definition:
        raise ValueError("backup_definition must not be empty")

    combined = "\n".join(
        text
        for text in (
            _command_result_text(process.stdout),
            _command_result_text(process.stderr),
            _command_result_text(process.stdout_tail),
            _command_result_text(process.stderr_tail),
        )
        if text
    ).lower()

    if any(marker in combined for marker in _DAR_SYNTAX_ERROR_MARKERS):
        return (
            f"DAR reported a command-line or backup-definition syntax error. "
            f"Check backup definition '{backup_definition}' and any included -B files; "
            "-g and -P paths containing spaces must be quoted."
        )
    return None


def _dar_definition_preflight_excerpt(process: CommandResult) -> str:
    """Extract a bounded, human-readable excerpt from a DAR parse failure."""
    combined = "\n".join(
        text
        for text in (
            _command_result_text(process.stdout),
            _command_result_text(process.stderr),
            _command_result_text(process.stdout_tail),
            _command_result_text(process.stderr_tail),
        )
        if text
    ).strip()
    if not combined:
        return "No DAR output was captured."
    return combined[:500]


def _validate_backup_definition_with_dar(
    backup_definition_path: str,
    definition_name: str,
    darrc: Optional[str],
    config_settings: ConfigSettings,
) -> Optional[str]:
    """Validate a backup definition with a fast ``dar -e`` parse probe.

    The probe writes a filtered copy of the definition with -R removed, passes
    an empty temporary directory as the command-line -R, and runs dar in
    dry-run mode. This parses every option exactly as a real backup would while
    preventing any real source traversal. Exit code 1 is dar's documented
    syntax-error code; all other exit codes mean parsing succeeded.

    Args:
        backup_definition_path: Path to the backup definition file.
        definition_name: Backup definition name used in diagnostics.
        darrc: Path to the .darrc file used by the real backup command.
        config_settings: Configuration providing the command timeout.

    Returns:
        An actionable diagnostic string, or None when the definition parses
        successfully or the probe is skipped because a runner is unavailable.

    Raises:
        ValueError: If backup_definition_path or definition_name is empty.
    """
    if not backup_definition_path:
        raise ValueError("backup_definition_path must not be empty")
    if not definition_name:
        raise ValueError("definition_name must not be empty")
    if not darrc:
        return None
    command_timeout_secs = getattr(config_settings, "command_timeout_secs", None)
    if not isinstance(command_timeout_secs, int):
        logger.debug(
            "Skipping DAR definition parse preflight for '%s': invalid command timeout",
            definition_name,
        )
        return None
    if runner is None:
        logger.debug(
            "Skipping DAR definition parse preflight for '%s': runner not initialized",
            definition_name,
        )
        return None

    parse_dir = tempfile.mkdtemp(prefix="dar-backup-definition-preflight-")
    try:
        root_dir = os.path.join(parse_dir, "root")
        os.mkdir(root_dir)
        filtered_definition = os.path.join(parse_dir, "definition")
        with open(backup_definition_path, encoding="utf-8") as src, open(
            filtered_definition,
            "w",
            encoding="utf-8",
        ) as dst:
            for line in src:
                if re.match(r'^\s*-R\s+(.*)$', line):
                    continue
                dst.write(line)

        probe_archive = os.path.join(parse_dir, "definition-parse-probe")
        command = [
            "dar",
            "-e",
            "-c",
            probe_archive,
            "-R",
            root_dir,
            "-N",
            "-B",
            darrc,
            "-B",
            filtered_definition,
            "-Q",
            *_DAR_CONDITIONAL_TARGETS,
        ]
        process = _runner().run(
            command,
            timeout=command_timeout_secs,
        )
    except Exception as exc:  # noqa: BLE001 — logged below, returned to the caller as a preflight failure
        logger.exception(
            "DAR definition parse preflight could not run for '%s'",
            definition_name,
        )
        return (
            f"Backup definition '{definition_name}' DAR parse preflight could not run: {exc}"
        )
    finally:
        shutil.rmtree(parse_dir, ignore_errors=True)

    if process.returncode == 1:
        excerpt = _dar_definition_preflight_excerpt(process)
        return (
            f"Backup definition '{definition_name}' failed DAR parse preflight: "
            f"{excerpt}"
        )
    if process.returncode == -1:
        excerpt = _dar_definition_preflight_excerpt(process)
        return (
            f"Backup definition '{definition_name}' could not be validated by DAR "
            f"parse preflight: {excerpt}"
        )

    logger.debug(
        "DAR definition parse preflight for '%s' returned code %d "
        "(non-syntax dry-run result)",
        definition_name,
        process.returncode,
    )
    return None


def generic_backup(
    type: str, command: List[str], backup_file: str, backup_definition: str,
    darrc: str, config_settings: ConfigSettings, args: argparse.Namespace
) -> BackupResult:
    """
    Performs a backup using the 'dar' command.

    This function initiates a full backup operation by constructing and executing a command
    with the 'dar' utility. It checks if the backup file already exists to avoid overwriting
    previous backups. If the backup file does not exist, it proceeds with the backup operation.

    Args:
        type (str): The type of backup (FULL, DIFF, INCR).
        command (List[str]): The command to execute for the backup operation.
        backup_file (str): The base name of the backup file. The actual backup will be saved
                           as '{backup_file}.1.dar'.
        backup_definition (str): The path to the backup definition file. This file contains
                                 specific instructions for the 'dar' utility, such as which
                                 directories to include or exclude.
        darrc (str): The path to the '.darrc' configuration file.
        config_settings (ConfigSettings): An instance of the ConfigSettings class.
        args: Parsed command-line arguments. Retained for call-site compatibility;
            catalog registration is performed later by ``perform_backup``.


    Raises:
        BackupError: If an error leading to a bad backup occurs during the backup process.

    Returns:
        BackupResult: The accepted DAR exit code and parsed inode statistics.
    """

    dar_exit_code: int = -1
    dar_stats: dict[str, Optional[int]] = {}

    logger.info(f"Starting {type} backup for {backup_definition}")
    try:
        try:
            process = _runner().run(command, timeout=config_settings.command_timeout_secs)
        except Exception:
            logger.exception("Backup command could not be run for '%s'", backup_definition)
            raise

        dar_exit_code = process.returncode
        # Parse inode summary from the tail buffers, which always hold the last
        # 500 lines regardless of the main capture limit.  The summary appears at
        # the very end of dar's output, so the tail is reliable even for large
        # backups where process.stdout may have been truncated.
        dar_stats = parse_dar_stats((process.stdout_tail or "") + (process.stderr_tail or ""))
        if process.returncode in (0, 5) and dar_stats.get("inodes_saved") is None:
            logger.warning(
                "dar inode summary not parsed — inodes_saved is None after successful backup "
                "(exit code %d); check command log for split output or locale issues",
                process.returncode,
            )

        if process.returncode == 0:
            logger.info(f"{type} backup completed successfully.")
        elif process.returncode == 4:
            logger.error(
                "%s backup: dar exited with code 4 — the operation was aborted. "
                "Check for interactive prompts (for example passphrase or slice confirmation) "
                "that must be suppressed in non-interactive configuration. Any archive slices "
                "left behind are incomplete, will not be verified or cataloged, and must be "
                "moved or removed before retrying.",
                type,
            )
            _log_partial_backup_slices(backup_file, process.returncode)
            raise BackupError(
                "dar aborted with exit code 4; archive is incomplete",
                dar_exit_code=process.returncode,
            )
        elif process.returncode == 5:
            logger.warning(
                f"{type} backup: dar exited with code 5 — some files were not saved due to "
                f"filesystem errors (e.g. files changed or became unreadable during backup). "
                f"Archive is usable."
            )
        else:
            # Exit codes 1, 2, 3, 6, 7, 8, 9 are genuine failures
            _log_partial_backup_slices(backup_file, process.returncode)
            message = f"dar exited with code {process.returncode}"
            if process.returncode == 1:
                hint = _dar_exit_code_1_hint(process, backup_definition)
                if hint is not None:
                    message = f"{message} — {hint}"
            raise BackupError(
                message,
                dar_exit_code=process.returncode,
            )

        return BackupResult(dar_exit_code=dar_exit_code, dar_stats=dar_stats)

    except BackupError:
        raise  # pass through without re-wrapping so dar_exit_code is preserved
    except subprocess.CalledProcessError as e:
        logger.exception("Backup command failed")
        raise BackupError(f"Backup command failed: {e}") from e
    except Exception as e:
        logger.exception("Unexpected error during backup")
        raise BackupError(f"Unexpected error during backup: {e}") from e



class DoctypeStripper:
    """File-like wrapper that strips DOCTYPE lines to prevent XXE.

    Must be used as a context manager so that the underlying file handle is
    released promptly if the XML parser raises mid-parse.  Without __exit__,
    an abandoned parse leaves the handle open until the GC runs.
    """

    def __init__(self, path: str) -> None:
        self.f = open(path, encoding="utf-8")
        self.buf = ""

    def read(self, n: int = -1) -> str:
        """Read up to n bytes, stripping any DOCTYPE line encountered.

        Args:
            n: Number of bytes to read; -1 or None reads to EOF.

        Returns:
            Filtered file content with DOCTYPE declarations removed.
        """
        if n is None or n < 0:
            out = []
            for line in self.f:
                if "<!DOCTYPE" not in line:
                    out.append(line)
            return "".join(out)
        while len(self.buf) < n:
            line = self.f.readline()
            if not line:
                break
            if "<!DOCTYPE" not in line:
                self.buf += line
        result, self.buf = self.buf[:n], self.buf[n:]
        return result

    def close(self) -> None:
        """Close the underlying file handle."""
        self.f.close()

    def __enter__(self) -> "DoctypeStripper":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def iter_files_with_paths_from_xml(xml_path: str) -> Iterator[Tuple[str, Optional[str]]]:
    """
    Stream file paths and sizes from a DAR XML listing to keep memory usage low.
    """
    path_stack: List[str] = []
    # DoctypeStripper is used as a context manager so the file handle is closed
    # promptly on normal exit, parse error, or abandoned iteration (GeneratorExit).
    with DoctypeStripper(xml_path) as stripper:
        context = ET.iterparse(stripper, events=("start", "end"))  # noqa: S314 — dar's own -Txml output, not untrusted external data
        for event, elem in context:
            if event == "start" and elem.tag == "Directory":
                dir_name = elem.get("name")
                if dir_name:
                    path_stack.append(dir_name)
            elif event == "end" and elem.tag == "File":
                file_name = elem.get("name")
                file_size = elem.get("size")
                if file_name:
                    if path_stack:
                        file_path = "/".join(path_stack + [file_name])
                    else:
                        file_path = file_name
                    yield (file_path, file_size)
                elem.clear()
            elif event == "end" and elem.tag == "Directory":
                if path_stack:
                    path_stack.pop()
                elem.clear()


def _is_restoretest_candidate(path: str, config_settings: ConfigSettings) -> bool:
    prefixes = [
        prefix.lstrip("/").lower()
        for prefix in config_settings.restoretest_exclude_prefixes
    ]
    suffixes = [
        suffix.lower()
        for suffix in config_settings.restoretest_exclude_suffixes
    ]
    regex = config_settings.restoretest_exclude_regex

    normalized = path.lstrip("/")
    lowered = normalized.lower()
    if prefixes and any(lowered.startswith(prefix) for prefix in prefixes):
        return False
    if suffixes and any(lowered.endswith(suffix) for suffix in suffixes):
        return False
    if regex and regex.search(normalized):
        return False
    return True


_DAR_SIZE_UNITS: dict[str, int] = {
    "o"  : 1,
    "kio": 1024,
    "Mio": 1024 * 1024,
    "Gio": 1024 * 1024 * 1024,
    "Tio": 1024 * 1024 * 1024 * 1024,
}


def _parse_size_bytes(size_text: str) -> Optional[int]:
    """Parse a dar size string (e.g. '10 Mio') to bytes.

    Args:
        size_text: Size string as returned by dar's file listing.

    Returns:
        Size in bytes, or None if the string cannot be parsed.
    """
    match = re.match(r'(\d+)\s*(\w+)', size_text or "")
    if not match:
        return None
    unit = match.group(2).strip()
    if unit not in _DAR_SIZE_UNITS:
        return None
    return int(match.group(1)) * _DAR_SIZE_UNITS[unit]


def _size_in_verification_range(size_text: str, config_settings: ConfigSettings) -> bool:
    """Check whether a dar-formatted size string falls within the configured verification window.

    Delegates to _parse_size_bytes() so that any future addition to _DAR_SIZE_UNITS
    is automatically reflected here without a second update.

    Args:
        size_text: Size string as returned by dar's file listing (e.g. '10 Mio').
        config_settings: Configuration with min_size_verification_mb and
            max_size_verification_mb attributes.

    Returns:
        True if the file size is within [min_size_verification_mb, max_size_verification_mb],
        False if the size cannot be parsed or falls outside the window.
    """
    try:
        file_size = _parse_size_bytes(size_text)
    except Exception as exc:  # noqa: BLE001 — logs with context and falls back to a safe default (see comment above)
        # An unexpected internal failure in _parse_size_bytes must not silently
        # empty the sample pool.  Including the file is the conservative fallback:
        # better to verify a file whose size is unknown than to verify nothing.
        logger.warning(
            "_parse_size_bytes raised unexpectedly for %r: %s — including file in sample pool",
            size_text, exc,
        )
        return True
    if file_size is None:
        return False
    min_size = config_settings.min_size_verification_mb * 1024 * 1024
    max_size = config_settings.max_size_verification_mb * 1024 * 1024
    return min_size <= file_size <= max_size


def _select_restoretest_samples_with_stats(
    backed_up_files: Iterable[Tuple[str, Optional[str]]],
    config_settings: ConfigSettings,
    sample_size: int
) -> RestoreTestSamplingSelection:
    """Reservoir-sample legacy restore-test files and retain eligibility count.

    Args:
        backed_up_files: Archive file paths paired with DAR-formatted sizes.
        config_settings: Restore-test size and exclusion settings.
        sample_size: Maximum number of files to select.

    Returns:
        Selected paths and the count of files passing all filters.
    """
    if sample_size <= 0:
        return RestoreTestSamplingSelection(files=(), eligible_files=0)
    reservoir: List[str] = []
    candidates_seen = 0
    size_filtered_total = 0
    excluded = 0
    for item in backed_up_files:
        if item is None or len(item) < 2:
            continue
        path, size_text = item[0], item[1]
        if not path or not size_text:
            continue
        if not _size_in_verification_range(size_text, config_settings):
            continue
        size_filtered_total += 1
        if not _is_restoretest_candidate(path, config_settings):
            excluded += 1
            continue
        candidates_seen += 1
        if candidates_seen <= sample_size:
            reservoir.append(path)
        else:
            idx = random.randint(1, candidates_seen)  # noqa: S311 — reservoir sampling for restore-test file selection, not a security context
            if idx <= sample_size:
                reservoir[idx - 1] = path
    if size_filtered_total and excluded:
        logger.debug(f"Restore test filter excluded {excluded} of {size_filtered_total} candidates")
    if candidates_seen == 0:
        logger.debug("No restore test candidates found after size/exclude filters")
    elif candidates_seen <= sample_size:
        logger.debug(f"Restore test candidates available: {candidates_seen}, selecting all")
    else:
        logger.debug(f"Restore test candidates available: {candidates_seen}, sampled: {sample_size}")
    return RestoreTestSamplingSelection(
        files=tuple(reservoir),
        eligible_files=candidates_seen,
    )


def select_restoretest_samples(
    backed_up_files: Iterable[Tuple[str, Optional[str]]],
    config_settings: ConfigSettings,
    sample_size: int
) -> List[str]:
    """Select legacy fixed-count restore-test samples.

    Args:
        backed_up_files: Archive file paths paired with DAR-formatted sizes.
        config_settings: Restore-test size and exclusion settings.
        sample_size: Maximum number of files to select.

    Returns:
        Random restore-test paths within the configured filters.
    """
    return list(
        _select_restoretest_samples_with_stats(
            backed_up_files,
            config_settings,
            sample_size,
        ).files
    )


def _eligible_restoretest_files(
    backed_up_files: Iterable[Tuple[str, Optional[str]]],
    config_settings: ConfigSettings,
) -> dict[str, tuple[str, int]]:
    """Return eligible restore-test files keyed by normalized archive path.

    Args:
        backed_up_files: Archive file paths paired with DAR-formatted sizes.
        config_settings: Restore-test size and exclusion settings.

    Returns:
        Mapping from path without a leading slash to the original path and size
        in bytes. Duplicate normalized paths retain their first entry.
    """
    eligible: dict[str, tuple[str, int]] = {}
    for item in backed_up_files:
        if item is None or len(item) < 2:
            continue
        path, size_text = item[0], item[1]
        if not path or not size_text:
            continue
        if not _size_in_verification_range(size_text, config_settings):
            continue
        if not _is_restoretest_candidate(path, config_settings):
            continue
        size_bytes = _parse_size_bytes(size_text)
        if size_bytes is None:
            continue
        eligible.setdefault(path.lstrip("/"), (path, size_bytes))
    return eligible


def build_restoretest_sampling_plan(
    backed_up_files: Iterable[Tuple[str, Optional[str]]],
    config_settings: ConfigSettings,
) -> RestoreTestSamplingPlan:
    """Calculate the opt-in percentage sample while retaining the fixed minimum.

    Args:
        backed_up_files: Archive file paths paired with DAR-formatted sizes.
        config_settings: Configuration containing the fixed count, percentage,
            cap, size window, and exclusion filters.

    Returns:
        Counts used to select and report the percentage sample.

    Raises:
        ValueError: If percentage mode is not configured or has invalid values.
    """
    eligible_count = len(_eligible_restoretest_files(backed_up_files, config_settings))
    return build_restoretest_sampling_plan_from_count(eligible_count, config_settings)


def build_restoretest_sampling_plan_from_count(
    eligible_count: int,
    config_settings: ConfigSettings,
) -> RestoreTestSamplingPlan:
    """Calculate percentage sampling counts from a validated eligible count.

    Args:
        eligible_count: Number of eligible saved regular files.
        config_settings: Configuration containing percentage, cap, and minimum.

    Returns:
        Counts used to select and report the percentage sample.

    Raises:
        ValueError: If the count or percentage settings are invalid.
    """
    if not isinstance(eligible_count, int) or eligible_count < 0:
        raise ValueError("eligible_count must be a non-negative integer")
    percentage = getattr(config_settings, "restoretest_percent", None)
    if percentage is None:
        raise ValueError("RESTORETEST_PERCENT is not configured")
    if not isinstance(percentage, (int, float)) or not math.isfinite(float(percentage)):
        raise ValueError("RESTORETEST_PERCENT must be a finite number")
    if not 0 < float(percentage) <= 100:
        raise ValueError("RESTORETEST_PERCENT must be greater than 0 and at most 100")

    maximum = getattr(config_settings, "restoretest_max_files", 100)
    if not isinstance(maximum, int) or maximum < 1:
        raise ValueError("RESTORETEST_MAX_FILES must be an integer greater than 0")
    fixed_minimum = config_settings.no_files_verification
    if maximum < fixed_minimum:
        raise ValueError("RESTORETEST_MAX_FILES must be >= NO_FILES_VERIFICATION")

    percentage_target = math.ceil(eligible_count * float(percentage) / 100.0)
    uncapped_target = max(fixed_minimum, percentage_target)
    capped_target = min(maximum, uncapped_target)
    return RestoreTestSamplingPlan(
        eligible_files=eligible_count,
        percentage_target=percentage_target,
        capped_target=capped_target,
    )


def get_restoretest_slice_map(
    backup_name: str,
    backup_dir: str,
    timeout: Optional[int] = None,
) -> dict[str, frozenset[int]]:
    """Read saved regular-file slice locations from a DAR archive.

    Args:
        backup_name: Archive basename or absolute archive path without suffix.
        backup_dir: Directory containing the archive when *backup_name* is relative.
        timeout: Command timeout in seconds, or None for the runner default.

    Returns:
        Mapping from normalized archive paths to all slices containing their data.

    Raises:
        BackupError: If DAR fails or emits a malformed saved-file row.
        ValueError: If an archive name or directory is empty.
    """
    if not backup_name:
        raise ValueError("backup_name must not be empty")
    if not backup_dir:
        raise ValueError("backup_dir must not be empty")

    backup_path = os.path.join(backup_dir, backup_name)
    try:
        listing = read_slicing_listing(backup_path, _runner(), logger, timeout=timeout)
    except KeyboardInterrupt:
        logger.exception("Slice-aware restore-test listing interrupted for '%s'", backup_name)
        raise
    except (DarCatalogueError, OSError, RuntimeError, ValueError) as exc:
        logger.exception("Could not read slice locations from DAR archive '%s'", backup_name)
        raise BackupError(
            f"Could not read slice locations from DAR archive: '{backup_name}'"
        ) from exc

    return dict(listing.slice_map)


def select_slice_coverage_files(
    eligible_files: dict[str, tuple[str, int]],
    initially_selected: Iterable[str],
    slice_map: dict[str, frozenset[int]],
) -> RestoreTestSliceCoverage:
    """Greedily add small files until every data-bearing slice is covered.

    Args:
        eligible_files: Normalized paths mapped to original paths and byte sizes.
        initially_selected: Files already selected by count or percentage sampling.
        slice_map: Saved regular files mapped to slices containing their data.

    Returns:
        Slice coverage details and the additional files required.
    """
    data_slices = frozenset(
        slice_number
        for slices in slice_map.values()
        for slice_number in slices
    )
    selected_normalized = {path.lstrip("/") for path in initially_selected}
    covered: set[int] = set()
    for path in selected_normalized:
        covered.update(slice_map.get(path, frozenset()))

    uncovered = set(data_slices) - covered
    remaining = set(eligible_files) - selected_normalized
    additions: list[str] = []

    while uncovered:
        best_path: Optional[str] = None
        best_new_slices: set[int] = set()
        best_size: Optional[int] = None
        for normalized_path in sorted(remaining):
            new_slices = set(slice_map.get(normalized_path, frozenset())) & uncovered
            if not new_slices:
                continue
            file_size = eligible_files[normalized_path][1]
            if len(new_slices) > len(best_new_slices):
                best_path = normalized_path
                best_new_slices = new_slices
                best_size = file_size
                continue
            if len(new_slices) == len(best_new_slices) and (
                best_size is None or file_size < best_size
            ):
                best_path = normalized_path
                best_new_slices = new_slices
                best_size = file_size

        if best_path is None:
            break
        additions.append(eligible_files[best_path][0])
        remaining.remove(best_path)
        covered.update(best_new_slices)
        uncovered.difference_update(best_new_slices)

    return RestoreTestSliceCoverage(
        additional_files=tuple(additions),
        data_slices=data_slices,
        covered_slices=frozenset(covered & set(data_slices)),
        unavailable_slices=frozenset(uncovered),
    )


_RESTORETEST_BATCH_SIZE = 100


def restore_test_files_in_batches(
    args: argparse.Namespace,
    backup_file: str,
    files: list[str],
    config_settings: ConfigSettings,
) -> BatchedRestoreResult:
    """Extract opt-in restore-test selections in bounded DAR invocations.

    Failed batches are deliberately left out of ``restored_files`` so the caller
    can retry those paths individually with the established legacy behavior.

    Args:
        args: Parsed CLI arguments containing the DAR configuration path.
        backup_file: Archive path without a slice suffix.
        files: Selected archive paths to restore.
        config_settings: Restore directory, timeout, and ownership settings.

    Returns:
        Successfully batch-restored paths and per-path stale-cleanup errors.
    """
    if not files:
        return BatchedRestoreResult(frozenset(), {})

    cleanup_errors: dict[str, str] = {}
    ready_files: list[str] = []
    for path in files:
        restore_path = os.path.join(config_settings.test_restore_dir, path.lstrip("/"))
        if os.path.exists(restore_path):
            try:
                os.remove(restore_path)
            except OSError as exc:
                cleanup_errors[path] = str(exc)
                logger.exception(
                    "Cannot remove stale restore file '%s' before batched restore",
                    restore_path,
                )
                continue
        ready_files.append(path)

    restored: set[str] = set()
    ignore_ownership = resolve_ownership_flag(args, config_settings)
    for offset in range(0, len(ready_files), _RESTORETEST_BATCH_SIZE):
        batch = ready_files[offset:offset + _RESTORETEST_BATCH_SIZE]
        command = ['dar', '-x', backup_file, '-wa']
        for path in batch:
            command.extend(['-g', path.lstrip("/")])
        command.extend(['-R', config_settings.test_restore_dir, '--noconf', '-Q'])
        if ignore_ownership:
            command.append('--comparison-field=ignore-owner')
        command.extend(['-B', args.darrc, 'restore-options'])
        if args.verbose:
            logger.info(
                "Restoring verification batch %d-%d of %d files",
                offset + 1,
                offset + len(batch),
                len(ready_files),
            )
        process = _runner().run(command, timeout=config_settings.command_timeout_secs)
        if process.returncode == 0:
            restored.update(batch)
            continue
        logger.warning(
            "Batched restore-test extraction failed for files %d-%d; retrying each file individually",
            offset + 1,
            offset + len(batch),
        )

    return BatchedRestoreResult(frozenset(restored), cleanup_errors)


def verify(
    args: argparse.Namespace,
    backup_file: str,
    backup_definition: str,
    config_settings: ConfigSettings,
    run_id: Optional[str] = None,
) -> VerifyResult:
    """
    Verify the integrity of a DAR backup by performing the following steps:
    1. Run an archive integrity test on the backup file.
    2. Retrieve the list of backed up files.
    3. Restore a sample of files and compare content and metadata against the originals.
    4. Write per-file results to the metrics DB (no-op when metrics_db_path is unset).

    Args:
        args: Command-line arguments.
        backup_file: Path to the DAR backup file (no slice suffix).
        backup_definition: Path to the backup definition file.
        config_settings: An instance of the ConfigSettings class.
        run_id: UUID from the enclosing perform_backup() call; used to link
                restore_test_samples rows to the backup_runs row.  None when
                verify() is called standalone (samples are still collected but
                not written to the DB).

    Returns:
        VerifyResult with passed, restore_test_passed, and files_verified fields.

    Raises:
        BackupError: If the backup definition has no -R root path, the
                     restore directory cannot be created, or the dar archive
                     integrity test fails.
    """
    result = True
    command = ['dar', '-t', backup_file, '-N', '-Q']


    try:
        process = _runner().run(command, timeout=config_settings.command_timeout_secs)
    except KeyboardInterrupt:
        msg = (
            f"Verification interrupted (Ctrl-C or SIGTERM) for '{backup_file}'. "
            f"Archive integrity is unconfirmed."
        )
        logger.exception(msg)
        raise
    except Exception:
        logger.exception("Verification command could not be run for '%s'", backup_file)
        raise


    if process.returncode == 0:
        logger.info("Archive integrity test passed.")
    else:
        raise BackupError(str(process))

    if args.do_not_compare:
        return VerifyResult(
            passed=True,
            restore_test_passed=None,
            files_verified=0,
            restore_metrics=RestoreTestMetrics(reason_code="NOT_REQUESTED"),
        )

    restoretest_percent = getattr(config_settings, "restoretest_percent", None)
    cover_slices = bool(getattr(config_settings, "restoretest_cover_slices", False))
    advanced_restoretest = restoretest_percent is not None or cover_slices
    eligible_count: Optional[int] = None
    slice_map: dict[str, frozenset[int]] = {}
    coverage: Optional[RestoreTestSliceCoverage] = None
    coverage_required_slices: frozenset[int] = frozenset()
    coverage_warning_message: Optional[str] = None
    size_lookup: dict[str, str] = {}
    slice_inventory = None
    if cover_slices:
        try:
            slice_inventory = inspect_archive_slices(backup_file)
        except (OSError, ValueError) as exc:
            message = (
                f"RESTORETEST_COVER_SLICES could not inspect physical DAR slices for "
                f"'{backup_file}': {exc}. Archive integrity passed; restore testing "
                "was not run, and catalogue registration and PAR2 generation will continue."
            )
            logger.warning(message, exc_info=True)
            return VerifyResult(
                passed=True,
                restore_test_passed=None,
                files_verified=0,
                warning_message=message,
                restore_metrics=RestoreTestMetrics(
                    reason_code="SLICE_INSPECTION_ERROR"
                ),
            )
        if not slice_inventory.is_contiguous_from_one:
            message = (
                "RESTORETEST_COVER_SLICES requires one contiguous, unambiguous "
                f"physical slice sequence; missing={slice_inventory.missing_numbers!r}, "
                f"duplicates={slice_inventory.duplicate_numbers!r}, "
                f"invalid={slice_inventory.invalid_numbers!r}. Archive integrity passed; "
                "restore testing was not run, and catalogue registration and PAR2 "
                "generation will continue."
            )
            logger.warning(message)
            return VerifyResult(
                passed=True,
                restore_test_passed=None,
                files_verified=0,
                warning_message=message,
                restore_metrics=RestoreTestMetrics(
                    reason_code="SLICE_SEQUENCE_ERROR"
                ),
            )

    if advanced_restoretest:
        try:
            with RestoreTestCatalogIndex(logger) as catalog_index:
                if cover_slices:
                    assert slice_inventory is not None  # noqa: S101 -- established by validated branch above
                    reconciliation = catalog_index.load_archive(
                        backup_file,
                        _runner(),
                        frozenset(slice_inventory.slice_numbers),
                        timeout=config_settings.command_timeout_secs,
                    )
                    logger.info(
                        "Restore-test catalogue reconciliation: saved-files=%d "
                        "mapped-files=%d unselectable-files=%d data-slices=%d "
                        "non-data-slices=%d",
                        reconciliation.expected_saved_files,
                        reconciliation.mapped_saved_files,
                        reconciliation.unselectable_saved_files,
                        len(reconciliation.data_slices),
                        len(reconciliation.non_data_slices),
                    )
                    coverage_required_slices = reconciliation.data_slices
                else:
                    catalog_index.load_xml_archive(
                        backup_file,
                        _runner(),
                        timeout=config_settings.command_timeout_secs,
                    )
                unselectable_files = catalog_index.get_unselectable_saved_files()
                if unselectable_files:
                    escaped_paths = ", ".join(
                        ascii(path) for path in list(unselectable_files)[:10]
                    )
                    omitted_count = max(0, len(unselectable_files) - 10)
                    omitted_suffix = (
                        f"; {omitted_count} additional path(s) omitted"
                        if omitted_count
                        else ""
                    )
                    logger.warning(
                        "Restore-test catalogue found %d saved file(s) with "
                        "malformed or unrepresentable names. These paths will "
                        "not be selected, but their data slices must be covered "
                        "by other eligible files when slice coverage is enabled: %s%s",
                        len(unselectable_files),
                        escaped_paths,
                        omitted_suffix,
                    )

                def eligible_size_bytes(
                    path: str,
                    size_text: Optional[str],
                ) -> Optional[int]:
                    """Return byte size when a catalogue file passes all filters.

                    Args:
                        path: Normalized archive-relative path.
                        size_text: DAR-formatted file size, or None.

                    Returns:
                        Parsed byte size for an eligible file, otherwise None.
                    """
                    if not size_text:
                        return None
                    if not _size_in_verification_range(size_text, config_settings):
                        return None
                    if not _is_restoretest_candidate(path, config_settings):
                        return None
                    return _parse_size_bytes(size_text)

                eligible_count = catalog_index.index_eligible_files(eligible_size_bytes)
                sample_size = config_settings.no_files_verification
                if restoretest_percent is not None:
                    sampling_plan = build_restoretest_sampling_plan_from_count(
                        eligible_count,
                        config_settings,
                    )
                    sample_size = sampling_plan.capped_target
                    logger.info(
                        "Restore-test sampling: eligible=%d configured=%.6g%% "
                        "calculated=%d capped=%d",
                        sampling_plan.eligible_files,
                        restoretest_percent,
                        sampling_plan.percentage_target,
                        sampling_plan.capped_target,
                    )
                if (
                    cover_slices
                    and coverage_required_slices
                    and eligible_count == 0
                    and not unselectable_files
                ):
                    message = (
                        "RESTORETEST_COVER_SLICES was not attempted because no saved "
                        "files are eligible after restore-test filtering. Archive "
                        "integrity passed; catalogue registration and PAR2 generation "
                        "will continue. The configured inclusive size range is "
                        f"MIN_SIZE_VERIFICATION_MB={config_settings.min_size_verification_mb} "
                        "through "
                        f"MAX_SIZE_VERIFICATION_MB={config_settings.max_size_verification_mb}; "
                        "files outside that range, and files matching configured "
                        "RESTORETEST_EXCLUDE_* filters, are not selected"
                    )
                    logger.info(message)
                    return VerifyResult(
                        passed=True,
                        restore_test_passed=None,
                        files_verified=0,
                        restore_metrics=RestoreTestMetrics(
                            eligible_files=0,
                            slices_total=len(coverage_required_slices),
                            slices_predicted=0,
                            slices_extracted=0,
                            slices_verified=0,
                            slices_unavailable=len(coverage_required_slices),
                            unavailable_slice_numbers=tuple(
                                sorted(coverage_required_slices)
                            ),
                            reason_code="NO_ELIGIBLE_FILES",
                        ),
                    )
                files = catalog_index.sample_eligible_files(sample_size)

                if cover_slices:
                    indexed_coverage = catalog_index.select_slice_coverage_files(files)
                    coverage = RestoreTestSliceCoverage(
                        additional_files=indexed_coverage.additional_files,
                        data_slices=indexed_coverage.data_slices,
                        covered_slices=indexed_coverage.covered_slices,
                        unavailable_slices=indexed_coverage.unavailable_slices,
                    )
                    if coverage.unavailable_slices:
                        missing = ", ".join(
                            str(number) for number in sorted(coverage.unavailable_slices)
                        )
                        message = (
                            "RESTORETEST_COVER_SLICES could not cover data-bearing slice(s) "
                            f"{missing}: no eligible file remained after restore-test filtering. "
                            "The configured inclusive size range is "
                            f"MIN_SIZE_VERIFICATION_MB={config_settings.min_size_verification_mb} "
                            "through "
                            f"MAX_SIZE_VERIFICATION_MB={config_settings.max_size_verification_mb}; "
                            "files outside that range, and files matching configured "
                            "RESTORETEST_EXCLUDE_* filters, are not selected"
                        )
                        malformed_slices = frozenset().union(
                            *(unselectable_files.values() if unselectable_files else [])
                        )
                        affected_slices = coverage.unavailable_slices & malformed_slices
                        if affected_slices:
                            affected = ", ".join(
                                str(number) for number in sorted(affected_slices)
                            )
                            message += (
                                "; malformed or unrepresentable saved filenames also "
                                f"affect unavailable slice(s) {affected}"
                            )
                        message += (
                            ". Archive integrity passed; restore testing is limited "
                            "to eligible files and cannot cover these unavailable "
                            "slice(s)."
                        )
                        coverage_warning_message = message
                        logger.warning(message)
                    files.extend(coverage.additional_files)
                    slice_map = catalog_index.get_selected_slice_map(files)
                    logger.info(
                        "Restore-test slice coverage: data-bearing=%d covered=%d "
                        "additional-files=%d",
                        len(coverage.data_slices),
                        len(coverage.covered_slices),
                        len(coverage.additional_files),
                    )
                size_lookup = catalog_index.get_selected_size_texts(files)
        except BackupError:
            raise
        except (DarCatalogueError, OSError, RuntimeError, sqlite3.Error, ValueError) as exc:
            message = (
                f"Restore-test preparation failed for '{backup_file}': {exc}. "
                "Archive integrity passed; restore testing was not run, and catalogue "
                "registration and PAR2 generation will continue."
            )
            logger.warning(message, exc_info=True)
            return VerifyResult(
                passed=True,
                restore_test_passed=None,
                files_verified=0,
                warning_message=message,
                restore_metrics=RestoreTestMetrics(
                    reason_code="CATALOGUE_ERROR"
                ),
            )
    else:
        # Preserve the established listing and sampling path exactly when none
        # of the new restore-test options is enabled.
        backed_up_files = list(get_backed_up_files(
            backup_file,
            config_settings.backup_dir,
            timeout=config_settings.command_timeout_secs
        ))
        # Build size lookup before sampling so metrics retain legacy behavior.
        try:
            size_lookup = {
                path: size for path, size in backed_up_files if path and size
            }
        except Exception as exc:  # noqa: BLE001 -- metrics failure cannot abort verification
            logger.warning(
                "Failed to build size lookup for metrics; file_size_bytes will be NULL: %s",
                exc,
            )
            size_lookup = {}
        legacy_selection = _select_restoretest_samples_with_stats(
            backed_up_files,
            config_settings,
            config_settings.no_files_verification,
        )
        eligible_count = legacy_selection.eligible_files
        files = list(legacy_selection.files)

    if len(files) == 0:
        logger.info(
            "No files eligible for verification after size and restore-test filters, skipping"
        )
        if cover_slices and coverage is not None:
            restore_metrics = RestoreTestMetrics(
                eligible_files=eligible_count,
                slices_total=len(coverage.data_slices),
                slices_predicted=0,
                slices_extracted=0,
                slices_verified=0,
                slices_unavailable=len(coverage.unavailable_slices),
                unavailable_slice_numbers=tuple(
                    sorted(coverage.unavailable_slices)
                ),
                reason_code=(
                    "NO_ELIGIBLE_FILES"
                    if eligible_count == 0
                    else "NO_SELECTED_FILES"
                ),
            )
        else:
            restore_metrics = RestoreTestMetrics(
                eligible_files=eligible_count,
                reason_code=(
                    "NO_ELIGIBLE_FILES"
                    if eligible_count == 0
                    else "NO_SELECTED_FILES"
                ),
            )
        return VerifyResult(
            passed=True,
            restore_test_passed=None,
            files_verified=0,
            warning_message=coverage_warning_message,
            restore_metrics=restore_metrics,
        )

    # find Root path in backup definition
    root_path = get_backup_definition_root(backup_definition)
    if root_path is None:
        msg = f"No Root (-R) path found in the backup definition file: '{backup_definition}', restore verification skipped"
        raise BackupError(msg)

    random_files = files

    # Ensure restore directory exists for verification restores
    try:
        os.makedirs(config_settings.test_restore_dir, exist_ok=True)
    except OSError as exc:
        raise BackupError(f"Cannot create restore directory '{config_settings.test_restore_dir}': {exc}") from exc

    batch_result: Optional[BatchedRestoreResult] = None
    if advanced_restoretest:
        batch_result = restore_test_files_in_batches(
            args=args,
            backup_file=backup_file,
            files=random_files,
            config_settings=config_settings,
        )
        logger.info(
            "Restore-test selection complete: selected=%d batch-restored=%d",
            len(random_files),
            len(batch_result.restored_files),
        )

    samples: list[dict] = []
    file_evidence: list[RestoreTestFileEvidence] = []
    tested_at = datetime.now(UTC).isoformat()
    extracted_files: set[str] = set()
    verified_files: set[str] = set()

    for restored_file_path in random_files:
        restore_path = os.path.join(config_settings.test_restore_dir, restored_file_path.lstrip("/"))
        source_path = os.path.join(root_path, restored_file_path.lstrip("/"))
        extraction_attempted = (
            batch_result is not None
            and restored_file_path not in batch_result.cleanup_errors
        )
        extraction_succeeded = (
            batch_result is not None
            and restored_file_path in batch_result.restored_files
        )
        target_present = False
        content_matched: Optional[bool] = None
        metadata_matched: Optional[bool] = None

        try:
            sample: dict = {
                "file_path":       restored_file_path,
                "file_size_bytes": _parse_size_bytes(size_lookup.get(restored_file_path, "")),
                "result":          "PASS",
                "fail_reason_id":  None,
                "fail_detail":     None,
                "tested_at":       tested_at,
            }
        except Exception as exc:  # noqa: BLE001 — logs with context and falls back to a safe default
            logger.warning(f"Failed to initialise metrics sample for '{restored_file_path}': {exc}")
            sample = {
                "file_path":       restored_file_path,
                "file_size_bytes": None,
                "result":          "PASS",
                "fail_reason_id":  None,
                "fail_detail":     None,
                "tested_at":       tested_at,
            }

        _stale_removal_failed = False
        try:
            if batch_result is not None and restored_file_path in batch_result.cleanup_errors:
                cleanup_error = batch_result.cleanup_errors[restored_file_path]
                result = False
                sample["result"] = "FAIL"
                sample["fail_reason_id"] = RESTORE_FAIL_PERMISSION_ERROR
                sample["fail_detail"] = f"could not remove stale restore file: {cleanup_error}"[:500]
                _stale_removal_failed = True
            elif batch_result is None and os.path.exists(restore_path):
                try:
                    os.remove(restore_path)
                except OSError as exc:
                    result = False
                    sample["result"] = "FAIL"
                    sample["fail_reason_id"] = RESTORE_FAIL_PERMISSION_ERROR
                    sample["fail_detail"] = f"could not remove stale restore file: {exc}"[:500]
                    logger.exception(
                        "Cannot remove stale restore file '%s' — skipping restore-test for this file",
                        restore_path,
                    )
                    _stale_removal_failed = True
            batch_restored = (
                batch_result is not None
                and restored_file_path in batch_result.restored_files
            )
            ignore_ownership = resolve_ownership_flag(args, config_settings)
            if not _stale_removal_failed and not batch_restored:
                if args.verbose:
                    logger.info(f"Restoring file: '{restored_file_path}' from backup to: '{config_settings.test_restore_dir}' for file comparing")  # noqa: E501
                command = [
                    'dar', '-x', backup_file, '-wa', '-g', restored_file_path.lstrip("/"),
                    '-R', config_settings.test_restore_dir, '--noconf', '-Q',
                ]
                if ignore_ownership:
                    command.append('--comparison-field=ignore-owner')
                command.extend(['-B', args.darrc, 'restore-options'])
                if args.verbose:
                    logger.info(f"Running command: {' '.join(map(shlex.quote, command))}")
                extraction_attempted = True
                process = _runner().run(command, timeout = config_settings.command_timeout_secs)
                if process.returncode != 0:
                    raise BackupError(str(process))
                extraction_succeeded = True

            if not _stale_removal_failed:
                target_present = os.path.isfile(restore_path)
                if target_present:
                    extracted_files.add(restored_file_path)
                content_matched = filecmp.cmp(restore_path, source_path, shallow=False)
                if not content_matched:
                    result = False
                    sample["result"] = "FAIL"
                    sample["fail_reason_id"] = RESTORE_FAIL_CONTENT_MISMATCH
                    logger.error(f"Failure: file '{restored_file_path}' did not match the original")
                else:
                    mismatches = compare_metadata(source_path, restore_path, check_ownership=not ignore_ownership)
                    metadata_matched = not mismatches
                    if mismatches:
                        result = False
                        sample["result"] = "FAIL"
                        sample["fail_reason_id"] = RESTORE_FAIL_METADATA_MISMATCH
                        sample["fail_detail"] = "; ".join(mismatches)[:500]
                        for m in mismatches:
                            logger.error(f"Metadata failure for '{restored_file_path}': {m}")
                    else:
                        verified_files.add(restored_file_path)
                        if args.verbose:
                            logger.info(f"Success: file '{restored_file_path}' matches the original")

        except KeyboardInterrupt:
            msg = (
                f"Verification interrupted (Ctrl-C or SIGTERM) during restore-test of "
                f"'{restored_file_path}' from '{backup_file}'. Verification is incomplete."
            )
            logger.exception(msg)
            raise
        except PermissionError as exc:
            result = False
            sample["result"] = "FAIL"
            sample["fail_reason_id"] = RESTORE_FAIL_PERMISSION_ERROR
            sample["fail_detail"] = str(exc)[:500]
            logger.exception("Permission error while comparing files, continuing....")
            logger.error("Exception details:", exc_info=True)
        except FileNotFoundError as exc:
            result = False
            sample["result"] = "FAIL"
            missing_path = exc.filename or "unknown path"
            if missing_path == source_path:
                sample["fail_reason_id"] = RESTORE_FAIL_SOURCE_MISSING
                logger.exception(
                    f"Restore verification failed for '{restored_file_path}': source file missing: '{source_path}'"
                )
            elif missing_path == restore_path:
                sample["fail_reason_id"] = RESTORE_FAIL_RESTORED_MISSING
                logger.exception(
                    f"Restore verification failed for '{restored_file_path}': restored file missing: '{restore_path}'"
                )
            else:
                sample["fail_reason_id"] = RESTORE_FAIL_UNKNOWN_ERROR
                sample["fail_detail"] = f"file not found: {missing_path}"[:500]
                logger.exception(
                    f"Restore verification failed for '{restored_file_path}': file not found: '{missing_path}'"
                )
        except Exception as exc:
            result = False
            sample["result"] = "FAIL"
            sample["fail_reason_id"] = RESTORE_FAIL_UNKNOWN_ERROR
            sample["fail_detail"] = str(exc)[:500]
            logger.exception(f"Unexpected error verifying '{restored_file_path}'")

        try:
            samples.append(sample)
        except Exception as exc:  # noqa: BLE001 — logs with context and continues
            logger.warning(f"Failed to record metrics sample for '{restored_file_path}': {exc}")
        file_evidence.append(
            RestoreTestFileEvidence(
                path=restored_file_path,
                predicted_slice_numbers=tuple(
                    sorted(slice_map.get(restored_file_path.lstrip("/"), frozenset()))
                ),
                extraction_attempted=extraction_attempted,
                extraction_succeeded=extraction_succeeded,
                target_present=target_present,
                content_matched=content_matched,
                metadata_matched=metadata_matched,
            )
        )

    if run_id:
        try:
            write_restore_test_samples(
                run_id=run_id,
                backup_definition=os.path.basename(backup_definition),
                archive_name=os.path.basename(backup_file),
                samples=samples,
                config_settings=config_settings,
            )
        except Exception as exc:  # noqa: BLE001 — logs with context and continues
            logger.warning(f"Failed to write restore-test samples to metrics DB: {exc}")

    predicted_slices: set[int] = set()
    extracted_slices: set[int] = set()
    verified_slices: set[int] = set()
    if cover_slices and coverage is not None:
        for selected_path in random_files:
            predicted_slices.update(slice_map.get(selected_path.lstrip("/"), frozenset()))
        for extracted_path in extracted_files:
            extracted_slices.update(slice_map.get(extracted_path.lstrip("/"), frozenset()))
        for verified_path in verified_files:
            verified_slices.update(slice_map.get(verified_path.lstrip("/"), frozenset()))
        missing_verified_slices = set(coverage.covered_slices) - verified_slices
        logger.info(
            "Restore-test slice evidence: data-bearing=%d predicted=%d extracted=%d verified=%d",
            len(coverage.data_slices),
            len(predicted_slices),
            len(extracted_slices),
            len(verified_slices),
        )
        if missing_verified_slices:
            result = False
            logger.error(
                "Restore-test verification did not verify data-bearing slice(s): %s",
                ", ".join(str(number) for number in sorted(missing_verified_slices)),
            )

    failed_file_count = sum(
        1 for sample in samples if sample.get("result") == "FAIL"
    )
    skipped_file_count = sum(
        1 for sample in samples if sample.get("result") == "SKIP"
    )
    if cover_slices and coverage is not None:
        restore_metrics = RestoreTestMetrics(
            eligible_files=eligible_count,
            selected_files=len(random_files),
            passed_files=len(verified_files),
            failed_files=failed_file_count,
            skipped_files=skipped_file_count,
            slices_total=len(coverage.data_slices),
            slices_predicted=len(predicted_slices),
            slices_extracted=len(extracted_slices),
            slices_verified=len(verified_slices),
            slices_unavailable=len(coverage.unavailable_slices),
            unavailable_slice_numbers=tuple(
                sorted(coverage.unavailable_slices)
            ),
            reason_code=(
                "FAILURE"
                if not result
                else (
                    "PARTIAL_COVERAGE"
                    if coverage.unavailable_slices
                    else "COMPLETED"
                )
            ),
        )
    else:
        restore_metrics = RestoreTestMetrics(
            eligible_files=eligible_count,
            selected_files=len(random_files),
            passed_files=len(verified_files),
            failed_files=failed_file_count,
            skipped_files=skipped_file_count,
            reason_code="COMPLETED" if result else "FAILURE",
        )

    return VerifyResult(
        passed=result,
        restore_test_passed=result,
        files_verified=len(random_files),
        predicted_slices=len(predicted_slices),
        extracted_slices=len(extracted_slices),
        verified_slices=len(verified_slices),
        predicted_slice_numbers=tuple(sorted(predicted_slices)),
        extracted_slice_numbers=tuple(sorted(extracted_slices)),
        verified_slice_numbers=tuple(sorted(verified_slices)),
        file_evidence=tuple(file_evidence),
        warning_message=coverage_warning_message,
        restore_metrics=restore_metrics,
    )


def _find_backup_definition_file(
    definition_name: str,
    backup_d_dir: str,
    *,
    allow_unsafe: bool = False,
) -> str:
    """Return the unique backup-definition file matching a normalized name.

    Args:
        definition_name: Definition name inferred from an archive basename.
        backup_d_dir: Directory containing backup definition files.
        allow_unsafe: Whether legacy unsafe definition names are accepted.

    Returns:
        Full path to the uniquely matching backup-definition file.

    Raises:
        ValueError: If the name or directory is invalid, the name is unsafe
            without opt-in, or zero or multiple definition files match.
    """
    if not isinstance(definition_name, str) or not definition_name.strip():
        raise ValueError("definition_name must not be empty")
    if not isinstance(backup_d_dir, str) or not backup_d_dir.strip():
        raise ValueError("backup_d_dir must not be empty")
    if not os.path.isdir(backup_d_dir):
        raise ValueError(f"Backup definition directory does not exist: {backup_d_dir}")

    normalized_name = _normalize_backup_definition_name(
        definition_name,
        allow_unsafe=allow_unsafe,
    )
    if normalized_name is None:
        raise ValueError(
            f"Archive infers backup definition '{definition_name}', which is unsafe "
            f"({_BACKUP_DEFINITION_RULES}); use {_BACKUP_DEFINITION_OPT_OUT}"
        )

    matches: list[str] = []
    for root, directories, files in os.walk(backup_d_dir):
        directories.sort()
        for filename in sorted(files):
            candidate = os.path.join(root, filename)
            if not os.path.isfile(candidate):
                continue
            if (
                _normalize_backup_definition_name(
                    filename,
                    allow_unsafe=allow_unsafe,
                )
                == normalized_name
            ):
                matches.append(candidate)

    if not matches:
        raise ValueError(
            f"Backup definition '{definition_name}' inferred from the archive was "
            f"not found in '{backup_d_dir}'"
        )
    if len(matches) > 1:
        raise ValueError(
            f"Backup definition '{definition_name}' is ambiguous in "
            f"'{backup_d_dir}': {', '.join(matches)}"
        )
    return matches[0]


def _resolve_verify_archive_target(
    archive: str,
    config_settings: ConfigSettings,
    *,
    allow_unsafe_definition_names: bool = False,
) -> tuple[str, str, str]:
    """Resolve an existing archive base path and its inferred definition file.

    Args:
        archive: Archive base path or basename below ``BACKUP_DIR``.
        config_settings: Active dar-backup configuration.
        allow_unsafe_definition_names: Whether legacy unsafe definition names
            are accepted during definition-file lookup.

    Returns:
        A tuple containing the absolute archive base path, the definition name
        encoded in the archive basename, and the matching definition file path.

    Raises:
        ValueError: If the archive argument is empty, suffixed, unparseable,
            missing, or cannot be matched to one backup definition.
    """
    if not isinstance(archive, str) or not archive.strip():
        raise ValueError("archive to verify must not be empty")
    if not isinstance(config_settings.backup_dir, str) or not config_settings.backup_dir.strip():
        raise ValueError("BACKUP_DIR must not be empty")

    expanded_archive = os.path.expanduser(os.path.expandvars(archive.strip()))
    if os.path.dirname(expanded_archive):
        archive_base = os.path.abspath(expanded_archive)
    else:
        archive_base = os.path.abspath(
            os.path.join(config_settings.backup_dir, expanded_archive)
        )

    archive_name = os.path.basename(archive_base)
    if re.search(r"(?:\.\d+)?\.dar(?:\.|$)|\.par2(?:\.|$)", archive_name):
        raise ValueError(
            "Expected an archive base path without a slice or PAR2 suffix, "
            f"got: '{archive}'"
        )

    parsed = ArchiveName.parse(archive_name)
    if parsed is None:
        raise ValueError(
            f"Cannot infer a backup definition from archive name '{archive_name}'. "
            "Expected <definition>_<FULL|DIFF|INCR>_<YYYY-MM-DD>."
        )
    if not archive_exists(archive_base):
        raise ValueError(
            f"DAR archive not found: '{archive_base}.1.dar' does not exist"
        )

    definition_path = _find_backup_definition_file(
        parsed.definition,
        config_settings.backup_d_dir,
        allow_unsafe=allow_unsafe_definition_names,
    )
    return archive_base, parsed.definition, definition_path


def _run_verify_archive(
    args: argparse.Namespace,
    config_settings: ConfigSettings,
    archive_base: str,
    backup_definition_path: str,
    prereq_status: Optional[str] = None,
) -> list[tuple[str, int]]:
    """Run integrity and restore-test verification for an existing archive.

    Args:
        args: Parsed CLI arguments.
        config_settings: Active dar-backup configuration.
        archive_base: Archive base path without a slice suffix.
        backup_definition_path: Backup-definition file used to locate source
            files for restore comparison.
        prereq_status: Result of the configured PREREQ phase, or None.

    Returns:
        Result messages and exit codes in the same form used by backup runs.

    Raises:
        BackupError: If archive integrity or verification setup fails.
    """
    if not archive_base:
        raise ValueError("archive_base must not be empty")
    if not backup_definition_path:
        raise ValueError("backup_definition_path must not be empty")

    started_at = datetime.now(UTC)
    verification_run_id = str(uuid.uuid4())
    parsed_archive = ArchiveName.parse(os.path.basename(archive_base))

    def write_audit(
        *,
        finished_at: datetime,
        status: str,
        integrity_passed: Optional[int],
        restore_test_passed: Optional[int],
        restore_metrics: Optional[RestoreTestMetrics],
        error_summary: Optional[str],
    ) -> None:
        """Persist the standalone verification audit row.

        Args:
            finished_at: Verification completion timestamp.
            status: SUCCESS, WARNING, or FAILURE.
            integrity_passed: Archive integrity result, or None when unknown.
            restore_test_passed: Restore comparison result, or None.
            restore_metrics: Structured restore-test metrics.
            error_summary: Operator-facing warning or failure summary.

        Returns:
            None.
        """
        metrics_payload: dict[str, Any] = {
            "run_id": verification_run_id,
            "backup_definition": (
                parsed_archive.definition
                if parsed_archive is not None
                else os.path.basename(backup_definition_path)
            ),
            "archive_name": os.path.basename(archive_base),
            "archive_type": (
                parsed_archive.archive_type
                if parsed_archive is not None
                else None
            ),
            "archive_path": archive_base,
            "started_at": started_at.isoformat(),
            "finished_at": finished_at.isoformat(),
            "duration_secs": (finished_at - started_at).total_seconds(),
            "status": status,
            "prereq_status": prereq_status,
            "postreq_status": None,
            "integrity_passed": integrity_passed,
            "restore_test_passed": restore_test_passed,
            "restore_test_files_eligible": (
                restore_metrics.eligible_files
                if restore_metrics is not None
                else None
            ),
            "restore_test_files_selected": (
                restore_metrics.selected_files
                if restore_metrics is not None
                else None
            ),
            "restore_test_files_passed": (
                restore_metrics.passed_files
                if restore_metrics is not None
                else None
            ),
            "restore_test_files_failed": (
                restore_metrics.failed_files
                if restore_metrics is not None
                else None
            ),
            "restore_test_files_skipped": (
                restore_metrics.skipped_files
                if restore_metrics is not None
                else None
            ),
            "restore_test_slices_total": (
                restore_metrics.slices_total
                if restore_metrics is not None
                else None
            ),
            "restore_test_slices_predicted": (
                restore_metrics.slices_predicted
                if restore_metrics is not None
                else None
            ),
            "restore_test_slices_extracted": (
                restore_metrics.slices_extracted
                if restore_metrics is not None
                else None
            ),
            "restore_test_slices_verified": (
                restore_metrics.slices_verified
                if restore_metrics is not None
                else None
            ),
            "restore_test_slices_unavailable": (
                restore_metrics.slices_unavailable
                if restore_metrics is not None
                else None
            ),
            "restore_test_unavailable_slice_numbers": (
                json.dumps(
                    list(restore_metrics.unavailable_slice_numbers),
                    separators=(",", ":"),
                )
                if restore_metrics is not None
                and restore_metrics.slices_total is not None
                else None
            ),
            "restore_test_reason_code": (
                restore_metrics.reason_code
                if restore_metrics is not None
                else None
            ),
            "error_summary": error_summary,
            "hostname": platform.node() or None,
            "dar_backup_version": about.__version__,
            "dar_version": getattr(args, "dar_version", None),
        }
        write_verification_run(metrics_payload, config_settings)

    try:
        verify_result = verify(
            args,
            archive_base,
            backup_definition_path,
            config_settings,
            run_id=verification_run_id,
        )
    except (BackupError, OSError, RuntimeError, ValueError) as exc:
        write_audit(
            finished_at=datetime.now(UTC),
            status="FAILURE",
            integrity_passed=0,
            restore_test_passed=None,
            restore_metrics=None,
            error_summary=str(exc)[:500],
        )
        raise

    if not verify_result:
        message = f"Archive verification failed for '{archive_base}'."
        logger.error(message)
        write_audit(
            finished_at=datetime.now(UTC),
            status="FAILURE",
            integrity_passed=1,
            restore_test_passed=0,
            restore_metrics=verify_result.restore_metrics,
            error_summary=message,
        )
        return [(message, 1)]

    status = "WARNING" if verify_result.warning_message is not None else "SUCCESS"
    write_audit(
        finished_at=datetime.now(UTC),
        status=status,
        integrity_passed=1,
        restore_test_passed=(
            1 if verify_result.restore_test_passed is True
            else 0 if verify_result.restore_test_passed is False
            else None
        ),
        restore_metrics=verify_result.restore_metrics,
        error_summary=verify_result.warning_message,
    )

    logger.info(
        "Archive verification result: restore_test_passed=%s files_verified=%d",
        verify_result.restore_test_passed,
        verify_result.files_verified,
    )
    if verify_result.warning_message is not None:
        logger.info("Archive verification completed with a warning.")
        return [(verify_result.warning_message, 2)]

    logger.info("Archive verification completed successfully.")
    return []



def _parse_restore_selection(selection: Optional[str]) -> List[str]:
    """Parse direct-restore selection options and reject control injection.

    Args:
        selection: Raw ``--selection`` value, or None.

    Returns:
        Shell-split DAR selection tokens.

    Raises:
        RestoreError: If quoting is invalid or an option could redirect the
            validated target, load arbitrary batch options, or execute a
            command.
    """
    if selection is None:
        return []
    if not selection.strip():
        raise RestoreError("--selection must not be empty")

    try:
        tokens = shlex.split(selection)
    except ValueError as exc:
        raise RestoreError(f"Invalid --selection quoting: {exc}") from exc

    forbidden_long_options = (
        "--fs-root",
        "--batch",
        "--execute",
        "--ref-execute",
        "--execute-ref",
    )
    forbidden_short_prefixes = ("-R", "-B", "-E", "-F")
    for token in tokens:
        if token in forbidden_long_options or any(token.startswith(option + "=") for option in forbidden_long_options):
            raise RestoreError(f"Unsafe DAR option in --selection: {token}")
        if any(token.startswith(prefix) for prefix in forbidden_short_prefixes):
            raise RestoreError(f"Unsafe DAR option in --selection: {token}")
    return tokens


def restore_backup(backup_name: str, config_settings: ConfigSettings, restore_dir: str, darrc: str,
                   selection: Optional[str] = None, ignore_ownership: bool = True,
                   no_deleted: bool = False, overwrite_restore_target: bool = False,
                   force_unsafe_restore_target: bool = False) -> None:
    """
    Restores a backup file to a specified directory.

    Args:
        backup_name (str): The base name of the backup file, without the "slice number.dar"
        config_settings (ConfigSettings): Parsed configuration.
        restore_dir (str): The directory where the backup should be restored to.
        darrc (str): Path to the .darrc file.
        selection (str, optional): A selection criteria to restore specific files or directories. Defaults to None.
        ignore_ownership (bool): When True, passes --comparison-field=ignore-owner to dar so uid/gid
            are not restored.  Defaults to True (safe for non-root).  Set to False only when running
            as root and RESTORE_OWNERSHIP = yes is configured.
        no_deleted (bool): When True, passes --deleted=ignore to dar so deletion records in DIFF/INCR
            archives do not cause errors when restoring to an empty directory.  Defaults to False.
        overwrite_restore_target: Permit an in-place restore into an existing,
            privately controlled target after a complete safety preflight.
        force_unsafe_restore_target: Root-only break-glass permission to
            continue past overridable overwrite preflight policy findings.

    Raises:
        RestoreError: If the restore command fails or the restore directory cannot be created.
    """
    try:
        if not restore_dir:
            raise RestoreError("Restore directory ('-R <dir>') not specified")
        if force_unsafe_restore_target and not overwrite_restore_target:
            raise RestoreError(
                "force_unsafe_restore_target requires overwrite_restore_target"
            )
        selection_criteria = _parse_restore_selection(selection)

        if ignore_ownership and os.getuid() == 0:
            logger.warning(
                "Running as root but ownership restoration is disabled. "
                "uid/gid will NOT be preserved. "
                "Set RESTORE_OWNERSHIP = yes in the config file to restore original ownership, "
                "or remove --ignore-ownership from the command line if you passed it explicitly."
            )
        backup_file = os.path.join(config_settings.backup_dir, backup_name)
        command_prefix = ['dar', '-x', backup_file, '-wa', '--noconf', '-Q']
        if "_FULL_" in backup_name:
            command_prefix.append('-D')
        command_suffix: list[str] = []
        if selection_criteria:
            command_suffix.extend(selection_criteria)
        if ignore_ownership:
            command_suffix.append('--comparison-field=ignore-owner')
        if no_deleted:
            command_suffix.append('--deleted=ignore')
        command_suffix.extend(['-B', darrc, 'restore-options'])  # the .darrc `restore-options` section
        if overwrite_restore_target:
            # This must follow the operator's restore-options section so a
            # custom preservation policy cannot silently defeat explicit
            # overwrite intent.
            command_suffix.append('--overwriting-policy=Oo')
            logger.warning(
                "Overwrite restore enabled for '%s'. Existing files may be replaced or deleted. "
                "Failure can leave a partially restored mixture with no automatic rollback.",
                restore_dir,
            )
            if no_deleted:
                logger.warning(
                    "Deletion records will be ignored because --no-deleted was specified; "
                    "paths deleted in the backup history may remain in the target."
                )
            else:
                logger.warning(
                    "DAR deletion records will be applied and may remove existing target paths."
                )
        target_policy = RestoreTargetPolicy(
            existing_data=(
                ExistingDataPolicy.ALLOW_OVERWRITE
                if overwrite_restore_target
                else ExistingDataPolicy.REQUIRE_EMPTY
            ),
            force_unsafe_restore_target=force_unsafe_restore_target,
        )
        with prepare_restore_target(restore_dir, target_policy) as target_handle:
            command = [*command_prefix, '-R', target_handle.dar_root, *command_suffix]
            logger.info(f"Running restore command: {' '.join(map(shlex.quote, command))}")
            if overwrite_restore_target:
                validate_restore_target_identity(target_handle, "before starting DAR")
            process = _runner().run(
                command,
                timeout=config_settings.command_timeout_secs,
                pass_fds=target_handle.pass_fds,
            )
            if overwrite_restore_target:
                try:
                    validate_restore_target_identity(target_handle, "after DAR completed")
                except RestoreTargetError:
                    logger.exception(
                        "The restore target pathname changed after DAR started. The descriptor-bound "
                        "original directory may contain partial or complete restore output; inspect it "
                        "before retrying."
                    )
                    raise
            if process.returncode == 0:
                if overwrite_restore_target:
                    logger.info(
                        "Overwrite restore completed successfully in place at: '%s'. "
                        "Existing target data was modified.",
                        restore_dir,
                    )
                else:
                    logger.info(f"Restore completed successfully to: '{restore_dir}'")
            else:
                logger.error(f"Restore command failed: \n ==> stdout: {cast(str, process.stdout)}, \n ==> stderr: {cast(str, process.stderr)}")
                if overwrite_restore_target:
                    logger.error(
                        "Overwrite restore failed after DAR began. The target may now contain a "
                        "partial mixture of old and restored data; there is no automatic rollback."
                    )
                raise RestoreError(str(process))
    except RestoreTargetError as e:
        # A policy rejection is expected operator feedback; a traceback would
        # add noise without diagnostic value.
        logger.error("Restore target safety check failed: %s", e)  # noqa: TRY400
        raise ReportedRestoreTargetError(str(e)) from e
    except RestoreError:
        raise
    except subprocess.CalledProcessError as e:
        raise RestoreError(f"Restore command failed: {e}") from e
    except OSError as e:
        logger.exception("Failed to create restore directory")
        raise RestoreError("Could not create restore directory") from e
    except KeyboardInterrupt:
        msg = (
            f"Restore interrupted (Ctrl-C or SIGTERM) for '{backup_name}'. "
            f"The restore directory '{restore_dir}' may be incomplete and must NOT be used."
        )
        logger.exception(msg)
        raise
    except Exception as e:
        raise RestoreError(f"Unexpected error during restore: {e}") from e


def get_backed_up_files(backup_name: str, backup_dir: str, timeout: Optional[int] = None) -> Iterable[Tuple[str, Optional[str]]]:
    """
    Retrieves the list of backed up files from a DAR archive.

    Args:
        backup_name (str): The name of the DAR archive.
        backup_dir (str): The directory where the DAR archive is located.
        timeout (int, optional): Seconds before the dar process is killed. None means no timeout.

    Returns:
        Iterable[Tuple[str, Optional[str]]]: Stream of (file path, size) tuples for all backed
        up files; size is None if dar's XML listing omitted the size attribute.

    Raises:
        BackupError: If dar returns a non-zero exit code or an unexpected error occurs.
    """
    logger.debug("Getting backed up files in xml from DAR archive: '%s'", backup_name)
    backup_path = os.path.join(backup_dir, backup_name)
    command = ['dar', '-l', backup_path, '--noconf', '-am', '-as', '-Txml', '-Q']
    logger.debug("Running command: %s", ' '.join(map(shlex.quote, command)))

    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False, suffix=".xml") as temp_file:
            temp_path = temp_file.name

            def on_line(line: str) -> None:
                if "<!DOCTYPE" not in line:
                    temp_file.write(line + "\n")

            result = _runner().stream_command(command, on_line, timeout=timeout)
    except Exception as e:
        if temp_path:
            try:
                os.remove(temp_path)
            except OSError:
                logger.warning("Could not delete temporary file: %s", temp_path)
        raise BackupError(f"Unexpected error listing backed up files from DAR archive: '{backup_name}'") from e

    if result.returncode != 0:
        logger.error("Error listing backed up files from DAR archive: '%s'", backup_name)
        if temp_path:
            try:
                os.remove(temp_path)
            except OSError:
                logger.warning("Could not delete temporary file: %s", temp_path)
        raise BackupError(
            f"Error listing backed up files from DAR archive: '{backup_name}'"
            f"\nStderr: {cast(str, result.stderr) or ''}"
        )

    def iter_files() -> Iterator[Tuple[str, Optional[str]]]:
        try:
            yield from iter_files_with_paths_from_xml(temp_path)
        finally:
            try:
                os.remove(temp_path)
            except OSError:
                logger.warning("Could not delete temporary file: %s", temp_path)

    return iter_files()


def list_contents(backup_name, backup_dir, selection=None, timeout: Optional[int] = None):
    """
    Lists the contents of a backup.

    Args:
        backup_name (str): The name of the backup.
        backup_dir (str): The directory where the backup is located.
        selection (str, optional): The selection criteria for listing specific contents. Defaults to None.
        timeout (int, optional): Seconds before the dar process is killed. None means no timeout.

    Returns:
        None
    """
    backup_path = os.path.join(backup_dir, backup_name)
    command = ['dar', '-l', backup_path, '--noconf', '-am', '-as', '-Q']
    if selection:
        selection_criteria = shlex.split(selection)
        from dar_backup.command_runner import is_safe_arg
        for token in selection_criteria:
            if not is_safe_arg(token):
                raise ValueError(f"Unsafe token in --selection argument: {token!r}")
        command.extend(selection_criteria)

    def on_line(line: str) -> None:
        if "[--- REMOVED ENTRY ----]" in line or "[Saved]" in line:
            print(line)

    try:
        result = _runner().stream_command(command, on_line, timeout=timeout)
    except subprocess.CalledProcessError as e:
        logger.exception(f"Error listing contents of backup: '{backup_name}'")
        raise BackupError(f"Error listing contents of backup: '{backup_name}'") from e
    except (RuntimeError, BackupError):
        raise
    except Exception as e:
        logger.error(
            "Unexpected error listing contents of backup: '%s': %s",
            backup_name,
            e,
            exc_info=True,
        )
        raise RuntimeError(f"Unexpected error listing contents of backup: '{backup_name}'") from e

    if result.returncode != 0:
        logger.error(f"Error listing contents of backup: '{backup_name}'")
        raise RuntimeError(
            f"Error listing contents of backup: '{backup_name}'"
            f"\nStderr: {cast(str, result.stderr) or ''}"
        )




def create_backup_command(
    backup_type: str, backup_file: str, darrc: str, backup_definition_path: str,
    latest_base_backup: Optional[str] = None
) -> List[str]:
    """
    Generate the backup command for the specified backup type.

    Args:
        backup_type (str): The type of backup (FULL, DIFF, INCR).
        backup_file (str): The backup file path. Example: /path/to/example_2021-01-01_FULL
        darrc (str): Path to the .darrc configuration file.
        backup_definition_path (str): Path to the backup definition file.
        latest_base_backup (str, optional): Path to the latest base backup for DIFF or INCR types.

    Returns:
        List[str]: The constructed backup command.
    """
    base_command = [
        'dar',
        '-c',
        backup_file,
        "-N",
        '-B',
        darrc,
        '-B',
        backup_definition_path,
        '-Q',
        *_DAR_CONDITIONAL_TARGETS,
    ]

    if backup_type in ['DIFF', 'INCR']:
        if not latest_base_backup:
            raise ValueError(f"Base backup is required for {backup_type} backups.")
        base_command.extend(['-A', latest_base_backup])

    return base_command


def validate_required_directories(config_settings: ConfigSettings) -> None:
    """
    Ensure configured directories exist; raise if any are missing.
    """
    required = [
        ("BACKUP_DIR", config_settings.backup_dir),
        ("BACKUP.D_DIR", config_settings.backup_d_dir),
        ("TEST_RESTORE_DIR", config_settings.test_restore_dir),
    ]
    if config_settings.manager_db_dir:
        required.append(("MANAGER_DB_DIR", config_settings.manager_db_dir))

    missing = [(name, path) for name, path in required if not path or not os.path.isdir(path)]
    if missing:
        details = "; ".join(f"{name}={path}" for name, path in missing)
        raise RuntimeError(f"Required directories missing or not accessible: {details}")


def initialize_runtime_logging(args: argparse.Namespace, config_settings: ConfigSettings) -> str:
    """
    Configure runtime logging early so startup/preflight issues are captured.

    If the configured log files are unavailable, setup_logging() will fall back
    to temporary files or stderr so the run can continue.
    """
    global logger, runner
    runner = None

    logger, trace_log_file = init_logging(config_settings, args.log_level, args.log_stdout)
    command_logger = get_logger(command_output_logger=True)
    log_child_environment_policy(
        logger,
        getattr(config_settings, "restrict_child_environment", False),
    )
    runner = CommandRunner(
        logger=logger,
        command_logger=command_logger,
        default_capture_limit_bytes=config_settings.command_capture_max_bytes,
        restrict_child_environment=getattr(
            config_settings, "restrict_child_environment", False
        ),
    )

    return trace_log_file


def preflight_check(
    args: argparse.Namespace,
    config_settings: ConfigSettings,
    errors_out: Optional[list[str]] = None,
) -> bool:
    """
    Run preflight checks to validate environment before backup.

    Args:
        args: Parsed command-line arguments.
        config_settings: Loaded application configuration.
        errors_out: Optional list that receives fatal preflight diagnostics.

    Returns:
        ``True`` when all fatal checks pass, otherwise ``False``.
    """
    errors: List[str] = []
    warnings: List[str] = []

    def check_dir(name: str, path: str, require_write: bool = True, issues=None):
        if issues is None:
            issues = errors
        error = validate_directory(path, name, require_write)
        if error:
            issues.append(error)

    def probe_write(name: str, path: str):
        if not path or not os.path.isdir(path):
            return
        probe_file = os.path.join(path, ".dar-backup-preflight")
        try:
            with open(probe_file, "w", encoding="utf-8") as f:
                f.write("ok")
        except Exception as exc:  # noqa: BLE001 — context captured in errors list, reported by the caller
            errors.append(f"Cannot write to {name} ({path}): {exc}")
        finally:
            try:
                if os.path.exists(probe_file):
                    os.remove(probe_file)
            except OSError:
                pass

    # Prod NFS mounts before checking — lazy mounts may not respond to
    # os.access() until the kernel establishes the connection.
    _nfs_dirs = [
        config_settings.backup_dir,
        config_settings.test_restore_dir,
        config_settings.manager_db_dir,
    ]
    for _d in _nfs_dirs:
        if _d and os.path.isdir(_d):
            try:
                os.listdir(_d)
            except OSError:
                pass  # let check_dir below report the real error

    # Directories and permissions
    check_dir("BACKUP_DIR", config_settings.backup_dir)
    check_dir("BACKUP.D_DIR", config_settings.backup_d_dir)
    check_dir("TEST_RESTORE_DIR", config_settings.test_restore_dir)
    if config_settings.manager_db_dir:
        check_dir("MANAGER_DB_DIR", config_settings.manager_db_dir)

    # Log directory write access
    log_dir = os.path.dirname(config_settings.logfile_location)
    check_dir("LOGFILE_LOCATION directory", log_dir, issues=warnings)

    backup_mount_valid = True
    expected_mount_source = getattr(config_settings, "backup_dir_mount_source", None)
    expected_mount_fstype = getattr(config_settings, "backup_dir_mount_fstype", None)
    if expected_mount_source is not None or expected_mount_fstype is not None:
        mount_error = validate_expected_mount(
            "BACKUP_DIR",
            config_settings.backup_dir,
            expected_mount_source,
            expected_mount_fstype,
        )
        if mount_error is not None:
            errors.append(mount_error)
            backup_mount_valid = False

    manager_mount_valid = True
    expected_manager_source = getattr(
        config_settings, "manager_db_dir_mount_source", None
    )
    expected_manager_fstype = getattr(
        config_settings, "manager_db_dir_mount_fstype", None
    )
    if (
        config_settings.manager_db_dir
        and (expected_manager_source is not None or expected_manager_fstype is not None)
    ):
        mount_error = validate_expected_mount(
            "MANAGER_DB_DIR",
            config_settings.manager_db_dir,
            expected_manager_source,
            expected_manager_fstype,
        )
        if mount_error is not None:
            errors.append(mount_error)
            manager_mount_valid = False

    par2_mount_valid = True
    par2_dir = getattr(config_settings, "par2_dir", None)
    expected_par2_source = getattr(config_settings, "par2_dir_mount_source", None)
    expected_par2_fstype = getattr(config_settings, "par2_dir_mount_fstype", None)
    if (
        config_settings.par2_enabled
        and par2_dir
        and (expected_par2_source is not None or expected_par2_fstype is not None)
    ):
        par2_mount_error = validate_expected_mount(
            "PAR2_DIR",
            par2_dir,
            expected_par2_source,
            expected_par2_fstype,
        )
        if par2_mount_error is not None:
            warnings.append(par2_mount_error)
            par2_mount_valid = False

    # Write probes catch unavailable/stale mounts that may still pass os.access().
    # Identity checks run first so a mismatched mount never receives even a
    # temporary probe file on the exposed underlying filesystem.
    if backup_mount_valid:
        probe_write("BACKUP_DIR", config_settings.backup_dir)
    probe_write("TEST_RESTORE_DIR", config_settings.test_restore_dir)
    if config_settings.manager_db_dir and manager_mount_valid:
        probe_write("MANAGER_DB_DIR", config_settings.manager_db_dir)
    if config_settings.par2_enabled and par2_dir and par2_mount_valid:
        probe_write("PAR2_DIR", par2_dir)

    # Binaries present
    for cmd in ("dar",):
        if shutil.which(cmd) is None:
            errors.append(f"Binary not found on PATH: {cmd}")
    if config_settings.par2_enabled:
        if shutil.which("par2") is None:
            errors.append("Binary not found on PATH: par2 (required when PAR2.ENABLED is true)")

    # Binaries respond to --version (basic health)
    for cmd in ("dar",):
        cmd_path = shutil.which(cmd)
        if cmd_path:
            try:
                subprocess.run(  # noqa: S603 — cmd_path resolved via shutil.which() above
                    [cmd_path, "--version"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=True,
                    env=build_child_environment(
                        restrict=getattr(
                            config_settings, "restrict_child_environment", False
                        )
                    ),
                )
            except Exception as exc:  # noqa: BLE001 — any failure to run '--version' is treated the same way; context captured in errors list
                errors.append(f"Failed to run '{cmd} --version': {exc}")
    par2_path = shutil.which("par2")
    if config_settings.par2_enabled and par2_path:
        try:
            subprocess.run(  # noqa: S603 — par2_path resolved via shutil.which() above
                [par2_path, "--version"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                env=build_child_environment(
                    restrict=getattr(
                        config_settings, "restrict_child_environment", False
                    )
                ),
            )
        except Exception as exc:  # noqa: BLE001 — any failure to run '--version' is treated the same way; context captured in errors list
            errors.append(f"Failed to run 'par2 --version': {exc}")

    # Config sanity: backup definition exists if provided
    if args.backup_definition:
        allow_unsafe = getattr(args, "allow_unsafe_definition_names", False)
        normalized_name = _normalize_backup_definition_name(
            args.backup_definition,
            allow_unsafe=allow_unsafe,
        )
        if not normalized_name:
            errors.append(
                f"Invalid backup definition name: '{args.backup_definition}' "
                f"({_BACKUP_DEFINITION_RULES}). Use {_BACKUP_DEFINITION_OPT_OUT} to disable this check."
            )
        else:
            candidate = os.path.join(config_settings.backup_d_dir, args.backup_definition)
            if not os.path.isfile(candidate):
                errors.append(f"Backup definition not found: {candidate}")

    if errors:
        if errors_out is not None:
            errors_out.extend(errors)
        print("Preflight checks failed:")
        logger.error("Preflight checks failed.")
        for err in errors:
            print(f" - {err}")
            logger.error("Preflight check failed: %s", err)
        return False

    if warnings:
        print("Preflight warnings:")
        for warning in warnings:
            print(f" - {warning}")
            logger.warning("Preflight warning: %s", warning)

    print("Preflight checks passed.")
    logger.debug("Preflight checks passed.")

    return True


def _record_prereq_failure(
    args: argparse.Namespace,
    config_settings: ConfigSettings,
    stats_accumulator: list[dict[str, Any]],
    error: RuntimeError,
    backup_type: str,
    run_id: Optional[str] = None,
    failed_phase: str = "PREREQ",
    reason_code: str = "PREREQ failed",
    prereq_status: Optional[str] = "FAILURE",
) -> None:
    """
    Record a PREREQ failure in the metrics DB and stats accumulator for every
    backup definition that would have run.

    Called when requirements('PREREQ', ...) raises RuntimeError so that the
    Dashboard and SQLite DB show a FAILURE row even though no actual backup ran.

    Args:
        args: Parsed CLI arguments; args.backup_definition selects a single
              definition, or None/empty means all definitions.
        config_settings: Configuration settings object.
        stats_accumulator: List to append per-definition failure dicts to
                           (same list consumed by the Discord report).
        error: The RuntimeError raised by requirements().
        backup_type: One of "FULL", "DIFF", "INCR".
        run_id: UUID generated once per main() invocation so that
                postreq_status can be back-filled via UPDATE later.
        failed_phase: Metrics phase identifying where execution stopped.
        reason_code: Stable reason prefix stored in ``error_summary``.
        prereq_status: Result of the configured PREREQ phase, or ``None`` if
            execution stopped before that phase.
    """
    if args.backup_definition:
        definitions = [args.backup_definition]
    else:
        try:
            definitions = list_definitions(config_settings.backup_d_dir)
        except Exception:
            logger.exception("_record_prereq_failure: could not list definitions")
            definitions = []

    now = datetime.now(UTC)
    error_summary = f"{reason_code}: {error}"[:500]

    for definition in definitions:
        if definition.lower() == "example":
            continue
        metrics: dict = {
            "backup_definition":             definition,
            "backup_type":                   backup_type,
            "archive_name":                  "no archive produced",
            "reference_archive_name":        None,
            "dar_backup_version":            about.__version__,
            "dar_version":                   getattr(args, "dar_version", None),
            "run_started_at":                now.isoformat(),
            "backup_dir_free_bytes":         None,
            "run_finished_at":               now.isoformat(),
            "duration_secs":                 0.0,
            "dar_duration_secs":             None,
            "verify_duration_secs":          None,
            "par2_duration_secs":            None,
            "status":                        "FAILURE",
            "dar_exit_code":                 None,
            "failed_phase":                  failed_phase,
            "error_summary":                 error_summary,
            "catalog_updated":               None,
            "verify_passed":                 None,
            "restore_test_passed":           None,
            "par2_passed":                   None,
            "archive_size_bytes":            None,
            "num_slices":                    None,
            "par2_size_bytes":               None,
            "files_verified":                None,
            "restore_test_files_eligible":   None,
            "restore_test_files_selected":   None,
            "restore_test_files_passed":     None,
            "restore_test_files_failed":     None,
            "restore_test_files_skipped":    None,
            "restore_test_slices_total":     None,
            "restore_test_slices_predicted": None,
            "restore_test_slices_extracted": None,
            "restore_test_slices_verified":  None,
            "restore_test_slices_unavailable": None,
            "restore_test_unavailable_slice_numbers": None,
            "restore_test_reason_code":      None,
            "hostname":                      platform.node() or None,
            "inodes_saved":                  None,
            "hard_links_treated":            None,
            "inodes_changed_during_backup":  None,
            "bytes_wasted":                  None,
            "inodes_metadata_only":          None,
            "inodes_not_saved":              None,
            "inodes_failed":                 None,
            "inodes_excluded":               None,
            "inodes_deleted":                None,
            "inodes_total":                  None,
            "ea_saved":                      None,
            "fsa_saved":                     None,
            "run_id":                        run_id,
            "prereq_status":                 prereq_status,
            "postreq_status":                None,
        }
        try:
            write_metrics_row(metrics, config_settings)
        except Exception as metrics_exc:  # noqa: BLE001 — logs with context and continues
            logger.warning("_record_prereq_failure: metrics write failed: %s", metrics_exc)

        stats_accumulator.append({
            "definition": definition,
            "status":     "FAILURE",
            "type":       backup_type,
            "end_time":   now.astimezone().isoformat(timespec='seconds'),
            "warning_count": 0,
            "error_count":   1,
        })


def perform_backup(
    args: argparse.Namespace,
    config_settings: ConfigSettings,
    backup_type: str,
    stats_accumulator: list[dict[str, Any]],
    run_id: Optional[str] = None,
    prereq_status: Optional[str] = None,
    completion_statuses: Optional[list[str]] = None,
) -> List[Tuple[str, int]]:
    """
    Perform backup operation.

    Args:
        args: Command-line arguments.
        config_settings: An instance of the ConfigSettings class.
        backup_type: Type of backup (FULL, DIFF, INCR).
        stats_accumulator: List to collect backup statuses.
        run_id: UUID generated once per main() invocation; written into every
                metrics row so that postreq_status can be back-filled via UPDATE.
        prereq_status: 'SUCCESS' if PREREQ ran and passed (always the case when
                       perform_backup is reached), or None if no PREREQ section.
        completion_statuses: Optional list that receives every per-definition
            outcome, including example definitions excluded from metrics.

    Returns:
      List[tuples] - each tuple consists of (<str message>, <exit code>)
    """
    backup_definitions = []
    results: List[tuple] = []

    # Gather backup definitions
    if args.backup_definition:
        allow_unsafe = getattr(args, "allow_unsafe_definition_names", False)
        normalized_name = _normalize_backup_definition_name(
            args.backup_definition,
            allow_unsafe=allow_unsafe,
        )
        if not normalized_name:
            msg = (
                f"Skipping backup definition: '{args.backup_definition}' "
                f"({_BACKUP_DEFINITION_RULES}). Use {_BACKUP_DEFINITION_OPT_OUT} to disable this check."
            )
            logger.error(msg)
            results.append((msg, 1))
            return results
        backup_definitions.append((normalized_name, os.path.join(config_settings.backup_d_dir, args.backup_definition)))
    else:
        for root, _, files in os.walk(config_settings.backup_d_dir):
            for file in files:
                normalized_name = _normalize_backup_definition_name(
                    file,
                    allow_unsafe=getattr(args, "allow_unsafe_definition_names", False),
                )
                if not normalized_name:
                    msg = (
                        f"Skipping backup definition: '{file}' "
                        f"({_BACKUP_DEFINITION_RULES}). Use {_BACKUP_DEFINITION_OPT_OUT} to disable this check."
                    )
                    logger.error(msg)
                    results.append((msg, 1))
                    continue
                backup_definitions.append((normalized_name, os.path.join(root, file)))

    for backup_definition, backup_definition_path in backup_definitions:
        start_len = len(results)
        success = True
        backup_skipped = False
        _current_phase = "PREFLIGHT"

        # --- Per-definition banner ---
        def_start = datetime.now(UTC)
        _banner_text = f"  dar-backup {backup_type}  {backup_definition}  {def_start.astimezone().strftime('%Y-%m-%d %H:%M:%S')}  "
        _banner_bar  = "#" * (len(_banner_text) + 4)
        logger.info("")
        logger.info(_banner_bar)
        logger.info(f"##{_banner_text}##")
        logger.info(_banner_bar)
        metrics = {
            "backup_definition":             backup_definition,
            "backup_type":                   backup_type,
            "archive_name":                  None,
            "reference_archive_name":        None,
            "dar_backup_version":            about.__version__,
            "dar_version":                   getattr(args, "dar_version", None),
            "run_started_at":                def_start.isoformat(),
            "backup_dir_free_bytes":         None,
            "run_finished_at":               None,
            "duration_secs":                 None,
            "dar_duration_secs":             None,
            "verify_duration_secs":          None,
            "par2_duration_secs":            None,
            "status":                        "FAILURE",
            "dar_exit_code":                 None,
            "failed_phase":                  None,
            "error_summary":                 None,
            "catalog_updated":               None,
            "verify_passed":                 None,
            "restore_test_passed":           None,
            "par2_passed":                   None,
            "archive_size_bytes":            None,
            "num_slices":                    None,
            "par2_size_bytes":               None,
            "files_verified":                None,
            "restore_test_files_eligible":   None,
            "restore_test_files_selected":   None,
            "restore_test_files_passed":     None,
            "restore_test_files_failed":     None,
            "restore_test_files_skipped":    None,
            "restore_test_slices_total":     None,
            "restore_test_slices_predicted": None,
            "restore_test_slices_extracted": None,
            "restore_test_slices_verified":  None,
            "restore_test_slices_unavailable": None,
            "restore_test_unavailable_slice_numbers": None,
            "restore_test_reason_code":      None,
            "hostname":                      platform.node() or None,
            "inodes_saved":                  None,
            "hard_links_treated":            None,
            "inodes_changed_during_backup":  None,
            "bytes_wasted":                  None,
            "inodes_metadata_only":          None,
            "inodes_not_saved":              None,
            "inodes_failed":                 None,
            "inodes_excluded":               None,
            "inodes_deleted":                None,
            "inodes_total":                  None,
            "ea_saved":                      None,
            "fsa_saved":                     None,
            "run_id":                        run_id,
            "prereq_status":                 prereq_status,
            "postreq_status":                None,
        }

        backup_file: Optional[str] = None
        try:
            validation_error = validate_backup_definition_path_arguments(
                backup_definition_path,
                backup_definition,
            )
            if validation_error is not None:
                logger.error(validation_error)
                results.append((validation_error, 1))
                metrics["error_summary"] = validation_error
                metrics["failed_phase"] = "PREFLIGHT"
                success = False
                continue

            dar_parse_error = _validate_backup_definition_with_dar(
                backup_definition_path,
                backup_definition,
                getattr(args, "darrc", None),
                config_settings,
            )
            if dar_parse_error is not None:
                logger.error(dar_parse_error)
                results.append((dar_parse_error, 1))
                metrics["error_summary"] = dar_parse_error
                metrics["failed_phase"] = "PREFLIGHT"
                success = False
                continue

            date = datetime.now().astimezone().strftime('%Y-%m-%d')
            backup_file = os.path.join(config_settings.backup_dir, f"{backup_definition}_{backup_type}_{date}")
            metrics["archive_name"] = os.path.basename(backup_file)

            if archive_exists(backup_file):
                existing_inventory = inspect_archive_slices(backup_file)
                if not existing_inventory.is_contiguous_from_one:
                    defects: list[str] = []
                    if existing_inventory.missing_numbers:
                        defects.append(
                            f"missing slice number(s): {', '.join(str(n) for n in existing_inventory.missing_numbers)}"
                        )
                    if existing_inventory.duplicate_numbers:
                        defects.append(
                            f"duplicate slice number(s): {', '.join(str(n) for n in existing_inventory.duplicate_numbers)}"
                        )
                    if existing_inventory.invalid_numbers:
                        defects.append(
                            f"invalid slice number(s): {', '.join(str(n) for n in existing_inventory.invalid_numbers)}"
                        )
                    msg = (
                        f"Existing archive '{backup_file}' is incomplete: {', '.join(defects)}. "
                        "Remove or repair the partial slices before retrying."
                    )
                    logger.error(msg)
                    results.append((msg, 1))
                    metrics["error_summary"] = msg
                    metrics["failed_phase"] = "DAR"
                    success = False
                    continue
                msg = (
                    "ALREADY_CURRENT: "
                    f"Backup file {backup_file}.1.dar already exists. Skipping backup [1]."
                )
                logger.warning(msg)
                results.append((msg, 2))
                metrics["error_summary"] = msg
                backup_skipped = True
                continue

            latest_base_backup = None
            if backup_type in ['DIFF', 'INCR']:
                base_backup_type = 'FULL' if backup_type == 'DIFF' else 'DIFF'

                if args.alternate_reference_archive:
                    latest_base_backup = os.path.join(config_settings.backup_dir, args.alternate_reference_archive)
                    metrics["reference_archive_name"] = os.path.basename(latest_base_backup)
                    logger.info(f"Using alternate reference archive: {latest_base_backup}")
                    if not archive_exists(latest_base_backup):
                        msg = f"Alternate reference archive: \"{latest_base_backup}.1.dar\" does not exist, skipping..."
                        logger.error(msg)
                        results.append((msg, 1))
                        continue
                    reference_inventory = inspect_archive_slices(latest_base_backup)
                    if not reference_inventory.is_contiguous_from_one:
                        missing_reference = (
                            ", ".join(str(n) for n in reference_inventory.missing_numbers)
                            or "unknown"
                        )
                        msg = (
                            f"Alternate reference archive '{latest_base_backup}' is incomplete "
                            f"(missing slice number(s): {missing_reference}). Refusing to start {backup_type} backup."
                        )
                        logger.error(msg)
                        results.append((msg, 1))
                        continue
                else:
                    base_backups = sorted(
                        [
                            f for f in os.listdir(config_settings.backup_dir)
                            if f.startswith(f"{backup_definition}_{base_backup_type}_") and f.endswith('.1.dar')
                        ],
                        key=lambda x: (p := ArchiveName.from_filename(x)) and p.as_datetime() or datetime.min
                    )
                    if not base_backups:
                        msg = (
                            f"Required parent backup missing for {backup_definition}: "
                            f"{base_backup_type} archive not found (needed for {backup_type})."
                        )
                        logger.error(msg)
                        results.append((msg, 1))
                        continue
                    latest_base_backup = os.path.join(config_settings.backup_dir, base_backups[-1].rsplit('.', 2)[0])
                    metrics["reference_archive_name"] = os.path.basename(latest_base_backup)
                    reference_inventory = inspect_archive_slices(latest_base_backup)
                    if not reference_inventory.is_contiguous_from_one:
                        missing_reference = (
                            ", ".join(str(n) for n in reference_inventory.missing_numbers)
                            or "unknown"
                        )
                        msg = (
                            f"Reference archive '{latest_base_backup}' is incomplete "
                            f"(missing slice number(s): {missing_reference}). Refusing to start {backup_type} backup."
                        )
                        logger.error(msg)
                        results.append((msg, 1))
                        continue

            # Generate the backup command
            command = create_backup_command(backup_type, backup_file, args.darrc, backup_definition_path, latest_base_backup)

            # --- DAR phase ---
            _current_phase = "DAR"
            _t0 = datetime.now(UTC)
            # Once DAR starts, the archive is explicitly unpublished until a
            # later successful verification and catalog phase prove otherwise.
            metrics["catalog_updated"] = 0
            backup_result = generic_backup(backup_type, command, backup_file, backup_definition_path, args.darrc, config_settings, args)
            metrics["dar_duration_secs"] = (datetime.now(UTC) - _t0).total_seconds()
            metrics["dar_exit_code"]     = backup_result.dar_exit_code

            # Inode stats parsed from dar's summary output; any unparsed field stays None
            metrics.update(backup_result.dar_stats)

            # Somewhere <  version ~2.7.21 dar omits "Total number of inode(s) considered:" for DIFF/INCR.
            # Derive it from component counters so the column is never NULL when
            # the individual counters were parsed successfully.
            if metrics.get("inodes_total") is None:
                components = [
                    metrics.get("inodes_saved"),
                    metrics.get("inodes_not_saved"),
                    metrics.get("inodes_failed"),
                    metrics.get("inodes_excluded"),
                    metrics.get("inodes_deleted"),
                    metrics.get("inodes_metadata_only"),
                ]
                known = [v for v in components if v is not None]
                if known:
                    metrics["inodes_total"] = sum(cast(List[int], known))
                    logger.debug(
                        "inodes_total not in dar output (dar < ~2.7.21); "
                        "derived from components: %d", metrics["inodes_total"]
                    )

            # Archive slice count and total size
            dar_slices = _list_dar_slices(config_settings.backup_dir, os.path.basename(backup_file))
            metrics["num_slices"] = len(dar_slices)
            try:
                metrics["archive_size_bytes"] = sum(
                    os.path.getsize(os.path.join(config_settings.backup_dir, s)) for s in dar_slices
                )
            except OSError:
                # A missing slice means the archive is incomplete — this is a genuine failure.
                # Re-raise so the backup is marked FAILURE, but log clearly so the blame does
                # not fall on the dar phase (which already exited successfully).
                logger.exception(
                    "Archive slice missing or unreadable after dar completed for '%s'"
                    " — archive is incomplete, backup is FAILED",
                    backup_file,
                )
                raise

            # --- VERIFY phase ---
            _current_phase = "VERIFY"
            logger.info("Starting verification...")
            _t1 = datetime.now(UTC)
            verify_result = verify(args, backup_file, backup_definition_path, config_settings, run_id=run_id)
            metrics["verify_duration_secs"] = (datetime.now(UTC) - _t1).total_seconds()
            metrics["verify_passed"] = 1 if verify_result.passed else 0
            metrics["restore_test_passed"] = (
                1 if verify_result.restore_test_passed is True
                else 0 if verify_result.restore_test_passed is False
                else None
            )
            metrics["files_verified"] = verify_result.files_verified if verify_result.files_verified > 0 else None
            restore_metrics = verify_result.restore_metrics
            if restore_metrics is not None:
                metrics["restore_test_files_eligible"] = restore_metrics.eligible_files
                metrics["restore_test_files_selected"] = restore_metrics.selected_files
                metrics["restore_test_files_passed"] = restore_metrics.passed_files
                metrics["restore_test_files_failed"] = restore_metrics.failed_files
                metrics["restore_test_files_skipped"] = restore_metrics.skipped_files
                metrics["restore_test_slices_total"] = restore_metrics.slices_total
                metrics["restore_test_slices_predicted"] = restore_metrics.slices_predicted
                metrics["restore_test_slices_extracted"] = restore_metrics.slices_extracted
                metrics["restore_test_slices_verified"] = restore_metrics.slices_verified
                metrics["restore_test_slices_unavailable"] = restore_metrics.slices_unavailable
                metrics["restore_test_unavailable_slice_numbers"] = (
                    json.dumps(
                        list(restore_metrics.unavailable_slice_numbers),
                        separators=(",", ":"),
                    )
                    if restore_metrics.slices_total is not None
                    else None
                )
                metrics["restore_test_reason_code"] = restore_metrics.reason_code
            if verify_result:
                if verify_result.warning_message is not None:
                    results.append((verify_result.warning_message, 2))
                    logger.info("Verification completed with a warning.")
                else:
                    logger.info("Verification completed successfully.")

                # --- CATALOG phase ---
                # Registration is deliberately after verification. Publishing
                # an archive earlier creates a window where PITR can select a
                # backup that the same pipeline later rejects.
                _current_phase = "CATALOG"
                catalog_updated, catalog_issue = _register_backup_catalog(
                    backup_file,
                    config_settings,
                    args,
                )
                metrics["catalog_updated"] = 1 if catalog_updated else 0
                if catalog_issue is not None:
                    results.append(catalog_issue)
                    if metrics["failed_phase"] is None:
                        metrics["failed_phase"] = "CATALOG"
            else:
                msg = f"Verification of '{backup_file}' failed."
                logger.error(msg)
                results.append((msg, 1))
                if metrics["failed_phase"] is None:
                    metrics["failed_phase"] = "VERIFY"
                logger.error(
                    "Catalog registration skipped for '%s' because verification failed.",
                    backup_file,
                )

            # --- PAR2 phase ---
            _current_phase = "PAR2"
            par2_cfg = (
                config_settings.get_par2_config(backup_definition)
                if hasattr(config_settings, "get_par2_config")
                else _default_par2_config(config_settings)
            )
            if not par2_cfg.get("par2_enabled", False):
                logger.info("PAR2 disabled for this backup definition; skipping redundancy generation.")
            else:
                logger.info("Generate par2 redundancy files.")
                _t2 = datetime.now(UTC)
                par2_mount_error = _validate_par2_mount(
                    config_settings,
                    backup_definition,
                )
                if par2_mount_error is not None:
                    msg = (
                        f"PAR2_PREFLIGHT_FAILED: {par2_mount_error}. "
                        "The backup archive was created and verified successfully, but "
                        "PAR2 redundancy was not created."
                    )
                    logger.error(msg)
                    results.append((msg, 2))
                    metrics["par2_passed"] = 0
                    metrics["failed_phase"] = metrics["failed_phase"] or "PAR2"
                    metrics["error_summary"] = metrics["error_summary"] or msg[:500]
                else:
                    generate_par2_files(
                        backup_file,
                        config_settings,
                        args,
                        backup_definition=backup_definition,
                    )
                    metrics["par2_passed"] = 1
                    logger.info("par2 files completed successfully.")
                metrics["par2_duration_secs"] = (datetime.now(UTC) - _t2).total_seconds()

                # par2 total size
                par2_dir = par2_cfg.get("par2_dir") or config_settings.backup_dir
                par2_files = (
                    glob.glob(
                        os.path.join(
                            par2_dir,
                            f"{os.path.basename(backup_file)}*.par2",
                        )
                    )
                    if metrics["par2_passed"] == 1
                    else []
                )
                if par2_files:
                    # Measure per-file so a single missing file does not zero out the metric.
                    # par2 files are redundancy protection, not the archive itself; a missing
                    # file after successful generation is degraded but not a data-loss failure.
                    par2_total = 0
                    for p in par2_files:
                        try:
                            par2_total += os.path.getsize(p)
                        except OSError as exc:
                            logger.warning(
                                "Could not measure par2 file '%s': %s — excluded from size metric",
                                p, exc,
                            )
                    metrics["par2_size_bytes"] = par2_total if par2_total > 0 else None

        except KeyboardInterrupt:
            msg = (
                f"Backup interrupted by user (Ctrl-C) during {_current_phase} phase "
                f"for '{backup_definition}'. "
                f"Any partial archive slices on disk are INCOMPLETE and must NOT be used for restore."
            )
            logger.exception(msg)
            results.append((msg, 1))
            metrics["failed_phase"] = metrics["failed_phase"] or _current_phase
            metrics["error_summary"] = msg[:500]
            success = False
            raise  # re-raise so the process still exits on Ctrl-C
        except Exception as e:
            if metrics["failed_phase"] is None:
                metrics["failed_phase"] = _current_phase
            if metrics["dar_exit_code"] is None:
                metrics["dar_exit_code"] = getattr(e, "dar_exit_code", None)
            results.append((f"Exception: {e}", 1))
            logger.error(f"Error during {backup_type} backup process for {backup_definition}: {e}", exc_info=True)
            success = False
        finally:
            # Determine status based on new results for this backup definition
            new_results = results[start_len:]
            has_error = any(code == 1 for _, code in new_results)
            has_warning = any(code == 2 for _, code in new_results)
            if has_error:
                success = False

            is_example_definition = backup_definition.lower() == "example"
            _existing_slices = (
                []
                if is_example_definition or backup_file is None
                else glob.glob(f"{backup_file}.*.dar")
            )
            # Example definitions intentionally bypass metrics and the existing
            # silent-failure slice check, but still need an explicit CLI outcome.
            slices_written = is_example_definition or bool(_existing_slices)

            if not success or has_error or not slices_written:
                status = "FAILURE"
            elif backup_skipped:
                status = "SKIPPED"
            elif has_warning:
                status = "WARNING"
            else:
                status = "SUCCESS"

            if completion_statuses is not None:
                completion_statuses.append(status)

            # Avoid spamming from example/demo backup definitions — skip both stats and metrics.
            if is_example_definition:
                logger.debug("Skipping stats/metrics collection for example backup definition.")
            else:
                if status == "FAILURE" and not slices_written and not has_error:
                    if backup_file is None:
                        msg = "Archive path not constructed — exception raised before backup path was set up"
                    else:
                        msg = f"No archive slices found for '{backup_file}' - backup may have failed silently"
                    logger.error(msg)
                    results.append((msg, 1))
                    metrics["error_summary"] = msg
                    metrics["failed_phase"] = metrics["failed_phase"] or "DAR"

                # Finalise and write metrics row
                run_finished_at = datetime.now(UTC)
                metrics["run_finished_at"] = run_finished_at.isoformat()
                metrics["duration_secs"]   = (run_finished_at - def_start).total_seconds()
                metrics["status"]          = status
                try:
                    metrics["backup_dir_free_bytes"] = shutil.disk_usage(
                        config_settings.backup_dir
                    ).free
                except OSError as exc:
                    logger.warning(
                        "Could not determine free space for '%s' at backup completion: %s",
                        config_settings.backup_dir,
                        exc,
                    )
                if metrics["error_summary"] is None:
                    first_error = next(((msg, code) for msg, code in new_results if code != 0), None)
                    if first_error:
                        metrics["error_summary"] = first_error[0][:500]
                try:
                    write_metrics_row(metrics, config_settings)
                except Exception as metrics_exc:  # noqa: BLE001 — logs with context and continues
                    logger.warning(f"Metrics write failed (backup unaffected): {metrics_exc}")

                # Aggregate stats instead of sending immediately
                stats_accumulator.append({
                    "definition": backup_definition,
                    "status": status,
                    "type": backup_type,
                    "end_time": run_finished_at.astimezone().isoformat(timespec='seconds'),
                    "warning_count": (
                        0 if backup_skipped
                        else sum(1 for _, code in new_results if code == 2)
                    ),
                    "error_count": sum(1 for _, code in new_results if code == 1),
                })

    logger.trace(f"perform_backup() results[]: {results}")  # type: ignore[attr-defined]
    return results

def _parse_archive_base(backup_file: str) -> str:
    return os.path.basename(backup_file)


def _slice_number(pattern: "re.Pattern[str]", filename: str) -> int:
    """Extract the slice number from a filename already known to match *pattern*."""
    match = pattern.match(filename)
    assert match is not None, f"filename does not match slice pattern: {filename}"  # noqa: S101 — internal invariant — caller guarantees filename already matched pattern
    return int(match.group(1))


def _list_dar_slices(archive_dir: str, archive_base: str) -> List[str]:
    """List DAR slice filenames in numeric order.

    Args:
        archive_dir: Directory containing the archive slices.
        archive_base: Archive basename without a slice suffix.

    Returns:
        Matching slice filenames ordered by numeric slice number.
    """
    inventory = inspect_archive_slices(os.path.join(archive_dir, archive_base))
    return [os.path.basename(path) for path in inventory.slice_paths]


def _validate_slice_sequence(dar_slices: List[str], archive_base: str) -> None:
    pattern = re.compile(rf"{re.escape(archive_base)}\.([0-9]+)\.dar$")
    if not dar_slices:
        raise RuntimeError(f"No dar slices found for archive base: {archive_base}")
    slice_numbers = [_slice_number(pattern, s) for s in dar_slices]
    expected = list(range(1, max(slice_numbers) + 1))
    if slice_numbers != expected:
        raise RuntimeError(f"Missing dar slices for archive {archive_base}: expected {expected}, got {slice_numbers}")


def _get_backup_type_from_archive_base(archive_base: str) -> str:
    parts = archive_base.split('_')
    if len(parts) < 3:
        raise RuntimeError(f"Unexpected archive name format: {archive_base}")
    return parts[1]


def _get_par2_ratio(backup_type: str, par2_config: dict, default_ratio: int) -> int:
    backup_type = backup_type.upper()
    if backup_type == "FULL" and par2_config.get("par2_ratio_full") is not None:
        return par2_config["par2_ratio_full"]
    if backup_type == "DIFF" and par2_config.get("par2_ratio_diff") is not None:
        return par2_config["par2_ratio_diff"]
    if backup_type == "INCR" and par2_config.get("par2_ratio_incr") is not None:
        return par2_config["par2_ratio_incr"]
    return default_ratio


def _write_par2_manifest(
    manifest_path: str,
    archive_dir_relative: str,
    archive_base: str,
    archive_files: List[str],
    dar_backup_version: str,
    dar_version: str
) -> None:
    config = configparser.ConfigParser()
    config["MANIFEST"] = {
        "archive_dir_relative": archive_dir_relative,
        "archive_base": archive_base,
        "dar_backup_version": dar_backup_version,
        "dar_version": dar_version,
        "created_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    config["ARCHIVE_FILES"] = {
        "files": "\n".join(archive_files)
    }

    with open(manifest_path, "w", encoding="utf-8") as f:
        config.write(f)


def _default_par2_config(config_settings: ConfigSettings) -> dict:
    return {
        "par2_dir": getattr(config_settings, "par2_dir", None),
        "par2_dir_mount_source": getattr(
            config_settings, "par2_dir_mount_source", None
        ),
        "par2_dir_mount_fstype": getattr(
            config_settings, "par2_dir_mount_fstype", None
        ),
        "par2_ratio_full": getattr(config_settings, "par2_ratio_full", None),
        "par2_ratio_diff": getattr(config_settings, "par2_ratio_diff", None),
        "par2_ratio_incr": getattr(config_settings, "par2_ratio_incr", None),
        "par2_run_verify": getattr(config_settings, "par2_run_verify", None),
        "par2_enabled": getattr(config_settings, "par2_enabled", False),
    }


def _validate_par2_mount(
    config_settings: ConfigSettings,
    backup_definition: str,
) -> Optional[str]:
    """Validate the effective PAR2 destination mount for one definition.

    Args:
        config_settings: Loaded application configuration.
        backup_definition: Definition whose effective PAR2 settings are used.

    Returns:
        ``None`` when PAR2 is disabled, uses ``BACKUP_DIR``, has no configured
        mount expectation, or matches its expectation. Otherwise a diagnostic
        error string describing the unavailable or incorrect mount.
    """
    if not isinstance(backup_definition, str) or not backup_definition.strip():
        raise ValueError("backup_definition must be a non-empty string")

    if hasattr(config_settings, "get_par2_config"):
        par2_config = config_settings.get_par2_config(backup_definition)
    else:
        par2_config = _default_par2_config(config_settings)
    if not par2_config.get("par2_enabled", False):
        return None

    par2_dir = par2_config.get("par2_dir")
    if not par2_dir:
        return None
    expected_source = par2_config.get("par2_dir_mount_source")
    expected_fstype = par2_config.get("par2_dir_mount_fstype")
    if expected_source is None and expected_fstype is None:
        return None

    expanded_par2_dir = os.path.expanduser(os.path.expandvars(par2_dir))
    return validate_expected_mount(
        "PAR2_DIR",
        expanded_par2_dir,
        expected_source,
        expected_fstype,
    )


def generate_par2_files(backup_file: str, config_settings: ConfigSettings, args, backup_definition: Optional[str] = None):
    """
    Generate PAR2 files for a given backup file in the specified backup directory.

    Args:
        backup_file (str): The name of the backup file.
        config_settings: The configuration settings object.
        args: The command-line arguments object.
        backup_definition (str): The backup definition name used for per-backup overrides.

    Raises:
        subprocess.CalledProcessError: If the par2 command fails to execute.

    Returns:
        None
    """
    if hasattr(config_settings, "get_par2_config"):
        par2_config = config_settings.get_par2_config(backup_definition)
    else:
        par2_config = _default_par2_config(config_settings)
    if not par2_config.get("par2_enabled", False):
        logger.debug("PAR2 disabled for this backup definition, skipping.")
        return

    archive_dir = config_settings.backup_dir
    archive_base = _parse_archive_base(backup_file)
    backup_type = _get_backup_type_from_archive_base(archive_base)
    par2_dir = par2_config.get("par2_dir")
    if par2_dir:
        par2_dir = os.path.expanduser(os.path.expandvars(par2_dir))
        os.makedirs(par2_dir, exist_ok=True)

    ratio = _get_par2_ratio(backup_type, par2_config, config_settings.error_correction_percent)

    dar_slices = _list_dar_slices(archive_dir, archive_base)
    _validate_slice_sequence(dar_slices, archive_base)
    number_of_slices = len(dar_slices)

    par2_output_dir = par2_dir or archive_dir

    # Run par2 per-slice so that each invocation sees only one ~slice-sized input.
    # Previously (commit 998906f, Jan 2026) this was changed to pass all slices in
    # one command, which caused par2 to hold a recovery matrix proportional to the
    # full archive size in RAM — OOM on large archives.  Per-slice preserves the
    # -B portability flag: paths stored inside each par2 set are still relative to
    # archive_dir, so the files remain relocatable across mount points.
    #
    # Each slice's par2 set is self-contained.  On failure we do NOT abort — we
    # continue to the remaining slices so 9 out of 10 good redundancy files is
    # better than stopping at the first failure and producing none.  Failed slices
    # are collected and reported at the end; the function then raises so the caller
    # marks this backup as FAILURE while still continuing to the next definition.
    failed_slices: list[str] = []
    succeeded_slices: list[str] = []

    for counter, slice_file in enumerate(dar_slices, start=1):
        slice_path = os.path.join(archive_dir, slice_file)
        par2_path = os.path.join(par2_output_dir, f"{slice_file}.par2")
        logger.info(f"{counter}/{number_of_slices}: Generating par2 for {slice_file}")
        if par2_dir:
            command = ['par2', 'create', '-B', archive_dir, f'-r{ratio}', '-q', '-q', par2_path, slice_path]
        else:
            command = ['par2', 'create', f'-r{ratio}', '-q', '-q', slice_path]
        process = _runner().run(command, timeout=config_settings.command_timeout_secs)
        if process.returncode != 0:
            logger.error(
                "%d/%d: par2 create failed for %s (returncode=%d) — continuing to remaining slices",
                counter, number_of_slices, slice_file, process.returncode,
            )
            failed_slices.append(slice_file)
            continue

        if par2_config.get("par2_run_verify"):
            logger.info(f"{counter}/{number_of_slices}: Verifying par2 for {slice_file}")
            verify_command = ['par2', 'verify', '-B', archive_dir, par2_path]
            verify_process = _runner().run(verify_command, timeout=config_settings.command_timeout_secs)
            if verify_process.returncode != 0:
                logger.error(
                    "%d/%d: par2 verify failed for %s (returncode=%d) — continuing to remaining slices",
                    counter, number_of_slices, slice_file, verify_process.returncode,
                )
                failed_slices.append(slice_file)
                continue

        succeeded_slices.append(slice_file)
        logger.info(f"{counter}/{number_of_slices}: Done")

    if failed_slices:
        if succeeded_slices:
            logger.error(
                "PAR2 generation incomplete for '%s': %d/%d slice(s) failed — %s. "
                "%d slice(s) have par2 coverage: %s",
                archive_base, len(failed_slices), number_of_slices, ", ".join(failed_slices),
                len(succeeded_slices), ", ".join(succeeded_slices),
            )
        else:
            logger.error(
                "PAR2 generation failed for '%s': all %d slice(s) failed — %s",
                archive_base, number_of_slices, ", ".join(failed_slices),
            )
        # Write a partial manifest so operators can see which slices have coverage.
        if par2_dir and succeeded_slices:
            archive_dir_relative = os.path.relpath(archive_dir, par2_dir)
            manifest_path = os.path.join(par2_output_dir, f"{archive_base}.par2.manifest.ini")
            _write_par2_manifest(
                manifest_path=manifest_path,
                archive_dir_relative=archive_dir_relative,
                archive_base=archive_base,
                archive_files=succeeded_slices,
                dar_backup_version=about.__version__,
                dar_version=getattr(args, "dar_version", "unknown"),
            )
            logger.info("Wrote partial par2 manifest (%d/%d slices): %s", len(succeeded_slices), number_of_slices, manifest_path)
        raise subprocess.CalledProcessError(1, ["par2", "create"])

    # All slices succeeded — write the full manifest.
    if par2_dir:
        archive_dir_relative = os.path.relpath(archive_dir, par2_dir)
        manifest_path = os.path.join(par2_output_dir, f"{archive_base}.par2.manifest.ini")
        _write_par2_manifest(
            manifest_path=manifest_path,
            archive_dir_relative=archive_dir_relative,
            archive_base=archive_base,
            archive_files=dar_slices,
            dar_backup_version=about.__version__,
            dar_version=getattr(args, "dar_version", "unknown")
        )
        logger.info(f"Wrote par2 manifest: {manifest_path}")
    return


def filter_darrc_file(darrc_path):
    """
    Filters the .darrc file to remove lines containing the options: -vt, -vs, -vd, -vf, and -va.
    The filtered version is stored in a uniquely named file alongside the source .darrc
    (or a writable temp directory if needed).
    The file permissions are set to 440.

    Params:
      darrc_path: Path to the original .darrc file.

    Raises:
      RuntimeError if something went wrong

    Returns:
      Path to the filtered .darrc file.
    """
    # Define options to filter out
    options_to_remove = {"-vt", "-vs", "-vd", "-vf", "-va"}

    candidate_dirs = [
        os.path.dirname(os.path.abspath(darrc_path)),
        os.path.expanduser("~"),
        tempfile.gettempdir(),
    ]
    last_error = None

    for candidate_dir in candidate_dirs:
        filtered_darrc_path = None
        try:
            fd, filtered_darrc_path = tempfile.mkstemp(
                suffix=".darrc", prefix="filtered_darrc_", dir=candidate_dir
            )
            with os.fdopen(fd, "w") as outfile, open(darrc_path) as infile:
                for line in infile:
                    # Check if any unwanted option is in the line
                    if not any(option in line for option in options_to_remove):
                        outfile.write(line)

            # Set file permissions to 440 (read-only for owner and group, no permissions for others)
            os.chmod(filtered_darrc_path, 0o440)

            return filtered_darrc_path

        except Exception as e:  # noqa: BLE001 — context captured (last_error), re-raised with full detail after the loop
            last_error = e
            if filtered_darrc_path and os.path.exists(filtered_darrc_path):
                os.remove(filtered_darrc_path)

    raise RuntimeError(f"Error filtering .darrc file: {last_error}")




def show_examples():
    examples = """
FULL back of all backup definitions in backup.d:
  'python3 dar-backup.py  --full-backup'

FULL back of a single backup definition in backup.d
  'python3 dar-backup.py --full-backup -d <name of file in backup.d/>'

DIFF backup (differences to the latest FULL) of all backup definitions:
  'python3 dar-backup.py --differential-backup'

DIFF back of a single backup definition in backup.d
  'python3 dar-backup.py --differential-backup -d <name of file in backup.d/>'

INCR backup (differences to the latest DIFF) of all backup definitions:
  'python3 dar-backup.py --incremental-backup'

INCR back of a single backup definition in backup.d
  'python3 dar-backup.py --incremental-backup -d <name of file in backup.d/>'

Point In Time Restore (PITR) of 2 directories into a target location:
  'manager --backup-def homedir \
  --restore-path "Documents/Taxes" "Documents/Receipts" \
  --when "2026-01-15 08:00" \
  --target /tmp/restore_docs'

--alternate-reference-archive (useful if the calculated archive is broken)
    Use this to specify a different reference archive for DIFF or INCR backups.
    The specified archive can be any regardsless of type,  name does not include the slice number.
    Example: 'python3 dar-backup.py --differential-backup --alternate-reference-archive <name of dar archive>'

--log-level
    "trace" logs output from programs (typically dar and par2) run in a subprocess
    "debug" logs various statuses and notices to better understand how to script works

--log-stdout
     Print log messages to screen

--selection

    --selection takes dar file selection options inside a quoted string.

    💡 Shell quoting matters! Always wrap the entire selection string in double quotes to avoid shell splitting.

    ✅ Use:   --selection="-I '*.NEF'"
    ❌ Avoid: --selection "-I '*.NEF'" → may break due to how your shell parses it.

    Examples:
    1)
    select file names with "Z50_" in file names:
        python3 dar-backup.py --restore <name of dar archive>  --selection="-I '*Z50_*'"
    2)
    Filter out *.xmp files:
        python3 dar-backup.py --restore <name of dar archive>  --selection="-X '*.xmp'"

    3)
    Include all files in a directory:
        python3 dar-backup.py --restore <name of dar archive>  --selection="-g 'path/to/a/dir'"

    4)
    Exclude a directory:
        python3 dar-backup.py --restore <name of dar archive>  --selection="-P 'path/to/a/dir'"

    See dar documentation on file selection: http://dar.linux.free.fr/doc/man/dar.html#COMMANDS%20AND%20OPTIONS
"""
    print(examples)



def print_markdown(source: str, from_string: bool = False, pretty: bool = True):
    """
    Print Markdown content either from a file or directly from a string.

    Args:
        source: Path to the file or Markdown string itself.
        from_string: If True, treat `source` as Markdown string instead of file path.
        pretty: If True, render with rich formatting if available.
    """
    import os
    import sys

    content = ""
    if from_string:
        content = source
    else:
        if not os.path.exists(source):
            print(f"❌ File not found: {source}")
            sys.exit(1)
        with open(source, encoding="utf-8") as f:
            content = f.read()

    if pretty:
        try:
            from rich.console import Console
            from rich.markdown import Markdown
            console = Console()
            console.print(Markdown(content))
        except ImportError:
            print("⚠️ 'rich' not installed. Falling back to plain text.\n")
            print(content)
    else:
        print(content)



def _resolve_doc_path(
    path: Optional[str],
    filename: str,
    *,
    module_file: Optional[Path] = None,
) -> Path:
    """Resolve a bundled, generated, or source-checkout documentation file.

    Package-local copies are preferred so installed wheels remain
    self-contained. Source checkouts also fall back to the repository root
    because build scripts remove generated package copies after producing a
    wheel.

    Args:
        path: Explicit documentation path, if supplied.
        filename: Documentation filename to resolve.
        module_file: Optional module path used for deterministic source-layout
            resolution in tests. Defaults to this module's file.

    Returns:
        The first existing candidate, or the first candidate path when none
        exists.

    Raises:
        ValueError: If ``module_file`` is not a Path.
    """
    if path:
        return Path(path)

    if module_file is not None and not isinstance(module_file, Path):
        raise ValueError("module_file must be a pathlib.Path")
    source_file = (module_file if module_file is not None else Path(__file__)).resolve()
    candidates = [
        Path.cwd() / "src" / "dar_backup" / filename,
        source_file.parent / filename,
    ]

    for parent_index in (2, 3):
        try:
            candidates.append(source_file.parents[parent_index] / filename)
        except IndexError:
            continue

    for candidate in candidates:
        if candidate.exists():
            return candidate

    return candidates[0]


def print_changelog(path: Optional[str] = None, pretty: bool = True):
    resolved_path = _resolve_doc_path(path, "Changelog.md")
    print_markdown(str(resolved_path), pretty=pretty)


def print_readme(path: Optional[str] = None, pretty: bool = True):
    resolved_path = _resolve_doc_path(path, "README.md")
    print_markdown(str(resolved_path), pretty=pretty)


def _list_available_docs() -> list[str]:
    """Return sorted list of doc names available in the installed package.

    Returns:
        Sorted list of doc stems (filenames without .md extension),
        or an empty list if the doc directory cannot be found.
    """
    for doc_dir in [
        Path(__file__).parent / "doc",
        Path.cwd() / "src" / "dar_backup" / "doc",
    ]:
        if doc_dir.is_dir():
            return sorted(p.stem for p in doc_dir.glob("*.md"))
    return []


def _doc_completer(prefix: str, **kwargs) -> list[str]:
    """Argcomplete completer for --doc and --doc-pretty.

    Args:
        prefix: Characters typed so far.

    Returns:
        Doc stems that start with prefix.
    """
    return [name for name in _list_available_docs() if name.startswith(prefix)]


def print_doc(name: str, pretty: bool = False) -> None:
    """Print a documentation file from the installed doc/ directory.

    Args:
        name: Doc filename stem without .md extension (e.g. 'getting-started').
        pretty: If True, render with rich Markdown formatting.

    Raises:
        SystemExit: If the name contains path components or the doc cannot be found.
    """
    if (
        not isinstance(name, str)
        or not name.strip()
        or name in {".", ".."}
        or Path(name).name != name
        or "/" in name
        or "\\" in name
    ):
        print(
            f"Invalid doc name '{name}': use a doc file stem without path separators.",
            file=stderr,
        )
        raise SystemExit(1)

    candidates = [
        Path(__file__).parent / "doc" / f"{name}.md",
        Path.cwd() / "src" / "dar_backup" / "doc" / f"{name}.md",
    ]
    for candidate in candidates:
        if candidate.exists():
            print_markdown(str(candidate), pretty=pretty)
            return

    available = _list_available_docs()
    print(f"❌ Doc '{name}' not found.", file=stderr)
    if available:
        print(f"Available docs: {', '.join(available)}", file=stderr)
    raise SystemExit(1)


def list_definitions(backup_d_dir: str, *, allow_unsafe: bool = False) -> List[str]:
    """Return backup definition filenames from BACKUP.D_DIR, sorted by name.

    Args:
        backup_d_dir: Directory containing backup definition files.
        allow_unsafe: Whether legacy unsafe definition names are accepted.

    Returns:
        Valid definition filenames sorted by name.

    Raises:
        RuntimeError: If the directory is missing, not a directory, or unreadable.
    """
    dir_path = Path(backup_d_dir)
    if not dir_path.is_dir():
        raise RuntimeError(f"BACKUP.D_DIR does not exist or is not a directory: {backup_d_dir}")

    try:
        entries = list(dir_path.iterdir())
    except PermissionError as exc:
        raise RuntimeError(f"BACKUP.D_DIR is not readable: {backup_d_dir}") from exc

    valid: List[str] = []
    for entry in entries:
        if not entry.is_file():
            continue
        if _normalize_backup_definition_name(entry.name, allow_unsafe=allow_unsafe):
            valid.append(entry.name)
        else:
            print(
                f"Warning: skipping invalid backup definition '{entry.name}' "
                f"({_BACKUP_DEFINITION_RULES}). Use {_BACKUP_DEFINITION_OPT_OUT} to disable this check.",
                file=stderr,
            )
    return sorted(valid)


def clean_restore_test_directory(config_settings: ConfigSettings):
    """
    Cleans up the restore test directory to ensure a clean slate.
    """
    restore_dir = config_settings.test_restore_dir
    if not restore_dir:
        return

    restore_dir = os.path.expanduser(os.path.expandvars(restore_dir))

    if not os.path.exists(restore_dir):
        return

    # Safety: Do not delete if it resolves to a critical path
    # "/tmp" here is a deny-list entry being checked against, not a temp file write — S108 false positive.
    critical_paths = ["/", "/home", "/root", "/usr", "/var", "/etc", "/tmp", "/opt", "/bin", "/sbin", "/boot", "/dev", "/proc", "/sys", "/run"]  # noqa: S108
    normalized = os.path.realpath(restore_dir)

    # Check exact matches
    if normalized in critical_paths:
        logger.warning(f"Refusing to clean critical directory: {normalized}")
        return

    # Check if it's the user's home directory
    home = os.path.expanduser("~")
    if normalized == home:
        logger.warning(f"Refusing to clean user home directory: {normalized}")
        return

    logger.debug(f"Cleaning restore test directory: {restore_dir}")
    try:
        for item in os.listdir(restore_dir):
            item_path = os.path.join(restore_dir, item)
            try:
                if os.path.isfile(item_path) or os.path.islink(item_path):
                    os.unlink(item_path)
                elif os.path.isdir(item_path):
                    shutil.rmtree(item_path)
            except Exception as e:  # noqa: BLE001 — logs with context and continues
                logger.warning(f"Failed to remove {item_path}: {e}")
    except Exception as e:  # noqa: BLE001 — logs with context and continues
        logger.warning(f"Failed to clean restore directory {restore_dir}: {e}")

def _normalize_restore_dir(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    return os.path.realpath(os.path.expanduser(os.path.expandvars(path)))


def should_clean_restore_test_directory(args: argparse.Namespace, config_settings: ConfigSettings) -> bool:
    """Return whether startup should clear the configured test restore directory.

    Args:
        args: Parsed dar-backup command-line arguments.
        config_settings: Active configuration settings.

    Returns:
        True for backup verification, existing-archive verification with
        restore testing enabled, or ordinary restores that use the configured
        disposable test restore directory.
    """
    if getattr(args, "overwrite_restore_target", False):
        return False

    if args.full_backup or args.differential_backup or args.incremental_backup:
        return not getattr(args, "do_not_compare", False)

    if getattr(args, "verify_archive", None):
        return not getattr(args, "do_not_compare", False)

    if args.restore:
        restore_dir = args.restore_dir if getattr(args, "restore_dir", None) else config_settings.test_restore_dir
        restore_dir_norm = _normalize_restore_dir(restore_dir)
        test_restore_dir_norm = _normalize_restore_dir(config_settings.test_restore_dir)
        return restore_dir_norm is not None and restore_dir_norm == test_restore_dir_norm

    return False


def _print_completion_status(
    *,
    final_exit_code: int,
    backup_statuses: list[str],
    verbose: bool,
    archive_verified: bool = False,
) -> None:
    """Print the final operational status when verbose output is enabled.

    Args:
        final_exit_code: Final dar-backup process exit code.
        backup_statuses: Per-definition backup outcomes for this invocation.
        verbose: Whether terminal status output is enabled.
        archive_verified: Whether this invocation was standalone archive
            verification rather than a backup run.

    Returns:
        None.

    Raises:
        ValueError: If the exit code or a backup status is unsupported.
    """
    if not isinstance(final_exit_code, int) or isinstance(final_exit_code, bool):
        raise ValueError("final_exit_code must be an integer")  # noqa: TRY004 - project input-validation convention
    if final_exit_code not in {0, 1, 2}:
        raise ValueError(f"Unsupported final_exit_code: {final_exit_code}")
    if not isinstance(backup_statuses, list):
        raise ValueError("backup_statuses must be a list")  # noqa: TRY004 - project input-validation convention

    supported_statuses = {"SUCCESS", "WARNING", "SKIPPED", "FAILURE"}
    invalid_statuses = [
        status
        for status in backup_statuses
        if not isinstance(status, str) or status not in supported_statuses
    ]
    if invalid_statuses:
        raise ValueError(f"Unsupported backup status: {invalid_statuses[0]!r}")

    if not verbose:
        return

    if final_exit_code == 1 or "FAILURE" in backup_statuses:
        print("Errors encountered")
        return

    if "WARNING" in backup_statuses:
        print("Warnings encountered")
        return

    skipped_count = backup_statuses.count("SKIPPED")
    success_count = backup_statuses.count("SUCCESS")
    if skipped_count > 0 and skipped_count == len(backup_statuses):
        print("Skipped: no backup performed")
        return

    if skipped_count > 0:
        backup_word = "backup" if success_count == 1 else "backups"
        print(
            f"Completed: {success_count} {backup_word} succeeded, "
            f"{skipped_count} skipped"
        )
        return

    if final_exit_code == 2:
        print("Warnings encountered")
        return

    if archive_verified:
        print("Success: archive verification completed")
        return

    print("Success: all backups completed")


def main() -> None:
    """CLI entrypoint: parse arguments and dispatch to the requested operation.

    Handles -F/-D/-I (FULL/DIFF/INCR backup), --list/--list-contents,
    --list-definitions, --restore (PITR-aware restore), --preflight-check, and
    the various --readme/--changelog/--doc/--examples/--version print-and-exit
    flags. Initializes logging and the module-level logger/runner globals used
    by the rest of this module, acquires the per-config instance lock for
    backup runs, and runs PREREQ/POSTREQ around the requested operation.

    Every code path terminates via sys.exit()/exit(); this function never
    returns normally.
    """
    global logger, runner
    results: List[Tuple[str, int]] = []  # a list of tuples (<msg>, <exit code>)
    stats: list[dict[str, Any]] = []
    completion_statuses: list[str] = []

    # Install a SIGTERM handler so that `kill <pid>` (SIGTERM) triggers the
    # same KeyboardInterrupt handling chain as Ctrl-C (SIGINT).  Without this,
    # SIGTERM terminates the process immediately without running finally blocks,
    # meaning metrics are not written and partial slices on disk go unrecorded.
    def _sigterm_handler(signum, frame):
        raise KeyboardInterrupt("SIGTERM received — backup terminated by kill signal")
    signal.signal(signal.SIGTERM, _sigterm_handler)

    MIN_PYTHON_VERSION = (3, 9)
    if version_info < MIN_PYTHON_VERSION:
        stderr.write(f"Error: This script requires Python {'.'.join(map(str, MIN_PYTHON_VERSION))} or higher.\n")
        exit(1)

    parser = argparse.ArgumentParser(description="Backup, verify & redundancy using dar and par2.")
    parser.add_argument('-F', '--full-backup', action='store_true', help="Perform a full backup.")
    parser.add_argument('-D', '--differential-backup', action='store_true', help="Perform differential backup.")
    parser.add_argument('-I', '--incremental-backup', action='store_true', help="Perform incremental backup.")
    parser.add_argument('-d', '--backup-definition', help="Specific 'recipe' to select directories and files.").completer = backup_definition_completer  # type: ignore[attr-defined] # noqa: E501
    parser.add_argument('--alternate-reference-archive', help="DIFF or INCR compared to specified archive.").completer = list_archive_completer  # type: ignore[attr-defined]
    parser.add_argument('-c', '--config-file', type=str, help="Path to 'dar-backup.conf'", default=None)
    parser.add_argument('--darrc', type=str, help='Optional path to .darrc')
    parser.add_argument(
        '-l',
        '--list',
        nargs='?',
        const=True,
        default=False,
        help="List available archives.",
    ).completer = list_archive_completer  # type: ignore[attr-defined]
    parser.add_argument('--list-contents', help="List the contents of the specified archive.").completer = list_archive_completer  # type: ignore[attr-defined]
    parser.add_argument(
        '--verify-archive',
        type=str,
        metavar='ARCHIVE',
        help="Verify an existing FULL, DIFF, or INCR archive and run configured restore tests. "
             "The backup definition is inferred from the archive name.",
    ).completer = list_archive_completer  # type: ignore[attr-defined]
    parser.add_argument('--list-definitions', action='store_true', help="List available backup definitions from BACKUP.D_DIR.")
    parser.add_argument(
        '--allow-unsafe-definition-names',
        action='store_true',
        help="Disable backup definition name validation (allows underscores or other characters).",
    )
    parser.add_argument('--selection', type=str, help="Selection string to pass to 'dar', e.g. --selection=\"-I '*.NEF'\"")
#    parser.add_argument('-r', '--restore', nargs=1, type=str, help="Restore specified archive.")
    parser.add_argument('-r', '--restore', type=str, help="Restore specified archive.").completer = list_archive_completer  # type: ignore[attr-defined]
    parser.add_argument('--restore-dir',   type=str, help="Directory to restore files to.")
    parser.add_argument(
        '--overwrite-restore-target',
        action='store_true',
        help="Restore in place into an existing privately controlled --restore-dir after a safety preflight.",
    )
    parser.add_argument(
        '--force-unsafe-restore-target',
        action='store_true',
        help="ROOT BREAK-GLASS: waive overridable overwrite preflight policy findings; structural protections remain.",
    )
    parser.add_argument('--verbose', action='store_true', help="Print various status messages to screen")
    parser.add_argument('--preflight-check', action='store_true', help="Run preflight checks and exit")
    parser.add_argument('--suppress-dar-msg', action='store_true', help="cancel dar options in .darrc: -vt, -vs, -vd, -vf and -va")
    parser.add_argument('--log-level', type=str, help="`debug` or `trace`", default="info")
    parser.add_argument('--log-stdout', action='store_true', help='also print log messages to stdout')
    parser.add_argument(
        '--do-not-compare',
        action='store_true',
        help="skip restore-test sampling, restoration, and comparison; run archive integrity verification only",
    )
    ownership_group = parser.add_mutually_exclusive_group()
    ownership_group.add_argument(
        '--preserve-ownership', action='store_true',
        help="Force uid/gid restoration for this run (root only). Overrides RESTORE_OWNERSHIP = no in the config file.",
    )
    ownership_group.add_argument(
        '--ignore-ownership', action='store_true',
        help="Force --comparison-field=ignore-owner for this run. Overrides RESTORE_OWNERSHIP = yes in the config file.",
    )
    parser.add_argument(
        '--no-deleted', action='store_true',
        help="Do not process deletion records from DIFF/INCR archives (passes --deleted=ignore to dar). "
             "Useful when restoring a DIFF or INCR archive directly to an empty directory.",
    )
    parser.add_argument('--examples', action="store_true", help="Examples of using dar-backup.py.")
    parser.add_argument("--readme", action="store_true", help="Print README.md to stdout and exit.")
    parser.add_argument("--readme-pretty", action="store_true", help="Print README.md to stdout with Markdown styling and exit.")
    parser.add_argument("--changelog", action="store_true", help="Print Changelog.md to stdout and exit.")
    parser.add_argument("--changelog-pretty", action="store_true", help="Print Changelog.md to stdout with Markdown styling and exit.")
    doc_arg = parser.add_argument(
        "--doc", metavar="NAME",
        help="Print a documentation file by name and exit (use tab completion to list available docs).",
    )
    doc_arg.completer = _doc_completer  # type: ignore[attr-defined]
    doc_pretty_arg = parser.add_argument("--doc-pretty", metavar="NAME", help="Print a documentation file with Markdown styling and exit.")
    doc_pretty_arg.completer = _doc_completer  # type: ignore[attr-defined]
    parser.add_argument('-v', '--version', action='store_true', help="Show version and license information.")

    argcomplete.autocomplete(parser)
    args = parser.parse_args()
    # Ensure new flags are present when parse_args is mocked in tests
    if not hasattr(args, "preflight_check"):
        args.preflight_check = False
    if not hasattr(args, "verify_archive"):
        args.verify_archive = None
    if not hasattr(args, "list_definitions"):
        args.list_definitions = False
    if not hasattr(args, "allow_unsafe_definition_names"):
        args.allow_unsafe_definition_names = False
    if not hasattr(args, "ignore_ownership"):
        args.ignore_ownership = False
    if not hasattr(args, "preserve_ownership"):
        args.preserve_ownership = False
    if not hasattr(args, "no_deleted"):
        args.no_deleted = False
    if not hasattr(args, "overwrite_restore_target"):
        args.overwrite_restore_target = False
    if not hasattr(args, "force_unsafe_restore_target"):
        args.force_unsafe_restore_target = False
    if not hasattr(args, "doc"):
        args.doc = None
    if not hasattr(args, "doc_pretty"):
        args.doc_pretty = None
    is_verify_archive_run = bool(args.verify_archive)

    if args.version:
        show_version()
        exit(0)
    elif args.examples:
        show_examples()
        exit(0)
    elif args.readme:
        print_readme(None, pretty=False)
        exit(0)
    elif args.readme_pretty:
        print_readme(None, pretty=True)
        exit(0)
    elif args.changelog:
        print_changelog(None, pretty=False)
        exit(0)
    elif args.changelog_pretty:
        print_changelog(None, pretty=True)
        exit(0)
    elif args.doc:
        print_doc(args.doc, pretty=False)
        exit(0)
    elif args.doc_pretty:
        print_doc(args.doc_pretty, pretty=True)
        exit(0)


    config_settings_path = get_config_file(args)

    if not (os.path.isfile(config_settings_path) and os.access(config_settings_path, os.R_OK)):
        print(f"Config file {config_settings_path} must exist and be readable.", file=stderr)
        raise SystemExit(127)

    args.config_file = config_settings_path
    try:
        config_settings = ConfigSettings(args.config_file)
    except Exception as exc:  # noqa: BLE001 — CLI-boundary catch: logs with context, reports, and exits
        msg = f"Config error: {exc}"
        print(msg, file=stderr)
        ts = datetime.now().astimezone().strftime("%Y-%m-%d_%H:%M")
        # config_settings is unbound here (ConfigSettings() raised), so the
        # webhook can only come from the environment variable; passing the
        # unbound name raised UnboundLocalError and masked the config error.
        send_discord_message(f"{ts} - dar-backup: FAILURE - config settings error)\n---- End of report ----")
        exit(127)

    if args.list_definitions:
        try:
            for name in list_definitions(
                config_settings.backup_d_dir,
                allow_unsafe=args.allow_unsafe_definition_names,
            ):
                print(name)
        except RuntimeError as exc:
            print(str(exc), file=stderr)
            exit(127)
        exit(0)

    trace_log_file = initialize_runtime_logging(args, config_settings)

    if args.overwrite_restore_target and not args.restore:
        logger.error("--overwrite-restore-target requires --restore, exiting")
        exit(1)
    if args.overwrite_restore_target and not args.restore_dir:
        logger.error(
            "--overwrite-restore-target requires an explicit --restore-dir; "
            "the configured test restore directory is never used for in-place overwrite."
        )
        exit(1)
    if args.force_unsafe_restore_target and not args.overwrite_restore_target:
        logger.error(
            "--force-unsafe-restore-target requires --overwrite-restore-target, exiting"
        )
        exit(1)
    if args.force_unsafe_restore_target and os.geteuid() != 0:
        logger.error(
            "--force-unsafe-restore-target is restricted to root (effective uid 0), exiting"
        )
        exit(1)
    if is_verify_archive_run:
        conflicting_operations = [
            option
            for enabled, option in (
                (args.full_backup, "--full-backup"),
                (args.differential_backup, "--differential-backup"),
                (args.incremental_backup, "--incremental-backup"),
                (args.list, "--list"),
                (args.list_contents, "--list-contents"),
                (args.restore, "--restore"),
            )
            if enabled
        ]
        if conflicting_operations:
            msg = (
                "--verify-archive cannot be combined with "
                f"{', '.join(conflicting_operations)}"
            )
            logger.error(msg)
            print(msg, file=stderr)
            exit(1)

    try:
        validate_required_directories(config_settings)
    except RuntimeError as exc:
        logger.exception("Required directories not found")
        ts = datetime.now().astimezone().strftime("%Y-%m-%d_%H:%M")
        send_discord_message(f"{ts} - dar-backup: FAILURE - required directories not found\n---- End of report ----", config_settings=config_settings)
        print(str(exc), file=stderr)
        exit(127)

    # Run preflight checks always; if --preflight-check is set, exit afterward.
    # Generate the invocation ID before preflight so a failed backup attempt can
    # still be represented in metrics without depending on backup storage.
    run_id = str(uuid.uuid4())
    preflight_errors: list[str] = []
    ok = preflight_check(args, config_settings, errors_out=preflight_errors)
    if not ok:
        logger.error("Aborting run because preflight checks failed.")
        is_backup_run = args.full_backup or args.differential_backup or args.incremental_backup
        if is_backup_run:
            backup_type = (
                "FULL" if args.full_backup
                else "DIFF" if args.differential_backup
                else "INCR"
            )
            preflight_error = RuntimeError("; ".join(preflight_errors))
            _record_prereq_failure(
                args,
                config_settings,
                stats,
                preflight_error,
                backup_type,
                run_id=run_id,
                failed_phase="PREFLIGHT",
                reason_code="PREFLIGHT_FAILED",
                prereq_status=None,
            )
        ts = datetime.now().astimezone().strftime("%Y-%m-%d_%H:%M")
        send_discord_message(f"{ts} - dar-backup: FAILURE - preflight checks failed\n---- End of report ----", config_settings=config_settings)
        exit_code = 127 if args.backup_definition else 1
        exit(exit_code)
    if args.preflight_check:
        exit(0)

    verify_archive_path: Optional[str] = None
    verify_archive_definition_name: Optional[str] = None
    verify_archive_definition_path: Optional[str] = None
    if is_verify_archive_run:
        try:
            (
                verify_archive_path,
                verify_archive_definition_name,
                verify_archive_definition_path,
            ) = _resolve_verify_archive_target(
                args.verify_archive,
                config_settings,
                allow_unsafe_definition_names=args.allow_unsafe_definition_names,
            )
        except ValueError as exc:
            msg = f"Cannot verify archive: {exc}"
            logger.exception(msg)
            print(msg, file=stderr)
            exit(1)

        if args.backup_definition:
            explicit_definition = _normalize_backup_definition_name(
                args.backup_definition,
                allow_unsafe=args.allow_unsafe_definition_names,
            )
            if explicit_definition != verify_archive_definition_name:
                msg = (
                    f"Backup definition '{args.backup_definition}' does not match "
                    f"the definition '{verify_archive_definition_name}' inferred "
                    f"from archive '{os.path.basename(verify_archive_path)}'"
                )
                logger.error(msg)
                print(msg, file=stderr)
                exit(1)

    if should_clean_restore_test_directory(args, config_settings):
        clean_restore_test_directory(config_settings)


    filtered_darrc_path = None
    is_backup_run = args.full_backup or args.differential_backup or args.incremental_backup
    instance_lock: Optional[InstanceLock] = None

    try:
        if not args.darrc:
            current_script_dir = os.path.dirname(os.path.abspath(__file__))
            args.darrc = os.path.join(current_script_dir, ".darrc")

        darrc_file = os.path.expanduser(os.path.expandvars(args.darrc))
        if os.path.exists(darrc_file) and os.path.isfile(darrc_file):
            logger.debug(f"Using .darrc: {args.darrc}")
        else:
            msg = f"Supplied .darrc: '{args.darrc}' does not exist or is not a file, exiting"
            logger.error(msg)
            print(msg, file=stderr)
            exit(127)

        if args.suppress_dar_msg:
            logger.info("Suppressing dar messages, do not use options: -vt, -vs, -vd, -vf, -va")
            filtered_darrc_path = filter_darrc_file(args.darrc)
            args.darrc = filtered_darrc_path
            logger.debug(f"Filtered .darrc file: {args.darrc}")

        start_msgs: List[Tuple[str, str]] = []

        start_time=int(time())
        run_start = datetime.now().astimezone()
        start_msgs.append((f"{show_scriptname()}:", about.__version__))
        try:
            operation = None
            if args.full_backup:
                operation = "FULL backup"
            elif args.differential_backup:
                operation = "DIFF backup"
            elif args.incremental_backup:
                operation = "INCR backup"
            elif is_verify_archive_run:
                operation = "verify archive"
            elif args.list:
                operation = "list archives"
            elif args.list_contents:
                operation = "list contents"
            elif args.restore:
                operation = "restore"
            if operation:
                start_msgs.append(("Operation:", operation))
        except Exception as exc:  # noqa: BLE001 — logs with context and falls back to a safe default
            logger.warning("Could not determine operation: %s", exc)
            start_msgs.append(("Operation:", "unknown"))
        if is_backup_run:
            backup_type = "FULL" if args.full_backup else "DIFF" if args.differential_backup else "INCR"
            run_start_str = run_start.strftime("%Y-%m-%d %H:%M:%S")
            banner_text = f"  dar-backup {backup_type}  {run_start_str}  "
            banner_bar = "#" * (len(banner_text) + 4)
            logger.info("")
            logger.info(banner_bar)
            logger.info(f"##{banner_text}##")
            logger.info(banner_bar)
            logger.info(f"START TIME: {start_time}")
        logger.debug(f"Command line:\n{get_invocation_command_line()}")
        logger.debug(f"`Args`:\n{args}")
        logger.debug(f"`Config_settings`:\n{config_settings}")
        dar_properties = get_binary_info(
            command='dar',
            restrict_child_environment=getattr(
                config_settings, "restrict_child_environment", False
            ),
        )
        args.dar_version = dar_properties.get('version', 'unknown')
        start_msgs.append(('dar path:', dar_properties['path']))
        start_msgs.append(('dar version:', dar_properties['version']))

        file_dir =  os.path.normpath(os.path.dirname(__file__))
        start_msgs.append(('Script directory:', os.path.abspath(file_dir)))
        start_msgs.append(('Config file:', os.path.abspath(args.config_file)))
        start_msgs.append((".darrc location:", args.darrc))
        if verify_archive_path is not None:
            start_msgs.append(("Verify archive:", verify_archive_path))
        if verify_archive_definition_name is not None:
            start_msgs.append(("Inferred definition:", verify_archive_definition_name))

        restore_dir = args.restore_dir if args.restore_dir else config_settings.test_restore_dir
        if args.verbose:
            if args.backup_definition:
                start_msgs.append(("Backup definition:", args.backup_definition))
            if args.alternate_reference_archive:
                start_msgs.append(("Alternate ref archive:", args.alternate_reference_archive))
            start_msgs.append(("Backup.d dir:", config_settings.backup_d_dir))
            start_msgs.append(("Backup dir:", config_settings.backup_dir))
            start_msgs.append(("Restore dir:", restore_dir))
            start_msgs.append(("Logfile location:", config_settings.logfile_location))
            start_msgs.append(("Trace log:", trace_log_file))
            start_msgs.append(("Logfile max size (bytes):", str(config_settings.logfile_max_bytes)))
            start_msgs.append(("Logfile backup count:", str(config_settings.logfile_backup_count)))
            start_msgs.append(("PAR2 enabled:", str(config_settings.par2_enabled)))
            start_msgs.append(("--do-not-compare:", args.do_not_compare))

        highlight_keywords = ["--do-not", "alternate"] # TODO: add more dangerous keywords
        print_aligned_settings(start_msgs, quiet=not args.verbose, highlight_keywords=highlight_keywords)

        # sanity check
        if args.backup_definition and not os.path.exists(os.path.join(config_settings.backup_d_dir, args.backup_definition)):
            logger.error(f"Backup definition: '{args.backup_definition}' does not exist, exiting")
            exit(127)
        if args.backup_definition:
            normalized_name = _normalize_backup_definition_name(
                args.backup_definition,
                allow_unsafe=args.allow_unsafe_definition_names,
            )
            if not normalized_name:
                logger.error(
                    f"Backup definition: '{args.backup_definition}' is invalid "
                    f"({_BACKUP_DEFINITION_RULES}). Use {_BACKUP_DEFINITION_OPT_OUT} to disable this check."
                )
                exit(1)


        # --- Instance lock: one backup run per config at a time ---
        if is_backup_run or is_verify_archive_run:
            try:
                instance_lock = acquire_instance_lock(
                    args.config_file,
                    config_settings.lock_dir,
                )
                logger.debug("Lock acquired: %s (pid %d)", instance_lock.path, os.getpid())
            except InstanceLockHeldError as exc:
                if is_backup_run:
                    _bt  = "FULL" if args.full_backup else "DIFF" if args.differential_backup else "INCR"
                    _err = RuntimeError(str(exc))
                    logger.exception(str(_err))
                    _record_prereq_failure(args, config_settings, [], _err, _bt, run_id=run_id)
                else:
                    logger.exception(
                        "Cannot acquire the dar-backup instance lock for '%s'",
                        args.config_file,
                    )
                    print(f"Cannot acquire the dar-backup instance lock: {exc}", file=stderr)
                exit(1)
            except InstanceLockError as exc:
                logger.exception("Cannot acquire the dar-backup instance lock")
                print(f"Cannot acquire the dar-backup instance lock: {exc}", file=stderr)
                exit(1)

        prereq_report: dict = {"status": "none", "failures": []}
        prereq_failed: Optional[RuntimeError] = None
        try:
            requirements('PREREQ', config_settings, report_out=prereq_report)
        except RuntimeError as prereq_err:
            logger.exception("PREREQ failed")
            prereq_failed = prereq_err
            results.append((str(prereq_err), 1))

        prereq_status: Optional[str] = (
            None          if prereq_report["status"] == "none"
            else "FAILURE" if prereq_failed is not None
            else "SUCCESS"
        )

        if prereq_failed is not None:
            if not is_verify_archive_run:
                backup_type = (
                    "FULL" if args.full_backup
                    else "DIFF" if args.differential_backup
                    else "INCR" if args.incremental_backup
                    else "FULL"
                )
                _record_prereq_failure(args, config_settings, stats, prereq_failed, backup_type, run_id=run_id)
        elif is_verify_archive_run:
            assert verify_archive_path is not None  # noqa: S101 -- resolved above
            assert verify_archive_definition_path is not None  # noqa: S101 -- resolved above
            logger.info(
                "Verifying existing archive '%s' with backup definition '%s'",
                verify_archive_path,
                verify_archive_definition_path,
            )
            try:
                results.extend(
                    _run_verify_archive(
                        args,
                        config_settings,
                        verify_archive_path,
                        verify_archive_definition_path,
                        prereq_status=prereq_status,
                    )
                )
            except BackupError as exc:
                msg = f"Archive verification failed for '{verify_archive_path}': {exc}"
                logger.error(msg, exc_info=True)
                results.append((msg, 1))
        elif args.list:
            list_filter = args.backup_definition
            if isinstance(args.list, str):
                if list_filter:
                    if args.list.startswith(list_filter):
                        list_filter = args.list
                else:
                    list_filter = args.list
            list_backups(config_settings.backup_dir, list_filter)
        elif args.full_backup and not args.differential_backup and not args.incremental_backup:
            results.extend(perform_backup(
                args,
                config_settings,
                "FULL",
                stats,
                run_id=run_id,
                prereq_status=prereq_status,
                completion_statuses=completion_statuses,
            ))
        elif args.differential_backup and not args.full_backup and not args.incremental_backup:
            results.extend(perform_backup(
                args,
                config_settings,
                "DIFF",
                stats,
                run_id=run_id,
                prereq_status=prereq_status,
                completion_statuses=completion_statuses,
            ))
        elif args.incremental_backup  and not args.full_backup and not args.differential_backup:
            results.extend(perform_backup(
                args,
                config_settings,
                "INCR",
                stats,
                run_id=run_id,
                prereq_status=prereq_status,
                completion_statuses=completion_statuses,
            ))
            logger.debug(f"results from perform_backup(): {results}")
        elif args.list_contents:
            list_contents(args.list_contents, config_settings.backup_dir, args.selection, timeout=config_settings.command_timeout_secs)
        elif args.restore:
            logger.debug(f"Restoring {args.restore} to {restore_dir}")
            ignore_ownership = resolve_ownership_flag(args, config_settings)
            # restore_backup() raises RestoreError on failure (handled by the outer
            # try) and has no per-file issues to accumulate, so it is called directly.
            restore_backup(args.restore, config_settings, restore_dir, args.darrc, args.selection,
                           ignore_ownership=ignore_ownership,
                           no_deleted=args.no_deleted,
                           overwrite_restore_target=args.overwrite_restore_target,
                           force_unsafe_restore_target=args.force_unsafe_restore_target)
        else:
            parser.print_help()

        logger.debug(f"results[]: {results}")

        # POSTREQ: capture result without short-circuiting so the report is always sent
        postreq_report: dict = {"status": "none", "failures": []}
        postreq_failed = False
        try:
            requirements('POSTREQ', config_settings, report_out=postreq_report)
        except RuntimeError as postreq_err:
            logger.exception("POSTREQ failed")
            results.append((str(postreq_err), 1))
            postreq_failed = True

        if postreq_report["status"] != "none":
            postreq_db_status = "FAILURE" if postreq_failed else "SUCCESS"
            update_postreq_status(run_id, postreq_db_status, config_settings)

        # Send unified Discord report for any backup run
        if stats:
            run_end = datetime.now().astimezone()
            msg = render_discord_report(
                start_time=run_start.isoformat(timespec='seconds'),
                end_time=run_end.isoformat(timespec='seconds'),
                backups=sorted(stats, key=lambda s: s['definition']),
                prereqs=prereq_report,
                postreqs=postreq_report,
            )
            send_discord_message(msg, config_settings=config_settings)

    except ReportedRestoreTargetError as e:
        ts = datetime.now().astimezone().strftime("%Y-%m-%d_%H:%M")
        send_discord_message(
            f"{ts} - dar-backup: FAILURE - Restore target safety check failed: "
            f"{e}\n---- End of report ----",
            config_settings=config_settings,
        )
        results.append((repr(e), 1))
    except Exception as e:
        msg = f"Unexpected error: {e}"
        logger.error(msg, exc_info=True)
        ts = datetime.now().astimezone().strftime("%Y-%m-%d_%H:%M")
        send_discord_message(f"{ts} - dar-backup: FAILURE - {msg}\n---- End of report ----", config_settings=config_settings)
        results.append((repr(e), 1))
    finally:
        if is_backup_run:
            end_time=int(time())
            logger.info(f"END TIME: {end_time}")
        if instance_lock is not None:
            try:
                instance_lock.release()
                logger.debug("Lock released: %s", instance_lock.path)
            except Exception as _lock_exc:  # noqa: BLE001 — logs with context and continues (lock release is best-effort)
                logger.warning("Failed to release instance lock %s: %s", instance_lock.path, _lock_exc)
        # Clean up
        if filtered_darrc_path and os.path.exists(filtered_darrc_path):
            os.remove(filtered_darrc_path)
            logger.debug(f"Removed filtered .darrc: {filtered_darrc_path}")


    # Determine exit code
    final_exit_code = 0
    logger.debug(f"results[]: {results}")
    if results:
        for result in results:
            if isinstance(result, tuple) and len(result) == 2:
                msg, exit_code = result
                logger.debug(f"exit code: {exit_code}, msg: {msg}")
                if exit_code > 0:
                    args.verbose and print(msg)
                    if exit_code == 1:
                        final_exit_code = 1
                    elif exit_code == 2 and final_exit_code == 0:
                        final_exit_code = 2
            else:
                logger.error(f"not correct result type: {result}, which must be a tuple (<msg>, <exit_code>)")
                final_exit_code = 1

    _print_completion_status(
        final_exit_code=final_exit_code,
        backup_statuses=completion_statuses,
        verbose=args.verbose,
        archive_verified=is_verify_archive_run,
    )
    if final_exit_code > 0:
        exit(final_exit_code)

    exit(0)


if __name__ == "__main__":
    main()
