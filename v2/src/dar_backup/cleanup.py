#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""
cleanup.py source code is here: https://github.com/per2jensen/dar-backup

Licensed under GNU GENERAL PUBLIC LICENSE v3, see the supplied file "LICENSE" for details.

THERE IS NO WARRANTY FOR THE PROGRAM, TO THE EXTENT PERMITTED BY APPLICABLE LAW,
not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
See section 15 and section 16 in the supplied "LICENSE" file

This script removes old DIFF and INCR archives + accompanying .par2 files according to the
[AGE] settings in the configuration file.
"""

import argcomplete
import argparse
import os
import platform
import re
import shutil
import sys
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from inputimeout import inputimeout, TimeoutOccurred
from pathlib import Path
from sys import stderr
from time import time
from typing import List, Optional, Tuple, cast
import glob


from . import __about__ as about
from dar_backup.config_settings import ConfigSettings
from dar_backup.util import list_backups
from dar_backup.util import mark_archive_metrics_deleted
from dar_backup.util import write_cleanup_run
from dar_backup.util import init_logging
from dar_backup.util import get_config_file
from dar_backup.util import get_logger
from dar_backup.util import requirements
from dar_backup.util import show_version
from dar_backup.util import get_invocation_command_line
from dar_backup.util import print_aligned_settings
from dar_backup.util import backup_definition_completer, list_archive_completer
from dar_backup.util import is_archive_name_allowed
from dar_backup.util import ArchiveName
from dar_backup.util import safe_remove_file
from dar_backup.util import validate_directory
from dar_backup.util import show_scriptname
from dar_backup.util import send_discord_message

from dar_backup.command_runner import CommandRunner
from dar_backup.command_runner import CommandResult
from dar_backup.environment import AppEnvironment, log_child_environment_policy
from dar_backup.instance_lock import InstanceLock
from dar_backup.instance_lock import InstanceLockError
from dar_backup.instance_lock import InstanceLockHeldError
from dar_backup.instance_lock import acquire_instance_lock

logger = get_logger()
runner: Optional[CommandRunner] = None


@dataclass
class Par2CleanupStats:
    """Track PAR2 cleanup counts and deleted bytes for one archive.

    Args:
        matched: PAR2 files matched for removal.
        deleted: PAR2 files removed or selected in a dry run.
        failed: PAR2 files that could not be removed.
        bytes_deleted: Total size of removed PAR2 files.
    """

    matched: int = 0
    deleted: int = 0
    failed: int = 0
    bytes_deleted: int = 0


def _runner() -> CommandRunner:
    assert runner is not None, "CommandRunner not initialized; call main() first"  # noqa: S101 — internal invariant, not user input — module must be initialized by main()
    return runner


def _disk_free_bytes(path: str) -> Optional[int]:
    """Return free bytes for the filesystem containing a path.

    Args:
        path: Existing or intended directory path.

    Returns:
        Free bytes, or None when the filesystem cannot be queried.
    """
    try:
        return int(shutil.disk_usage(path).free)
    except OSError:
        return None


def _write_cleanup_audit(
    *,
    config_settings: Optional[ConfigSettings],
    run_id: str,
    started_at: datetime,
    mode: str,
    dry_run: bool,
    backup_definition: Optional[str],
    archive_name: Optional[str],
    threshold_days: Optional[int],
    status: str,
    slices_matched: int,
    slices_deleted: int,
    slices_failed: int,
    par2_stats: Par2CleanupStats,
    catalog_removed: Optional[bool],
    metrics_marked: Optional[bool],
    bytes_deleted: int,
    free_bytes_before: Optional[int],
    free_bytes_after: Optional[int],
    error_messages: list[str],
) -> None:
    """Persist one archive-level cleanup audit row when metrics are enabled.

    Args:
        config_settings: Active configuration, or None in isolated callers.
        run_id: UUID shared by all archive actions in one cleanup invocation.
        started_at: Cleanup invocation start timestamp.
        mode: AGE_DIFF, AGE_INCR, or SPECIFIC.
        dry_run: Whether deletion was simulated.
        backup_definition: Parsed definition name, when known.
        archive_name: Archive base name, when known.
        threshold_days: Age threshold for age-based cleanup.
        status: SUCCESS, PARTIAL, FAILURE, DRY_RUN, or SKIPPED.
        slices_matched: DAR slices matched for deletion.
        slices_deleted: DAR slices removed.
        slices_failed: DAR slices that could not be removed.
        par2_stats: PAR2 deletion counts.
        catalog_removed: Whether catalog removal succeeded or was attempted.
        metrics_marked: Whether backup metrics were marked deleted.
        bytes_deleted: Total bytes removed from disk.
        free_bytes_before: Free space before cleanup.
        free_bytes_after: Free space after cleanup.
        error_messages: Operator-facing errors to retain in the summary.

    Returns:
        None.
    """
    if config_settings is None:
        return
    parsed = ArchiveName.parse(archive_name) if archive_name else None
    definition = backup_definition or (parsed.definition if parsed else None)
    archive_type = parsed.archive_type if parsed else None
    finished_at = datetime.now(UTC)
    payload = {
        "run_id": run_id,
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "duration_secs": (finished_at - started_at).total_seconds(),
        "mode": mode,
        "dry_run": 1 if dry_run else 0,
        "backup_definition": definition,
        "archive_name": archive_name,
        "archive_type": archive_type,
        "threshold_days": threshold_days,
        "status": status,
        "slices_matched": slices_matched,
        "slices_deleted": slices_deleted,
        "slices_failed": slices_failed,
        "par2_files_matched": par2_stats.matched,
        "par2_files_deleted": par2_stats.deleted,
        "par2_files_failed": par2_stats.failed,
        "catalog_removed": (
            None if catalog_removed is None else 1 if catalog_removed else 0
        ),
        "metrics_marked": (
            None if metrics_marked is None else 1 if metrics_marked else 0
        ),
        "bytes_deleted": bytes_deleted,
        "backup_dir_free_bytes_before": free_bytes_before,
        "backup_dir_free_bytes_after": free_bytes_after,
        "error_summary": "; ".join(error_messages)[:500] if error_messages else None,
        "hostname": platform.node() or None,
        "dar_backup_version": about.__version__,
    }
    write_cleanup_run(payload, config_settings)


def _remove_file(file_path: str, base_dir: Path, label: str, dry_run: bool) -> bool:
    """Delete one file, respecting dry_run and logging the outcome.

    Args:
        file_path: Absolute path of the file to remove.
        base_dir: Base directory passed to safe_remove_file for path-safety check.
        label: Short human-readable name used in log messages (e.g. "archive slice").
        dry_run: When True, only log what would happen; do not touch the filesystem.

    Returns:
        True if the file was removed or would have been removed in dry_run mode,
        False if safe_remove_file rejected the path or an exception occurred.
    """
    try:
        if dry_run:
            logger.info(f"Dry run: would delete {label}: {file_path}")
            return True
        removed = safe_remove_file(file_path, base_dir=base_dir)
        if removed:
            logger.info(f"Deleted {label}: {file_path}")
        else:
            logger.warning(f"Skipped deleting unsafe {label}: {file_path}")
        return removed
    except OSError:
        logger.exception(f"Error deleting {label} '{file_path}' — file remains on disk")
        return False


def _delete_par2_files(
    archive_name: str,
    backup_dir: str,
    config_settings: Optional[ConfigSettings] = None,
    backup_definition: Optional[str] = None,
    dry_run: bool = False,
    stats: Optional[Par2CleanupStats] = None,
) -> bool:
    """Delete PAR2 files associated with one archive.

    Args:
        archive_name: Archive base name without a slice suffix.
        backup_dir: Default directory containing the archive and PAR2 files.
        config_settings: Optional configuration used to resolve a separate PAR2 directory.
        backup_definition: Optional backup definition used for PAR2 configuration lookup.
        dry_run: When True, log matching files without deleting them.
        stats: Optional per-operation counter populated with matched/deleted
            PAR2 files and removed bytes.

    Returns:
        True when every matched PAR2 file was removed, no files matched, or the
        configured PAR2 directory does not exist; False when any deletion failed.
    """
    if config_settings and hasattr(config_settings, "get_par2_config"):
        par2_config = config_settings.get_par2_config(backup_definition)
    else:
        par2_config = {
            "par2_dir": None,
        }

    par2_dir = par2_config.get("par2_dir") or backup_dir
    par2_dir = os.path.expanduser(os.path.expandvars(par2_dir))
    if not os.path.isdir(par2_dir):
        logger.warning(f"PAR2 directory not found, skipping cleanup: {par2_dir}")
        return True

    par2_glob = os.path.join(par2_dir, f"{archive_name}*.par2")
    targets = set(glob.glob(par2_glob))
    manifest_path = os.path.join(par2_dir, f"{archive_name}.par2.manifest.ini")
    if os.path.exists(manifest_path):
        targets.add(manifest_path)

    par2_regex = re.compile(rf"^{re.escape(archive_name)}\.[0-9]+\.dar.*\.par2$")
    for entry in os.scandir(par2_dir):
        if not entry.is_file():
            continue
        filename = entry.name
        if par2_regex.match(filename):
            targets.add(entry.path)

    if not targets:
        logger.info("No par2 files matched the cleanup patterns.")
        return True

    cleanup_succeeded = True
    for file_path in sorted(targets):
        try:
            file_size = os.path.getsize(file_path)
        except OSError:
            file_size = 0
        if stats is not None:
            stats.matched += 1
        removed = _remove_file(file_path, Path(par2_dir), "PAR2 file", dry_run)
        if removed:
            if stats is not None:
                stats.deleted += 1
                stats.bytes_deleted += file_size
        else:
            cleanup_succeeded = False
            if stats is not None:
                stats.failed += 1

    return cleanup_succeeded


def _finalize_archive_deletion(
    archive_name: str,
    backup_dir: str,
    matched_files: list[str],
    deleted_files: list[str],
    failed_files: list[str],
    args: argparse.Namespace,
    config_settings: Optional[ConfigSettings],
    dry_run: bool,
    deleted_bytes: int = 0,
    free_bytes_before: Optional[int] = None,
    cleanup_run_id: Optional[str] = None,
    cleanup_mode: str = "SPECIFIC",
    cleanup_started_at: Optional[datetime] = None,
    threshold_days: Optional[int] = None,
) -> bool:
    """Update the catalog and PAR2 files after deleting DAR slices.

    Args:
        archive_name: Archive base name without a slice suffix.
        backup_dir: Directory containing the DAR archive slices.
        matched_files: DAR slices selected for deletion.
        deleted_files: Matched DAR slices deleted successfully.
        failed_files: Matched DAR slices that remain on disk.
        args: Parsed command-line arguments.
        config_settings: Optional configuration used to locate PAR2 files.
        dry_run: When True, log actions without modifying the catalog or files.
        deleted_bytes: Bytes removed from DAR slice files.
        free_bytes_before: Free space before this cleanup invocation.
        cleanup_run_id: Shared invocation UUID for cleanup audit rows.
        cleanup_mode: AGE_DIFF, AGE_INCR, or SPECIFIC.
        cleanup_started_at: Cleanup invocation start timestamp.
        threshold_days: Age threshold for age-based cleanup.

    Returns:
        True when every slice, catalog, and PAR2 operation succeeded; False
        when any requested operation failed.

    Raises:
        ValueError: If the supplied deletion results are inconsistent.
    """
    if not archive_name:
        raise ValueError("Archive name must not be empty")
    if not matched_files:
        raise ValueError(f"Deletion results for '{archive_name}' contain no matched files")
    if len(deleted_files) + len(failed_files) != len(matched_files):
        raise ValueError(f"Deletion results for '{archive_name}' do not account for every matched file")

    run_id = cleanup_run_id or str(uuid.uuid4())
    started_at = cleanup_started_at or datetime.now(UTC)
    if not deleted_files:
        error_message = (
            f"Failed to delete any of {len(matched_files)} DAR slices for "
            f"archive '{archive_name}'"
        )
        parsed_failure_name = ArchiveName.parse(archive_name)
        logger.error(
            "Failed to delete any of %d DAR slices for archive '%s': %s. "
            "The catalog entry and PAR2 files will be retained.",
            len(matched_files),
            archive_name,
            ", ".join(failed_files),
        )
        _write_cleanup_audit(
            config_settings=config_settings,
            run_id=run_id,
            started_at=started_at,
            mode=cleanup_mode,
            dry_run=dry_run,
            backup_definition=(
                parsed_failure_name.definition
                if parsed_failure_name is not None
                else None
            ),
            archive_name=archive_name,
            threshold_days=threshold_days,
            status="FAILURE",
            slices_matched=len(matched_files),
            slices_deleted=0,
            slices_failed=len(failed_files),
            par2_stats=Par2CleanupStats(),
            catalog_removed=None,
            metrics_marked=None,
            bytes_deleted=0,
            free_bytes_before=free_bytes_before,
            free_bytes_after=_disk_free_bytes(backup_dir),
            error_messages=[error_message],
        )
        return False

    cleanup_succeeded = not failed_files
    error_messages: list[str] = []
    if failed_files:
        logger.error(
            "Archive '%s' is incomplete: deleted %d of %d DAR slices; failed "
            "to delete: %s. The catalog entry will be removed because the "
            "archive can no longer be restored.",
            archive_name,
            len(deleted_files),
            len(matched_files),
            ", ".join(failed_files),
        )
        error_messages.append(
            f"Deleted {len(deleted_files)} of {len(matched_files)} DAR slices; "
            f"failed: {', '.join(failed_files)}"
        )

    catalog_removed: Optional[bool] = None
    if dry_run:
        logger.info(f"Dry run: would run manager to delete archive '{archive_name}'")
    else:
        catalog_removed = delete_catalog(archive_name, args)
        if not catalog_removed:
            cleanup_succeeded = False
            error_messages.append(
                f"Catalog entry for '{archive_name}' was not removed"
            )
            logger.error(
                "Catalog entry for '%s' was not removed — at least one archive "
                "slice was deleted and the database entry is stale",
                archive_name,
            )

    parsed_name = ArchiveName.parse(archive_name)
    archive_definition = parsed_name.definition if parsed_name else archive_name.split('_')[0]
    par2_stats = Par2CleanupStats()
    if not _delete_par2_files(
        archive_name,
        backup_dir,
        config_settings,
        archive_definition,
        dry_run=dry_run,
        stats=par2_stats,
    ):
        cleanup_succeeded = False
        logger.error("One or more PAR2 files for archive '%s' remain on disk", archive_name)
        error_messages.append(f"PAR2 cleanup failed for '{archive_name}'")

    metrics_marked: Optional[bool] = None
    if (
        not dry_run
        and config_settings is not None
    ):
        metrics_marked = mark_archive_metrics_deleted(archive_name, config_settings)
        if not metrics_marked:
            cleanup_succeeded = False
            error_messages.append(
                f"Metrics rows for '{archive_name}' could not be marked deleted"
            )
            logger.error(
                "Archive '%s' was removed or made incomplete, but its metrics rows "
                "could not be marked deleted",
                archive_name,
            )

    if not cleanup_succeeded:
        status = "PARTIAL" if deleted_files else "FAILURE"
    elif dry_run:
        status = "DRY_RUN"
    else:
        status = "SUCCESS"

    if dry_run:
        par2_stats.deleted = 0
        par2_stats.bytes_deleted = 0
        deleted_bytes = 0

    _write_cleanup_audit(
        config_settings=config_settings,
        run_id=run_id,
        started_at=started_at,
        mode=cleanup_mode,
        dry_run=dry_run,
        backup_definition=archive_definition,
        archive_name=archive_name,
        threshold_days=threshold_days,
        status=status,
        slices_matched=len(matched_files),
        slices_deleted=0 if dry_run else len(deleted_files),
        slices_failed=len(failed_files),
        par2_stats=par2_stats,
        catalog_removed=catalog_removed,
        metrics_marked=metrics_marked,
        bytes_deleted=deleted_bytes + par2_stats.bytes_deleted,
        free_bytes_before=free_bytes_before,
        free_bytes_after=_disk_free_bytes(backup_dir),
        error_messages=error_messages,
    )

    return cleanup_succeeded


def delete_old_backups(
    backup_dir: str,
    age: int,
    backup_type: str,
    args: argparse.Namespace,
    backup_definition: Optional[str] = None,
    config_settings: Optional[ConfigSettings] = None,
    cleanup_run_id: Optional[str] = None,
    cleanup_started_at: Optional[datetime] = None,
) -> bool:
    """Delete backups older than the specified age in days.

    Args:
        backup_dir: Directory containing DAR archive slices.
        age: Minimum archive age in days.
        backup_type: Archive type to delete; must be DIFF or INCR.
        args: Parsed command-line arguments.
        backup_definition: Optional backup definition used to filter archives.
        config_settings: Optional configuration used to locate PAR2 files.
        cleanup_run_id: Shared invocation UUID for cleanup audit rows.
        cleanup_started_at: Cleanup invocation start timestamp.

    Returns:
        True when every requested deletion and catalog update succeeded; False
        when any file deletion or catalog update failed.

    Raises:
        ValueError: If a discovered archive name is unsafe.
    """
    logger.info(f"Deleting {backup_type} backups older than {age} days in {backup_dir} for backup definition: {backup_definition}")

    if backup_type not in ['DIFF', 'INCR']:
        logger.error(f"Invalid backup type: {backup_type}")
        return False

    run_id = cleanup_run_id or str(uuid.uuid4())
    started_at = cleanup_started_at or datetime.now(UTC)
    free_bytes_before = _disk_free_bytes(backup_dir)

    # Must stay naive: compared below against ArchiveName.as_datetime(), which is
    # also naive (archive filenames carry a calendar date only, no timezone).
    now = datetime.now()  # noqa: DTZ005
    cutoff_date = now - timedelta(days=age)

    archive_files: dict[str, list[str]] = {}
    deleted_files: dict[str, list[str]] = {}
    failed_files: dict[str, list[str]] = {}
    deleted_bytes: dict[str, int] = {}

    dry_run = getattr(args, "dry_run", False) is True
    for entry in os.scandir(backup_dir):
        if not entry.is_file():
            continue
        filename = entry.name
        if not filename.endswith('.dar'):
            continue
        if backup_definition and not filename.startswith(f"{backup_definition}_"):
            # Match on "<definition>_" so that a definition which is a prefix
            # of another (e.g. "media" vs "media2") cannot delete the other
            # definition's archives.
            continue
        if backup_type in filename:
            parsed = ArchiveName.from_filename(filename)
            file_date = parsed.as_datetime() if parsed else None
            if file_date is None:
                logger.warning(f"Skipping file with invalid date format: {filename}")
                continue

            if file_date < cutoff_date:
                file_path = entry.path
                archive_name = filename.split('.')[0]
                if not is_archive_name_allowed(archive_name):
                    raise ValueError(f"Refusing unsafe archive name: {archive_name}")
                archive_files.setdefault(archive_name, []).append(file_path)
                try:
                    file_size = os.path.getsize(file_path)
                except OSError:
                    file_size = 0
                if _remove_file(file_path, Path(backup_dir), f"{backup_type} backup", dry_run):
                    deleted_files.setdefault(archive_name, []).append(file_path)
                    deleted_bytes[archive_name] = (
                        deleted_bytes.get(archive_name, 0) + file_size
                    )
                else:
                    failed_files.setdefault(archive_name, []).append(file_path)

    cleanup_succeeded = True
    for archive_name, matched_files in archive_files.items():
        archive_deleted_files = deleted_files.get(archive_name, [])
        archive_failed_files = failed_files.get(archive_name, [])
        logger.debug(f"Archive name: '{archive_name}' added to catalog deletion list")
        if not _finalize_archive_deletion(
            archive_name,
            backup_dir,
            matched_files,
            archive_deleted_files,
            archive_failed_files,
            args,
            config_settings,
            dry_run,
            deleted_bytes=deleted_bytes.get(archive_name, 0),
            free_bytes_before=free_bytes_before,
            cleanup_run_id=run_id,
            cleanup_mode=f"AGE_{backup_type}",
            cleanup_started_at=started_at,
            threshold_days=age,
        ):
            cleanup_succeeded = False

    return cleanup_succeeded


def delete_archive(
    backup_dir: str,
    archive_name: str,
    args: argparse.Namespace,
    config_settings: Optional[ConfigSettings] = None,
    cleanup_run_id: Optional[str] = None,
    cleanup_started_at: Optional[datetime] = None,
    cleanup_mode: str = "SPECIFIC",
) -> bool:
    """Delete all DAR and PAR2 files for one archive.

    This function can delete any archive type, including FULL.

    Args:
        backup_dir: Directory containing DAR archive slices.
        archive_name: Archive base name without a slice suffix.
        args: Parsed command-line arguments.
        config_settings: Optional configuration used to locate PAR2 files.
        cleanup_run_id: Shared invocation UUID for cleanup audit rows.
        cleanup_started_at: Cleanup invocation start timestamp.
        cleanup_mode: Audit mode, normally SPECIFIC.

    Returns:
        True when every requested deletion and catalog update succeeded; False
        when any file deletion or catalog update failed.
    """
    logger.info(f"Deleting all .dar and .par2 files for archive: `{archive_name}`")
    run_id = cleanup_run_id or str(uuid.uuid4())
    started_at = cleanup_started_at or datetime.now(UTC)
    free_bytes_before = _disk_free_bytes(backup_dir)
    # Regex to match the archive files according to the naming convention
    archive_regex = re.compile(rf"^{re.escape(archive_name)}\.[0-9]+\.dar$")

    # Delete the specified .dar files according to the naming convention
    matched_files: list[str] = []
    deleted_files: list[str] = []
    failed_files: list[str] = []
    deleted_bytes = 0
    dry_run = getattr(args, "dry_run", False) is True
    for entry in os.scandir(backup_dir):
        if not entry.is_file():
            continue
        filename = entry.name
        if archive_regex.match(filename):
            file_path = entry.path
            matched_files.append(file_path)
            try:
                file_size = os.path.getsize(file_path)
            except OSError:
                file_size = 0
            if _remove_file(file_path, Path(backup_dir), "archive slice", dry_run):
                deleted_files.append(file_path)
                deleted_bytes += file_size
            else:
                failed_files.append(file_path)

    if not matched_files:
        logger.info("No .dar files matched the regex for deletion.")
        _an = ArchiveName.parse(archive_name)
        archive_definition = _an.definition if _an else archive_name.split('_')[0]
        par2_stats = Par2CleanupStats()
        par2_ok = _delete_par2_files(
            archive_name,
            backup_dir,
            config_settings,
            archive_definition,
            dry_run=dry_run,
            stats=par2_stats,
        )
        error_messages = [] if par2_ok else [
            f"PAR2 cleanup failed for '{archive_name}'"
        ]
        if dry_run:
            par2_stats.deleted = 0
            par2_stats.bytes_deleted = 0
            status = "DRY_RUN"
        else:
            status = "SUCCESS" if par2_ok else "FAILURE"
        _write_cleanup_audit(
            config_settings=config_settings,
            run_id=run_id,
            started_at=started_at,
            mode=cleanup_mode,
            dry_run=dry_run,
            backup_definition=archive_definition,
            archive_name=archive_name,
            threshold_days=None,
            status=status,
            slices_matched=0,
            slices_deleted=0,
            slices_failed=0,
            par2_stats=par2_stats,
            catalog_removed=None,
            metrics_marked=None,
            bytes_deleted=par2_stats.bytes_deleted,
            free_bytes_before=free_bytes_before,
            free_bytes_after=_disk_free_bytes(backup_dir),
            error_messages=error_messages,
        )
        return par2_ok

    return _finalize_archive_deletion(
        archive_name,
        backup_dir,
        matched_files,
        deleted_files,
        failed_files,
        args,
        config_settings,
        dry_run,
        deleted_bytes=deleted_bytes,
        free_bytes_before=free_bytes_before,
        cleanup_run_id=run_id,
        cleanup_mode=cleanup_mode,
        cleanup_started_at=started_at,
    )


def delete_catalog(catalog_name: str, args: argparse.Namespace) -> bool:
    """
    Call `manager.py` to delete the specified catalog in it's database
    """
    command = ["manager", "--remove-specific-archive", catalog_name, "--config-file", args.config_file, '--log-level', 'debug', '--log-stdout']
    logger.info(f"Deleting catalog '{catalog_name}' using config file: '{args.config_file}'")
    remediate = (
        f"To fix the stale catalog entry run: "
        f"manager --remove-specific-archive '{catalog_name}' --config-file '{args.config_file}'"
    )
    try:
        result:CommandResult = _runner().run(command)
        if result.returncode == 0:
            logger.info(f"Deleted catalog '{catalog_name}', using config file: '{args.config_file}'")
            logger.debug(f"Stdout: manager.py --remove-specific-archive output:\n{cast(str, result.stdout)}")
            return True
        elif result.returncode == 2:
            logger.warning(f"catalog '{catalog_name}' not found in the database, skipping deletion")
            return True
        else:
            logger.error(
                "Failed to remove catalog entry for '%s' (returncode=%d): %s — "
                "dar files are already deleted from disk. %s",
                catalog_name, result.returncode, result.stderr.strip(), remediate,
            )
            return False
    except OSError:
        logger.exception(
            "Failed to run manager for catalog '%s' — "
            "dar files are already deleted from disk. %s",
            catalog_name, remediate,
        )
        return False


def confirm_full_archive_deletion(archive_name: str, test_mode=False) -> bool:
    try:
        if test_mode:
            answer = AppEnvironment.from_environ().cleanup_test_delete_full.lower()
            print(f"Simulated confirmation for FULL archive '{archive_name}': {answer}")
            return answer == "yes"
        else:
            confirmation = inputimeout(
                prompt=f"Are you sure you want to delete the FULL archive '{archive_name}'? (yes/no): ",
                timeout=30)
        if confirmation is None:
            logger.info(f"No confirmation received for FULL archive: {archive_name}. Skipping deletion.")
            return False
        return confirmation.strip().lower() == "yes"
    except TimeoutOccurred:
        logger.info(f"Timeout waiting for confirmation for FULL archive: {archive_name}. Skipping deletion.")
        return False
    except KeyboardInterrupt:
        logger.info(f"User interrupted confirmation for FULL archive: {archive_name}. Skipping deletion.")
        return False



def main() -> None:
    """CLI entrypoint: parse arguments and dispatch to the requested cleanup operation.

    Handles --list, --cleanup-specific-archives (and the positional archive-name
    list), and the default per-definition DIFF/INCR age-based cleanup. Initializes
    logging and the module-level logger/runner globals used by the rest of this
    module.

    Every code path terminates via sys.exit() with an appropriate exit code; this
    function never returns normally.
    """
    global logger, runner

    parser = argparse.ArgumentParser(description="Cleanup old archives according to AGE configuration.")
    parser.add_argument('-d', '--backup-definition', help="Specific backup definition to cleanup.").completer = backup_definition_completer  # type: ignore[attr-defined]
    parser.add_argument('-c', '--config-file', type=str, help="Path to 'dar-backup.conf'", default=None)
    parser.add_argument('-v', '--version', action='store_true', help="Show version information.")
    parser.add_argument('--alternate-archive-dir', type=str, help="Cleanup in this directory instead of the default one.")
    parser.add_argument(
        '--cleanup-specific-archives',
        type=str,
        nargs='?',
        const="",
        default=None,
        help="Comma separated list of archives to cleanup",
    ).completer = list_archive_completer  # type: ignore[attr-defined]
    parser.add_argument(
        'cleanup_specific_archives_list',
        nargs='*',
        help=argparse.SUPPRESS,
    ).completer = list_archive_completer  # type: ignore[attr-defined]
    parser.add_argument('-l', '--list', action='store_true', help="List available archives.")
    parser.add_argument('--verbose', action='store_true', help="Print various status messages to screen")
    parser.add_argument('--log-level', type=str, help="`debug` or `trace`, default is `info`", default="info")
    parser.add_argument('--log-stdout', action='store_true', help='also print log messages to stdout')
    parser.add_argument('--test-mode', action='store_true', help='Read envvars in order to run some pytest cases')
    parser.add_argument('--dry-run', action='store_true', help='Show what would be deleted without removing files')

    comp_line = AppEnvironment.from_environ().comp_line
    only_archives = "--cleanup-specific-archives" in comp_line
    argcomplete.autocomplete(parser, always_complete_options=not only_archives)

    args = parser.parse_args()

    if args.version:
        show_version()
        sys.exit(0)

    config_settings_path = get_config_file(args)
    if not (os.path.isfile(config_settings_path) and os.access(config_settings_path, os.R_OK)):
        if args.test_mode:
            args.config_file = config_settings_path
        else:
            print(f"Config file {config_settings_path} must exist and be readable.", file=stderr)
            raise SystemExit(127)
    args.config_file = config_settings_path

    try:
        config_settings = ConfigSettings(args.config_file)
    except Exception as exc:  # noqa: BLE001 — CLI-boundary catch: logs with context, reports, and exits
        msg = f"Config error: {exc}"
        print(msg, file=stderr)
        ts = datetime.now().astimezone().strftime("%Y-%m-%d_%H:%M")
        send_discord_message(f"{ts} - cleanup: FAILURE - {msg}")
        sys.exit(127)

    logger, _ = init_logging(config_settings, args.log_level, args.log_stdout)
    command_logger = get_logger(command_output_logger=True)
    log_child_environment_policy(
        logger,
        getattr(config_settings, "restrict_child_environment", False),
    )
    runner = CommandRunner(
        logger=logger,
        command_logger=command_logger,
        default_timeout=config_settings.command_timeout_secs,
        default_capture_limit_bytes=config_settings.command_capture_max_bytes,
        restrict_child_environment=getattr(
            config_settings, "restrict_child_environment", False
        ),
    )

    start_msgs: List[Tuple[str, str]] = []

    start_msgs.append((f"{show_scriptname()}:", about.__version__))
    try:
        if args.list:
            operation = "list archives"
        elif args.cleanup_specific_archives is not None:
            operation = "cleanup specific archives"
        else:
            operation = "cleanup"
        if args.dry_run:
            operation += " (dry run)"
        start_msgs.append(("Operation:", operation))
    except Exception as exc:  # noqa: BLE001 — logs with context and falls back to a safe default
        logger.warning("Could not determine operation: %s", exc)
        start_msgs.append(("Operation:", "unknown"))

    logger.debug(f"Command line: {get_invocation_command_line()}")
    logger.debug(f"`args`:\n{args}")
    logger.debug(f"`config_settings`:\n{config_settings}")

    file_dir =  os.path.normpath(os.path.dirname(__file__))
    if args.verbose:
        start_msgs.append(("Script directory:", file_dir))
    start_msgs.append(("Config file:", args.config_file))
    if args.verbose:
        start_msgs.append(("Backup dir:", config_settings.backup_dir))
    start_msgs.append(("Logfile:", config_settings.logfile_location))
    if args.verbose:
        start_msgs.append(("Logfile max size (bytes):", str(config_settings.logfile_max_bytes)))
        start_msgs.append(("Logfile backup count:", str(config_settings.logfile_backup_count)))
        start_msgs.append(("--alternate-archive-dir:", str(args.alternate_archive_dir)))
        start_msgs.append(("--cleanup-specific-archives:", str(args.cleanup_specific_archives)))
        start_msgs.append(("--dry-run:", str(args.dry_run)))

    dangerous_keywords = ["--cleanup", "_FULL_"] # TODO: add more dangerous keywords
    print_aligned_settings(start_msgs, highlight_keywords=dangerous_keywords, quiet=not args.verbose)

    # run PREREQ scripts
    try:
        requirements('PREREQ', config_settings)
    except Exception as exc:
        msg = f"PREREQ failed: {exc}"
        logger.exception(msg)
        ts = datetime.now().astimezone().strftime("%Y-%m-%d_%H:%M")
        send_discord_message(f"{ts} - cleanup: FAILURE - {msg}", config_settings=config_settings)
        sys.exit(1)

    instance_lock: Optional[InstanceLock] = None
    configured_lock_dir = getattr(config_settings, "lock_dir", None)
    if args.test_mode and not isinstance(configured_lock_dir, str):
        logger.debug(
            "Skipping default cleanup lock in test mode without an explicit LOCK_DIR"
        )
    else:
        try:
            instance_lock = acquire_instance_lock(args.config_file, configured_lock_dir)
            logger.debug("Cleanup instance lock acquired: %s", instance_lock.path)
        except (InstanceLockError, InstanceLockHeldError) as exc:
            msg = f"Cleanup could not acquire the backup instance lock: {exc}"
            logger.exception(msg)
            ts = datetime.now().astimezone().strftime("%Y-%m-%d_%H:%M")
            send_discord_message(f"{ts} - cleanup: FAILURE - {msg}", config_settings=config_settings)
            sys.exit(1)

    cleanup_succeeded = True
    cleanup_run_id = str(uuid.uuid4())
    cleanup_started_at = datetime.now(UTC)
    try:
        if args.alternate_archive_dir:
            if os.path.islink(args.alternate_archive_dir):
                logger.error(
                    "Alternate archive directory must not be a symlink: %s",
                    args.alternate_archive_dir,
                )
                sys.exit(1)
            error = validate_directory(args.alternate_archive_dir, "Alternate archive directory", require_write=False)
            if error:
                logger.error(f"{error}, exiting")
                sys.exit(1)
            config_settings.backup_dir = args.alternate_archive_dir

        if args.cleanup_specific_archives is None and args.test_mode:
            logger.info("No --cleanup-specific-archives provided; skipping specific archive deletion in test mode.")

        if args.cleanup_specific_archives or args.cleanup_specific_archives_list:
            combined = []
            if args.cleanup_specific_archives:
                combined.extend(args.cleanup_specific_archives.split(','))
            combined.extend(args.cleanup_specific_archives_list or [])
            archive_names = [name.strip() for name in combined if name.strip()]
            logger.info(f"Cleaning up specific archives: {', '.join(archive_names)}")
            for archive_name in archive_names:
                if not is_archive_name_allowed(archive_name):
                    logger.error(f"Refusing unsafe archive name: {archive_name}")
                    cleanup_succeeded = False
                    _write_cleanup_audit(
                        config_settings=config_settings,
                        run_id=cleanup_run_id,
                        started_at=cleanup_started_at,
                        mode="SPECIFIC",
                        dry_run=args.dry_run,
                        backup_definition=None,
                        archive_name=archive_name,
                        threshold_days=None,
                        status="FAILURE",
                        slices_matched=0,
                        slices_deleted=0,
                        slices_failed=0,
                        par2_stats=Par2CleanupStats(),
                        catalog_removed=None,
                        metrics_marked=None,
                        bytes_deleted=0,
                        free_bytes_before=_disk_free_bytes(config_settings.backup_dir),
                        free_bytes_after=_disk_free_bytes(config_settings.backup_dir),
                        error_messages=[f"Refusing unsafe archive name: {archive_name}"],
                    )
                    continue
                if "_FULL_" in archive_name:
                    if not confirm_full_archive_deletion(archive_name, args.test_mode):
                        _write_cleanup_audit(
                            config_settings=config_settings,
                            run_id=cleanup_run_id,
                            started_at=cleanup_started_at,
                            mode="SPECIFIC",
                            dry_run=args.dry_run,
                            backup_definition=None,
                            archive_name=archive_name,
                            threshold_days=None,
                            status="SKIPPED",
                            slices_matched=0,
                            slices_deleted=0,
                            slices_failed=0,
                            par2_stats=Par2CleanupStats(),
                            catalog_removed=None,
                            metrics_marked=None,
                            bytes_deleted=0,
                            free_bytes_before=_disk_free_bytes(config_settings.backup_dir),
                            free_bytes_after=_disk_free_bytes(config_settings.backup_dir),
                            error_messages=["FULL archive deletion was not confirmed"],
                        )
                        continue
                archive_path = os.path.join(config_settings.backup_dir, archive_name.strip())
                logger.info(f"Deleting archive: {archive_path}")
                if not delete_archive(
                    config_settings.backup_dir,
                    archive_name.strip(),
                    args,
                    config_settings,
                    cleanup_run_id=cleanup_run_id,
                    cleanup_started_at=cleanup_started_at,
                ):
                    cleanup_succeeded = False
        elif args.list:
            list_backups(config_settings.backup_dir, args.backup_definition)
        else:
            backup_definitions = []
            if args.backup_definition:
                backup_definitions.append(args.backup_definition)
            else:
                for _root, _, files in os.walk(config_settings.backup_d_dir):
                    for file in files:
                        backup_definitions.append(file.split('.')[0])

            for definition in backup_definitions:
                if not delete_old_backups(
                    config_settings.backup_dir,
                    config_settings.diff_age,
                    'DIFF',
                    args,
                    backup_definition=definition,
                    config_settings=config_settings,
                    cleanup_run_id=cleanup_run_id,
                    cleanup_started_at=cleanup_started_at,
                ):
                    cleanup_succeeded = False
                if not delete_old_backups(
                    config_settings.backup_dir,
                    config_settings.incr_age,
                    'INCR',
                    args,
                    backup_definition=definition,
                    config_settings=config_settings,
                    cleanup_run_id=cleanup_run_id,
                    cleanup_started_at=cleanup_started_at,
                ):
                    cleanup_succeeded = False
    except Exception as e:
        msg = f"Unexpected error during cleanup: {e}"
        logger.error(msg, exc_info=True)
        ts = datetime.now().astimezone().strftime("%Y-%m-%d_%H:%M")
        send_discord_message(f"{ts} - cleanup: FAILURE - {msg}", config_settings=config_settings)
        if instance_lock is not None:
            instance_lock.release()
        sys.exit(1)

    if instance_lock is not None:
        instance_lock.release()

    # run POST scripts
    try:
        requirements('POSTREQ', config_settings)
    except Exception as exc:
        msg = f"POSTREQ failed: {exc}"
        logger.exception(msg)
        ts = datetime.now().astimezone().strftime("%Y-%m-%d_%H:%M")
        send_discord_message(f"{ts} - cleanup: FAILURE - {msg}", config_settings=config_settings)
        sys.exit(1)


    end_time=int(time())
    logger.info(f"END TIME: {end_time}")
    if not cleanup_succeeded:
        logger.error("Cleanup completed with one or more failures")
        sys.exit(1)
    sys.exit(0)

if __name__ == "__main__":
    main()
