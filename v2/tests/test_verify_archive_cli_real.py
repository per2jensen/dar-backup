"""Real-DAR integration tests for the --verify-archive CLI option."""

# Ruff's S101 rule is inappropriate for pytest, where assertions are the test API.
# ruff: noqa: S101

import os
import sqlite3
from configparser import ConfigParser
from pathlib import Path

import pytest

from dar_backup.command_runner import CommandRunner
from dar_backup.util import ensure_metrics_db
from tests.envdata import EnvData

pytestmark = [pytest.mark.integration, pytest.mark.slow]


def _update_config(
    env: EnvData,
    *,
    misc: dict[str, str],
) -> None:
    """Update MISC settings and disable PAR2 in the test configuration.

    Args:
        env: Isolated integration-test environment.
        misc: Additional [MISC] key/value overrides.

    Returns:
        None.
    """
    config = ConfigParser()
    config.read(env.config_file)
    config["PAR2"]["ENABLED"] = "false"
    for key, value in misc.items():
        config["MISC"][key] = value
    with Path(env.config_file).open("w", encoding="utf-8") as config_file:
        config.write(config_file)


def _set_definition_slice_size(env: EnvData, slice_size: str) -> None:
    """Replace the generated definition's slice size.

    Args:
        env: Isolated integration-test environment.
        slice_size: DAR slice size such as ``2K``.

    Returns:
        None.

    Raises:
        ValueError: If the generated definition lacks its expected slice size.
    """
    definition_path = Path(env.backup_d_dir) / "example"
    definition = definition_path.read_text(encoding="utf-8")
    if "-s 10G" not in definition:
        raise ValueError("Expected generated example definition to use '-s 10G'")
    definition_path.write_text(
        definition.replace("-s 10G", f"-s {slice_size}"),
        encoding="utf-8",
    )


def _run_cli(env: EnvData, *arguments: str) -> tuple[int, str]:
    """Run dar-backup with the test configuration and return output.

    Args:
        env: Isolated integration-test environment.
        arguments: CLI arguments before the appended config path.

    Returns:
        Return code and combined stdout/stderr.
    """
    runner = CommandRunner(logger=env.logger, command_logger=env.command_logger)
    result = runner.run(
        [
            "dar-backup",
            *arguments,
            "--config-file",
            env.config_file,
        ],
        timeout=300,
    )
    return result.returncode, (result.stdout or "") + (result.stderr or "")


def _find_archive_name(env: EnvData, backup_def: str, backup_type: str) -> str:
    """Return the first matching archive base name.

    Args:
        env: Isolated integration-test environment.
        backup_def: Backup-definition prefix.
        backup_type: One of FULL, DIFF, or INCR.

    Returns:
        Archive basename without the ``.1.dar`` suffix.

    Raises:
        RuntimeError: If no matching archive exists.
    """
    prefix = f"{backup_def}_{backup_type}_"
    for filename in sorted(os.listdir(env.backup_dir)):
        if filename.startswith(prefix) and filename.endswith(".1.dar"):
            return filename[: -len(".1.dar")]
    raise RuntimeError(
        f"No {backup_type} archive found for '{backup_def}' in '{env.backup_dir}'"
    )


def _restored_basenames(env: EnvData) -> set[str]:
    """Return basenames restored below TEST_RESTORE_DIR.

    Args:
        env: Isolated integration-test environment.

    Returns:
        Basenames of all restored regular files.
    """
    restored: set[str] = set()
    for _root, _directories, files in os.walk(env.restore_dir):
        restored.update(files)
    return restored


def _metric_counts(metrics_db: Path) -> tuple[int, int, int]:
    """Return backup, restore-sample, and standalone-verification row counts.

    Args:
        metrics_db: SQLite metrics database path.

    Returns:
        Counts for backup_runs, restore_test_samples, and verification_runs.
    """
    with sqlite3.connect(metrics_db) as connection:
        backup_runs = connection.execute(
            "SELECT COUNT(*) FROM backup_runs"
        ).fetchone()[0]
        restore_samples = connection.execute(
            "SELECT COUNT(*) FROM restore_test_samples"
        ).fetchone()[0]
        verification_runs = connection.execute(
            "SELECT COUNT(*) FROM verification_runs"
        ).fetchone()[0]
    return int(backup_runs), int(restore_samples), int(verification_runs)


def test_verify_archive_cli_records_verification_audit_without_backup_row(
    setup_environment: None,
    env: EnvData,
) -> None:
    """Verify by basename and record audit/sample rows without backup_runs."""
    metrics_db = Path(env.test_dir) / "metrics.db"
    ensure_metrics_db(str(metrics_db))
    _update_config(
        env,
        misc={
            "METRICS_DB_PATH": str(metrics_db),
            "NO_FILES_VERIFICATION": "1",
            "RESTORETEST_PERCENT": "100",
            "RESTORETEST_MAX_FILES": "100",
            "RESTORETEST_COVER_SLICES": "true",
            "MIN_SIZE_VERIFICATION_MB": "0",
            "MAX_SIZE_VERIFICATION_MB": "20",
        },
    )

    backup_rc, backup_output = _run_cli(
        env,
        "--full-backup",
        "-d",
        "example",
        "--verbose",
        "--log-stdout",
    )
    assert backup_rc == 0, backup_output
    archive_name = _find_archive_name(env, "example", "FULL")
    marker = Path(env.restore_dir) / "stale.marker"
    marker.write_text("stale", encoding="utf-8")
    metrics_before_verify = _metric_counts(metrics_db)

    verify_rc, verify_output = _run_cli(
        env,
        "--verify-archive",
        archive_name,
        "--verbose",
        "--log-stdout",
    )

    assert verify_rc == 0, verify_output
    assert "Archive integrity test passed." in verify_output
    assert "Archive verification result: restore_test_passed=True" in verify_output
    assert "Archive verification completed successfully." in verify_output
    assert "Success: archive verification completed" in verify_output
    assert not marker.exists()
    assert metrics_before_verify[0] == 0
    metrics_after_verify = _metric_counts(metrics_db)
    assert metrics_after_verify[0] == metrics_before_verify[0]
    assert metrics_after_verify[1] > metrics_before_verify[1]
    assert metrics_after_verify[2] == 1
    with sqlite3.connect(metrics_db) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT * FROM verification_runs"
        ).fetchone()
    assert row["status"] == "SUCCESS"
    assert row["archive_type"] == "FULL"
    assert row["integrity_passed"] == 1
    assert row["restore_test_passed"] == 1
    assert row["restore_test_files_selected"] == row["restore_test_files_passed"]
    assert row["restore_test_files_failed"] == 0
    assert row["restore_test_reason_code"] == "COMPLETED"


def test_verify_archive_cli_runs_partial_diff_restore_test_with_warning(
    setup_environment: None,
    env: EnvData,
) -> None:
    """Run eligible DIFF restore tests and return warning code 2."""
    metrics_db = Path(env.test_dir) / "metrics.db"
    _set_definition_slice_size(env, "2K")
    _update_config(
        env,
        misc={
            "METRICS_DB_PATH": str(metrics_db),
            "NO_FILES_VERIFICATION": "1",
            "RESTORETEST_PERCENT": "100",
            "RESTORETEST_MAX_FILES": "100",
            "RESTORETEST_COVER_SLICES": "true",
            "RESTORETEST_EXCLUDE_SUFFIXES": ".skip",
            "MIN_SIZE_VERIFICATION_MB": "0",
            "MAX_SIZE_VERIFICATION_MB": "20",
        },
    )

    full_rc, full_output = _run_cli(
        env,
        "--full-backup",
        "-d",
        "example",
        "--verbose",
        "--log-stdout",
    )
    assert full_rc == 0, full_output

    changed_content = os.urandom(6 * 1024)
    blocked_content = os.urandom(8 * 1024)
    (Path(env.data_dir) / "changed.txt").write_bytes(changed_content)
    (Path(env.data_dir) / "blocked.skip").write_bytes(blocked_content)

    diff_rc, diff_output = _run_cli(
        env,
        "--differential-backup",
        "-d",
        "example",
        "--verbose",
        "--log-stdout",
    )
    assert diff_rc == 2, diff_output
    archive_name = _find_archive_name(env, "example", "DIFF")

    verify_rc, verify_output = _run_cli(
        env,
        "--verify-archive",
        archive_name,
        "--verbose",
        "--log-stdout",
    )

    assert verify_rc == 2, verify_output
    assert "Archive integrity test passed." in verify_output
    assert "Restore-test sampling: eligible=1" in verify_output
    assert "restore testing is limited to eligible files" in verify_output
    assert (
        "Archive verification result: restore_test_passed=True files_verified=1"
        in verify_output
    )
    assert "Warnings encountered" in verify_output
    assert _restored_basenames(env) == {"changed.txt"}
    with sqlite3.connect(metrics_db) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT * FROM verification_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row["status"] == "WARNING"
    assert row["archive_type"] == "DIFF"
    assert row["restore_test_passed"] == 1
    assert row["restore_test_files_selected"] == 1
    assert row["restore_test_files_passed"] == 1
    assert row["restore_test_slices_unavailable"] > 0
    assert row["restore_test_reason_code"] == "PARTIAL_COVERAGE"


def test_verify_archive_cli_fails_on_corrupt_archive(
    setup_environment: None,
    env: EnvData,
) -> None:
    """Return failure when dar -t rejects the existing archive."""
    metrics_db = Path(env.test_dir) / "metrics.db"
    _update_config(
        env,
        misc={
            "NO_FILES_VERIFICATION": "1",
            "METRICS_DB_PATH": str(metrics_db),
        },
    )
    backup_rc, backup_output = _run_cli(
        env,
        "--full-backup",
        "-d",
        "example",
        "--do-not-compare",
        "--verbose",
        "--log-stdout",
    )
    assert backup_rc == 0, backup_output
    archive_name = _find_archive_name(env, "example", "FULL")
    first_slice = Path(env.backup_dir) / f"{archive_name}.1.dar"
    first_slice.write_bytes(b"corrupt archive data")

    verify_rc, verify_output = _run_cli(
        env,
        "--verify-archive",
        archive_name,
        "--verbose",
        "--log-stdout",
    )

    assert verify_rc == 1, verify_output
    assert "Archive verification failed" in verify_output
    assert "Errors encountered" in verify_output
    with sqlite3.connect(metrics_db) as connection:
        row = connection.execute(
            "SELECT status, integrity_passed, error_summary "
            "FROM verification_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row[0] == "FAILURE"
    assert row[1] == 0
    assert row[2]


def test_verify_archive_cli_fails_when_source_changed_since_backup(
    setup_environment: None,
    env: EnvData,
) -> None:
    """Return failure when restored content differs from the live source."""
    _update_config(
        env,
        misc={
            "NO_FILES_VERIFICATION": "100",
            "MIN_SIZE_VERIFICATION_MB": "0",
            "MAX_SIZE_VERIFICATION_MB": "20",
        },
    )
    backup_rc, backup_output = _run_cli(
        env,
        "--full-backup",
        "-d",
        "example",
        "--do-not-compare",
        "--verbose",
        "--log-stdout",
    )
    assert backup_rc == 0, backup_output
    archive_name = _find_archive_name(env, "example", "FULL")

    for data_file in Path(env.data_dir).iterdir():
        if data_file.is_file():
            data_file.write_text("changed after backup", encoding="utf-8")

    verify_rc, verify_output = _run_cli(
        env,
        "--verify-archive",
        archive_name,
        "--verbose",
        "--log-stdout",
    )

    assert verify_rc == 1, verify_output
    assert "did not match the original" in verify_output
    assert "Archive verification failed" in verify_output
    assert "Errors encountered" in verify_output


def test_verify_archive_cli_rejects_mismatched_explicit_definition(
    setup_environment: None,
    env: EnvData,
) -> None:
    """Reject an explicit -d that differs from the archive-inferred name."""
    _update_config(env, misc={"NO_FILES_VERIFICATION": "1"})
    backup_rc, backup_output = _run_cli(
        env,
        "--full-backup",
        "-d",
        "example",
        "--do-not-compare",
        "--verbose",
        "--log-stdout",
    )
    assert backup_rc == 0, backup_output
    archive_name = _find_archive_name(env, "example", "FULL")
    example_definition = (Path(env.backup_d_dir) / "example").read_text(
        encoding="utf-8"
    )
    (Path(env.backup_d_dir) / "other").write_text(
        example_definition,
        encoding="utf-8",
    )

    verify_rc, verify_output = _run_cli(
        env,
        "--verify-archive",
        archive_name,
        "-d",
        "other",
        "--verbose",
        "--log-stdout",
    )

    assert verify_rc == 1, verify_output
    assert "does not match the definition 'example'" in verify_output


def test_verify_archive_cli_rejects_combined_backup_operation(
    setup_environment: None,
    env: EnvData,
) -> None:
    """Reject --verify-archive when combined with a backup operation."""
    verify_rc, verify_output = _run_cli(
        env,
        "--verify-archive",
        "example_FULL_2026-12-19",
        "--full-backup",
        "--verbose",
        "--log-stdout",
    )

    assert verify_rc == 1, verify_output
    assert "cannot be combined with --full-backup" in verify_output
