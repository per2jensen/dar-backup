# SPDX-FileCopyrightText: 2021-2027 Per Jensen
# SPDX-License-Identifier: GPL-3.0-or-later

# Ruff's S101 rule is inappropriate for pytest assertions.
# ruff: noqa: S101

import json
import os
from pathlib import Path
import subprocess

import pytest

pytestmark = [pytest.mark.integration, pytest.mark.smoke]

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "dar-full-backups.sh"

_FAKE_DAR_BACKUP = """#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
with Path(os.environ["DAR_FULL_TEST_LOG"]).open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\\n")

if "--list-definitions" in args:
    output = os.environ["DAR_FULL_TEST_DISCOVERY_OUTPUT"]
    if output:
        sys.stdout.write(output)
    discovery_rc = int(os.environ.get("DAR_FULL_TEST_DISCOVERY_RC", "0"))
    if discovery_rc:
        print("simulated discovery failure", file=sys.stderr)
    raise SystemExit(discovery_rc)

definition = args[args.index("-d") + 1]
statuses = json.loads(os.environ.get("DAR_FULL_TEST_STATUSES", "{}"))
raise SystemExit(int(statuses.get(definition, 0)))
"""


def _write_fake_executable(path: Path) -> None:
    """Write an executable subprocess test double.

    Args:
        path: Destination path for the generated executable.

    Returns:
        None.

    Raises:
        OSError: If the file or its executable mode cannot be written.
    """
    path.write_text(_FAKE_DAR_BACKUP, encoding="utf-8")
    path.chmod(0o755)


def _build_environment(
    tmp_path: Path,
    config_file: Path,
    executable: Path,
    discovery_output: str,
    discovery_rc: int = 0,
    statuses: dict[str, int] | None = None,
) -> tuple[dict[str, str], Path]:
    """Build the environment used to run the shell script.

    Args:
        tmp_path: Temporary directory holding test artifacts.
        config_file: Config path exposed to the script.
        executable: Executable path exposed to the script.
        discovery_output: Stdout returned by the discovery invocation.
        discovery_rc: Exit status returned by the discovery invocation.
        statuses: Per-definition exit statuses returned by the executable.

    Returns:
        A tuple containing the subprocess environment and command-log path.

    Raises:
        OSError: If the environment cannot be copied.
    """
    log_file = tmp_path / "commands.jsonl"
    environment = os.environ.copy()
    environment.update(
        {
            "DAR_BACKUP_CONFIG_FILE": str(config_file),
            "DAR_BACKUP_EXECUTABLE": str(executable),
            "DAR_FULL_TEST_LOG": str(log_file),
            "DAR_FULL_TEST_DISCOVERY_OUTPUT": discovery_output,
            "DAR_FULL_TEST_DISCOVERY_RC": str(discovery_rc),
            "DAR_FULL_TEST_STATUSES": json.dumps(statuses or {}),
        }
    )
    return environment, log_file


def _run_script(
    environment: dict[str, str],
    arguments: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run the FULL-backup helper in a real Bash subprocess.

    Args:
        environment: Environment passed to the subprocess.
        arguments: Optional command-line arguments passed to the helper.

    Returns:
        The completed subprocess result.

    Raises:
        OSError: If Bash or the helper script cannot be started.
    """
    return subprocess.run(  # noqa: S603 -- repository-controlled command
        ["/bin/bash", str(SCRIPT), *(arguments or [])],
        env=environment,
        capture_output=True,
        check=False,
        text=True,
    )


def _read_commands(log_file: Path) -> list[list[str]]:
    """Read the recorded executable invocations.

    Args:
        log_file: JSON-lines log written by the executable test double.

    Returns:
        Recorded argument lists in invocation order.

    Raises:
        OSError: If an existing log cannot be read.
        json.JSONDecodeError: If a logged line is not valid JSON.
    """
    if not log_file.exists():
        return []
    return [
        json.loads(line)
        for line in log_file.read_text(encoding="utf-8").splitlines()
    ]


@pytest.mark.parametrize("help_option", ["-h", "--help"])
def test_help_option_prints_usage_without_accessing_backup_system(
    tmp_path: Path,
    help_option: str,
) -> None:
    """Print usage successfully without checking config or executable paths.

    Args:
        tmp_path: Temporary directory provided by pytest.
        help_option: Help option supplied to the helper.

    Returns:
        None.

    Raises:
        AssertionError: If help performs startup checks or runs commands.
    """
    config_file = tmp_path / "missing.conf"
    executable = tmp_path / "missing-dar-backup"
    environment, log_file = _build_environment(
        tmp_path, config_file, executable, ""
    )

    completed = _run_script(environment, [help_option])

    assert completed.returncode == 0
    assert "Usage: dar-full-backups.sh" in completed.stdout
    assert "--backup-type TYPE" in completed.stdout
    assert "DAR_BACKUP_CONFIG_FILE" in completed.stdout
    assert "configuration file is not readable" not in completed.stderr
    assert _read_commands(log_file) == []


@pytest.mark.parametrize(
    ("arguments", "expected_error"),
    [
        ([], "missing required option: --backup-type"),
        (["--backup-type"], "--backup-type requires a value"),
        (
            ["--backup-type", "--unknown-type"],
            "unsupported --backup-type value: --unknown-type",
        ),
        (
            ["--backup-type", "-F", "--backup-type", "-D"],
            "expected exactly: --backup-type VALUE",
        ),
        (
            ["--backup-type", "-F", "extra"],
            "expected exactly: --backup-type VALUE",
        ),
        (["--dry-run"], "unknown argument: --dry-run"),
        (["-h", "extra"], "--help cannot be combined with other arguments"),
    ],
    ids=[
        "missing-backup-type",
        "missing-backup-type-value",
        "unsupported-backup-type",
        "duplicate-backup-type",
        "extra-argument",
        "unknown-option",
        "extra-help-argument",
    ],
)
def test_invalid_arguments_exit_two_before_startup_checks(
    tmp_path: Path,
    arguments: list[str],
    expected_error: str,
) -> None:
    """Reject unsupported arguments before config or backup access.

    Args:
        tmp_path: Temporary directory provided by pytest.
        arguments: Invalid argument list supplied to the helper.
        expected_error: Error text expected for the invalid argument list.

    Returns:
        None.

    Raises:
        AssertionError: If invalid arguments reach startup or run commands.
    """
    config_file = tmp_path / "missing.conf"
    executable = tmp_path / "missing-dar-backup"
    environment, log_file = _build_environment(
        tmp_path, config_file, executable, ""
    )

    completed = _run_script(environment, arguments)

    assert completed.returncode == 2
    assert expected_error in completed.stderr
    assert "Usage: dar-full-backups.sh" in completed.stderr
    assert "configuration file is not readable" not in completed.stderr
    assert _read_commands(log_file) == []


@pytest.mark.parametrize(
    ("backup_type", "expected_flag", "expected_label"),
    [
        ("-F", "-F", "FULL"),
        ("--full-backup", "-F", "FULL"),
        ("-D", "-D", "DIFF"),
        ("--differential-backup", "-D", "DIFF"),
        ("-I", "-I", "INCR"),
        ("--incremental-backup", "-I", "INCR"),
    ],
)
def test_backup_type_aliases_pass_selected_flag_and_label(
    tmp_path: Path,
    backup_type: str,
    expected_flag: str,
    expected_label: str,
) -> None:
    """Map every accepted backup-type spelling to its dar-backup flag.

    Args:
        tmp_path: Temporary directory provided by pytest.
        backup_type: Backup-type value supplied to the helper.
        expected_flag: Flag expected in each dar-backup backup invocation.
        expected_label: Backup label expected in helper status output.

    Returns:
        None.

    Raises:
        AssertionError: If the wrong flag or label is used.
    """
    config_file = tmp_path / "dar-backup.conf"
    config_file.write_text("# test config\n", encoding="utf-8")
    executable = tmp_path / "dar-backup"
    _write_fake_executable(executable)
    environment, log_file = _build_environment(
        tmp_path,
        config_file,
        executable,
        "alpha\nbeta\n",
    )

    completed = _run_script(
        environment,
        ["--backup-type", backup_type],
    )

    assert completed.returncode == 0
    commands = _read_commands(log_file)
    assert commands == [
        ["--config-file", str(config_file), "--list-definitions"],
        [
            expected_flag,
            "-d",
            "alpha",
            "-c",
            str(config_file),
            "--preserve-ownership",
            "--log-stdout",
        ],
        [
            expected_flag,
            "-d",
            "beta",
            "-c",
            str(config_file),
            "--preserve-ownership",
            "--log-stdout",
        ],
    ]
    assert f"==> running {expected_label} backup: alpha" in completed.stdout
    assert f"==> running {expected_label} backup: beta" in completed.stdout


def test_runs_discovered_definitions_in_order_and_tolerates_soft_failure(
    tmp_path: Path,
) -> None:
    """Run every discovered definition sequentially and accept rc 2.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If invocation order, arguments, or exit status differ.
    """
    config_file = tmp_path / "dar-backup.conf"
    config_file.write_text("# test config\n", encoding="utf-8")
    executable = tmp_path / "dar-backup"
    _write_fake_executable(executable)
    environment, log_file = _build_environment(
        tmp_path,
        config_file,
        executable,
        "alpha\nmedia files\nzeta\n",
        statuses={"alpha": 0, "media files": 2, "zeta": 0},
    )

    completed = _run_script(environment, ["--backup-type", "-F"])

    assert completed.returncode == 0
    assert _read_commands(log_file) == [
        ["--config-file", str(config_file), "--list-definitions"],
        [
            "-F",
            "-d",
            "alpha",
            "-c",
            str(config_file),
            "--preserve-ownership",
            "--log-stdout",
        ],
        [
            "-F",
            "-d",
            "media files",
            "-c",
            str(config_file),
            "--preserve-ownership",
            "--log-stdout",
        ],
        [
            "-F",
            "-d",
            "zeta",
            "-c",
            str(config_file),
            "--preserve-ownership",
            "--log-stdout",
        ],
    ]
    assert "soft failure (ignored, rc=2): media files" in completed.stderr


def test_missing_config_exits_nonzero_without_running_backups(
    tmp_path: Path,
) -> None:
    """Reject a missing config before invoking dar-backup.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If the script does not fail closed.
    """
    config_file = tmp_path / "missing.conf"
    executable = tmp_path / "dar-backup"
    _write_fake_executable(executable)
    environment, log_file = _build_environment(
        tmp_path, config_file, executable, "alpha\n"
    )

    completed = _run_script(environment, ["--backup-type", "-F"])

    assert completed.returncode == 1
    assert "configuration file is not readable" in completed.stderr
    assert _read_commands(log_file) == []


def test_missing_executable_exits_nonzero_without_running_backups(
    tmp_path: Path,
) -> None:
    """Reject a missing dar-backup executable before discovery.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If the script does not fail closed.
    """
    config_file = tmp_path / "dar-backup.conf"
    config_file.write_text("# test config\n", encoding="utf-8")
    executable = tmp_path / "missing-dar-backup"
    environment, log_file = _build_environment(
        tmp_path, config_file, executable, "alpha\n"
    )

    completed = _run_script(environment, ["--backup-type", "-F"])

    assert completed.returncode == 1
    assert "dar-backup executable is not executable" in completed.stderr
    assert _read_commands(log_file) == []


def test_discovery_failure_exits_nonzero_without_running_backups(
    tmp_path: Path,
) -> None:
    """Fail when --list-definitions returns a nonzero status.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If discovery failure is mistaken for success.
    """
    config_file = tmp_path / "dar-backup.conf"
    config_file.write_text("# test config\n", encoding="utf-8")
    executable = tmp_path / "dar-backup"
    _write_fake_executable(executable)
    environment, log_file = _build_environment(
        tmp_path, config_file, executable, "", discovery_rc=127
    )

    completed = _run_script(environment, ["--backup-type", "-F"])

    assert completed.returncode == 1
    assert "backup-definition discovery failed (rc=127)" in completed.stderr
    assert _read_commands(log_file) == [
        ["--config-file", str(config_file), "--list-definitions"]
    ]


def test_empty_discovery_exits_nonzero_without_running_backups(
    tmp_path: Path,
) -> None:
    """Fail when --list-definitions returns no definitions.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If an empty list is treated as a successful run.
    """
    config_file = tmp_path / "dar-backup.conf"
    config_file.write_text("# test config\n", encoding="utf-8")
    executable = tmp_path / "dar-backup"
    _write_fake_executable(executable)
    environment, log_file = _build_environment(
        tmp_path, config_file, executable, ""
    )

    completed = _run_script(environment, ["--backup-type", "-F"])

    assert completed.returncode == 1
    assert "no backup definitions were discovered" in completed.stderr
    assert _read_commands(log_file) == [
        ["--config-file", str(config_file), "--list-definitions"]
    ]


def test_blank_definition_line_exits_nonzero_before_running_backups(
    tmp_path: Path,
) -> None:
    """Reject blank discovery entries before starting any backup.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If malformed discovery output starts a backup.
    """
    config_file = tmp_path / "dar-backup.conf"
    config_file.write_text("# test config\n", encoding="utf-8")
    executable = tmp_path / "dar-backup"
    _write_fake_executable(executable)
    environment, log_file = _build_environment(
        tmp_path, config_file, executable, "alpha\n \nzeta\n"
    )

    completed = _run_script(environment, ["--backup-type", "-F"])

    assert completed.returncode == 1
    assert "definition discovery returned an empty name" in completed.stderr
    assert _read_commands(log_file) == [
        ["--config-file", str(config_file), "--list-definitions"]
    ]


def test_hard_failure_continues_remaining_definitions_and_exits_nonzero(
    tmp_path: Path,
) -> None:
    """Continue after a hard failure while preserving an aggregate failure.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If remaining definitions are skipped or failure is lost.
    """
    config_file = tmp_path / "dar-backup.conf"
    config_file.write_text("# test config\n", encoding="utf-8")
    executable = tmp_path / "dar-backup"
    _write_fake_executable(executable)
    environment, log_file = _build_environment(
        tmp_path,
        config_file,
        executable,
        "first\nsecond\nthird\n",
        statuses={"first": 1, "second": 2, "third": 0},
    )

    completed = _run_script(environment, ["--backup-type", "-F"])

    assert completed.returncode == 1
    commands = _read_commands(log_file)
    assert [command[2] for command in commands[1:]] == ["first", "second", "third"]
    assert "HARD FAILURE (rc=1): first" in completed.stderr
    assert "soft failure (ignored, rc=2): second" in completed.stderr
    assert "success: third" in completed.stdout
