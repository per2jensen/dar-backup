"""Real-subprocess tests for the standalone resource monitor."""

# Ruff's S101 rule is inappropriate for pytest assertions.
# S603 is required for repository-controlled subprocess command lists.
# ruff: noqa: S101, S603

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import tomllib
from collections.abc import Sequence
from pathlib import Path

import pytest


pytestmark = pytest.mark.component

V2_DIR = Path(__file__).resolve().parents[1]
SOURCE_DIR = V2_DIR / "src"
PYPROJECT_PATH = V2_DIR / "pyproject.toml"

_TARGET_SCRIPT = """\
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path


def set_process_name(name: str) -> None:
    Path("/proc/self/comm").write_text(name, encoding="ascii")


def allocate_memory(memory_mib: int) -> bytearray:
    data = bytearray(memory_mib * 1024 * 1024)
    page_size = os.sysconf("SC_PAGE_SIZE")
    for offset in range(0, len(data), page_size):
        data[offset] = 1
    return data


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--role", required=True)
    parser.add_argument("--seconds", type=float, default=3.0)
    parser.add_argument("--memory-mib", type=int, default=4)
    parser.add_argument("--children", action="store_true")
    parser.add_argument("--child-seconds", type=float, default=2.5)
    parser.add_argument("--child-memory-mib", type=int, default=6)
    parser.add_argument("--ready-dir", type=Path)
    parser.add_argument("--exit-code", type=int, default=0)
    args = parser.parse_args()

    set_process_name(args.role)
    _held_memory = allocate_memory(args.memory_mib)
    children = []
    if args.children:
        for child_role in ("dar", "par2"):
            command = [
                sys.executable,
                str(Path(__file__)),
                "--role",
                child_role,
                "--seconds",
                str(args.child_seconds),
                "--memory-mib",
                str(args.child_memory_mib),
            ]
            if args.ready_dir is not None:
                command.extend(["--ready-dir", str(args.ready_dir)])
            children.append(subprocess.Popen(command))

    if args.ready_dir is not None:
        args.ready_dir.mkdir(parents=True, exist_ok=True)
        ready_path = args.ready_dir / f"{args.role}-{os.getpid()}.ready"
        ready_path.write_text(str(os.getpid()), encoding="ascii")

    deadline = time.monotonic() + args.seconds
    value = 0
    while time.monotonic() < deadline:
        for _ in range(1000):
            value += 1

    for child in children:
        child.wait()
    return args.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
"""

_HARNESS_SCRIPT = """\
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-script", required=True, type=Path)
    parser.add_argument("--seconds", type=float, default=4.2)
    parser.add_argument("--child-seconds", type=float, default=3.6)
    parser.add_argument("--ready-dir", required=True, type=Path)
    parser.add_argument("--no-manager", action="store_true")
    args = parser.parse_args()

    Path("/proc/self/comm").write_text("large-scale-harness", encoding="ascii")
    args.ready_dir.mkdir(parents=True, exist_ok=True)
    child_processes = []

    def spawn(role: str, *, spawn_children: bool = False) -> None:
        command = [
            sys.executable,
            str(args.target_script),
            "--role",
            role,
            "--seconds",
            str(args.child_seconds if spawn_children else args.seconds),
            "--memory-mib",
            "3",
            "--ready-dir",
            str(args.ready_dir),
        ]
        if spawn_children:
            command.extend(
                [
                    "--children",
                    "--child-seconds",
                    str(args.child_seconds),
                    "--child-memory-mib",
                    "3",
                ]
            )
        child_processes.append(subprocess.Popen(command))

    spawn("dar-backup", spawn_children=True)
    spawn("dar")
    spawn("par2")
    if not args.no_manager:
        spawn("manager")

    ready_path = args.ready_dir / f"large-scale-harness-{os.getpid()}.ready"
    ready_path.write_text(str(os.getpid()), encoding="ascii")

    deadline = time.monotonic() + args.seconds
    while time.monotonic() < deadline:
        time.sleep(0.05)
    for child in child_processes:
        child.wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""


def _monitor_environment() -> dict[str, str]:
    """Create an environment that imports the repository source tree.

    Returns:
        Environment mapping for monitor and helper subprocesses.
    """
    environment = os.environ.copy()
    current_pythonpath = environment.get("PYTHONPATH", "")
    environment["PYTHONPATH"] = (
        f"{SOURCE_DIR}{os.pathsep}{current_pythonpath}"
        if current_pythonpath
        else str(SOURCE_DIR)
    )
    environment["PYTHONUNBUFFERED"] = "1"
    return environment


def _monitor_command(arguments: Sequence[str]) -> list[str]:
    """Build the resource monitor module command.

    Args:
        arguments: Command-line arguments for the monitor.

    Returns:
        Complete Python command list.
    """
    return [
        sys.executable,
        "-m",
        "dar_backup.resource_monitor",
        *arguments,
    ]


def _run_monitor(
    arguments: Sequence[str],
    *,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    """Run the real resource monitor CLI and capture its output.

    Args:
        arguments: Command-line arguments for the monitor.
        timeout: Maximum subprocess runtime in seconds.

    Returns:
        Completed monitor process.
    """
    return subprocess.run(
        _monitor_command(arguments),
        env=_monitor_environment(),
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _write_target_helper(tmp_path: Path) -> Path:
    """Write the reusable real-process target helper script.

    Args:
        tmp_path: Isolated pytest temporary directory.

    Returns:
        Path to the helper script.
    """
    helper = tmp_path / "resource_target.py"
    helper.write_text(_TARGET_SCRIPT, encoding="utf-8")
    return helper


def _write_harness_helper(tmp_path: Path) -> Path:
    """Write the orchestrator helper used by process-scope tests.

    Args:
        tmp_path: Isolated pytest temporary directory.

    Returns:
        Path to the harness helper script.
    """
    helper = tmp_path / "resource_harness.py"
    helper.write_text(_HARNESS_SCRIPT, encoding="utf-8")
    return helper


def _wait_for_ready_files(
    ready_dir: Path,
    *,
    minimum_count: int,
    timeout: float = 5.0,
) -> list[Path]:
    """Wait until child helper processes have published readiness markers.

    Args:
        ready_dir: Directory containing ``*.ready`` marker files.
        minimum_count: Minimum marker count required before returning.
        timeout: Maximum wait in seconds.

    Returns:
        Ready marker paths observed after the threshold was reached.

    Raises:
        TimeoutError: If the marker count is not reached in time.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        markers = sorted(ready_dir.glob("*.ready")) if ready_dir.is_dir() else []
        if len(markers) >= minimum_count:
            return markers
        time.sleep(0.05)
    raise TimeoutError(
        f"Timed out waiting for {minimum_count} ready markers in {ready_dir}"
    )


def _terminate_process(process: subprocess.Popen[str]) -> None:
    """Terminate and reap a test subprocess if it is still running.

    Args:
        process: Subprocess to clean up.
    """
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def test_supervise_measures_descendants_when_target_fails(tmp_path: Path) -> None:
    """A failing supervised target still produces complete metrics and its code.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    helper = _write_target_helper(tmp_path)
    output = tmp_path / "supervised.json"

    result = _run_monitor(
        [
            "--output",
            str(output),
            "--",
            sys.executable,
            str(helper),
            "--role",
            "dar-backup",
            "--seconds",
            "2.5",
            "--child-seconds",
            "2.4",
            "--children",
            "--exit-code",
            "7",
        ]
    )

    assert result.returncode == 7, result.stderr
    raw = output.read_text(encoding="utf-8")
    assert raw.startswith('{\n  "schema_version": 2,')
    document = json.loads(raw)
    assert document["metadata"]["mode"] == "supervise"
    assert document["metadata"]["sample_interval_s"] == 1.0
    memory_total_mib = document["metadata"]["host_memory_total_mib"]
    assert memory_total_mib > 0
    assert "MemAvailable" in document["metadata"]["host_memory_unit"]
    assert document["summary"]["status"] == "completed"
    assert document["summary"]["termination_reason"] == "target_exit"
    assert document["summary"]["target_exit_code"] == 7
    assert document["summary"]["sample_count"] >= 2
    assert all(sample["window_s"] >= 0.8 for sample in document["samples"])

    samples = document["samples"]
    assert any(sample["tools"]["dar-backup"]["process_count"] == 1 for sample in samples)
    assert any(sample["tools"]["dar"]["process_count"] >= 1 for sample in samples)
    assert any(sample["tools"]["par2"]["process_count"] >= 1 for sample in samples)

    for sample in samples:
        host_memory = sample["host_memory"]
        assert 0 <= host_memory["mem_available_mib"] <= memory_total_mib
        assert 0 <= host_memory["mem_available_pct"] <= 100
        expected_pct = (
            host_memory["mem_available_mib"] / memory_total_mib * 100
        )
        assert abs(host_memory["mem_available_pct"] - expected_pct) <= 0.02

    memory_summary = document["summary"]["host_memory"]
    assert memory_summary["total_mib"] == memory_total_mib
    assert memory_summary["available_start_mib"] == samples[0]["host_memory"]["mem_available_mib"]
    assert memory_summary["available_end_mib"] == samples[-1]["host_memory"]["mem_available_mib"]
    minimum_sample = next(
        sample
        for sample in samples
        if sample["sequence"] == memory_summary["available_min_sequence"]
    )
    assert memory_summary["available_min_mib"] == minimum_sample["host_memory"]["mem_available_mib"]
    assert memory_summary["available_min_timestamp"] == minimum_sample["timestamp"]
    assert memory_summary["available_min_pct"] == minimum_sample["host_memory"]["mem_available_pct"]
    available_values = [sample["host_memory"]["mem_available_mib"] for sample in samples]
    assert memory_summary["available_min_mib"] == min(available_values)
    assert memory_summary["available_min_mib"] <= memory_summary["available_avg_mib"] + 0.02
    assert memory_summary["available_avg_mib"] <= max(available_values) + 0.02

    par2_summary = document["summary"]["tools"]["par2"]
    assert par2_summary["active_samples"] >= 1
    assert par2_summary["cpu_seconds"] > 0
    assert par2_summary["peak_rss_mib"] >= 6.0
    assert par2_summary["peak_cpu_pct"] >= par2_summary["avg_cpu_pct"]


def test_attach_measures_target_and_excludes_unrelated_process(
    tmp_path: Path,
) -> None:
    """Attach mode follows one process tree and excludes unrelated tool names.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    helper = _write_target_helper(tmp_path)
    environment = _monitor_environment()
    unrelated_ready = tmp_path / "unrelated-ready"
    target_ready = tmp_path / "target-ready"
    output = tmp_path / "attached.json"

    unrelated = subprocess.Popen(
        [
            sys.executable,
            str(helper),
            "--role",
            "par2",
            "--seconds",
            "6",
            "--memory-mib",
            "2",
            "--ready-dir",
            str(unrelated_ready),
        ],
        env=environment,
    )
    target = subprocess.Popen(
        [
            sys.executable,
            str(helper),
            "--role",
            "dar-backup",
            "--seconds",
            "4.0",
            "--children",
            "--child-seconds",
            "3.6",
            "--ready-dir",
            str(target_ready),
        ],
        env=environment,
    )
    try:
        _wait_for_ready_files(unrelated_ready, minimum_count=1)
        _wait_for_ready_files(target_ready, minimum_count=3)

        result = _run_monitor(
            [
                "--pid",
                str(target.pid),
                "--output",
                str(output),
            ]
        )

        assert result.returncode == 0, result.stderr
        document = json.loads(output.read_text(encoding="utf-8"))
        assert document["metadata"]["mode"] == "attach"
        assert document["metadata"]["root_pid"] == target.pid
        assert document["summary"]["status"] == "completed"
        assert document["summary"]["termination_reason"] == "target_exit"
        assert document["summary"]["target_exit_code"] is None
        assert document["summary"]["sample_count"] >= 2
        assert "host_memory" in document["samples"][0]

        par2_samples = [
            sample["tools"]["par2"]
            for sample in document["samples"]
        ]
        assert any(sample["process_count"] == 1 for sample in par2_samples)
        assert all(sample["process_count"] <= 1 for sample in par2_samples)
        assert document["summary"]["tools"]["par2"]["peak_rss_mib"] >= 6.0
    finally:
        _terminate_process(target)
        _terminate_process(unrelated)


@pytest.mark.parametrize("include_manager", [False, True])
def test_scope_pid_measures_tree_and_excludes_root_and_unrelated_process(
    tmp_path: Path,
    include_manager: bool,
) -> None:
    """Scope mode captures tool descendants and excludes unrelated jobs.

    Args:
        tmp_path: Isolated pytest temporary directory.
        include_manager: Whether to request optional manager collection.
    """
    target_helper = _write_target_helper(tmp_path)
    harness_helper = _write_harness_helper(tmp_path)
    environment = _monitor_environment()
    unrelated_ready = tmp_path / "unrelated-ready"
    harness_ready = tmp_path / "harness-ready"
    output = tmp_path / "scope.json"

    # An unrelated par2 outside the harness tree must never inflate par2 counts.
    unrelated = subprocess.Popen(
        [
            sys.executable,
            str(target_helper),
            "--role",
            "par2",
            "--seconds",
            "7",
            "--memory-mib",
            "2",
            "--ready-dir",
            str(unrelated_ready),
        ],
        env=environment,
    )
    harness_command = [
        sys.executable,
        str(harness_helper),
        "--target-script",
        str(target_helper),
        "--ready-dir",
        str(harness_ready),
    ]
    if not include_manager:
        harness_command.append("--no-manager")
    harness = subprocess.Popen(harness_command, env=environment)
    try:
        _wait_for_ready_files(unrelated_ready, minimum_count=1)
        expected_markers = 7 if include_manager else 6
        _wait_for_ready_files(harness_ready, minimum_count=expected_markers)

        monitor_arguments = [
            "--scope-pid",
            str(harness.pid),
            "--output",
            str(output),
        ]
        if include_manager:
            monitor_arguments.append("--include-manager")
        result = _run_monitor(monitor_arguments)

        assert result.returncode == 0, result.stderr
        document = json.loads(output.read_text(encoding="utf-8"))
        expected_tools = ["dar-backup", "dar", "par2"]
        if include_manager:
            expected_tools.append("manager")
        assert document["metadata"]["mode"] == "scope"
        assert document["metadata"]["tools"] == expected_tools
        assert list(document["summary"]["tools"]) == expected_tools
        assert document["metadata"]["root_pid"] == harness.pid
        assert document["summary"]["sample_count"] >= 2

        max_counts = {
            tool: max(
                sample["tools"][tool]["process_count"]
                for sample in document["samples"]
            )
            for tool in expected_tools
        }
        assert max_counts["dar-backup"] == 1
        assert max_counts["dar"] == 2
        assert max_counts["par2"] == 2
        if include_manager:
            assert max_counts["manager"] == 1
        else:
            assert "manager" not in document["summary"]["tools"]
    finally:
        _terminate_process(harness)
        _terminate_process(unrelated)


def test_attach_signal_finalizes_json_and_leaves_target_running(
    tmp_path: Path,
) -> None:
    """Stopping attach mode finalizes JSON without terminating dar-backup.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    helper = _write_target_helper(tmp_path)
    environment = _monitor_environment()
    ready_dir = tmp_path / "ready"
    output = tmp_path / "interrupted.json"
    target = subprocess.Popen(
        [
            sys.executable,
            str(helper),
            "--role",
            "dar-backup",
            "--seconds",
            "20",
            "--ready-dir",
            str(ready_dir),
        ],
        env=environment,
    )
    monitor: subprocess.Popen[str] | None = None
    try:
        _wait_for_ready_files(ready_dir, minimum_count=1)
        monitor = subprocess.Popen(
            _monitor_command(
                [
                    "--pid",
                    str(target.pid),
                    "--output",
                    str(output),
                ]
            ),
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        deadline = time.monotonic() + 5
        while not output.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert output.exists()
        time.sleep(1.2)
        monitor.send_signal(signal.SIGTERM)
        _stdout, stderr = monitor.communicate(timeout=5)

        assert monitor.returncode == 128 + signal.SIGTERM, stderr
        assert target.poll() is None
        document = json.loads(output.read_text(encoding="utf-8"))
        assert document["summary"]["status"] == "interrupted"
        assert document["summary"]["termination_reason"] == "signal:SIGTERM"
        assert document["summary"]["sample_count"] >= 1
    finally:
        if monitor is not None:
            _terminate_process(monitor)
        _terminate_process(target)


def test_supervise_sigterm_forwards_signal_and_finalizes_json(
    tmp_path: Path,
) -> None:
    """Supervise mode forwards SIGTERM and records the target's signal exit.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    helper = _write_target_helper(tmp_path)
    environment = _monitor_environment()
    ready_dir = tmp_path / "ready"
    output = tmp_path / "forwarded-signal.json"
    monitor = subprocess.Popen(
        _monitor_command(
            [
                "--output",
                str(output),
                "--",
                sys.executable,
                str(helper),
                "--role",
                "dar-backup",
                "--seconds",
                "20",
                "--ready-dir",
                str(ready_dir),
            ]
        ),
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_ready_files(ready_dir, minimum_count=1)
        deadline = time.monotonic() + 5
        while not output.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert output.exists()
        time.sleep(1.2)
        monitor.send_signal(signal.SIGTERM)
        _stdout, stderr = monitor.communicate(timeout=5)

        assert monitor.returncode == 128 + signal.SIGTERM, stderr
        document = json.loads(output.read_text(encoding="utf-8"))
        assert document["summary"]["status"] == "completed"
        assert document["summary"]["termination_reason"] == "target_exit"
        assert document["summary"]["target_exit_code"] == 128 + signal.SIGTERM
        assert document["summary"]["target_signal"] == "SIGTERM"
        assert document["summary"]["sample_count"] >= 1
    finally:
        _terminate_process(monitor)


def test_attach_missing_pid_reports_error_and_creates_no_file(
    tmp_path: Path,
) -> None:
    """A nonexistent PID fails before creating the output document.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    output = tmp_path / "missing.json"

    result = _run_monitor(
        [
            "--pid",
            "999999999",
            "--output",
            str(output),
        ]
    )

    assert result.returncode == 1
    assert "does not exist" in result.stderr
    assert not output.exists()


def test_attach_unrelated_pid_reports_error_and_creates_no_file(
    tmp_path: Path,
) -> None:
    """Attaching to a non-dar-backup process is rejected.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    output = tmp_path / "unrelated.json"
    process = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import time; from pathlib import Path; "
                "Path('/proc/self/comm').write_text('not-dar-backup'); "
                "time.sleep(10)"
            ),
        ]
    )
    try:
        time.sleep(0.2)
        result = _run_monitor(
            [
                "--pid",
                str(process.pid),
                "--output",
                str(output),
            ]
        )
    finally:
        _terminate_process(process)

    assert result.returncode == 1
    assert "is not a dar-backup process" in result.stderr
    assert not output.exists()


def test_existing_output_reports_error_and_does_not_start_target(
    tmp_path: Path,
) -> None:
    """An existing output file is preserved and the target is never launched.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    output = tmp_path / "existing.json"
    output.write_text("keep-me", encoding="utf-8")
    marker = tmp_path / "target-started"

    result = _run_monitor(
        [
            "--output",
            str(output),
            "--",
            sys.executable,
            "-c",
            (
                "from pathlib import Path; import sys; "
                "Path(sys.argv[1]).write_text('started')"
            ),
            str(marker),
        ]
    )

    assert result.returncode == 1
    assert "Refusing to overwrite existing output file" in result.stderr
    assert output.read_text(encoding="utf-8") == "keep-me"
    assert not marker.exists()


def test_supervise_missing_command_reports_error_and_creates_no_file(
    tmp_path: Path,
) -> None:
    """A command that cannot start fails without creating an output document.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    output = tmp_path / "missing-command.json"
    missing_command = tmp_path / "definitely-not-an-executable"

    result = _run_monitor(
        [
            "--output",
            str(output),
            "--",
            str(missing_command),
        ]
    )

    assert result.returncode == 1
    assert "executable not found" in result.stderr
    assert not output.exists()


def test_supervise_quick_exit_writes_valid_empty_document(
    tmp_path: Path,
) -> None:
    """A command that exits before one second still yields valid JSON.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    output = tmp_path / "quick-exit.json"

    result = _run_monitor(
        [
            "--output",
            str(output),
            "--",
            sys.executable,
            "-c",
            "raise SystemExit(9)",
        ]
    )

    assert result.returncode == 9, result.stderr
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["summary"]["sample_count"] == 0
    assert document["summary"]["target_exit_code"] == 9
    assert document["samples"] == []
    assert document["summary"]["host_memory"]["total_mib"] > 0
    assert document["summary"]["host_memory"]["available_min_mib"] is None
    assert document["summary"]["host_memory"]["available_min_sequence"] is None
    assert set(document["summary"]["tools"]) == {"dar-backup", "dar", "par2"}


def test_cli_missing_target_reports_usage_error(tmp_path: Path) -> None:
    """The CLI requires a PID scope or a supervised command after --.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    output = tmp_path / "unused.json"

    result = _run_monitor(["--output", str(output)])

    assert result.returncode == 2
    assert (
        "either --pid PID, --scope-pid PID, or -- COMMAND is required"
        in result.stderr
    )
    assert not output.exists()


def test_cli_conflicting_pid_selectors_report_usage_error(
    tmp_path: Path,
) -> None:
    """Reject simultaneous --pid and --scope-pid selectors.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    output = tmp_path / "unused.json"

    result = _run_monitor(
        [
            "--pid",
            "123",
            "--scope-pid",
            "456",
            "--output",
            str(output),
        ]
    )

    assert result.returncode == 2
    assert "mutually exclusive" in result.stderr
    assert not output.exists()


@pytest.mark.parametrize(
    ("selector", "value", "expected_message"),
    [
        ("--pid", "0", "greater than zero"),
        ("--pid", "-1", "greater than zero"),
        ("--pid", "not-a-number", "must be an integer"),
        ("--scope-pid", "0", "greater than zero"),
    ],
)
def test_cli_invalid_pid_selector_reports_usage_error(
    tmp_path: Path,
    selector: str,
    value: str,
    expected_message: str,
) -> None:
    """Reject non-positive or non-integer PID selectors before monitoring.

    Args:
        tmp_path: Isolated pytest temporary directory.
        selector: PID option being validated.
        value: Invalid selector value.
        expected_message: Diagnostic text expected in stderr.

    Returns:
        None.

    Raises:
        AssertionError: If the invalid selector is accepted.
    """
    output = tmp_path / "unused.json"

    result = _run_monitor([selector, value, "--output", str(output)])

    assert result.returncode == 2
    assert expected_message in result.stderr
    assert not output.exists()


@pytest.mark.parametrize("selector", ["--pid", "--scope-pid"])
def test_cli_command_conflicts_with_pid_selector_reports_usage_error(
    tmp_path: Path,
    selector: str,
) -> None:
    """Reject a PID selector combined with a supervised command.

    Args:
        tmp_path: Isolated pytest temporary directory.
        selector: PID option combined with the command.

    Returns:
        None.

    Raises:
        AssertionError: If the conflicting selectors are accepted.
    """
    output = tmp_path / "unused.json"

    result = _run_monitor(
        [
            selector,
            "123",
            "--output",
            str(output),
            "--",
            sys.executable,
            "-c",
            "pass",
        ]
    )

    assert result.returncode == 2
    assert "mutually exclusive" in result.stderr
    assert not output.exists()


def test_cli_empty_command_after_delimiter_reports_usage_error(
    tmp_path: Path,
) -> None:
    """Reject an empty supervised command after the ``--`` delimiter.

    Args:
        tmp_path: Isolated pytest temporary directory.

    Returns:
        None.

    Raises:
        AssertionError: If the empty command is accepted.
    """
    output = tmp_path / "unused.json"

    result = _run_monitor(["--output", str(output), "--", ""])

    assert result.returncode == 2
    assert "command after -- must not be empty" in result.stderr
    assert not output.exists()


def test_cli_dangling_symlink_output_is_refused_without_creating_target(
    tmp_path: Path,
) -> None:
    """Refuse a dangling output symlink without starting the target command.

    Args:
        tmp_path: Isolated pytest temporary directory.

    Returns:
        None.

    Raises:
        AssertionError: If the dangling symlink is accepted or its target created.
    """
    output = tmp_path / "output.json"
    target = tmp_path / "target.json"
    output.symlink_to(target)
    marker = tmp_path / "target-started"

    result = _run_monitor(
        [
            "--output",
            str(output),
            "--",
            sys.executable,
            "-c",
            (
                "from pathlib import Path; import sys; "
                "Path(sys.argv[1]).write_text('started')"
            ),
            str(marker),
        ]
    )

    assert result.returncode == 1
    assert "Refusing to overwrite existing output file" in result.stderr
    assert output.is_symlink()
    assert not target.exists()
    assert not marker.exists()


def test_scope_missing_pid_reports_error_and_creates_no_file(
    tmp_path: Path,
) -> None:
    """Reject a nonexistent process-tree scope PID.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    output = tmp_path / "missing-scope.json"

    result = _run_monitor(
        [
            "--scope-pid",
            "999999999",
            "--output",
            str(output),
        ]
    )

    assert result.returncode == 1
    assert "does not exist" in result.stderr
    assert not output.exists()


def test_cli_declares_installed_resource_monitor_entry_point() -> None:
    """The wheel metadata registers the standalone monitor console command."""
    with PYPROJECT_PATH.open("rb") as pyproject_file:
        pyproject = tomllib.load(pyproject_file)

    scripts = pyproject["project"]["scripts"]
    assert scripts["dar-backup-resource-monitor"] == "dar_backup.resource_monitor:main"
