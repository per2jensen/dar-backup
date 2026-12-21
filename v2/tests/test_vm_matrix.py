"""Tests for the fresh Multipass VM compatibility controller."""

# ruff: noqa: S101 - pytest uses assert for test expectations.

from __future__ import annotations

import hashlib
import io
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import MagicMock, patch

import pytest


pytestmark = pytest.mark.component


def _load_runner_module() -> ModuleType:
    """Load the standalone VM runner as a testable module.

    Returns:
        Loaded run_vm_matrix module.

    Raises:
        RuntimeError: If Python cannot construct a module spec.
    """
    runner_path = Path(__file__).parents[1] / "vm_test" / "run_vm_matrix.py"
    spec = importlib.util.spec_from_file_location("dar_backup_vm_matrix", runner_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load VM runner from {runner_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


RUNNER = _load_runner_module()
PREPARE_CHECKOUT = Path(__file__).parents[1] / "vm_test" / "prepare_checkout.sh"
RUN_IN_GUEST = Path(__file__).parents[1] / "vm_test" / "run_in_guest.sh"
PYTEST_REPORT = Path(__file__).parents[1] / "scripts" / "pytest_report.sh"


def _write_archived_pytest_report(
    image_result_dir: Path,
    extracted_content: bytes,
    archived_content: bytes | None = None,
) -> Path:
    """Create one extracted pytest report and its guest archive counterpart.

    Args:
        image_result_dir: Per-image result directory to populate.
        extracted_content: Bytes written to the extracted report.
        archived_content: Optional different bytes written into the archive.

    Returns:
        Path to the extracted pytest JSON report.
    """
    report_name = "dar-backup-1.1.12__pytest-full__test.json"
    pytest_dir = image_result_dir / "pytest"
    pytest_dir.mkdir(parents=True)
    report_path = pytest_dir / report_name
    report_path.write_bytes(extracted_content)

    archived_bytes = extracted_content if archived_content is None else archived_content
    member = tarfile.TarInfo(f"./pytest/{report_name}")
    member.size = len(archived_bytes)
    with tarfile.open(image_result_dir / "guest-results.tar.gz", mode="w:gz") as archive:
        archive.addfile(member, io.BytesIO(archived_bytes))
    return report_path


def _run_shell_function(
    tmp_path: Path,
    script_path: Path,
    function_name: str,
    arguments: Sequence[str | Path],
    *,
    environment: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one production shell function in an isolated harness.

    Args:
        tmp_path: Isolated directory for the extracted shell harness.
        script_path: Production shell script containing the function.
        function_name: Shell function to extract from the production script.
        arguments: Positional path arguments passed to the function.
        environment: Optional environment additions for the shell harness.

    Returns:
        Completed shell process containing function output and status.

    Raises:
        ValueError: If the function name or production function is invalid.
        OSError: If the shell harness cannot be written or executed.
    """
    if re.fullmatch(r"[a-z][a-z0-9_]*", function_name) is None:
        raise ValueError(f"Invalid shell function name: {function_name}")
    source = script_path.read_text(encoding="utf-8")
    start_marker = f"{function_name}() {{\n"
    start = source.find(start_marker)
    if start < 0:
        raise ValueError(f"{script_path.name} does not define {function_name}")
    end = source.find("\n}\n", start)
    if end < 0:
        raise ValueError(f"{function_name} has no closing brace")
    function_source = source[start : end + len("\n}\n")]
    harness = tmp_path / f"{function_name}-harness.sh"
    harness.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"{function_source}"
        f'{function_name} "$@"\n',
        encoding="utf-8",
    )
    command_environment = os.environ.copy()
    if environment is not None:
        command_environment.update(environment)
    return subprocess.run(  # noqa: S603 - test-owned harness containing production function.
        ["/usr/bin/bash", str(harness), *(str(argument) for argument in arguments)],
        capture_output=True,
        check=False,
        text=True,
        env=command_environment,
    )


def _run_guest_shell_function(
    tmp_path: Path,
    function_name: str,
    arguments: list[Path],
    *,
    environment: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one production guest shell function in an isolated harness.

    Args:
        tmp_path: Isolated directory for the extracted shell harness.
        function_name: Shell function to extract from run_in_guest.sh.
        arguments: Positional path arguments passed to the function.
        environment: Optional environment additions for the shell harness.

    Returns:
        Completed shell process containing function output and status.
    """
    return _run_shell_function(
        tmp_path,
        RUN_IN_GUEST,
        function_name,
        arguments,
        environment=environment,
    )


def test_create_restoretest_dataset_archive_is_deterministic(tmp_path: Path) -> None:
    """Small generated corpora must have stable payloads, metadata, and digest.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    first = RUNNER.create_restoretest_dataset_archive(
        tmp_path / "first.tar",
        file_count=4,
        minimum_bytes=5,
        maximum_bytes=50,
        seed=17,
    )
    second = RUNNER.create_restoretest_dataset_archive(
        tmp_path / "second.tar",
        file_count=4,
        minimum_bytes=5,
        maximum_bytes=50,
        seed=17,
    )

    assert first.sha256 == second.sha256
    assert first.file_count == 4
    assert 20 <= first.total_bytes <= 200
    with tarfile.open(first.archive_path, mode="r:") as archive:
        names = archive.getnames()
        manifest_stream = archive.extractfile("restoretest-dataset-manifest.json")
        assert manifest_stream is not None
        manifest = json.load(manifest_stream)
        for record in manifest["files"]:
            payload_stream = archive.extractfile(record["path"])
            assert payload_stream is not None
            assert hashlib.sha256(payload_stream.read()).hexdigest() == record["sha256"]
    assert names == [
        "restoretest-dataset/file-0000.bin",
        "restoretest-dataset/file-0001.bin",
        "restoretest-dataset/file-0002.bin",
        "restoretest-dataset/file-0003.bin",
        "restoretest-dataset-manifest.json",
    ]
    assert manifest["file_count"] == 4
    assert manifest["total_bytes"] == first.total_bytes


def test_create_restoretest_dataset_archive_invalid_size_range_raises(
    tmp_path: Path,
) -> None:
    """A reversed payload-size range must fail before creating an archive.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    archive_path = tmp_path / "invalid.tar"

    with pytest.raises(ValueError, match="maximum_bytes"):
        RUNNER.create_restoretest_dataset_archive(
            archive_path,
            file_count=1,
            minimum_bytes=10,
            maximum_bytes=9,
        )

    assert not archive_path.exists()


def test_run_in_guest_full_mode_rejects_invalid_dataset_digest(tmp_path: Path) -> None:
    """The guest must reject malformed dataset identity before provisioning.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    source_archive = tmp_path / "source.tar"
    source_archive.write_bytes(b"source")
    dataset_archive = tmp_path / "dataset.tar"
    dataset_archive.write_bytes(b"dataset")

    completed = subprocess.run(  # noqa: S603 - repository-owned shell script.
        [
            "/usr/bin/bash",
            str(RUN_IN_GUEST),
            str(source_archive),
            "full",
            str(tmp_path / "results"),
            "a" * 40,
            "a" * 40,
            "debian",
            str(dataset_archive),
            "not-a-sha256",
        ],
        capture_output=True,
        check=False,
        text=True,
    )

    assert completed.returncode == 2
    assert "restore-test dataset SHA-256 is invalid" in completed.stderr
    assert source_archive.is_file()
    assert dataset_archive.is_file()


def test_guest_cleanup_read_only_dataset_removes_work_directory(tmp_path: Path) -> None:
    """Guest cleanup must remove a worktree containing read-only test data.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    guest_home = tmp_path / "guest-home"
    dataset_dir = guest_home / "dar-backup-vm-test.positive" / "restoretest-input"
    dataset_dir.mkdir(parents=True)
    payload = dataset_dir / "payload.bin"
    payload.write_bytes(b"read-only payload")
    payload.chmod(0o440)
    dataset_dir.chmod(0o550)
    work_dir = dataset_dir.parents[0]

    completed = _run_guest_shell_function(
        tmp_path,
        "cleanup_work_dir",
        [guest_home, work_dir],
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert not work_dir.exists()
    assert "Permission denied" not in completed.stderr


def test_guest_cleanup_unsafe_directory_refuses_removal(tmp_path: Path) -> None:
    """Guest cleanup must reject a directory outside its guarded namespace.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    guest_home = tmp_path / "guest-home"
    guest_home.mkdir()
    unsafe_work_dir = tmp_path / "unrelated-work"
    unsafe_work_dir.mkdir()
    (unsafe_work_dir / "keep.txt").write_text("keep", encoding="utf-8")

    completed = _run_guest_shell_function(
        tmp_path,
        "cleanup_work_dir",
        [guest_home, unsafe_work_dir],
    )

    assert completed.returncode == 1
    assert "refusing to remove unexpected work directory" in completed.stderr
    assert (unsafe_work_dir / "keep.txt").is_file()


def test_remove_transferred_archive_inside_guest_home_removes_file(tmp_path: Path) -> None:
    """A consumed transfer inside the guest home must release its disk space.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    guest_home = tmp_path / "guest-home"
    guest_home.mkdir()
    archive_path = guest_home / "restoretest-dataset.tar"
    archive_path.write_bytes(b"consumed archive")

    completed = _run_guest_shell_function(
        tmp_path,
        "remove_transferred_archive",
        [guest_home, archive_path],
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert not archive_path.exists()
    assert "Removed consumed transferred archive" in completed.stdout


def test_remove_transferred_archive_outside_guest_home_refuses_removal(
    tmp_path: Path,
) -> None:
    """A transfer outside the guarded guest home must remain untouched.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    guest_home = tmp_path / "guest-home"
    guest_home.mkdir()
    outside_archive = tmp_path / "outside.tar"
    outside_archive.write_bytes(b"retain archive")

    completed = _run_guest_shell_function(
        tmp_path,
        "remove_transferred_archive",
        [guest_home, outside_archive],
    )

    assert completed.returncode == 1
    assert "outside guest home" in completed.stderr
    assert outside_archive.is_file()


def test_prepare_test_runtime_directory_valid_work_dir_creates_isolated_tree(
    tmp_path: Path,
) -> None:
    """A guarded guest work directory must receive fresh disk-backed scratch space.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    guest_home = tmp_path / "guest-home"
    work_dir = guest_home / "dar-backup-vm-test.runtime"
    work_dir.mkdir(parents=True)

    completed = _run_guest_shell_function(
        tmp_path,
        "prepare_test_runtime_directory",
        [guest_home, work_dir],
    )

    runtime_dir = work_dir / "test-runtime"
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stdout.strip() == str(runtime_dir.resolve())
    assert [path.name for path in sorted(runtime_dir.iterdir())] == [
        "coverage",
        "pytest",
        "tmp",
    ]
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o700 for path in runtime_dir.iterdir())


def test_prepare_test_runtime_directory_outside_guest_namespace_refuses_creation(
    tmp_path: Path,
) -> None:
    """A work directory outside the guarded guest namespace must be rejected.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    guest_home = tmp_path / "guest-home"
    guest_home.mkdir()
    outside_work_dir = tmp_path / "dar-backup-vm-test.outside"
    outside_work_dir.mkdir()

    completed = _run_guest_shell_function(
        tmp_path,
        "prepare_test_runtime_directory",
        [guest_home, outside_work_dir],
    )

    assert completed.returncode == 1
    assert "outside guest work namespace" in completed.stderr
    assert not (outside_work_dir / "test-runtime").exists()


def test_validate_pytest_basetemp_root_empty_directory_returns_canonical_path(
    tmp_path: Path,
) -> None:
    """The report runner must accept a fresh empty pytest temporary root.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    basetemp_root = tmp_path / "pytest-root"
    basetemp_root.mkdir()

    completed = _run_shell_function(
        tmp_path,
        PYTEST_REPORT,
        "validate_pytest_basetemp_root",
        [basetemp_root],
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stdout.strip() == str(basetemp_root.resolve())


def test_validate_pytest_basetemp_root_nonempty_directory_refuses_use(
    tmp_path: Path,
) -> None:
    """The report runner must not let pytest erase a populated directory.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    basetemp_root = tmp_path / "pytest-root"
    basetemp_root.mkdir()
    retained_file = basetemp_root / "retain.txt"
    retained_file.write_text("retain", encoding="utf-8")

    completed = _run_shell_function(
        tmp_path,
        PYTEST_REPORT,
        "validate_pytest_basetemp_root",
        [basetemp_root],
    )

    assert completed.returncode == 1
    assert "must be empty" in completed.stderr
    assert retained_file.read_text(encoding="utf-8") == "retain"


def test_validate_pytest_stream_output_supported_value_returns_value(
    tmp_path: Path,
) -> None:
    """The report runner must accept its explicit non-streaming mode.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    completed = _run_shell_function(
        tmp_path,
        PYTEST_REPORT,
        "validate_pytest_stream_output",
        ["no"],
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stdout.strip() == "no"


def test_validate_pytest_stream_output_unsupported_value_refuses_run(
    tmp_path: Path,
) -> None:
    """An ambiguous report streaming value must fail closed.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    completed = _run_shell_function(
        tmp_path,
        PYTEST_REPORT,
        "validate_pytest_stream_output",
        ["sometimes"],
    )

    assert completed.returncode == 1
    assert "must be 'yes' or 'no'" in completed.stderr


def test_run_stage_success_leaves_failure_marker_absent(tmp_path: Path) -> None:
    """A successful report stage must not record a failure marker.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    status_file = tmp_path / "test-failure-stage.tsv"

    completed = _run_shell_function(
        tmp_path,
        PYTEST_REPORT,
        "run_stage",
        ["pytest-execution", status_file, "/usr/bin/true"],
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert not status_file.exists()


def test_run_stage_failure_records_stage_and_exit_code(tmp_path: Path) -> None:
    """A failed report stage must preserve its identity and original status.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    status_file = tmp_path / "test-failure-stage.tsv"

    completed = _run_shell_function(
        tmp_path,
        PYTEST_REPORT,
        "run_stage",
        [
            "pytest-execution",
            status_file,
            "/usr/bin/bash",
            "-c",
            "exit 7",
        ],
    )

    assert completed.returncode == 7
    assert status_file.read_text(encoding="utf-8") == "pytest-execution\t7\n"


def test_run_report_command_non_streaming_large_output_retains_file(
    tmp_path: Path,
) -> None:
    """Multi-megabyte test output must go to disk instead of the transport pipe.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    output_path = tmp_path / "pytest-output.txt"
    output_bytes = 2 * 1024 * 1024

    completed = _run_shell_function(
        tmp_path,
        PYTEST_REPORT,
        "run_report_command",
        [output_path, "no", "/usr/bin/head", "-c", str(output_bytes), "/dev/zero"],
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stdout == ""
    assert output_path.stat().st_size == output_bytes


def test_run_report_command_invalid_stream_mode_preserves_output_path(
    tmp_path: Path,
) -> None:
    """Invalid streaming configuration must not create or replace a report.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    output_path = tmp_path / "pytest-output.txt"

    completed = _run_shell_function(
        tmp_path,
        PYTEST_REPORT,
        "run_report_command",
        [output_path, "sometimes", "/usr/bin/true"],
    )

    assert completed.returncode == 1
    assert "must be 'yes' or 'no'" in completed.stderr
    assert not output_path.exists()


def test_run_pytest_with_reports_omits_bulk_and_retains_failure_evidence(
    tmp_path: Path,
) -> None:
    """Compact JSON must retain failure identity without duplicated diagnostics.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    sample_test = tmp_path / "test_sample_failure.py"
    sample_test.write_text(
        "import logging\n"
        "import warnings\n\n"
        "def test_sample_failure():\n"
        "    print('captured stdout')\n"
        "    logging.warning('captured log')\n"
        "    warnings.warn('captured warning', stacklevel=1)\n"
        "    assert False, 'expected compact-report failure'\n",
        encoding="utf-8",
    )
    json_path = tmp_path / "pytest.json"
    junit_path = tmp_path / "pytest.xml"
    coverage_path = tmp_path / "coverage.xml"

    completed = _run_shell_function(
        tmp_path,
        PYTEST_REPORT,
        "run_pytest_with_reports",
        [
            json_path,
            junit_path,
            coverage_path,
            "-c",
            "/dev/null",
            "--rootdir",
            tmp_path,
            "-q",
            sample_test,
        ],
    )

    assert completed.returncode == 1
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert "collectors" in payload
    assert "warnings" not in payload
    test_result = payload["tests"][0]
    assert "keywords" not in test_result
    failed_call = test_result["call"]
    assert failed_call["outcome"] == "failed"
    assert "expected compact-report failure" in failed_call["crash"]["message"]
    assert "expected compact-report failure" in failed_call["longrepr"]
    assert not {"log", "stdout", "stderr", "traceback"}.intersection(failed_call)


def test_run_pytest_with_reports_symlink_output_refuses_run(
    tmp_path: Path,
) -> None:
    """A symlink report destination must fail before pytest is started.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    retained_path = tmp_path / "retained.json"
    retained_path.write_text("retain", encoding="utf-8")
    json_path = tmp_path / "pytest.json"
    json_path.symlink_to(retained_path)

    completed = _run_shell_function(
        tmp_path,
        PYTEST_REPORT,
        "run_pytest_with_reports",
        [
            json_path,
            tmp_path / "pytest.xml",
            tmp_path / "coverage.xml",
            "-q",
        ],
    )

    assert completed.returncode == 1
    assert "missing or unsafe" in completed.stderr
    assert retained_path.read_text(encoding="utf-8") == "retain"


def test_record_storage_diagnostics_writes_capacity_evidence(tmp_path: Path) -> None:
    """Storage diagnostics must persist filesystem context before pytest.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    guest_home = tmp_path / "guest-home"
    work_dir = guest_home / "dar-backup-vm-test.storage"
    work_dir.mkdir(parents=True)
    test_runtime_dir = work_dir / "test-runtime"
    test_runtime_dir.mkdir()
    output_path = tmp_path / "storage-before-pytest.txt"

    completed = _run_guest_shell_function(
        tmp_path,
        "record_storage_diagnostics",
        [output_path],
        environment={
            "GUEST_HOME": str(guest_home),
            "WORK_DIR": str(work_dir),
            "TEST_RUNTIME_DIR": str(test_runtime_dir),
        },
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    evidence = output_path.read_text(encoding="utf-8")
    assert "Guest storage diagnostics before pytest" in evidence
    assert "Filesystem" in evidence
    assert str(work_dir) in evidence
    assert str(test_runtime_dir) in evidence
    assert f"{Path(os.sep) / 'tmp'}:" in evidence


def test_record_storage_diagnostics_missing_output_refuses_run(tmp_path: Path) -> None:
    """Storage diagnostics must fail clearly when its output path is absent.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    completed = _run_guest_shell_function(
        tmp_path,
        "record_storage_diagnostics",
        [],
        environment={
            "GUEST_HOME": str(tmp_path),
            "WORK_DIR": str(tmp_path),
            "TEST_RUNTIME_DIR": str(tmp_path),
        },
    )

    assert completed.returncode == 1
    assert "requires an output path" in completed.stderr


def test_test_failure_detail_pytest_execution_marker_returns_pytest_failure(
    tmp_path: Path,
) -> None:
    """A pytest execution marker must identify pytest specifically.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    status_file = tmp_path / "test-failure-stage.tsv"
    status_file.write_text("pytest-execution\t1\n", encoding="utf-8")

    completed = _run_shell_function(
        tmp_path,
        RUN_IN_GUEST,
        "test_failure_detail",
        ["1", status_file],
    )

    assert completed.returncode == 0
    assert completed.stdout == "pytest failed with status 1\n"


def test_test_failure_detail_mypy_marker_returns_mypy_failure(
    tmp_path: Path,
) -> None:
    """A mypy marker must identify mypy specifically.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    status_file = tmp_path / "test-failure-stage.tsv"
    status_file.write_text("mypy\t2\n", encoding="utf-8")

    completed = _run_shell_function(
        tmp_path,
        RUN_IN_GUEST,
        "test_failure_detail",
        ["2", status_file],
    )

    assert completed.returncode == 0
    assert completed.stdout == "mypy failed with status 2\n"


def test_test_failure_detail_missing_marker_returns_neutral_failure(
    tmp_path: Path,
) -> None:
    """Missing stage evidence must not incorrectly blame pytest.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    status_file = tmp_path / "test-failure-stage.tsv"

    completed = _run_shell_function(
        tmp_path,
        RUN_IN_GUEST,
        "test_failure_detail",
        ["1", status_file],
    )

    assert completed.returncode == 0
    assert completed.stdout == (
        "test runner failed with status 1; failure stage unavailable\n"
    )


def test_test_failure_detail_mismatched_marker_returns_invalid_failure(
    tmp_path: Path,
) -> None:
    """Contradictory stage evidence must fail closed without attribution.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    status_file = tmp_path / "test-failure-stage.tsv"
    status_file.write_text("mypy\t2\n", encoding="utf-8")

    completed = _run_shell_function(
        tmp_path,
        RUN_IN_GUEST,
        "test_failure_detail",
        ["1", status_file],
    )

    assert completed.returncode == 0
    assert completed.stdout == (
        "test runner failed with status 1; failure stage invalid\n"
    )


def test_load_image_specs_production_matrix_contains_fedora_45() -> None:
    """The tracked matrix must declare Fedora 45 as a first-class image."""
    config_path = Path(__file__).parents[1] / "vm_test" / "images.json"

    specs = RUNNER.load_image_specs(config_path)

    assert [spec.label for spec in specs] == ["ubuntu-24.04", "ubuntu-26.04", "fedora-45"]
    fedora = specs[2]
    assert fedora.image == "fedora"
    assert fedora.expected_os_id == "fedora"
    assert fedora.expected_version_id == "45"
    assert fedora.provisioner == "fedora"
    assert fedora.expected_selinux_mode == "enforcing"
    assert fedora.expected_apparmor_mode == "unavailable"
    assert all(spec.disk == "40G" for spec in specs)
    assert all(spec.expected_selinux_mode == "unavailable" for spec in specs[:2])
    assert all(spec.expected_apparmor_mode == "enabled" for spec in specs[:2])


def test_load_image_specs_unsupported_provisioner_raises(tmp_path: Path) -> None:
    """Unknown provisioning implementations must fail configuration validation.

    Args:
        tmp_path: Isolated pytest directory.
    """
    source = Path(__file__).parents[1] / "vm_test" / "images.json"
    payload = json.loads(source.read_text(encoding="utf-8"))
    payload["images"][0]["provisioner"] = "arbitrary-script"
    config_path = tmp_path / "images.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported provisioner"):
        RUNNER.load_image_specs(config_path)


def test_load_image_specs_invalid_selinux_mode_raises(tmp_path: Path) -> None:
    """Reject image expectations outside the SELinux mode contract.

    Args:
        tmp_path: Isolated pytest directory.
    """
    source = Path(__file__).parents[1] / "vm_test" / "images.json"
    payload = json.loads(source.read_text(encoding="utf-8"))
    payload["images"][0]["expected_selinux_mode"] = "sometimes"
    config_path = tmp_path / "images.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported expected SELinux mode"):
        RUNNER.load_image_specs(config_path)


def test_load_image_specs_invalid_apparmor_mode_raises(tmp_path: Path) -> None:
    """Reject image expectations outside the AppArmor mode contract.

    Args:
        tmp_path: Isolated pytest directory.
    """
    source = Path(__file__).parents[1] / "vm_test" / "images.json"
    payload = json.loads(source.read_text(encoding="utf-8"))
    payload["images"][0]["expected_apparmor_mode"] = "sometimes"
    config_path = tmp_path / "images.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported expected AppArmor mode"):
        RUNNER.load_image_specs(config_path)


def test_load_image_specs_both_mac_systems_active_raises(tmp_path: Path) -> None:
    """Reject image policy that expects SELinux and AppArmor simultaneously.

    Args:
        tmp_path: Isolated pytest directory.
    """
    source = Path(__file__).parents[1] / "vm_test" / "images.json"
    payload = json.loads(source.read_text(encoding="utf-8"))
    payload["images"][2]["expected_apparmor_mode"] = "enabled"
    config_path = tmp_path / "images.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="cannot both be active"):
        RUNNER.load_image_specs(config_path)


def test_load_image_specs_ubuntu_only_subset_remains_supported(tmp_path: Path) -> None:
    """A declarative Ubuntu-only matrix must retain the existing operation mode.

    Args:
        tmp_path: Isolated pytest directory.
    """
    source = Path(__file__).parents[1] / "vm_test" / "images.json"
    payload = json.loads(source.read_text(encoding="utf-8"))
    payload["images"] = payload["images"][:2]
    config_path = tmp_path / "images.json"
    config_path.write_text(json.dumps(payload), encoding="utf-8")

    specs = RUNNER.load_image_specs(config_path)

    assert [spec.label for spec in specs] == ["ubuntu-24.04", "ubuntu-26.04"]
    assert all(spec.provisioner == "debian" for spec in specs)


def _run_guest_result_writer(
    tmp_path: Path,
    manifest: str,
    guest_status: str,
    manifest_format: str = "dpkg-query-v1",
    dar_backup_version: str = "dar-backup 1.1.12.dev90",
    selinux_availability: str = "unavailable",
    selinux_mode: str = "unavailable",
    selinux_policy: str = "",
    apparmor_availability: str = "available",
    apparmor_mode: str = "enabled",
    apparmor_status_tool: str = "available",
    apparmor_current_label: str = "unconfined",
    apparmor_profiles_loaded: str = "10",
    apparmor_profiles_enforcing: str = "9",
    apparmor_profiles_complain: str = "1",
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Execute the production guest-result writer with a real manifest file.

    Args:
        tmp_path: Isolated pytest directory.
        manifest: Debian package manifest contents.
        guest_status: Guest test outcome passed to the result writer.
        manifest_format: Package inventory format exercised by the writer.
        dar_backup_version: Version line reported by the installed application.
        selinux_availability: Whether SELinux runtime tooling is available.
        selinux_mode: Runtime SELinux mode.
        selinux_policy: Loaded SELinux policy name, or an empty string.
        apparmor_availability: Whether the AppArmor kernel interface is available.
        apparmor_mode: Runtime AppArmor mode.
        apparmor_status_tool: Whether a native status tool is available.
        apparmor_current_label: Current test-runner AppArmor label.
        apparmor_profiles_loaded: Loaded-profile count, or an empty string.
        apparmor_profiles_enforcing: Enforcing-profile count, or an empty string.
        apparmor_profiles_complain: Complain-profile count, or an empty string.

    Returns:
        Completed Python subprocess and expected result path.

    Raises:
        ValueError: If the manifest or guest status is empty.
        RuntimeError: If the embedded result writer cannot be located.
    """
    if not manifest:
        raise ValueError("Package manifest must not be empty")
    if not guest_status:
        raise ValueError("Guest status must not be empty")

    guest_script = RUN_IN_GUEST.read_text(encoding="utf-8")
    start_marker = "<<'PY'\n"
    end_marker = "\nPY\n}"
    before_writer, separator, after_start = guest_script.partition(start_marker)
    if not separator or "/usr/bin/python3 -" not in before_writer:
        raise RuntimeError("Cannot locate the guest-result writer start marker")
    writer_source, separator, _after_writer = after_start.partition(end_marker)
    if not separator:
        raise RuntimeError("Cannot locate the guest-result writer end marker")

    manifest_path = tmp_path / "package-manifest.tsv"
    manifest_path.write_text(manifest, encoding="utf-8")
    result_path = tmp_path / "result.json"
    arguments = [
        sys.executable,
        "-",
        str(result_path),
        guest_status,
        "pytest and mypy passed",
        "0",
        "full",
        "a" * 40,
        "a" * 40,
        "2026-10-02T16:00:00Z",
        "2026-10-02T16:15:00Z",
        "Ubuntu 24.04.5 LTS",
        "ubuntu",
        "24.04",
        "6.8.0-test",
        "Python 3.12.3",
        "pytest 9.1.1",
        dar_backup_version,
        "dar version 2.7.13",
        "dar_manager version 1.9.0",
        "par2cmdline version 0.8.1",
        "apt" if manifest_format == "dpkg-query-v1" else "dnf",
        manifest_format,
        "[]",
        selinux_availability,
        selinux_mode,
        selinux_policy,
        apparmor_availability,
        apparmor_mode,
        apparmor_status_tool,
        apparmor_current_label,
        apparmor_profiles_loaded,
        apparmor_profiles_enforcing,
        apparmor_profiles_complain,
        str(manifest_path),
    ]
    completed = subprocess.run(  # noqa: S603 - execute the repository-owned result writer.
        arguments,
        input=writer_source,
        check=False,
        capture_output=True,
        text=True,
    )
    return completed, result_path


def _write_fake_multipass(
    directory: Path,
    guest_status: str,
    image_sha256: str = "b" * 64,
    catalog_release: str = "24.04 LTS",
    guest_version_id: str = "24.04",
) -> Path:
    """Create a real subprocess executable implementing the used CLI surface.

    Args:
        directory: Isolated fake-command directory.
        guest_status: PASS or TEST_FAILED result emitted by the fake guest.
        image_sha256: Image digest returned by the fake info command.
        catalog_release: Release returned by the fake image catalogue.
        guest_version_id: VERSION_ID returned by the fake guest.

    Returns:
        Executable fake Multipass path.
    """
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "guest-status.txt").write_text(guest_status + "\n", encoding="utf-8")
    (directory / "image-sha256.txt").write_text(image_sha256 + "\n", encoding="utf-8")
    (directory / "catalog-release.txt").write_text(catalog_release + "\n", encoding="utf-8")
    (directory / "guest-version-id.txt").write_text(guest_version_id + "\n", encoding="utf-8")
    executable = directory / "multipass"
    executable.write_text(
        r'''#!/usr/bin/env python3
import json
import os
import shutil
import stat
import sys
import tarfile
from pathlib import Path

root = Path(__file__).resolve().parent
state = root / "state"
state.mkdir(exist_ok=True)
args = sys.argv[1:]

def remote_path(value):
    instance, path = value.split(":", 1)
    return state / instance / path.lstrip("/")

if args[:3] == ["list", "--format", "json"]:
    instances = [{"name": path.name, "state": "Running"} for path in state.iterdir() if path.is_dir()]
    print(json.dumps({"list": instances}))
    raise SystemExit(0)

if args[:3] == ["find", "--format", "json"]:
    catalog_release = (root / "catalog-release.txt").read_text(encoding="utf-8").strip()
    print(json.dumps({
        "images": {
            "test-image": {
                "aliases": [],
                "os": "Ubuntu",
                "release": catalog_release,
                "version": "test",
            }
        }
    }))
    raise SystemExit(0)

if args and args[0] == "launch":
    name = args[args.index("--name") + 1]
    (state / name / "home" / "ubuntu").mkdir(parents=True)
    print("\033[2K\033[0A\033[0ECreating instance")
    print("\033[2K\033[0A\033[0ELaunched instance")
    raise SystemExit(0)

if args and args[0] == "info":
    instance = args[-1]
    image_sha256 = (root / "image-sha256.txt").read_text(encoding="utf-8").strip()
    print(json.dumps({
        "errors": [],
        "info": {
            instance: {
                "image_hash": image_sha256,
                "image_release": "24.04 LTS",
            }
        },
    }))
    raise SystemExit(0)

if args and args[0] == "transfer":
    source, destination = args[1], args[2]
    if ":" in source:
        if destination != "-":
            print("host destinations must use stdout", file=sys.stderr)
            raise SystemExit(3)
        if not stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode):
            print("stdout transfer must use a pipe", file=sys.stderr)
            raise SystemExit(5)
        sys.stdout.buffer.write(remote_path(source).read_bytes())
    elif source == "-":
        if not stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode):
            print("stdin transfer must use a pipe", file=sys.stderr)
            raise SystemExit(4)
        target = remote_path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(sys.stdin.buffer.read())
    else:
        print("host sources must use stdin", file=sys.stderr)
        raise SystemExit(3)
    raise SystemExit(0)

if args and args[0] == "exec":
    instance = args[1]
    command = args[3:]
    guest_home = state / instance / "home" / "ubuntu"
    if command[:2] == ["/bin/sh", "-c"]:
        guest_version_id = (root / "guest-version-id.txt").read_text(encoding="utf-8").strip()
        print("/home/ubuntu")
        print("ubuntu")
        print(guest_version_id)
        raise SystemExit(0)
    if command and command[0] == "chmod":
        raise SystemExit(0)
    if command and command[0] == "tar":
        result_dir = guest_home / "results"
        with tarfile.open(guest_home / "results.tar.gz", "w:gz") as archive:
            for child in result_dir.rglob("*"):
                archive.add(child, arcname=child.relative_to(result_dir))
        raise SystemExit(0)

    status = (root / "guest-status.txt").read_text(encoding="utf-8").strip()
    result_dir = guest_home / "results"
    (result_dir / "pytest").mkdir(parents=True, exist_ok=True)
    if status == "PASS":
        exit_code = 0
        detail = "pytest and mypy passed"
    elif status == "TEST_FAILED":
        exit_code = 1
        detail = "pytest failed with status 1"
    else:
        exit_code = 2
        detail = "guest setup failed"
    (result_dir / "result.json").write_text(
        json.dumps({"status": status, "detail": detail, "exit_code": exit_code}),
        encoding="utf-8",
    )
    (result_dir / "guest-console.log").write_text(detail + "\n", encoding="utf-8")
    (result_dir / "pytest" / "pytest.txt").write_text(
        "all tests passed\n" if status == "PASS" else "FAILED test_example.py::test_failure\n",
        encoding="utf-8",
    )
    print(detail)
    raise SystemExit(exit_code)

if args and args[0] == "stop":
    raise SystemExit(0)

if args and args[0] == "delete":
    shutil.rmtree(state / args[-1])
    raise SystemExit(0)

print(f"unsupported fake multipass arguments: {args}", file=sys.stderr)
raise SystemExit(99)
''',
        encoding="utf-8",
    )
    executable.chmod(executable.stat().st_mode | stat.S_IXUSR)
    return executable


def _run_fake_image(
    tmp_path: Path,
    guest_status: str,
    image_sha256: str = "b" * 64,
    catalog_release: str = "24.04 LTS",
    guest_version_id: str = "24.04",
) -> object:
    """Run one image through the controller using a fake external executable.

    Args:
        tmp_path: Isolated pytest directory.
        guest_status: Guest result to simulate.
        image_sha256: Image digest returned by the fake info command.
        catalog_release: Release returned by the fake image catalogue.
        guest_version_id: VERSION_ID returned by the fake guest.

    Returns:
        Controller ImageRunResult.
    """
    fake_multipass = _write_fake_multipass(
        tmp_path / "fake-bin",
        guest_status,
        image_sha256,
        catalog_release,
        guest_version_id,
    )
    archive_path = tmp_path / "source.tar"
    archive_path.write_bytes(b"source archive")
    guest_script = tmp_path / "run_in_guest.sh"
    guest_script.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    dataset_path = tmp_path / "restoretest-dataset.tar"
    dataset_path.write_bytes(b"fake dataset")
    dataset = RUNNER.RestoreTestDataset(
        archive_path=dataset_path,
        sha256=RUNNER._sha256_file(dataset_path),
        file_count=1,
        total_bytes=len(b"fake dataset"),
    )
    result_root = tmp_path / "results"
    result_root.mkdir()
    spec = RUNNER.ImageSpec(
        label="ubuntu-test",
        image="test-image",
        distribution="Ubuntu",
        expected_os_id="ubuntu",
        expected_version_id="24.04",
        expected_catalog_release="24.04 LTS",
        expected_selinux_mode="unavailable",
        expected_apparmor_mode="enabled",
        provisioner="debian",
        instance_name="dar-backup-test-fake",
        disk="1G",
        memory="1G",
        cpus=1,
    )
    return RUNNER.run_image(
        spec=spec,
        executor=RUNNER.CommandExecutor(str(fake_multipass)),
        archive_path=archive_path,
        guest_script=guest_script,
        restoretest_dataset=dataset,
        mode="full",
        commit="a" * 40,
        result_root=result_root,
        keep_failed=False,
        keep_all=False,
    )


def _history_restoretest_dataset(tmp_path: Path) -> Any:
    """Return host provenance matching the history fixture's restore artifact.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        Restore-test dataset provenance for history construction.
    """
    return RUNNER.RestoreTestDataset(
        archive_path=tmp_path / "restoretest-dataset.tar",
        sha256="b" * 64,
        file_count=1_000,
        total_bytes=2_588_250_939,
    )


def _history_inputs(tmp_path: Path) -> tuple[object, object]:
    """Create one image specification and retrieved result for history tests.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        A ``(spec, result)`` tuple with real JSON evidence files.
    """
    image_result_dir = tmp_path / "private-host-path" / "ubuntu-24.04"
    pytest_dir = image_result_dir / "pytest"
    pytest_dir.mkdir(parents=True)
    package_manifest = {
        "acl:amd64": "2.3.2-2",
        "dar:amd64": "2.7.13-2",
    }
    mypy_checks = {
        "python_version": "3.11",
        "platform": "linux",
        "enabled_error_codes": ["arg-type", "assignment"],
        "options": {
            "check_untyped_defs": False,
            "strict_optional": True,
        },
        "module_overrides": {
            "inputimeout": {
                "disable_error_code": [],
                "enable_error_code": [],
                "ignore_missing_imports": True,
            }
        },
    }
    (image_result_dir / "result.json").write_text(
        json.dumps(
            {
                "status": "PASS",
                "detail": "pytest and mypy passed",
                "exit_code": 0,
                "mode": "full",
                "application_commit": "a" * 40,
                "orchestration_commit": "a" * 40,
                "started_at": "2026-09-30T10:00:00Z",
                "finished_at": "2026-09-30T10:20:00Z",
                "os_release": "Ubuntu 24.04.5 LTS",
                "os_id": "ubuntu",
                "os_version_id": "24.04",
                "kernel": "6.8.0-test",
                "python": "Python 3.12.3",
                "pytest": "pytest 9.1.1",
                "dar_backup": "dar-backup 1.1.12.dev90",
                "dar": "dar version 2.7.13",
                "dar_manager": "dar_manager version 1.9.0",
                "par2": "par2cmdline version 0.8.1",
                "package_manager": "apt",
                "package_manifest_format": "dpkg-query-v1",
                "environment_adjustments": [],
                "mandatory_access_control": {
                    "selinux": {
                        "availability": "unavailable",
                        "mode": "unavailable",
                        "policy": None,
                    },
                    "apparmor": {
                        "availability": "available",
                        "mode": "enabled",
                        "status_tool": "available",
                        "current_label": "unconfined",
                        "profiles": {
                            "loaded": 10,
                            "enforcing": 9,
                            "complain": 1,
                        },
                    }
                },
                "package_manifest": package_manifest,
                "package_manifest_sha256": RUNNER._package_manifest_sha256(
                    package_manifest
                ),
            }
        ),
        encoding="utf-8",
    )
    (pytest_dir / "mypy.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "status": "passed",
                "version": "mypy 2.3.1 (compiled: yes)",
                "exit_code": 0,
                "target": "src/",
                "checks": mypy_checks,
                "checks_sha256": RUNNER._canonical_json_sha256(mypy_checks),
                "summary": {
                    "errors": 0,
                    "notes": 0,
                    "warnings": 0,
                    "files_with_errors": 0,
                    "diagnostics": 0,
                },
                "diagnostics": [],
                "stderr": "",
            }
        ),
        encoding="utf-8",
    )
    (pytest_dir / "dar-backup-1.1.12__pytest-full__test.json").write_text(
        json.dumps(
            {
                "duration": 1200.1254,
                "exitcode": 0,
                "summary": {
                    "passed": 1548,
                    "skipped": 2,
                    "total": 1550,
                    "collected": 1552,
                    "deselected": 2,
                },
                "tests": [
                    {
                        "nodeid": "tests/test_z.py::test_optional_binary",
                        "outcome": "skipped",
                        "setup": {
                            "outcome": "skipped",
                            "longrepr": (
                                "('/guest/tests/test_z.py', 12, "
                                "'Skipped: optional binary is unavailable')"
                            ),
                        },
                        "teardown": {"outcome": "passed"},
                    },
                    {
                        "nodeid": "tests/test_a.py::test_kernel_feature",
                        "outcome": "skipped",
                        "setup": {"outcome": "passed"},
                        "call": {
                            "outcome": "skipped",
                            "longrepr": (
                                "('/guest/tests/test_a.py', 34, "
                                "'Skipped: kernel feature is unavailable')"
                            ),
                        },
                        "teardown": {"outcome": "passed"},
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    restoretest_dir = image_result_dir / "restoretest-catalog"
    restoretest_dir.mkdir()
    dataset = _history_restoretest_dataset(tmp_path)
    (restoretest_dir / "large-vm-restoretest.json").write_text(
        json.dumps(
            {
                "mode": "percentage+all-slices",
                "dataset": {
                    "files": dataset.file_count,
                    "bytes": dataset.total_bytes,
                    "sha256": dataset.sha256,
                },
                "percentage": {
                    "requested_percent": 10,
                    "selected_files": 100,
                    "restored_files": 100,
                    "verified_files": 100,
                },
                "slice_coverage": {
                    "requested_percent": 1,
                    "selected_files": 11,
                    "restored_files": 11,
                    "verified_files": 11,
                },
                "slices": {
                    "physical": [1, 2, 3, 4, 5],
                    "predicted": [1, 2, 3, 4, 5],
                    "extracted": [1, 2, 3, 4, 5],
                    "verified": [1, 2, 3, 4, 5],
                },
                "verification_failures": 0,
            }
        ),
        encoding="utf-8",
    )
    spec = RUNNER.ImageSpec(
        label="ubuntu-24.04",
        image="24.04",
        distribution="Ubuntu",
        expected_os_id="ubuntu",
        expected_version_id="24.04",
        expected_catalog_release="24.04 LTS",
        expected_selinux_mode="unavailable",
        expected_apparmor_mode="enabled",
        provisioner="debian",
        instance_name="dar-backup-test-2404",
        disk="30G",
        memory="4G",
        cpus=2,
    )
    result = RUNNER.ImageRunResult(
        label="ubuntu-24.04",
        status=RUNNER.PASS,
        guest_status=RUNNER.PASS,
        exit_code=0,
        result_directory=str(image_result_dir),
        instance_name="dar-backup-test-2404",
        instance_preserved=False,
        image_release="24.04 LTS",
        image_sha256="a" * 64,
        message="pytest and mypy passed",
    )
    return spec, result


def _history_record(tmp_path: Path, run_id: str = "run-1") -> dict[str, object]:
    """Build one valid VM history record.

    Args:
        tmp_path: Isolated pytest directory.
        run_id: Record identity.

    Returns:
        Valid schema-v6 history record.
    """
    spec, result = _history_inputs(tmp_path)
    return RUNNER.build_history_record(
        run_id=run_id,
        started_at="2026-09-30T10:00:00Z",
        finished_at="2026-09-30T10:20:01Z",
        mode="full",
        application_commit="a" * 40,
        orchestration_commit="a" * 40,
        specs=[spec],
        results=[result],
        completed=True,
        aborted_phase=None,
        exit_code=0,
        restoretest_dataset=_history_restoretest_dataset(tmp_path),
    )


def test_run_image_passing_guest_returns_success_and_reports(tmp_path: Path) -> None:
    """A passing guest must return success with retrieved diagnostics."""
    result = _run_fake_image(tmp_path, "PASS")

    result_directory = Path(result.result_directory)
    assert result.status == RUNNER.PASS
    assert result.exit_code == 0
    assert result.image_release == "24.04 LTS"
    assert result.image_sha256 == "b" * 64
    assert RUNNER._overall_exit_code([result]) == 0
    assert (result_directory / "result.json").is_file()
    assert (result_directory / "pytest" / "pytest.txt").read_text(encoding="utf-8") == "all tests passed\n"
    assert not result.instance_preserved


def test_run_image_invalid_image_digest_returns_infrastructure_failure(
    tmp_path: Path,
) -> None:
    """A non-SHA-256 image identity must fail before guest tests start.

    Args:
        tmp_path: Isolated pytest directory.
    """
    result = _run_fake_image(tmp_path, "PASS", image_sha256="short-digest")

    assert result.status == RUNNER.INFRASTRUCTURE_FAILED
    assert result.image_release is None
    assert result.image_sha256 is None
    assert "image hash is not a full SHA-256" in result.message
    assert RUNNER._overall_exit_code([result]) == 2


def test_run_image_catalog_release_drift_returns_infrastructure_failure(
    tmp_path: Path,
) -> None:
    """An unversioned image alias must fail when its catalogue release advances.

    Args:
        tmp_path: Isolated pytest directory.
    """
    result = _run_fake_image(tmp_path, "PASS", catalog_release="25.04 LTS")

    assert result.status == RUNNER.INFRASTRUCTURE_FAILED
    assert "expected '24.04 LTS'" in result.message
    assert RUNNER._overall_exit_code([result]) == 2


def test_run_image_guest_release_mismatch_returns_infrastructure_failure(
    tmp_path: Path,
) -> None:
    """A launched guest must match the configured OS release before transfer.

    Args:
        tmp_path: Isolated pytest directory.
    """
    result = _run_fake_image(tmp_path, "PASS", guest_version_id="25.04")

    assert result.status == RUNNER.INFRASTRUCTURE_FAILED
    assert "expected 'ubuntu' '24.04'" in result.message
    assert RUNNER._overall_exit_code([result]) == 2


def test_run_image_failing_guest_returns_failure_and_error_report(tmp_path: Path) -> None:
    """A pytest failure must signal failure while retaining its traceback report."""
    result = _run_fake_image(tmp_path, "TEST_FAILED")

    result_directory = Path(result.result_directory)
    pytest_output = (result_directory / "pytest" / "pytest.txt").read_text(encoding="utf-8")
    host_result = json.loads((result_directory / "host-result.json").read_text(encoding="utf-8"))
    assert result.status == RUNNER.TEST_FAILED
    assert result.exit_code == 1
    assert RUNNER._overall_exit_code([result]) == 1
    assert "FAILED test_example.py::test_failure" in pytest_output
    assert host_result["status"] == RUNNER.TEST_FAILED
    assert not result.instance_preserved


def test_run_image_setup_failure_returns_infrastructure_exit(tmp_path: Path) -> None:
    """A guest setup failure must use the infrastructure-failure contract."""
    result = _run_fake_image(tmp_path, "SETUP_FAILED")

    result_directory = Path(result.result_directory)
    assert result.status == RUNNER.INFRASTRUCTURE_FAILED
    assert result.guest_status == "SETUP_FAILED"
    assert result.exit_code == 2
    assert RUNNER._overall_exit_code([result]) == 2
    assert "guest setup failed" in (result_directory / "guest-console.log").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("keep_failed", "expected_preserved"),
    [(False, False), (True, True)],
)
def test_run_image_keyboard_interrupt_honors_retention_policy(
    tmp_path: Path,
    keep_failed: bool,
    expected_preserved: bool,
) -> None:
    """Ctrl-C must stop the matrix and clean up unless retention was requested.

    Args:
        tmp_path: Isolated pytest directory.
        keep_failed: Whether interrupted infrastructure should be retained.
        expected_preserved: Expected VM preservation state.

    Returns:
        None.
    """
    archive_path = tmp_path / "source.tar"
    archive_path.write_bytes(b"source")
    guest_script = tmp_path / "run_in_guest.sh"
    guest_script.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    dataset_path = tmp_path / "dataset.tar"
    dataset_path.write_bytes(b"dataset")
    dataset = RUNNER.RestoreTestDataset(
        archive_path=dataset_path,
        sha256=RUNNER._sha256_file(dataset_path),
        file_count=1,
        total_bytes=7,
    )
    result_root = tmp_path / "results"
    result_root.mkdir()
    spec = RUNNER.ImageSpec(
        label="ubuntu-test",
        image="test-image",
        distribution="Ubuntu",
        expected_os_id="ubuntu",
        expected_version_id="24.04",
        expected_catalog_release="24.04 LTS",
        expected_selinux_mode="unavailable",
        expected_apparmor_mode="enabled",
        provisioner="debian",
        instance_name="dar-backup-test-interrupt",
        disk="1G",
        memory="1G",
        cpus=1,
    )
    executor = MagicMock()
    successful_command = RUNNER.CommandResult(returncode=0, output="")
    executor.run.side_effect = [
        successful_command,
        successful_command,
        successful_command,
        successful_command,
        successful_command,
        KeyboardInterrupt(),
    ]

    # A real SIGINT would interrupt the pytest process itself, so the OS-level
    # boundary is simulated while all cleanup decisions run through production code.
    with patch.object(RUNNER, "_validate_image_catalog"), \
         patch.object(RUNNER, "_list_instances", return_value={}), \
         patch.object(
             RUNNER,
             "_instance_image_provenance",
             return_value=("24.04 LTS", "b" * 64),
         ), \
         patch.object(RUNNER, "_guest_identity", return_value="/home/ubuntu"), \
         patch.object(RUNNER, "_remove_instance") as remove_instance:
        with pytest.raises(KeyboardInterrupt):
            RUNNER.run_image(
                spec=spec,
                executor=executor,
                archive_path=archive_path,
                guest_script=guest_script,
                restoretest_dataset=dataset,
                mode="full",
                commit="a" * 40,
                result_root=result_root,
                keep_failed=keep_failed,
                keep_all=False,
            )

    assert remove_instance.call_count == (0 if expected_preserved else 1)
    host_result = json.loads(
        (result_root / spec.label / "host-result.json").read_text(encoding="utf-8")
    )
    assert host_result["status"] == RUNNER.INFRASTRUCTURE_FAILED
    assert host_result["instance_preserved"] is expected_preserved
    assert host_result["message"] == "VM matrix interrupted"


def test_guest_result_writer_installed_package_preserves_pass_status(
    tmp_path: Path,
) -> None:
    """An installed-package status must not overwrite the guest test outcome.

    Args:
        tmp_path: Isolated pytest directory.
    """
    completed, result_path = _run_guest_result_writer(
        tmp_path,
        "acl\t2.3.2-2\tamd64\tii \nremoved\t1.0\tamd64\trc \n",
        RUNNER.PASS,
    )

    assert completed.returncode == 0, completed.stderr
    payload = json.loads(result_path.read_text(encoding="utf-8"))
    assert payload["status"] == RUNNER.PASS
    assert payload["dar_backup"] == "dar-backup 1.1.12.dev90"
    assert payload["package_manifest"] == {"acl:amd64": "2.3.2-2"}


def test_guest_result_writer_invalid_dar_backup_version_fails(tmp_path: Path) -> None:
    """Reject a malformed application version before writing guest evidence.

    Args:
        tmp_path: Isolated pytest directory.
    """
    completed, result_path = _run_guest_result_writer(
        tmp_path,
        "acl\t2.3.2-2\tamd64\tii \n",
        RUNNER.PASS,
        dar_backup_version="unexpected version output",
    )

    assert completed.returncode != 0
    assert "invalid dar-backup version" in completed.stderr
    assert not result_path.exists()


def test_guest_result_writer_setup_failure_allows_unavailable_version(
    tmp_path: Path,
) -> None:
    """Preserve setup-failure evidence when installation never completed.

    Args:
        tmp_path: Isolated pytest directory.
    """
    completed, result_path = _run_guest_result_writer(
        tmp_path,
        "acl\t2.3.2-2\tamd64\tii \n",
        "SETUP_FAILED",
        dar_backup_version="unavailable",
    )

    assert completed.returncode == 0, completed.stderr
    payload = json.loads(result_path.read_text(encoding="utf-8"))
    assert payload["status"] == "SETUP_FAILED"
    assert payload["dar_backup"] == "unavailable"


def test_guest_result_writer_malformed_package_manifest_fails(
    tmp_path: Path,
) -> None:
    """A malformed package manifest must fail without writing evidence.

    Args:
        tmp_path: Isolated pytest directory.
    """
    completed, result_path = _run_guest_result_writer(
        tmp_path,
        "acl\t2.3.2-2\tamd64\n",
        RUNNER.PASS,
    )

    assert completed.returncode != 0
    assert "malformed dpkg manifest line 1" in completed.stderr
    assert not result_path.exists()


def test_guest_result_writer_rpm_manifest_records_canonical_nevra(
    tmp_path: Path,
) -> None:
    """RPM evidence must preserve every NEVRA field and normalize an absent epoch.

    Args:
        tmp_path: Isolated pytest directory.
    """
    completed, result_path = _run_guest_result_writer(
        tmp_path,
        "dar\t1\t2.8.5\t1.fc45\tx86_64\nacl\t(none)\t2.3.2\t4.fc45\tx86_64\n",
        RUNNER.PASS,
        manifest_format="rpm-nevra-v1",
    )

    assert completed.returncode == 0, completed.stderr
    payload = json.loads(result_path.read_text(encoding="utf-8"))
    assert payload["package_manager"] == "dnf"
    assert payload["package_manifest_format"] == "rpm-nevra-v1"
    assert payload["environment_adjustments"] == []
    assert payload["mandatory_access_control"]["selinux"]["mode"] == "unavailable"
    assert payload["package_manifest"] == [
        {
            "architecture": "x86_64",
            "epoch": "0",
            "name": "acl",
            "release": "4.fc45",
            "version": "2.3.2",
        },
        {
            "architecture": "x86_64",
            "epoch": "1",
            "name": "dar",
            "release": "1.fc45",
            "version": "2.8.5",
        },
    ]
    assert payload["package_manifest_sha256"] == RUNNER._package_manifest_sha256(
        payload["package_manifest"]
    )
    manifest, digest, manager, manifest_format = RUNNER._package_manifest_evidence(
        payload,
        "fedora-45",
        required=True,
    )
    assert manifest == payload["package_manifest"]
    assert digest == payload["package_manifest_sha256"]
    assert manager == "dnf"
    assert manifest_format == "rpm-nevra-v1"


def test_guest_result_writer_records_enforcing_selinux_policy(tmp_path: Path) -> None:
    """Record actual enforcing SELinux state independently of package inventory.

    Args:
        tmp_path: Isolated pytest directory.
    """
    completed, result_path = _run_guest_result_writer(
        tmp_path,
        "dar\t0\t2.8.6\t1.fc45\tx86_64\n",
        RUNNER.PASS,
        manifest_format="rpm-nevra-v1",
        selinux_availability="available",
        selinux_mode="enforcing",
        selinux_policy="targeted",
        apparmor_availability="unavailable",
        apparmor_mode="unavailable",
        apparmor_status_tool="unavailable",
        apparmor_current_label="",
        apparmor_profiles_loaded="",
        apparmor_profiles_enforcing="",
        apparmor_profiles_complain="",
    )

    assert completed.returncode == 0, completed.stderr
    payload = json.loads(result_path.read_text(encoding="utf-8"))
    assert payload["mandatory_access_control"] == {
        "selinux": {
            "availability": "available",
            "mode": "enforcing",
            "policy": "targeted",
        },
        "apparmor": {
            "availability": "unavailable",
            "mode": "unavailable",
            "status_tool": "unavailable",
            "current_label": None,
            "profiles": None,
        },
    }


def test_guest_result_writer_rejects_inconsistent_selinux_state(tmp_path: Path) -> None:
    """Reject availability and mode combinations that cannot both be true.

    Args:
        tmp_path: Isolated pytest directory.
    """
    completed, result_path = _run_guest_result_writer(
        tmp_path,
        "acl\t2.3.2-2\tamd64\tii \n",
        RUNNER.PASS,
        selinux_availability="unavailable",
        selinux_mode="enforcing",
    )

    assert completed.returncode != 0
    assert "unavailable SELinux must use unavailable mode" in completed.stderr
    assert not result_path.exists()


def test_guest_result_writer_rejects_apparmor_counts_without_status_tool(
    tmp_path: Path,
) -> None:
    """Reject AppArmor profile counts without supporting status output.

    Args:
        tmp_path: Isolated pytest directory.
    """
    completed, result_path = _run_guest_result_writer(
        tmp_path,
        "acl\t2.3.2-2\tamd64\tii \n",
        RUNNER.PASS,
        apparmor_status_tool="unavailable",
    )

    assert completed.returncode != 0
    assert "profile counts require an available status tool" in completed.stderr
    assert not result_path.exists()


def test_guest_result_writer_malformed_rpm_manifest_fails(tmp_path: Path) -> None:
    """An RPM manifest missing a NEVRA field must fail without evidence.

    Args:
        tmp_path: Isolated pytest directory.
    """
    completed, result_path = _run_guest_result_writer(
        tmp_path,
        "dar\t0\t2.8.5\tx86_64\n",
        RUNNER.PASS,
        manifest_format="rpm-nevra-v1",
    )

    assert completed.returncode != 0
    assert "malformed RPM manifest line 1" in completed.stderr
    assert not result_path.exists()


def test_run_image_launch_progress_is_not_streamed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Multipass cursor animation must not corrupt the controller terminal."""
    result = _run_fake_image(tmp_path, "PASS")

    terminal_output = capsys.readouterr().out
    controller_log = Path(result.result_directory) / "controller-console.log"
    assert "Launching ubuntu-test (test-image) as dar-backup-test-fake..." in terminal_output
    assert "Launched: dar-backup-test-fake" in terminal_output
    assert "\033[2K" not in terminal_output
    assert "\033[2K" in controller_log.read_text(encoding="utf-8")


def test_command_executor_missing_input_file_raises_infrastructure_error(tmp_path: Path) -> None:
    """A missing streamed input must fail before Multipass starts."""
    fake_multipass = _write_fake_multipass(tmp_path / "fake-bin", "PASS")
    executor = RUNNER.CommandExecutor(str(fake_multipass))

    with pytest.raises(RUNNER.InfrastructureError, match="Command input is not a file"):
        executor.run(["transfer", "-", "test:/input"], input_path=tmp_path / "missing.tar")


def test_command_executor_failed_stdout_capture_preserves_destination(tmp_path: Path) -> None:
    """A failed streamed download must not replace an existing destination."""
    fake_multipass = _write_fake_multipass(tmp_path / "fake-bin", "PASS")
    executor = RUNNER.CommandExecutor(str(fake_multipass))
    destination = tmp_path / "result.tar.gz"
    destination.write_bytes(b"existing result")

    result = executor.run_with_stdout_file(["unsupported"], destination)

    assert result.returncode == 99
    assert "unsupported fake multipass arguments" in result.output
    assert destination.read_bytes() == b"existing result"
    assert list(tmp_path.glob(".result.tar.gz.*.tmp")) == []


def test_command_executor_long_running_command_emits_heartbeat(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A quiet guest command must produce host-side liveness messages.

    Args:
        tmp_path: Isolated pytest directory.
        capsys: Captured controller terminal output.

    Returns:
        None.
    """
    log_path = tmp_path / "controller.log"
    executor = RUNNER.CommandExecutor("/usr/bin/bash")

    result = executor.run(
        ["-c", "sleep 0.05"],
        log_path,
        heartbeat_seconds=0.01,
        heartbeat_message="guest test heartbeat",
    )

    assert result.returncode == 0
    assert "guest test heartbeat" in capsys.readouterr().out
    assert "guest test heartbeat" in log_path.read_text(encoding="utf-8")


def test_command_executor_invalid_heartbeat_refuses_command(tmp_path: Path) -> None:
    """A non-positive heartbeat interval must fail before starting a command.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    executor = RUNNER.CommandExecutor("/usr/bin/true")

    with pytest.raises(ValueError, match="positive finite"):
        executor.run([], tmp_path / "controller.log", heartbeat_seconds=0)

    assert not (tmp_path / "controller.log").exists()


def test_command_executor_large_unterminated_output_is_fully_drained(
    tmp_path: Path,
) -> None:
    """A multi-megabyte line must not fill the subprocess output pipe.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    output_bytes = 2 * 1024 * 1024
    log_path = tmp_path / "controller.log"
    executor = RUNNER.CommandExecutor("/usr/bin/head")

    result = executor.run(["-c", str(output_bytes), "/dev/zero"], log_path)

    assert result.returncode == 0
    assert len(result.output.encode("utf-8")) == output_bytes
    assert log_path.stat().st_size >= output_bytes


def test_prune_archived_pytest_json_reports_identical_archive_removes_copy(
    tmp_path: Path,
) -> None:
    """An identical archived report makes its extracted copy redundant.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    content = b'{"exitcode":0,"summary":{"passed":1}}\n'
    result_root = tmp_path / "run"
    report_path = _write_archived_pytest_report(
        result_root / "ubuntu-24.04",
        content,
    )

    removed_count, removed_bytes = RUNNER.prune_archived_pytest_json_reports(
        result_root
    )

    assert removed_count == 1
    assert removed_bytes == len(content)
    assert not report_path.exists()
    assert (result_root / "ubuntu-24.04" / "guest-results.tar.gz").is_file()


def test_prune_archived_pytest_json_reports_mismatch_preserves_all_copies(
    tmp_path: Path,
) -> None:
    """One archive mismatch must preserve every extracted report in the run.

    Args:
        tmp_path: Isolated pytest directory.

    Returns:
        None.
    """
    result_root = tmp_path / "run"
    first_report = _write_archived_pytest_report(
        result_root / "ubuntu-24.04",
        b'{"result":"safe"}\n',
    )
    second_report = _write_archived_pytest_report(
        result_root / "ubuntu-26.04",
        b'{"result":"safe"}\n',
        b'{"result":"evil"}\n',
    )

    with pytest.raises(
        RUNNER.InfrastructureError,
        match="Archived pytest JSON differs",
    ):
        RUNNER.prune_archived_pytest_json_reports(result_root)

    assert first_report.is_file()
    assert second_report.is_file()


def test_prepare_checkout_copies_root_readme_into_v2(tmp_path: Path) -> None:
    """Checkout preparation must replace the generated v2 README."""
    checkout_root = tmp_path / "dar-backup"
    project_dir = checkout_root / "v2"
    (project_dir / "tests").mkdir(parents=True)
    (checkout_root / "README.md").write_text("current root README\n", encoding="utf-8")
    (project_dir / "README.md").write_text("stale generated README\n", encoding="utf-8")
    (project_dir / "pyproject.toml").write_text("[build-system]\n", encoding="utf-8")

    result = subprocess.run(  # noqa: S603 - execute the repository-owned helper.
        ["/usr/bin/bash", str(PREPARE_CHECKOUT), str(checkout_root)],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert (project_dir / "README.md").read_text(encoding="utf-8") == "current root README\n"


def test_prepare_checkout_missing_root_readme_fails(tmp_path: Path) -> None:
    """Checkout preparation must fail when the committed README is absent."""
    checkout_root = tmp_path / "dar-backup"
    project_dir = checkout_root / "v2"
    (project_dir / "tests").mkdir(parents=True)
    (project_dir / "pyproject.toml").write_text("[build-system]\n", encoding="utf-8")

    result = subprocess.run(  # noqa: S603 - execute the repository-owned helper.
        ["/usr/bin/bash", str(PREPARE_CHECKOUT), str(checkout_root)],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 2
    assert "committed root README is missing or empty" in result.stderr


def test_history_record_contains_badge_evidence_without_private_paths(
    tmp_path: Path,
) -> None:
    """Tracked evidence must contain versions and counts but no host paths.

    Args:
        tmp_path: Isolated pytest directory.
    """
    record = _history_record(tmp_path)
    encoded = json.dumps(record)
    image = record["images"][0]

    assert record["schema_version"] == 6
    assert record["passed"] is True
    assert image["guest"]["dar"] == "dar version 2.7.13"
    assert image["guest"]["dar_backup"] == "dar-backup 1.1.12.dev90"
    assert image["guest"]["dar_manager"] == "dar_manager version 1.9.0"
    assert image["guest"]["os_id"] == "ubuntu"
    assert image["guest"]["os_version_id"] == "24.04"
    assert image["expected_catalog_release"] == "24.04 LTS"
    assert image["expected_selinux_mode"] == "unavailable"
    assert image["expected_apparmor_mode"] == "enabled"
    assert image["guest"]["package_manifest"] == {
        "acl:amd64": "2.3.2-2",
        "dar:amd64": "2.7.13-2",
    }
    assert image["guest"]["package_manifest_sha256"] == (
        RUNNER._package_manifest_sha256(image["guest"]["package_manifest"])
    )
    assert image["guest"]["package_manager"] == "apt"
    assert image["guest"]["package_manifest_format"] == "dpkg-query-v1"
    assert image["guest"]["environment_adjustments"] == []
    assert image["checks"]["restoretest"] == {
        "mode": "percentage+all-slices",
        "dataset": {
            "files": 1_000,
            "bytes": 2_588_250_939,
            "sha256": "b" * 64,
        },
        "percentage": {
            "requested_percent": 10,
            "selected_files": 100,
            "restored_files": 100,
            "verified_files": 100,
        },
        "slice_coverage": {
            "requested_percent": 1,
            "selected_files": 11,
            "restored_files": 11,
            "verified_files": 11,
        },
        "slices": {
            "physical": [1, 2, 3, 4, 5],
            "predicted": [1, 2, 3, 4, 5],
            "extracted": [1, 2, 3, 4, 5],
            "verified": [1, 2, 3, 4, 5],
        },
        "verification_failures": 0,
    }
    assert image["guest"]["mandatory_access_control"] == {
        "selinux": {
            "availability": "unavailable",
            "mode": "unavailable",
            "policy": None,
        },
        "apparmor": {
            "availability": "available",
            "mode": "enabled",
            "status_tool": "available",
            "current_label": "unconfined",
            "profiles": {
                "loaded": 10,
                "enforcing": 9,
                "complain": 1,
            },
        },
    }
    assert image["checks"]["mypy"]["status"] == "passed"
    assert image["checks"]["mypy"]["version"] == "mypy 2.3.1 (compiled: yes)"
    assert image["checks"]["mypy"]["checks"]["enabled_error_codes"] == [
        "arg-type",
        "assignment",
    ]
    assert image["checks"]["mypy"]["checks"]["module_overrides"]["inputimeout"] == {
        "disable_error_code": [],
        "enable_error_code": [],
        "ignore_missing_imports": True,
    }
    assert image["checks"]["mypy"]["summary"]["errors"] == 0
    assert image["image_release"] == "24.04 LTS"
    assert image["image_sha256"] == "a" * 64
    assert image["checks"]["pytest"]["summary"]["passed"] == 1548
    assert image["checks"]["pytest"]["duration_seconds"] == 1200.125
    assert image["checks"]["pytest"]["skips"] == [
        {
            "test": "tests/test_a.py::test_kernel_feature",
            "reason": "kernel feature is unavailable",
        },
        {
            "test": "tests/test_z.py::test_optional_binary",
            "reason": "optional binary is unavailable",
        },
    ]
    assert "private-host-path" not in encoded
    assert "/home/" not in encoded
    assert "/mnt/" not in encoded
    assert "dar-backup-test-2404" not in encoded


def test_history_record_restoretest_dataset_mismatch_raises(tmp_path: Path) -> None:
    """Guest restore evidence must match the host-generated dataset identity.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    mismatched_dataset = replace(
        _history_restoretest_dataset(tmp_path),
        sha256="c" * 64,
    )

    with pytest.raises(ValueError, match="does not match the host dataset"):
        RUNNER.build_history_record(
            run_id="run-restoretest-dataset-mismatch",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
            restoretest_dataset=mismatched_dataset,
        )


def test_history_record_restoretest_incomplete_verification_raises(
    tmp_path: Path,
) -> None:
    """A selected restore-test file without verification must fail evidence.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    artifact_path = (
        Path(result.result_directory)
        / "restoretest-catalog"
        / "large-vm-restoretest.json"
    )
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    artifact["percentage"]["verified_files"] = 99
    artifact_path.write_text(json.dumps(artifact), encoding="utf-8")

    with pytest.raises(ValueError, match="failure count.*expected 1"):
        RUNNER.build_history_record(
            run_id="run-restoretest-incomplete",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
            restoretest_dataset=_history_restoretest_dataset(tmp_path),
        )


def test_history_record_restoretest_slice_gap_raises(tmp_path: Path) -> None:
    """Incomplete verified slice coverage must fail evidence generation.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    artifact_path = (
        Path(result.result_directory)
        / "restoretest-catalog"
        / "large-vm-restoretest.json"
    )
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    artifact["slices"]["verified"] = [1, 2, 3, 4]
    artifact_path.write_text(json.dumps(artifact), encoding="utf-8")

    with pytest.raises(ValueError, match="does not cover all physical slices"):
        RUNNER.build_history_record(
            run_id="run-restoretest-slice-gap",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
            restoretest_dataset=_history_restoretest_dataset(tmp_path),
        )


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (None, "Missing dar-backup version"),
        ("unexpected version output", "Invalid dar-backup version"),
    ],
)
def test_history_record_invalid_dar_backup_version_raises(
    tmp_path: Path,
    value: str | None,
    message: str,
) -> None:
    """Reject missing or malformed application-version evidence.

    Args:
        tmp_path: Isolated pytest directory.
        value: Replacement version value, or ``None`` to remove the field.
        message: Expected validation-error fragment.
    """
    spec, result = _history_inputs(tmp_path)
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    if value is None:
        guest.pop("dar_backup")
    else:
        guest["dar_backup"] = value
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    with pytest.raises(ValueError, match=message):
        RUNNER.build_history_record(
            run_id="run-invalid-dar-backup-version",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_restoretest_dar_branch_validation_accepts_2_7_and_2_8() -> None:
    """Accept explicit compatibility evidence spanning both DAR branches."""
    RUNNER._require_restoretest_dar_branches(
        [
            {"label": "older", "guest": {"dar": "dar version 2.7.21"}},
            {"label": "newer", "guest": {"dar": "dar version 2.8.6"}},
        ]
    )


def test_restoretest_dar_branch_validation_rejects_missing_branch() -> None:
    """Reject a multi-image matrix that merely repeats one DAR branch."""
    with pytest.raises(ValueError, match="required DAR branch.*2.8"):
        RUNNER._require_restoretest_dar_branches(
            [
                {"label": "older-a", "guest": {"dar": "dar version 2.7.13"}},
                {"label": "older-b", "guest": {"dar": "dar version 2.7.21"}},
            ]
        )
def test_history_record_skip_count_mismatch_raises(tmp_path: Path) -> None:
    """Every summarized skip must have corresponding named evidence.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    report_path = next(
        (Path(result.result_directory) / "pytest").glob(
            "dar-backup-*__pytest-*.json"
        )
    )
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["tests"].pop()
    report_path.write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="skip detail count 1 does not match summary count 2"):
        RUNNER.build_history_record(
            run_id="run-missing-skip",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_contains_pytest_failure_and_error_details(
    tmp_path: Path,
) -> None:
    """Failures from calls, setup, and collection must remain distinguishable.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    report_path = next(
        (Path(result.result_directory) / "pytest").glob(
            "dar-backup-*__pytest-*.json"
        )
    )
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["exitcode"] = 1
    report["summary"]["passed"] -= 2
    report["summary"]["failed"] = 1
    report["summary"]["error"] = 1
    report["tests"].extend(
        [
            {
                "nodeid": "tests/test_backup.py::test_archive_created",
                "outcome": "failed",
                "setup": {"outcome": "passed"},
                "call": {
                    "outcome": "failed",
                    "crash": {
                        "path": "tests/test_backup.py",
                        "lineno": 42,
                        "message": "AssertionError: archive was not created",
                    },
                    "longrepr": "full traceback must not enter JSONL",
                },
                "teardown": {"outcome": "passed"},
            },
            {
                "nodeid": "tests/test_config.py::test_load_config",
                "outcome": "error",
                "setup": {
                    "outcome": "failed",
                    "crash": {
                        "path": "tests/conftest.py",
                        "lineno": 17,
                        "message": (
                            "FileNotFoundError: /tmp/pytest-of-ubuntu/pytest-44/"
                            "test_load_config0/fixture config is missing"
                        ),
                    },
                    "longrepr": "full setup traceback must not enter JSONL",
                },
                "teardown": {"outcome": "passed"},
            },
            {
                "nodeid": "tests/test_expected.py::test_known_problem",
                "outcome": "xfailed",
                "setup": {"outcome": "passed"},
                "call": {
                    "outcome": "failed",
                    "crash": {
                        "path": "tests/test_expected.py",
                        "lineno": 8,
                        "message": "AssertionError: expected failure",
                    },
                },
                "teardown": {"outcome": "passed"},
            },
        ]
    )
    report["collectors"] = [
        {
            "nodeid": "tests/test_import_error.py",
            "outcome": "failed",
            "result": [],
            "longrepr": (
                "tests/test_import_error.py:1: in <module>\n"
                "ImportError: optional test module could not be imported"
            ),
        }
    ]
    report_path.write_text(json.dumps(report), encoding="utf-8")
    result = replace(result, status=RUNNER.TEST_FAILED, guest_status=RUNNER.TEST_FAILED, exit_code=1)
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    guest.update({"status": "TEST_FAILED", "exit_code": 1})
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    record = RUNNER.build_history_record(
        run_id="run-pytest-failures",
        started_at="2026-09-30T10:00:00Z",
        finished_at="2026-09-30T10:20:01Z",
        mode="full",
        application_commit="a" * 40,
        orchestration_commit="a" * 40,
        specs=[spec],
        results=[result],
        completed=True,
        aborted_phase=None,
        exit_code=1,
    )

    assert record["images"][0]["checks"]["pytest"]["failures"] == [
        {
            "test": "tests/test_backup.py::test_archive_created",
            "phase": "call",
            "kind": "failure",
            "message": "AssertionError: archive was not created",
        },
        {
            "test": "tests/test_config.py::test_load_config",
            "phase": "setup",
            "kind": "error",
            "message": (
                "FileNotFoundError: <pytest-tmp>/test_load_config0/"
                "fixture config is missing"
            ),
        },
        {
            "test": "tests/test_import_error.py",
            "phase": "collection",
            "kind": "collection_error",
            "message": "ImportError: optional test module could not be imported",
        },
    ]
    assert "full traceback" not in json.dumps(record)
    assert "test_known_problem" not in json.dumps(
        record["images"][0]["checks"]["pytest"]["failures"]
    )


def test_history_record_pytest_failure_count_mismatch_raises(tmp_path: Path) -> None:
    """Missing pytest failure details must fail evidence generation.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    report_path = next(
        (Path(result.result_directory) / "pytest").glob(
            "dar-backup-*__pytest-*.json"
        )
    )
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["summary"]["failed"] = 1
    report_path.write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(
        ValueError,
        match="failure detail count 0 does not match summary count 1",
    ):
        RUNNER.build_history_record(
            run_id="run-missing-pytest-failure",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_modified_mypy_checks_raises(tmp_path: Path) -> None:
    """Mypy check configuration must match its canonical digest.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    report_path = Path(result.result_directory) / "pytest" / "mypy.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["checks"]["options"]["strict_optional"] = False
    report_path.write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="mypy checks SHA-256 mismatch"):
        RUNNER.build_history_record(
            run_id="run-modified-mypy-checks",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_missing_mypy_report_raises(tmp_path: Path) -> None:
    """A completed guest result must include its mypy evidence artifact.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    report_path = Path(result.result_directory) / "pytest" / "mypy.json"
    report_path.unlink()

    with pytest.raises(ValueError, match="has no mypy evidence"):
        RUNNER.build_history_record(
            run_id="run-missing-mypy-report",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_mypy_diagnostic_count_mismatch_raises(tmp_path: Path) -> None:
    """Mypy summary counts must agree with the diagnostic detail.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    report_path = Path(result.result_directory) / "pytest" / "mypy.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["summary"]["notes"] = 1
    report_path.write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="diagnostic counts do not match summary"):
        RUNNER.build_history_record(
            run_id="run-invalid-mypy-summary",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_passing_image_without_digest_raises(tmp_path: Path) -> None:
    """Successful evidence must never omit immutable image provenance.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    result_without_provenance = replace(
        result,
        image_release=None,
        image_sha256=None,
    )

    with pytest.raises(ValueError, match="has no source-image provenance"):
        RUNNER.build_history_record(
            run_id="run-missing-image-digest",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result_without_provenance],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_modified_package_manifest_raises(tmp_path: Path) -> None:
    """A package version changed without a matching digest must fail closed.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    guest["package_manifest"]["dar:amd64"] = "unexpected-version"
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    with pytest.raises(ValueError, match="Package manifest SHA-256 mismatch"):
        RUNNER.build_history_record(
            run_id="run-modified-package-manifest",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_invalid_environment_adjustment_raises(tmp_path: Path) -> None:
    """Unstructured environment exceptions must fail evidence validation.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    guest["environment_adjustments"] = ["arbitrary adjustment text"]
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid environment adjustment"):
        RUNNER.build_history_record(
            run_id="run-invalid-environment-adjustment",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_accepts_expected_enforcing_selinux(tmp_path: Path) -> None:
    """Retain validated enforcing-mode and policy evidence in schema v4.

    Args:
        tmp_path: Isolated pytest directory.
    """
    original_spec, result = _history_inputs(tmp_path)
    spec = replace(
        original_spec,
        expected_selinux_mode="enforcing",
        expected_apparmor_mode="unavailable",
    )
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    guest["mandatory_access_control"] = {
        "selinux": {
            "availability": "available",
            "mode": "enforcing",
            "policy": "targeted",
        },
        "apparmor": {
            "availability": "unavailable",
            "mode": "unavailable",
            "status_tool": "unavailable",
            "current_label": None,
            "profiles": None,
        },
    }
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    record = RUNNER.build_history_record(
        run_id="run-enforcing-selinux",
        started_at="2026-09-30T10:00:00Z",
        finished_at="2026-09-30T10:20:01Z",
        mode="full",
        application_commit="a" * 40,
        orchestration_commit="a" * 40,
        specs=[spec],
        results=[result],
        completed=True,
        aborted_phase=None,
        exit_code=0,
        restoretest_dataset=_history_restoretest_dataset(tmp_path),
    )

    assert record["images"][0]["guest"]["mandatory_access_control"] == (
        guest["mandatory_access_control"]
    )


def test_history_record_accepts_expected_enabled_apparmor(tmp_path: Path) -> None:
    """Retain AppArmor evidence while marking SELinux unavailable.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)

    record = RUNNER.build_history_record(
        run_id="run-enabled-apparmor",
        started_at="2026-09-30T10:00:00Z",
        finished_at="2026-09-30T10:20:01Z",
        mode="full",
        application_commit="a" * 40,
        orchestration_commit="a" * 40,
        specs=[spec],
        results=[result],
        completed=True,
        aborted_phase=None,
        exit_code=0,
        restoretest_dataset=_history_restoretest_dataset(tmp_path),
    )

    mac = record["images"][0]["guest"]["mandatory_access_control"]
    assert mac["selinux"] == {
        "availability": "unavailable",
        "mode": "unavailable",
        "policy": None,
    }
    assert mac["apparmor"]["availability"] == "available"
    assert mac["apparmor"]["mode"] == "enabled"


def test_history_record_unexpected_selinux_mode_raises(tmp_path: Path) -> None:
    """Fail evidence validation when runtime mode differs from image policy.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    guest["mandatory_access_control"] = {
        "selinux": {
            "availability": "available",
            "mode": "permissive",
            "policy": "targeted",
        },
        "apparmor": {
            "availability": "unavailable",
            "mode": "unavailable",
            "status_tool": "unavailable",
            "current_label": None,
            "profiles": None,
        },
    }
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    with pytest.raises(ValueError, match="SELinux mode.*expected"):
        RUNNER.build_history_record(
            run_id="run-unexpected-selinux",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_malformed_selinux_evidence_raises(tmp_path: Path) -> None:
    """Reject incomplete SELinux objects instead of guessing missing state.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    guest["mandatory_access_control"] = {
        "selinux": {
            "availability": "unavailable",
            "mode": "unavailable",
        },
        "apparmor": {
            "availability": "available",
            "mode": "enabled",
            "status_tool": "available",
            "current_label": "unconfined",
            "profiles": None,
        },
    }
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    with pytest.raises(TypeError, match="SELinux evidence is invalid"):
        RUNNER.build_history_record(
            run_id="run-malformed-selinux",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_accepts_no_mac_system_available(tmp_path: Path) -> None:
    """Accept an explicit environment where neither MAC system is available.

    Args:
        tmp_path: Isolated pytest directory.
    """
    original_spec, result = _history_inputs(tmp_path)
    spec = replace(original_spec, expected_apparmor_mode="unavailable")
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    guest["mandatory_access_control"] = {
        "selinux": {
            "availability": "unavailable",
            "mode": "unavailable",
            "policy": None,
        },
        "apparmor": {
            "availability": "unavailable",
            "mode": "unavailable",
            "status_tool": "unavailable",
            "current_label": None,
            "profiles": None,
        },
    }
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    record = RUNNER.build_history_record(
        run_id="run-no-mac-system",
        started_at="2026-09-30T10:00:00Z",
        finished_at="2026-09-30T10:20:01Z",
        mode="full",
        application_commit="a" * 40,
        orchestration_commit="a" * 40,
        specs=[spec],
        results=[result],
        completed=True,
        aborted_phase=None,
        exit_code=0,
        restoretest_dataset=_history_restoretest_dataset(tmp_path),
    )

    mac = record["images"][0]["guest"]["mandatory_access_control"]
    assert mac["selinux"]["availability"] == "unavailable"
    assert mac["apparmor"]["availability"] == "unavailable"


def test_history_record_both_mac_systems_active_raises(tmp_path: Path) -> None:
    """Reject contradictory runtime evidence with both MAC systems active.

    Args:
        tmp_path: Isolated pytest directory.
    """
    original_spec, result = _history_inputs(tmp_path)
    spec = replace(original_spec, expected_selinux_mode="permissive")
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    guest["mandatory_access_control"]["selinux"] = {
        "availability": "available",
        "mode": "permissive",
        "policy": "targeted",
    }
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    with pytest.raises(ValueError, match="requires AppArmor unavailable"):
        RUNNER.build_history_record(
            run_id="run-both-mac-active",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_apparmor_profiles_without_status_tool_raises(
    tmp_path: Path,
) -> None:
    """Reject profile counts that cannot have come from a status tool.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    guest["mandatory_access_control"]["apparmor"]["status_tool"] = "unavailable"
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    with pytest.raises(ValueError, match="profile counts require"):
        RUNNER.build_history_record(
            run_id="run-impossible-apparmor-counts",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_completed_without_all_images_raises(
    tmp_path: Path,
) -> None:
    """A completed matrix cannot omit a configured image result.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, _result = _history_inputs(tmp_path)

    with pytest.raises(ValueError, match="one result per image"):
        RUNNER.build_history_record(
            run_id="run-incomplete",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:01:00Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_history_record_guest_commit_mismatch_raises(tmp_path: Path) -> None:
    """Evidence from a different guest revision must fail closed.

    Args:
        tmp_path: Isolated pytest directory.
    """
    spec, result = _history_inputs(tmp_path)
    guest_path = Path(result.result_directory) / "result.json"
    guest = json.loads(guest_path.read_text(encoding="utf-8"))
    guest["application_commit"] = "b" * 40
    guest_path.write_text(json.dumps(guest), encoding="utf-8")

    with pytest.raises(ValueError, match="application_commit.*does not match"):
        RUNNER.build_history_record(
            run_id="run-mismatch",
            started_at="2026-09-30T10:00:00Z",
            finished_at="2026-09-30T10:20:01Z",
            mode="full",
            application_commit="a" * 40,
            orchestration_commit="a" * 40,
            specs=[spec],
            results=[result],
            completed=True,
            aborted_phase=None,
            exit_code=0,
        )


def test_append_jsonl_record_preserves_one_compact_object_per_line(
    tmp_path: Path,
) -> None:
    """Repeated durable appends must remain independent valid JSON records.

    Args:
        tmp_path: Isolated pytest directory.
    """
    history_path = tmp_path / "doc" / "test-report" / "vm-matrix-results.jsonl"
    first = _history_record(tmp_path / "first", run_id="run-1")
    second = _history_record(tmp_path / "second", run_id="run-2")

    RUNNER.append_jsonl_record(history_path, first)
    RUNNER.append_jsonl_record(history_path, second)

    lines = history_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert [json.loads(line)["run_id"] for line in lines] == ["run-1", "run-2"]
    assert all("\n" not in line for line in lines)


def test_append_jsonl_record_malformed_history_is_not_modified(
    tmp_path: Path,
) -> None:
    """Malformed canonical evidence must fail closed without another append.

    Args:
        tmp_path: Isolated pytest directory.
    """
    history_path = tmp_path / "vm-matrix-results.jsonl"
    original = "{broken-json\n"
    history_path.write_text(original, encoding="utf-8")

    with pytest.raises(ValueError, match="Malformed JSONL history"):
        RUNNER.append_jsonl_record(history_path, _history_record(tmp_path / "run"))

    assert history_path.read_text(encoding="utf-8") == original


def test_append_jsonl_record_concurrent_writers_do_not_interleave(
    tmp_path: Path,
) -> None:
    """File locking must preserve every concurrently appended evidence record.

    Args:
        tmp_path: Isolated pytest directory.
    """
    history_path = tmp_path / "vm-matrix-results.jsonl"
    records = [
        _history_record(tmp_path / f"run-{index}", run_id=f"run-{index}")
        for index in range(20)
    ]

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(
            executor.map(
                lambda record: RUNNER.append_jsonl_record(history_path, record),
                records,
            )
        )

    stored = [
        json.loads(line)
        for line in history_path.read_text(encoding="utf-8").splitlines()
    ]
    assert {record["run_id"] for record in stored} == {
        record["run_id"] for record in records
    }


def test_render_vm_matrix_presentation_passing_full_record_returns_green_outputs(
    tmp_path: Path,
) -> None:
    """A passing full matrix must produce matching green public results.

    Args:
        tmp_path: Isolated pytest directory.
    """
    record = _history_record(tmp_path)

    badge = RUNNER.render_vm_matrix_badge(record)
    readme_block = RUNNER.render_vm_matrix_readme_block(record)

    assert badge == {
        "schemaVersion": 1,
        "label": "Linux VM matrix",
        "message": "Ubuntu 24.04 passing",
        "color": "brightgreen",
        "isError": False,
    }
    assert "**Latest full VM matrix:** PASS" in readme_block
    assert (
        "| Ubuntu 24.04.5 LTS | 1.1.12.dev90 | 3.12.3 | 2.7.13 | 0.8.1 |"
        in readme_block
    )
    assert "1548 passed, 2 skipped, 0 failed | PASS | PASS |" in readme_block
    assert "Each VM uses 2 vCPUs, 4G RAM, and a 30G virtual disk." in readme_block
    assert readme_block.count(RUNNER._README_RESULTS_BEGIN) == 1
    assert readme_block.count(RUNNER._README_RESULTS_END) == 1


def test_render_vm_matrix_presentation_three_distributions_all_gate_status(
    tmp_path: Path,
) -> None:
    """Fedora must appear in presentation and prevent green when it fails.

    Args:
        tmp_path: Isolated pytest directory.
    """
    record = _history_record(tmp_path)
    ubuntu_24 = record["images"][0]
    ubuntu_26 = json.loads(json.dumps(ubuntu_24))
    ubuntu_26.update(
        {
            "label": "ubuntu-26.04",
            "distribution": "Ubuntu",
            "expected_version_id": "26.04",
        }
    )
    ubuntu_26["guest"]["os_release"] = "Ubuntu 26.04.1 LTS"
    fedora = json.loads(json.dumps(ubuntu_24))
    fedora.update(
        {
            "label": "fedora-45",
            "distribution": "Fedora",
            "expected_version_id": "45",
        }
    )
    fedora["guest"]["os_release"] = "Fedora Linux 45 (Cloud Edition)"
    record["images"] = [ubuntu_24, ubuntu_26, fedora]

    passing_badge = RUNNER.render_vm_matrix_badge(record)
    passing_readme = RUNNER.render_vm_matrix_readme_block(record)

    assert passing_badge["message"] == "Ubuntu 24.04 + Ubuntu 26.04 + Fedora 45 passing"
    assert "| Fedora Linux 45 (Cloud Edition) |" in passing_readme
    assert "| Distribution | dar-backup | Python | DAR | PAR2 |" in passing_readme

    record["passed"] = False
    record["exit_code"] = 1
    fedora["status"] = RUNNER.TEST_FAILED
    fedora["checks"]["pytest"]["status"] = "failed"
    fedora["checks"]["pytest"]["exit_code"] = 1

    failing_badge = RUNNER.render_vm_matrix_badge(record)

    assert failing_badge["color"] == "red"
    assert failing_badge["isError"] is True


def test_render_vm_matrix_presentation_failed_full_record_returns_red_outputs(
    tmp_path: Path,
) -> None:
    """A failed full matrix must replace a stale passing public status.

    Args:
        tmp_path: Isolated pytest directory.
    """
    record = _history_record(tmp_path)
    record["passed"] = False
    record["exit_code"] = 1
    image = record["images"][0]
    image["status"] = RUNNER.TEST_FAILED
    image["checks"]["pytest"]["summary"]["passed"] = 1547
    image["checks"]["pytest"]["summary"]["failed"] = 1

    badge = RUNNER.render_vm_matrix_badge(record)
    readme_block = RUNNER.render_vm_matrix_readme_block(record)

    assert badge["message"] == "Ubuntu 24.04 tests failing"
    assert badge["color"] == "red"
    assert badge["isError"] is True
    assert "**Latest full VM matrix:** TEST FAILURE" in readme_block
    assert "1547 passed, 2 skipped, 1 failed" in readme_block
    assert "TEST FAILED" in readme_block


def test_render_vm_matrix_presentation_incomplete_record_returns_orange_status(
    tmp_path: Path,
) -> None:
    """An incomplete matrix must expose an infrastructure failure publicly.

    Args:
        tmp_path: Isolated pytest directory.
    """
    record = _history_record(tmp_path)
    record["completed"] = False
    record["passed"] = False
    record["exit_code"] = 2
    image = record["images"][0]
    image["status"] = RUNNER.INFRASTRUCTURE_FAILED
    image["guest"]["dar_backup"] = "unavailable"
    image["guest"]["dar"] = "unavailable"
    image["guest"]["par2"] = "unavailable"
    image["checks"] = None

    badge = RUNNER.render_vm_matrix_badge(record)
    readme_block = RUNNER.render_vm_matrix_readme_block(record)

    assert badge["message"] == "matrix infrastructure failure"
    assert badge["color"] == "orange"
    assert "**Latest full VM matrix:** INFRASTRUCTURE FAILURE" in readme_block
    assert (
        "| Ubuntu 24.04.5 LTS | not available | 3.12.3 | not available | "
        "not available | not run | not run | INFRASTRUCTURE FAILED |"
        in readme_block
    )


def test_publish_vm_matrix_presentation_valid_markers_updates_only_generated_block(
    tmp_path: Path,
) -> None:
    """Publishing must preserve all README content outside the marker pair.

    Args:
        tmp_path: Isolated pytest directory.
    """
    record = _history_record(tmp_path / "evidence")
    readme_path = tmp_path / "README.md"
    badge_path = tmp_path / "reports" / "vm-matrix-badge.json"
    readme_path.write_text(
        "# Before\n\n"
        f"{RUNNER._README_RESULTS_BEGIN}\nold results\n{RUNNER._README_RESULTS_END}\n\n"
        "# After\n",
        encoding="utf-8",
    )

    RUNNER.publish_vm_matrix_presentation(record, readme_path, badge_path)
    first_render = readme_path.read_text(encoding="utf-8")
    RUNNER.publish_vm_matrix_presentation(record, readme_path, badge_path)

    assert first_render.startswith("# Before\n\n")
    assert first_render.endswith("\n\n# After\n")
    assert readme_path.read_text(encoding="utf-8") == first_render
    assert json.loads(badge_path.read_text(encoding="utf-8"))["color"] == "brightgreen"
    assert stat.S_IMODE(badge_path.stat().st_mode) == 0o644


@pytest.mark.parametrize(
    "readme_content",
    [
        "# No markers\n",
        f"{RUNNER._README_RESULTS_END}\ncontent\n{RUNNER._README_RESULTS_BEGIN}\n",
        (
            f"{RUNNER._README_RESULTS_BEGIN}\nfirst\n{RUNNER._README_RESULTS_END}\n"
            f"{RUNNER._README_RESULTS_BEGIN}\nsecond\n{RUNNER._README_RESULTS_END}\n"
        ),
    ],
)
def test_publish_vm_matrix_presentation_invalid_markers_preserves_readme(
    tmp_path: Path,
    readme_content: str,
) -> None:
    """Invalid generated markers must fail without changing the README.

    Args:
        tmp_path: Isolated pytest directory.
        readme_content: Malformed README marker arrangement.
    """
    record = _history_record(tmp_path / "evidence")
    readme_path = tmp_path / "README.md"
    badge_path = tmp_path / "vm-matrix-badge.json"
    readme_path.write_text(readme_content, encoding="utf-8")

    with pytest.raises(ValueError, match="marker"):
        RUNNER.publish_vm_matrix_presentation(record, readme_path, badge_path)

    assert readme_path.read_text(encoding="utf-8") == readme_content
    assert not badge_path.exists()


def test_read_latest_full_history_record_newer_non_full_record_keeps_full_result(
    tmp_path: Path,
) -> None:
    """A newer smoke record must not replace the public full-suite result.

    Args:
        tmp_path: Isolated pytest directory.
    """
    history_path = tmp_path / "vm-matrix-results.jsonl"
    full_record = _history_record(tmp_path / "full", run_id="full-run")
    smoke_record = json.loads(json.dumps(full_record))
    smoke_record["run_id"] = "smoke-run"
    smoke_record["mode"] = "smoke"
    history_path.write_text(
        json.dumps(full_record) + "\n" + json.dumps(smoke_record) + "\n",
        encoding="utf-8",
    )

    latest = RUNNER.read_latest_full_history_record(history_path)

    assert latest["run_id"] == "full-run"


def test_read_latest_full_history_record_schema_v2_remains_readable(
    tmp_path: Path,
) -> None:
    """Presentation refresh must continue to consume historical schema-v2 records.

    Args:
        tmp_path: Isolated pytest directory.
    """
    history_path = tmp_path / "vm-matrix-results.jsonl"
    historical = _history_record(tmp_path / "historical", run_id="schema-v2-run")
    historical["schema_version"] = 2
    for image in historical["images"]:
        image.pop("distribution", None)
        image.pop("expected_os_id", None)
        image.pop("expected_version_id", None)
        image.pop("expected_catalog_release", None)
        image.pop("expected_selinux_mode", None)
        image.pop("expected_apparmor_mode", None)
        image.pop("provisioner", None)
        guest = image.get("guest")
        if isinstance(guest, dict):
            guest.pop("dar_backup", None)
            guest.pop("os_id", None)
            guest.pop("os_version_id", None)
            guest.pop("package_manager", None)
            guest.pop("package_manifest_format", None)
            guest.pop("environment_adjustments", None)
            guest.pop("mandatory_access_control", None)
    history_path.write_text(json.dumps(historical) + "\n", encoding="utf-8")

    latest = RUNNER.read_latest_full_history_record(history_path)
    badge = RUNNER.render_vm_matrix_badge(latest)

    assert latest["run_id"] == "schema-v2-run"
    assert badge["message"] == "Ubuntu 24.04 passing"


def test_read_latest_full_history_record_schema_v3_remains_readable(
    tmp_path: Path,
) -> None:
    """Presentation refresh must continue to consume schema-v3 history.

    Args:
        tmp_path: Isolated pytest directory.
    """
    history_path = tmp_path / "vm-matrix-results.jsonl"
    historical = _history_record(tmp_path / "historical", run_id="schema-v3-run")
    historical["schema_version"] = 3
    for image in historical["images"]:
        image.pop("expected_selinux_mode", None)
        image.pop("expected_apparmor_mode", None)
        guest = image.get("guest")
        if isinstance(guest, dict):
            guest.pop("dar_backup", None)
            guest.pop("mandatory_access_control", None)
    history_path.write_text(json.dumps(historical) + "\n", encoding="utf-8")

    latest = RUNNER.read_latest_full_history_record(history_path)
    badge = RUNNER.render_vm_matrix_badge(latest)

    assert latest["run_id"] == "schema-v3-run"
    assert badge["message"] == "Ubuntu 24.04 passing"


def test_read_latest_full_history_record_schema_v4_shows_unrecorded_version(
    tmp_path: Path,
) -> None:
    """Schema-v4 presentation must identify absent version evidence explicitly.

    Args:
        tmp_path: Isolated pytest directory.
    """
    history_path = tmp_path / "vm-matrix-results.jsonl"
    historical = _history_record(tmp_path / "historical", run_id="schema-v4-run")
    historical["schema_version"] = 4
    for image in historical["images"]:
        guest = image.get("guest")
        if isinstance(guest, dict):
            guest.pop("dar_backup", None)
    history_path.write_text(json.dumps(historical) + "\n", encoding="utf-8")

    latest = RUNNER.read_latest_full_history_record(history_path)
    readme = RUNNER.render_vm_matrix_readme_block(latest)

    assert latest["run_id"] == "schema-v4-run"
    assert "| Ubuntu 24.04.5 LTS | not recorded | 3.12.3 |" in readme


def test_read_latest_full_history_record_schema_v5_remains_readable(
    tmp_path: Path,
) -> None:
    """Presentation refresh must accept schema-v5 records without restore metrics.

    Args:
        tmp_path: Isolated pytest directory.
    """
    history_path = tmp_path / "vm-matrix-results.jsonl"
    historical = _history_record(tmp_path / "historical", run_id="schema-v5-run")
    historical["schema_version"] = 5
    for image in historical["images"]:
        checks = image.get("checks")
        if isinstance(checks, dict):
            checks.pop("restoretest", None)
    history_path.write_text(json.dumps(historical) + "\n", encoding="utf-8")

    latest = RUNNER.read_latest_full_history_record(history_path)
    badge = RUNNER.render_vm_matrix_badge(latest)

    assert latest["run_id"] == "schema-v5-run"
    assert badge["message"] == "Ubuntu 24.04 passing"


def test_main_refresh_presentation_valid_history_updates_outputs_without_vm(
    tmp_path: Path,
) -> None:
    """Presentation-only refresh must not require Multipass or SSD preflight.

    Args:
        tmp_path: Isolated pytest directory.
    """
    source_root = tmp_path / "checkout"
    history_path = source_root / "v2" / "doc" / "test-report" / "vm-matrix-results.jsonl"
    history_path.parent.mkdir(parents=True)
    record = _history_record(tmp_path / "evidence", run_id="refresh-run")
    history_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    readme_path = source_root / "README.md"
    readme_path.write_text(
        f"before\n{RUNNER._README_RESULTS_BEGIN}\nold\n{RUNNER._README_RESULTS_END}\nafter\n",
        encoding="utf-8",
    )

    exit_code = RUNNER.main(["--source", str(source_root), "--refresh-presentation"])

    assert exit_code == 0
    assert "Latest full VM matrix" in readme_path.read_text(encoding="utf-8")
    badge_path = source_root / "v2" / "doc" / "test-report" / "vm-matrix-badge.json"
    assert json.loads(badge_path.read_text(encoding="utf-8"))["message"] == "Ubuntu 24.04 passing"


def test_should_publish_vm_matrix_presentation_completed_full_run_returns_true() -> None:
    """A persisted and completed full run may replace published status.

    Returns:
        None.
    """
    assert RUNNER.should_publish_vm_matrix_presentation({"schema_version": 5}, "full", True)


def test_should_publish_vm_matrix_presentation_interrupted_run_returns_false() -> None:
    """An interrupted full run must not attempt presentation publication.

    Returns:
        None.
    """
    assert not RUNNER.should_publish_vm_matrix_presentation(
        {"schema_version": 5},
        "full",
        False,
    )
