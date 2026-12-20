"""Real-DAR integration tests for the standalone archive-verification tool."""

# Ruff's S101 rule is inappropriate for pytest, where assertions are the test API.
# ruff: noqa: S101

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

import pytest

from dar_backup.archive_verification import main

pytestmark = [pytest.mark.integration, pytest.mark.slow]


def _require_dar() -> str:
    """Return the DAR executable or skip when DAR is unavailable.

    Returns:
        Absolute path to the DAR executable.
    """
    dar_path = shutil.which("dar")
    if dar_path is None:
        pytest.skip("dar is required for archive-verification integration tests")
    return dar_path


def _create_archive(source_dir: Path, archive_base: Path) -> None:
    """Create a small multi-slice DAR archive from a test source directory.

    Args:
        source_dir: Directory whose contents should be archived.
        archive_base: Archive base path without a slice suffix.

    Returns:
        None.

    Raises:
        RuntimeError: If DAR cannot create the archive.
    """
    archive_base.parent.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(  # noqa: S603 -- fixed executable and test-owned paths
        [
            _require_dar(),
            "-c",
            str(archive_base),
            "-R",
            str(source_dir),
            "-s",
            "2K",
            "-N",
            "-Q",
        ],
        capture_output=True,
        check=False,
        text=True,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"DAR archive creation failed for '{archive_base}': {completed.stderr}"
        )


def _write_source_files(
    source_dir: Path,
    files: dict[str, bytes],
) -> None:
    """Create regular files below a source directory.

    Args:
        source_dir: Existing root directory.
        files: Relative path to byte content mapping.

    Returns:
        None.

    Raises:
        OSError: If a file cannot be created or written.
    """
    for relative_path, content in files.items():
        target = source_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)


def _run_tool(
    capsys: pytest.CaptureFixture[str],
    arguments: Sequence[str],
) -> tuple[int, dict[str, Any], str, str]:
    """Run the tool in-process and parse its JSON summary.

    Args:
        capsys: Pytest output capture fixture.
        arguments: CLI arguments passed to the tool.

    Returns:
        Exit code, parsed summary, raw stdout, and raw stderr.

    Raises:
        ValueError: If stdout is not valid JSON.
    """
    exit_code = main(list(arguments))
    captured = capsys.readouterr()
    try:
        summary = json.loads(captured.out)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Tool stdout was not valid JSON: {captured.out!r}") from exc
    return exit_code, summary, captured.out, captured.err


def _restored_regular_files(restore_dir: Path) -> dict[str, bytes]:
    """Read all restored regular files below a target directory.

    Args:
        restore_dir: Restored target directory.

    Returns:
        Mapping of restored relative path to byte content.

    Raises:
        OSError: If a restored file cannot be read.
    """
    restored: dict[str, bytes] = {}
    if not restore_dir.exists():
        return restored
    for path in sorted(restore_dir.rglob("*")):
        if path.is_file():
            restored[path.relative_to(restore_dir).as_posix()] = path.read_bytes()
    return restored


def test_archive_verification_restores_random_files_outside_backup_dir(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify an arbitrary-location archive and write matching stdout/file JSON."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    source_files = {
        "alpha.txt": b"alpha",
        "beta.txt": b"beta",
        "nested/gamma.bin": b"gamma" * 100,
        "nested/delta.bin": b"delta" * 100,
        "epsilon.txt": b"epsilon",
        "zeta.txt": b"zeta",
    }
    _write_source_files(source_dir, source_files)

    archive_base = tmp_path / "external-storage" / "restored-copy"
    _create_archive(source_dir, archive_base)
    restore_dir = tmp_path / "restore-target"
    summary_file = tmp_path / "verification-summary.json"

    exit_code, summary, raw_stdout, raw_stderr = _run_tool(
        capsys,
        [
            f"{archive_base}.1.dar",
            "--restore-dir",
            str(restore_dir),
            "--files",
            "3",
            "--summary",
            str(summary_file),
        ],
    )

    assert exit_code == 0
    assert raw_stderr == ""
    assert summary["status"] == "SUCCESS"
    assert summary["archive"]["integrity"]["status"] == "PASSED"
    assert summary["selection"]["saved_files"] == len(source_files)
    assert summary["selection"]["eligible_files"] == len(source_files)
    assert summary["selection"]["selected_files"] == 3
    assert summary["restore"]["status"] == "COMPLETED"
    assert summary["restore"]["restored_files"] == 3
    assert summary["restore"]["failed_files"] == 0
    assert summary_file.read_text(encoding="utf-8") == raw_stdout
    assert json.loads(summary_file.read_text(encoding="utf-8")) == summary

    restored = _restored_regular_files(restore_dir)
    assert len(restored) == 3
    for relative_path, content in restored.items():
        assert source_files[relative_path] == content


def test_archive_verification_restores_all_files_when_count_exceeds_saved(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Restore every eligible file with exact non-kilobyte-aligned byte sizes."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    source_files = {
        "one file.txt": b"1" * 4380,
        "two.txt": b"2" * 5176,
        "three.txt": b"3" * 3078,
    }
    _write_source_files(source_dir, source_files)
    archive_base = tmp_path / "archive" / "all-files"
    _create_archive(source_dir, archive_base)
    restore_dir = tmp_path / "restore-all"

    exit_code, summary, _, _ = _run_tool(
        capsys,
        [
            str(archive_base),
            "--restore-dir",
            str(restore_dir),
            "--files",
            "999999",
        ],
    )

    assert exit_code == 0
    assert summary["selection"]["selected_files"] == 3
    assert summary["restore"]["restored_files"] == 3
    assert {
        entry["path"]: entry["size_bytes"] for entry in summary["files"]
    } == {
        "one file.txt": 4380,
        "two.txt": 5176,
        "three.txt": 3078,
    }
    assert _restored_regular_files(restore_dir) == source_files


def test_archive_verification_applies_size_limits_with_units(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Apply inclusive 1024-based size limits before random selection."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    _write_source_files(
        source_dir,
        {
            "too-small.bin": b"s" * 500,
            "eligible.bin": b"e" * 2048,
            "too-large.bin": b"l" * 4096,
        },
    )
    archive_base = tmp_path / "archive" / "size-filtered"
    _create_archive(source_dir, archive_base)
    restore_dir = tmp_path / "restore-sized"

    exit_code, summary, _, _ = _run_tool(
        capsys,
        [
            str(archive_base),
            "--restore-dir",
            str(restore_dir),
            "--files",
            "5",
            "--min-size",
            "1 kB",
            "--max-size",
            "3KB",
        ],
    )

    assert exit_code == 0
    assert summary["selection"]["saved_files"] == 3
    assert summary["selection"]["eligible_files"] == 1
    assert summary["selection"]["selected_files"] == 1
    assert summary["files"][0]["path"] == "eligible.bin"
    assert _restored_regular_files(restore_dir) == {
        "eligible.bin": b"e" * 2048,
    }


def test_archive_verification_no_eligible_files_is_successful_without_restore(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Report NO_ELIGIBLE_FILES without creating the restore directory."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    _write_source_files(source_dir, {"tiny.bin": b"x" * 50})
    archive_base = tmp_path / "archive" / "no-eligible"
    _create_archive(source_dir, archive_base)
    restore_dir = tmp_path / "unused-restore"

    exit_code, summary, _, _ = _run_tool(
        capsys,
        [
            str(archive_base),
            "--restore-dir",
            str(restore_dir),
            "--min-size",
            "1 kB",
            "--max-size",
            "2 kB",
        ],
    )

    assert exit_code == 0
    assert summary["status"] == "SUCCESS"
    assert summary["selection"]["eligible_files"] == 0
    assert summary["selection"]["reason"] == "NO_ELIGIBLE_FILES"
    assert summary["restore"]["status"] == "SKIPPED"
    assert summary["restore"]["reason"] == "NO_ELIGIBLE_FILES"
    assert not restore_dir.exists()


def test_archive_verification_corrupt_archive_returns_failure_summary(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Fail when `dar -t` rejects a corrupt archive."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    _write_source_files(source_dir, {"file.txt": b"content"})
    archive_base = tmp_path / "archive" / "corrupt"
    _create_archive(source_dir, archive_base)
    Path(f"{archive_base}.1.dar").write_bytes(b"corrupt archive data")
    restore_dir = tmp_path / "restore-corrupt"

    exit_code, summary, _, raw_stderr = _run_tool(
        capsys,
        [
            str(archive_base),
            "--restore-dir",
            str(restore_dir),
        ],
    )

    assert exit_code == 1
    assert summary["status"] == "FAILURE"
    assert summary["archive"]["integrity"]["status"] == "FAILED"
    assert summary["archive"]["integrity"]["dar_exit_code"] != 0
    assert summary["restore"]["status"] == "NOT_RUN"
    assert summary["errors"][0]["phase"] == "INTEGRITY"
    assert "archive-verification:" in raw_stderr
    assert not restore_dir.exists()


def test_archive_verification_rejects_protected_restore_directory(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reject a protected system location before running archive integrity tests."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    _write_source_files(source_dir, {"file.txt": b"content"})
    archive_base = tmp_path / "archive" / "valid"
    _create_archive(source_dir, archive_base)

    exit_code, summary, _, _ = _run_tool(
        capsys,
        [
            str(archive_base),
            "--restore-dir",
            "/etc",
        ],
    )

    assert exit_code == 1
    assert summary["status"] == "FAILURE"
    assert summary["archive"]["integrity"]["status"] == "NOT_RUN"
    assert summary["errors"][0]["phase"] == "RESTORE_TARGET"
    assert "protected system directory" in summary["errors"][0]["message"]


def test_archive_verification_refuses_existing_selected_path(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Refuse to overwrite an existing selected file in the restore directory."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    _write_source_files(source_dir, {"file.txt": b"archived content"})
    archive_base = tmp_path / "archive" / "existing-path"
    _create_archive(source_dir, archive_base)

    restore_dir = tmp_path / "restore-existing"
    restore_dir.mkdir()
    existing = restore_dir / "file.txt"
    existing.write_bytes(b"keep existing data")

    exit_code, summary, _, _ = _run_tool(
        capsys,
        [
            str(archive_base),
            "--restore-dir",
            str(restore_dir),
            "--files",
            "1",
        ],
    )

    assert exit_code == 1
    assert summary["status"] == "FAILURE"
    assert summary["archive"]["integrity"]["status"] == "PASSED"
    assert summary["restore"]["status"] == "FAILED"
    assert summary["restore"]["failed_files"] == 1
    assert summary["files"][0]["status"] == "NOT_ATTEMPTED"
    assert existing.read_bytes() == b"keep existing data"


def test_archive_verification_allows_unrelated_existing_restore_content(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Allow unrelated existing files while restoring non-conflicting selections."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    _write_source_files(source_dir, {"archived.txt": b"restored"})
    archive_base = tmp_path / "archive" / "unrelated-content"
    _create_archive(source_dir, archive_base)

    restore_dir = tmp_path / "restore-unrelated"
    restore_dir.mkdir()
    unrelated = restore_dir / "unrelated.txt"
    unrelated.write_bytes(b"untouched")

    exit_code, summary, _, _ = _run_tool(
        capsys,
        [
            str(archive_base),
            "--restore-dir",
            str(restore_dir),
        ],
    )

    assert exit_code == 0
    assert summary["restore"]["status"] == "COMPLETED"
    assert unrelated.read_bytes() == b"untouched"
    assert (restore_dir / "archived.txt").read_bytes() == b"restored"


def test_archive_verification_summary_file_failure_returns_failure(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Return failure when the requested summary file cannot be written."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    _write_source_files(source_dir, {"file.txt": b"content"})
    archive_base = tmp_path / "archive" / "summary-failure"
    _create_archive(source_dir, archive_base)
    restore_dir = tmp_path / "restore-summary-failure"
    invalid_summary = tmp_path / "missing-parent" / "summary.json"

    exit_code, summary, _, _ = _run_tool(
        capsys,
        [
            str(archive_base),
            "--restore-dir",
            str(restore_dir),
            "--summary",
            str(invalid_summary),
        ],
    )

    assert exit_code == 1
    assert summary["status"] == "FAILURE"
    assert summary["errors"][-1]["phase"] == "SUMMARY"
    assert summary["restore"]["status"] == "COMPLETED"
    assert not invalid_summary.exists()


def test_archive_verification_missing_archive_returns_failure_summary(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Return a structured failure summary when the archive does not exist."""
    restore_dir = tmp_path / "restore-missing"

    exit_code, summary, _, _ = _run_tool(
        capsys,
        [
            str(tmp_path / "missing-archive"),
            "--restore-dir",
            str(restore_dir),
        ],
    )

    assert exit_code == 1
    assert summary["status"] == "FAILURE"
    assert summary["errors"][0]["phase"] == "ARCHIVE"
    assert summary["archive"]["integrity"]["status"] == "NOT_RUN"
    assert not restore_dir.exists()


def test_archive_verification_rejects_inverted_size_range(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Return a structured failure when --min-size exceeds --max-size."""
    exit_code, summary, _, _ = _run_tool(
        capsys,
        [
            str(tmp_path / "unused-archive"),
            "--restore-dir",
            str(tmp_path / "restore"),
            "--min-size",
            "2 kB",
            "--max-size",
            "1 kB",
        ],
    )

    assert exit_code == 1
    assert summary["status"] == "FAILURE"
    assert summary["errors"][0]["phase"] == "ARGUMENT"
    assert "must not exceed" in summary["errors"][0]["message"]


def test_archive_verification_cli_rejects_invalid_size_with_exit_code_two(
    tmp_path: Path,
) -> None:
    """Expose argparse's standard exit code 2 for invalid size arguments."""
    project_src = Path(__file__).resolve().parents[1] / "src"
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(project_src)
    completed = subprocess.run(  # noqa: S603 -- fixed Python module invocation with test-owned paths
        [
            sys.executable,
            "-m",
            "dar_backup.archive_verification",
            str(tmp_path / "unused-archive"),
            "--restore-dir",
            str(tmp_path / "restore"),
            "--min-size",
            "1 TB",
        ],
        capture_output=True,
        check=False,
        text=True,
        env=environment,
    )

    assert completed.returncode == 2
    assert "unsupported unit" in completed.stderr


@pytest.mark.parametrize(
    "extra_arguments",
    [
        ["--file", "10"],
        ["--unknown-option"],
    ],
    ids=["abbreviated-option", "unknown-option"],
)
def test_archive_verification_cli_rejects_unknown_or_abbreviated_options(
    tmp_path: Path,
    extra_arguments: list[str],
) -> None:
    """Reject unknown and abbreviated long options with argparse exit code 2."""
    project_src = Path(__file__).resolve().parents[1] / "src"
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(project_src)
    completed = subprocess.run(  # noqa: S603 -- fixed Python module invocation with test-owned paths
        [
            sys.executable,
            "-m",
            "dar_backup.archive_verification",
            str(tmp_path / "unused-archive"),
            "--restore-dir",
            str(tmp_path / "restore"),
            *extra_arguments,
        ],
        capture_output=True,
        check=False,
        text=True,
        env=environment,
    )

    assert completed.returncode == 2
    assert "unrecognized arguments" in completed.stderr
