"""Unit tests for the standalone archive-verification tool."""

# Ruff's S101 rule is inappropriate for pytest, where assertions are the test API.
# S311 allows deterministic seeded random.Random instances for sampling tests.
# ruff: noqa: S101, S311

import logging
import json
import random
from pathlib import Path
from typing import Any

import pytest

from dar_backup.archive_verification import ArchiveEntry
from dar_backup.archive_verification import ArchiveVerificationError
from dar_backup.archive_verification import _iter_xml_entries
from dar_backup.archive_verification import _verify_restored_file
from dar_backup.archive_verification import build_parser
from dar_backup.archive_verification import parse_size
from dar_backup.archive_verification import resolve_archive_path
from dar_backup.archive_verification import restore_selected_entries
from dar_backup.archive_verification import select_random_entries
from dar_backup.archive_verification import main
from dar_backup.archive_verification import _write_summary_atomic
from dar_backup.command_runner import CommandRunner
from dar_backup.command_runner import CommandResult
from dar_backup.restore_target_safety import RestoreTargetHandle

pytestmark = pytest.mark.unit


class _ArchiveRestoreTestRunner(CommandRunner):
    """CommandRunner test double that simulates batch and single-file DAR restores.

    Args:
        restore_dir: Directory below which selected files are materialized.
        successful_sizes: Paths mapped to the byte size written on success.

    Attributes:
        restore_dir: Directory below which selected files are materialized.
        successful_sizes: Paths mapped to the byte size written on success.
        commands: Argument lists received by ``run``.
    """

    def __init__(
        self,
        restore_dir: Path,
        successful_sizes: dict[str, int],
    ) -> None:
        """Initialize the test runner with its expected restore outcomes.

        Args:
            restore_dir: Directory below which selected files are materialized.
            successful_sizes: Paths mapped to the byte size written on success.

        Returns:
            None.

        Raises:
            None.
        """
        super().__init__(
            logger=logging.getLogger("test_archive_verification.batch.main"),
            command_logger=logging.getLogger("test_archive_verification.batch.commands"),
        )
        self.restore_dir = restore_dir
        self.successful_sizes = successful_sizes
        self.commands: list[list[str]] = []

    def run(
        self,
        cmd: list[str],
        **kwargs: Any,
    ) -> CommandResult:
        """Simulate one DAR restore invocation.

        A multi-file batch fails. A single selected file succeeds when its path
        is in ``successful_sizes``; otherwise it fails.

        Args:
            cmd: DAR command argument list.
            kwargs: Extra CommandRunner arguments, including pass_fds.

        Returns:
            Synthetic command result.

        Raises:
            ValueError: If a selected entry cannot be derived from the command.
        """
        self.commands.append(cmd)
        selected_paths = [
            cmd[index + 1]
            for index, argument in enumerate(cmd)
            if argument == "-g" and index + 1 < len(cmd)
        ]
        if len(selected_paths) > 1:
            return CommandResult(1, "", "batch restore failed")
        if not selected_paths:
            raise ValueError("restore command contains no selected file")

        selected_path = selected_paths[0]
        expected_size = self.successful_sizes.get(selected_path)
        if expected_size is None:
            return CommandResult(1, "", "single restore failed")

        restored_path = self.restore_dir / selected_path
        restored_path.parent.mkdir(parents=True, exist_ok=True)
        restored_path.write_bytes(b"x" * expected_size)
        return CommandResult(0, "", "")


class _VerificationCommandRunner(CommandRunner):
    """CommandRunner test double for full verification flow tests.

    Args:
        restore_dir: Directory below which selected files are materialized.
        listing_lines: XML lines delivered for a DAR listing command.
        listing_returncode: Synthetic DAR listing exit status.
        restored_size: Byte size written by simulated restore commands. When
            None, no restore files are written.
    """

    def __init__(
        self,
        restore_dir: Path,
        listing_lines: list[str],
        listing_returncode: int,
        restored_size: int | None = None,
    ) -> None:
        """Initialize the runner with listing and restore behavior.

        Args:
            restore_dir: Directory below which selected files are materialized.
            listing_lines: XML lines delivered for a DAR listing command.
            listing_returncode: Synthetic DAR listing exit status.
            restored_size: Byte size written by simulated restore commands.

        Returns:
            None.

        Raises:
            None.
        """
        super().__init__(
            logger=logging.getLogger("test_archive_verification.full.main"),
            command_logger=logging.getLogger("test_archive_verification.full.commands"),
        )
        self.restore_dir = restore_dir
        self.listing_lines = listing_lines
        self.listing_returncode = listing_returncode
        self.restored_size = restored_size

    def run(
        self,
        cmd: list[str],
        **kwargs: Any,
    ) -> CommandResult:
        """Simulate integrity and restore commands.

        Args:
            cmd: Command argument list.
            kwargs: Extra CommandRunner arguments.

        Returns:
            Synthetic command result.

        Raises:
            None.
        """
        del kwargs
        if "-t" in cmd:
            return CommandResult(0, "", "")
        if "-x" in cmd:
            selected_paths = [
                cmd[index + 1]
                for index, argument in enumerate(cmd)
                if argument == "-g" and index + 1 < len(cmd)
            ]
            if self.restored_size is not None:
                for selected_path in selected_paths:
                    restored_path = self.restore_dir / selected_path
                    restored_path.parent.mkdir(parents=True, exist_ok=True)
                    restored_path.write_bytes(b"x" * self.restored_size)
            return CommandResult(0, "", "")
        return CommandResult(1, "", "unexpected command")

    def stream_command(
        self,
        cmd: list[str],
        line_callback: Any,
        *,
        timeout: int | None = None,
    ) -> CommandResult:
        """Simulate a DAR XML listing command.

        Args:
            cmd: Command argument list.
            line_callback: Callback receiving decoded output lines.
            timeout: Timeout value accepted for interface compatibility.

        Returns:
            Synthetic listing result.

        Raises:
            None.
        """
        del timeout
        if "-Txml" in cmd:
            for line in self.listing_lines:
                line_callback(line)
            return CommandResult(
                self.listing_returncode,
                "",
                "synthetic listing failure",
            )
        return CommandResult(1, "", "unexpected listing command")


def _raise_verification_interrupt(*args: Any, **kwargs: Any) -> tuple[dict[str, Any], int]:
    """Raise KeyboardInterrupt as though the operator pressed Ctrl-C.

    Args:
        args: Positional arguments accepted for interface compatibility.
        kwargs: Keyword arguments accepted for interface compatibility.

    Returns:
        Never returns.

    Raises:
        KeyboardInterrupt: Always.
    """
    raise KeyboardInterrupt("simulated Ctrl-C")


def _raise_verification_runtime_error(*args: Any, **kwargs: Any) -> tuple[dict[str, Any], int]:
    """Raise RuntimeError to simulate an unexpected verification failure.

    Args:
        args: Positional arguments accepted for interface compatibility.
        kwargs: Keyword arguments accepted for interface compatibility.

    Returns:
        Never returns.

    Raises:
        RuntimeError: Always.
    """
    raise RuntimeError("simulated internal failure")


def _test_runner() -> CommandRunner:
    """Create a quiet command runner for tests that never invoke DAR.

    Returns:
        CommandRunner with null loggers.
    """
    logger = logging.getLogger("test_archive_verification.main")
    command_logger = logging.getLogger("test_archive_verification.commands")
    logger.addHandler(logging.NullHandler())
    command_logger.addHandler(logging.NullHandler())
    return CommandRunner(logger=logger, command_logger=command_logger)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0", 0),
        ("42", 42),
        ("42 B", 42),
        ("1 kB", 1024),
        ("1KB", 1024),
        (" 2   KiB ", 2 * 1024),
        ("3 mb", 3 * 1024 * 1024),
        ("4MiB", 4 * 1024 * 1024),
        ("1 GB", 1024 * 1024 * 1024),
        ("2GiB", 2 * 1024 * 1024 * 1024),
    ],
)
def test_parse_size_accepts_supported_sizes_and_whitespace(
    value: str,
    expected: int,
) -> None:
    """Parse 1024-based sizes with optional whitespace and unit casing."""
    assert parse_size(value) == expected


@pytest.mark.parametrize(
    "value",
    ["", " ", "-1", "1.5 MB", "10 TB", "10 bananas", "MB"],
)
def test_parse_size_rejects_invalid_values(value: str) -> None:
    """Reject malformed, negative, fractional, and unsupported sizes."""
    with pytest.raises(ValueError):
        parse_size(value)


def test_select_random_entries_returns_all_eligible_when_count_exceeds_files() -> None:
    """Return every eligible entry when the requested count is larger than the pool."""
    entries = [
        ArchiveEntry(path="small.bin", size_bytes=512),
        ArchiveEntry(path="min.bin", size_bytes=1024),
        ArchiveEntry(path="max.bin", size_bytes=20 * 1024 * 1024),
        ArchiveEntry(path="too-large.bin", size_bytes=20 * 1024 * 1024 + 1),
    ]

    result = select_random_entries(
        entries,
        min_size_bytes=1024,
        max_size_bytes=20 * 1024 * 1024,
        requested_files=50,
        rng=random.Random(1234),
    )

    assert result.saved_files == 4
    assert result.eligible_files == 2
    assert [entry.path for entry in result.selected] == ["max.bin", "min.bin"]
    assert result.reason == "COMPLETED"


def test_select_random_entries_returns_a_random_subset_without_duplicates() -> None:
    """Select the requested number of unique files from a larger pool."""
    entries = [
        ArchiveEntry(path=f"file-{index}.bin", size_bytes=1024)
        for index in range(20)
    ]

    result = select_random_entries(
        entries,
        min_size_bytes=0,
        max_size_bytes=20 * 1024 * 1024,
        requested_files=5,
        rng=random.Random(1234),
    )

    selected_paths = [entry.path for entry in result.selected]
    assert result.saved_files == 20
    assert result.eligible_files == 20
    assert len(selected_paths) == 5
    assert len(set(selected_paths)) == 5
    assert all(path.startswith("file-") for path in selected_paths)


def test_select_random_entries_reports_no_eligible_files() -> None:
    """Return an empty selection when no saved file is inside the size range."""
    result = select_random_entries(
        [ArchiveEntry(path="tiny.bin", size_bytes=10)],
        min_size_bytes=1024,
        max_size_bytes=2048,
        requested_files=5,
        rng=random.Random(1),
    )

    assert result.selected == ()
    assert result.eligible_files == 0
    assert result.reason == "NO_ELIGIBLE_FILES"


@pytest.mark.parametrize(
    ("min_size", "max_size", "requested"),
    [(-1, 10, 1), (11, 10, 1), (0, 10, 0)],
)
def test_select_random_entries_rejects_invalid_inputs(
    min_size: int,
    max_size: int,
    requested: int,
) -> None:
    """Reject negative bounds, inverted bounds, and non-positive counts."""
    with pytest.raises(ValueError):
        select_random_entries(
            [ArchiveEntry(path="file.bin", size_bytes=5)],
            min_size_bytes=min_size,
            max_size_bytes=max_size,
            requested_files=requested,
            rng=random.Random(1),
        )


def test_resolve_archive_path_accepts_base_and_first_slice(tmp_path: Path) -> None:
    """Resolve both archive-base and first-slice input to the same base path."""
    archive_base = tmp_path / "location" / "restored-copy"
    archive_base.parent.mkdir()
    first_slice = Path(f"{archive_base}.1.dar")
    first_slice.write_bytes(b"archive")

    assert resolve_archive_path(str(archive_base)) == (
        str(archive_base),
        str(first_slice),
    )
    assert resolve_archive_path(str(first_slice)) == (
        str(archive_base),
        str(first_slice),
    )


@pytest.mark.parametrize("suffix", [".2.dar", ".par2", ".dar"])
def test_resolve_archive_path_rejects_unsupported_archive_names(
    tmp_path: Path,
    suffix: str,
) -> None:
    """Reject non-first slices, PAR2 files, and non-standard .dar paths."""
    candidate = tmp_path / f"archive{suffix}"
    candidate.write_bytes(b"data")

    with pytest.raises(ValueError):
        resolve_archive_path(str(candidate))


def test_resolve_archive_path_rejects_missing_first_slice(tmp_path: Path) -> None:
    """Reject an archive whose .1.dar slice does not exist."""
    with pytest.raises(ValueError, match="first slice not found"):
        resolve_archive_path(str(tmp_path / "missing-archive"))


def test_iter_xml_entries_parses_nested_paths_and_dar_sizes(tmp_path: Path) -> None:
    """Parse nested DAR XML entries and DAR-specific size units."""
    xml_path = tmp_path / "listing.xml"
    xml_path.write_text(
        """<?xml version="1.0"?>
<DARArchive>
  <Directory name="data">
    <File name="saved.bin" size="2 kio"/>
    <Directory name="nested">
      <File name="plain.bin" size="42 o"/>
    </Directory>
  </Directory>
</DARArchive>
""",
        encoding="utf-8",
    )

    assert list(_iter_xml_entries(str(xml_path))) == [
        ArchiveEntry(path="data/saved.bin", size_bytes=2048),
        ArchiveEntry(path="data/nested/plain.bin", size_bytes=42),
    ]


def test_iter_xml_entries_rejects_path_traversal(tmp_path: Path) -> None:
    """Reject an archive listing path that contains a parent-directory component."""
    xml_path = tmp_path / "listing.xml"
    xml_path.write_text(
        """<?xml version="1.0"?>
<DARArchive>
  <Directory name="data">
    <File name="../../escape.bin" size="10"/>
  </Directory>
</DARArchive>
""",
        encoding="utf-8",
    )

    with pytest.raises(ArchiveVerificationError, match="unsafe archive path"):
        list(_iter_xml_entries(str(xml_path)))


def test_restore_selected_entries_rejects_protected_location() -> None:
    """Reject a protected system directory before DAR can write below it."""
    result = restore_selected_entries(
        archive_base="/unused/archive",
        restore_dir="/etc",
        entries=[ArchiveEntry(path="file.txt", size_bytes=10)],
        runner=_test_runner(),
    )

    assert result.status == "FAILED"
    assert result.canonical_directory is None
    assert result.files[0].status == "NOT_ATTEMPTED"
    assert "protected system directory" in (result.errors[0] if result.errors else "")


def test_restore_selected_entries_refuses_existing_selected_path(
    tmp_path: Path,
) -> None:
    """Refuse to overwrite an existing selected path and preserve its contents."""
    restore_dir = tmp_path / "restore"
    restore_dir.mkdir()
    existing = restore_dir / "data" / "file.txt"
    existing.parent.mkdir()
    existing.write_text("keep me", encoding="utf-8")

    result = restore_selected_entries(
        archive_base="/unused/archive",
        restore_dir=str(restore_dir),
        entries=[ArchiveEntry(path="data/file.txt", size_bytes=7)],
        runner=_test_runner(),
    )

    assert result.status == "FAILED"
    assert existing.read_text(encoding="utf-8") == "keep me"
    assert result.files[0].status == "NOT_ATTEMPTED"


def test_restore_selected_entries_batch_failure_falls_back_per_file(
    tmp_path: Path,
) -> None:
    """Fall back to individual restores when a multi-file batch fails.

    The goal is to prove that one failed file does not discard successful
    restores from the same batch, and that every selected file receives a
    precise per-file outcome.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If fallback outcomes are misclassified or lost.
    """
    restore_dir = tmp_path / "restore"
    restore_dir.mkdir()
    entries = [
        ArchiveEntry(path="data/good.txt", size_bytes=5),
        ArchiveEntry(path="data/bad.txt", size_bytes=3),
    ]
    runner = _ArchiveRestoreTestRunner(
        restore_dir,
        {"data/good.txt": 5},
    )

    result = restore_selected_entries(
        archive_base="/unused/archive",
        restore_dir=str(restore_dir),
        entries=entries,
        runner=runner,
    )

    assert result.status == "FAILED"
    assert [file.status for file in result.files] == ["RESTORED", "FAILED"]
    assert (restore_dir / "data" / "good.txt").read_bytes() == b"xxxxx"
    assert not (restore_dir / "data" / "bad.txt").exists()
    assert any("single restore failed" in error for error in result.errors)
    assert any(len(command) > 1 and command.count("-g") == 2 for command in runner.commands)
    assert sum(command.count("-g") == 1 for command in runner.commands) == 2


def test_verify_restored_file_accepts_matching_regular_file(tmp_path: Path) -> None:
    """Accept a restored regular file whose byte count matches the archive entry.

    The goal is to prove that a correctly restored regular file still passes
    per-file verification.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If the matching regular file is not accepted.
    """
    restored = tmp_path / "data" / "file.bin"
    restored.parent.mkdir()
    restored.write_bytes(b"12345")
    target_handle = RestoreTargetHandle(
        requested_path=str(tmp_path),
        canonical_path=str(tmp_path),
        directory_fd=-1,
        dar_root=str(tmp_path),
    )

    result = _verify_restored_file(target_handle, ArchiveEntry("data/file.bin", 5))

    assert result.status == "RESTORED"
    assert result.error is None


def test_verify_restored_file_rejects_symlink_with_matching_size(
    tmp_path: Path,
) -> None:
    """Fail closed when the restored path is a symlink instead of a regular file.

    The goal is to prove that a matching symlink target size cannot make a
    non-regular restored path count as successfully restored.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If the symlink is treated as a restored file.
    """
    real_file = tmp_path / "real.bin"
    real_file.write_bytes(b"12345")
    restored = tmp_path / "data" / "file.bin"
    restored.parent.mkdir()
    restored.symlink_to(real_file)
    target_handle = RestoreTargetHandle(
        requested_path=str(tmp_path),
        canonical_path=str(tmp_path),
        directory_fd=-1,
        dar_root=str(tmp_path),
    )

    result = _verify_restored_file(target_handle, ArchiveEntry("data/file.bin", 5))

    assert result.status == "FAILED"
    assert result.error is not None
    assert "not a regular file" in result.error


def test_verify_restored_file_rejects_directory(tmp_path: Path) -> None:
    """Fail closed when the restored path is a directory.

    The goal is to prove that only regular files can pass per-file restore
    verification.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If the directory is treated as a restored file.
    """
    restored = tmp_path / "data" / "file.bin"
    restored.mkdir(parents=True)
    target_handle = RestoreTargetHandle(
        requested_path=str(tmp_path),
        canonical_path=str(tmp_path),
        directory_fd=-1,
        dar_root=str(tmp_path),
    )

    result = _verify_restored_file(target_handle, ArchiveEntry("data/file.bin", 5))

    assert result.status == "FAILED"
    assert result.error is not None
    assert "not a regular file" in result.error


def test_main_interrupt_emits_clean_failure_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Convert an operator interrupt into structured JSON rather than a traceback.

    The goal is to ensure a Ctrl-C during verification still writes a complete
    summary file with a stable INTERRUPTED phase and a nonzero exit status.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Pytest monkeypatch fixture.

    Returns:
        None.

    Raises:
        AssertionError: If the summary is missing or the phase is wrong.
    """
    summary_path = tmp_path / "interrupt-summary.json"
    monkeypatch.setattr(
        "dar_backup.archive_verification._run_verification",
        _raise_verification_interrupt,
    )

    exit_code = main(
        [
            str(tmp_path / "archive"),
            "--restore-dir",
            str(tmp_path / "restore"),
            "--summary",
            str(summary_path),
        ]
    )

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert exit_code == 1
    assert summary["status"] == "FAILURE"
    assert summary["errors"][0]["phase"] == "INTERRUPTED"
    assert "simulated Ctrl-C" in summary["errors"][0]["message"]


def test_main_unexpected_error_emits_clean_failure_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Convert an unexpected internal failure into structured JSON, not a traceback.

    The goal is to ensure the CLI boundary reports a stable UNEXPECTED phase and
    still writes the operator-selected summary.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Pytest monkeypatch fixture.

    Returns:
        None.

    Raises:
        AssertionError: If the summary is missing or the phase is wrong.
    """
    summary_path = tmp_path / "unexpected-summary.json"
    monkeypatch.setattr(
        "dar_backup.archive_verification._run_verification",
        _raise_verification_runtime_error,
    )

    exit_code = main(
        [
            str(tmp_path / "archive"),
            "--restore-dir",
            str(tmp_path / "restore"),
            "--summary",
            str(summary_path),
        ]
    )

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert exit_code == 1
    assert summary["status"] == "FAILURE"
    assert summary["errors"][0]["phase"] == "UNEXPECTED"
    assert "simulated internal failure" in summary["errors"][0]["message"]


def test_main_listing_failure_after_integrity_emits_clean_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Report a listing failure after integrity passes without leaving temp files.

    The goal is to ensure a DAR listing failure is classified as `LISTING`
    rather than an unhandled error, and that the temporary XML listing is
    removed.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Pytest monkeypatch fixture.
        capsys: Captured stdout and stderr fixture.

    Returns:
        None.

    Raises:
        AssertionError: If the summary phase or cleanup is wrong.
    """
    archive = tmp_path / "archive"
    Path(f"{archive}.1.dar").write_bytes(b"archive")
    restore_dir = tmp_path / "restore"
    restore_dir.mkdir()
    runner = _VerificationCommandRunner(
        restore_dir=restore_dir,
        listing_lines=[],
        listing_returncode=1,
    )
    monkeypatch.setattr(
        "dar_backup.archive_verification.CommandRunner",
        lambda *args, **kwargs: runner,
    )

    exit_code = main(
        [
            str(archive),
            "--restore-dir",
            str(restore_dir),
        ]
    )

    summary = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert summary["status"] == "FAILURE"
    assert summary["selection"]["reason"] == "LISTING_FAILED"
    assert summary["errors"][0]["phase"] == "LISTING"
    assert not list(tmp_path.glob("archive-verification-*.xml"))


def test_main_restored_size_mismatch_fails_that_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Detect a successful DAR restore whose file has the wrong byte count.

    The goal is to prove that archive verification catches truncation even when
    the DAR restore command exits zero.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Pytest monkeypatch fixture.
        capsys: Captured stdout and stderr fixture.

    Returns:
        None.

    Raises:
        AssertionError: If the size mismatch is not reported.
    """
    archive = tmp_path / "archive"
    Path(f"{archive}.1.dar").write_bytes(b"archive")
    restore_dir = tmp_path / "restore"
    restore_dir.mkdir()
    xml_lines = [
        '<?xml version="1.0"?>',
        "<DARArchive>",
        '<Directory name="data">',
        '<File name="file.bin" size="5 o"/>',
        "</Directory>",
        "</DARArchive>",
    ]
    runner = _VerificationCommandRunner(
        restore_dir=restore_dir,
        listing_lines=xml_lines,
        listing_returncode=0,
        restored_size=3,
    )
    monkeypatch.setattr(
        "dar_backup.archive_verification.CommandRunner",
        lambda *args, **kwargs: runner,
    )

    exit_code = main(
        [
            str(archive),
            "--restore-dir",
            str(restore_dir),
        ]
    )

    summary = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert summary["restore"]["status"] == "FAILED"
    assert summary["restore"]["restored_files"] == 0
    assert summary["restore"]["failed_files"] == 1
    assert summary["files"][0]["path"] == "data/file.bin"
    assert summary["files"][0]["status"] == "FAILED"
    assert "expected 5" in summary["files"][0]["error"]


def test_write_summary_atomic_rejects_directory(tmp_path: Path) -> None:
    """Refuse a directory as a summary destination before creating temp files.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If a directory summary path is accepted.
    """
    summary_dir = tmp_path / "summary"
    summary_dir.mkdir()

    with pytest.raises(OSError, match="summary path is a directory"):
        _write_summary_atomic(str(summary_dir), "{}")


def test_write_summary_atomic_replace_failure_cleans_temp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Remove the temporary summary when the final replacement fails.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Pytest monkeypatch fixture.

    Returns:
        None.

    Raises:
        AssertionError: If a temp summary remains or the OSError is swallowed.
    """
    summary_path = tmp_path / "summary.json"
    monkeypatch.setattr(
        "dar_backup.archive_verification.os.replace",
        lambda source, destination: (_ for _ in ()).throw(OSError("replace failed")),
    )

    with pytest.raises(OSError, match="replace failed"):
        _write_summary_atomic(str(summary_path), "{}\n")

    leftovers = list(tmp_path.glob(".summary.json.*.tmp"))
    assert leftovers == []


def test_archive_verification_parser_accepts_valid_numeric_boundaries() -> None:
    """Parse the smallest valid file count and size bounds.

    The goal is to prove that the CLI accepts the documented lower boundary
    values for file count and size filters.

    Returns:
        None.

    Raises:
        AssertionError: If valid boundary values are rejected or misparsed.
    """
    parser = build_parser()

    args = parser.parse_args(
        [
            "archive",
            "--restore-dir",
            "restore",
            "--files",
            "1",
            "--min-size",
            "0",
            "--max-size",
            "1KiB",
        ]
    )

    assert args.files == 1
    assert args.min_size == 0
    assert args.max_size == 1024


@pytest.mark.parametrize(
    ("option", "value", "expected_message"),
    [
        ("--files", "0", "must be at least 1"),
        ("--files", "not-a-number", "must be an integer"),
        ("--min-size", "-1", "non-negative"),
        ("--min-size", "1XB", "unsupported unit"),
        ("--max-size", "-5", "non-negative"),
    ],
)
def test_archive_verification_cli_rejects_invalid_numeric_arguments(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    option: str,
    value: str,
    expected_message: str,
) -> None:
    """Reject invalid numeric CLI values before touching the archive.

    Args:
        tmp_path: Temporary directory provided by pytest.
        capsys: Captured stdout and stderr fixture.
        option: Option receiving the invalid value.
        value: Invalid option value.
        expected_message: Diagnostic text expected in stderr.

    Returns:
        None.

    Raises:
        AssertionError: If an invalid numeric value is not rejected.
    """
    with pytest.raises(SystemExit) as raised:
        main(
            [
                str(tmp_path / "archive"),
                "--restore-dir",
                str(tmp_path / "restore"),
                option,
                value,
            ]
        )

    assert raised.value.code == 2
    assert expected_message in capsys.readouterr().err


def test_archive_verification_cli_rejects_min_size_above_max_size(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Return a clean failure summary when minimum size exceeds maximum size.

    The goal is to prove that the semantic size-range error is reported as a
    structured ARGUMENT failure rather than a traceback or archive probe.

    Args:
        tmp_path: Temporary directory provided by pytest.
        capsys: Captured stdout and stderr fixture.

    Returns:
        None.

    Raises:
        AssertionError: If the size-range failure is not reported cleanly.
    """
    exit_code = main(
        [
            str(tmp_path / "missing-archive"),
            "--restore-dir",
            str(tmp_path / "restore"),
            "--min-size",
            "2MB",
            "--max-size",
            "1MB",
        ]
    )

    summary = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert summary["status"] == "FAILURE"
    assert summary["errors"][0]["phase"] == "ARGUMENT"
    assert "--min-size must not exceed --max-size" in summary["errors"][0]["message"]
