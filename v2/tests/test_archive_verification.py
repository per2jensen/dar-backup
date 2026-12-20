"""Unit tests for the standalone archive-verification tool."""

# Ruff's S101 rule is inappropriate for pytest, where assertions are the test API.
# S311 allows deterministic seeded random.Random instances for sampling tests.
# ruff: noqa: S101, S311

import logging
import random
from pathlib import Path

import pytest

from dar_backup.archive_verification import ArchiveEntry
from dar_backup.archive_verification import ArchiveVerificationError
from dar_backup.archive_verification import _iter_xml_entries
from dar_backup.archive_verification import parse_size
from dar_backup.archive_verification import resolve_archive_path
from dar_backup.archive_verification import restore_selected_entries
from dar_backup.archive_verification import select_random_entries
from dar_backup.command_runner import CommandRunner

pytestmark = pytest.mark.unit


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
