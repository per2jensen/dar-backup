"""Tests for standalone existing-archive verification."""

# Ruff's S101 rule is inappropriate for pytest, where assertions are the test API.
# ruff: noqa: S101

from pathlib import Path
from types import SimpleNamespace

import pytest

import dar_backup.dar_backup as db

pytestmark = pytest.mark.unit


def _write_archive_and_definition(
    tmp_path: Path,
    archive_name: str,
    definition_names: tuple[str, ...],
) -> tuple[Path, Path]:
    """Create placeholder archive slices and backup-definition files.

    Args:
        tmp_path: Isolated test directory.
        archive_name: Archive base name without a slice suffix.
        definition_names: Backup-definition filenames to create.

    Returns:
        Backup directory and backup-definition directory.
    """
    backup_dir = tmp_path / "backups"
    backup_d_dir = tmp_path / "backup.d"
    backup_dir.mkdir()
    backup_d_dir.mkdir()
    (backup_dir / f"{archive_name}.1.dar").write_bytes(b"archive")
    for definition_name in definition_names:
        (backup_d_dir / definition_name).write_text("-R /\n", encoding="utf-8")
    return backup_dir, backup_d_dir


def _config(backup_dir: Path, backup_d_dir: Path) -> SimpleNamespace:
    """Build the minimal configuration needed by archive target resolution.

    Args:
        backup_dir: Configured archive directory.
        backup_d_dir: Configured backup-definition directory.

    Returns:
        Configuration namespace containing both directories.
    """
    return SimpleNamespace(
        backup_dir=str(backup_dir),
        backup_d_dir=str(backup_d_dir),
    )


def test_resolve_verify_archive_target_accepts_basename_and_absolute_path(
    tmp_path: Path,
) -> None:
    """Resolve a basename under BACKUP_DIR and an absolute archive base path."""
    archive_name = "media-files_DIFF_2026-12-19"
    backup_dir, backup_d_dir = _write_archive_and_definition(
        tmp_path,
        archive_name,
        ("media-files.dcf",),
    )
    config = _config(backup_dir, backup_d_dir)
    expected_archive = str(backup_dir / archive_name)
    expected_definition = str(backup_d_dir / "media-files.dcf")

    basename_result = db._resolve_verify_archive_target(archive_name, config)
    absolute_result = db._resolve_verify_archive_target(expected_archive, config)

    assert basename_result == (
        expected_archive,
        "media-files",
        expected_definition,
    )
    assert absolute_result == basename_result


@pytest.mark.parametrize(
    "archive",
    [
        "media-files_DIFF_2026-12-19.1.dar",
        "media-files_DIFF_2026-12-19.dar",
        "media-files_DIFF_2026-12-19.par2",
    ],
)
def test_resolve_verify_archive_target_rejects_suffixed_paths(
    tmp_path: Path,
    archive: str,
) -> None:
    """Reject slice and PAR2 paths so DAR always receives an archive base path."""
    backup_dir, backup_d_dir = _write_archive_and_definition(
        tmp_path,
        "media-files_DIFF_2026-12-19",
        ("media-files",),
    )

    with pytest.raises(ValueError, match="without a slice or PAR2 suffix"):
        db._resolve_verify_archive_target(archive, _config(backup_dir, backup_d_dir))


def test_resolve_verify_archive_target_rejects_unparseable_archive_name(
    tmp_path: Path,
) -> None:
    """Reject names that do not encode definition, type, and date."""
    backup_dir, backup_d_dir = _write_archive_and_definition(
        tmp_path,
        "arbitrary-name",
        ("arbitrary-name",),
    )

    with pytest.raises(ValueError, match="Cannot infer a backup definition"):
        db._resolve_verify_archive_target(
            "arbitrary-name",
            _config(backup_dir, backup_d_dir),
        )


def test_resolve_verify_archive_target_rejects_missing_archive(
    tmp_path: Path,
) -> None:
    """Reject an archive basename whose first DAR slice is missing."""
    backup_dir = tmp_path / "backups"
    backup_d_dir = tmp_path / "backup.d"
    backup_dir.mkdir()
    backup_d_dir.mkdir()
    (backup_d_dir / "media-files").write_text("-R /\n", encoding="utf-8")

    with pytest.raises(ValueError, match=r"media-files_DIFF_2026-12-19\.1\.dar"):
        db._resolve_verify_archive_target(
            "media-files_DIFF_2026-12-19",
            _config(backup_dir, backup_d_dir),
        )


def test_resolve_verify_archive_target_rejects_missing_definition(
    tmp_path: Path,
) -> None:
    """Reject an archive whose inferred backup definition is absent."""
    backup_dir, backup_d_dir = _write_archive_and_definition(
        tmp_path,
        "media-files_DIFF_2026-12-19",
        ("unrelated",),
    )

    with pytest.raises(ValueError, match="was not found"):
        db._resolve_verify_archive_target(
            "media-files_DIFF_2026-12-19",
            _config(backup_dir, backup_d_dir),
        )


def test_resolve_verify_archive_target_rejects_ambiguous_definition(
    tmp_path: Path,
) -> None:
    """Reject multiple definition files that normalize to the same name."""
    backup_dir, backup_d_dir = _write_archive_and_definition(
        tmp_path,
        "media_FULL_2026-12-19",
        ("media", "media.dcf"),
    )

    with pytest.raises(ValueError, match="is ambiguous"):
        db._resolve_verify_archive_target(
            "media_FULL_2026-12-19",
            _config(backup_dir, backup_d_dir),
        )


def test_resolve_verify_archive_target_requires_unsafe_name_opt_in(
    tmp_path: Path,
) -> None:
    """Require explicit opt-in before resolving underscore definition names."""
    backup_dir, backup_d_dir = _write_archive_and_definition(
        tmp_path,
        "legacy_backup_FULL_2026-12-19",
        ("legacy_backup",),
    )
    config = _config(backup_dir, backup_d_dir)

    with pytest.raises(ValueError, match="--allow-unsafe-definition-names"):
        db._resolve_verify_archive_target("legacy_backup_FULL_2026-12-19", config)

    result = db._resolve_verify_archive_target(
        "legacy_backup_FULL_2026-12-19",
        config,
        allow_unsafe_definition_names=True,
    )

    assert result[1] == "legacy_backup"


@pytest.mark.parametrize(
    ("verify_archive", "do_not_compare", "expected"),
    [
        ("media-files_DIFF_2026-12-19", False, True),
        ("media-files_DIFF_2026-12-19", True, False),
    ],
)
def test_should_clean_restore_test_directory_for_verify_archive(
    tmp_path: Path,
    verify_archive: str,
    do_not_compare: bool,
    expected: bool,
) -> None:
    """Clean the test restore directory only when verify will restore files."""
    args = SimpleNamespace(
        full_backup=False,
        differential_backup=False,
        incremental_backup=False,
        verify_archive=verify_archive,
        do_not_compare=do_not_compare,
        overwrite_restore_target=False,
        restore=None,
        restore_dir=None,
    )
    config = SimpleNamespace(test_restore_dir=str(tmp_path / "restore"))

    assert db.should_clean_restore_test_directory(args, config) is expected
