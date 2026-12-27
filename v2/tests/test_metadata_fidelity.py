# SPDX-FileCopyrightText: 2021-2027 Per Jensen
# SPDX-License-Identifier: GPL-3.0-or-later

"""Root-gated end-to-end metadata fidelity test for DAR restore."""

# Ruff's S101/S603/S607 rules are inappropriate for this real-DAR integration test.
# ruff: noqa: S101, S603, S607

import logging
import os
import shutil
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

import dar_backup.dar_backup as dar_backup_module
from dar_backup.command_runner import CommandRunner
from dar_backup.dar_backup import restore_backup


_ACL_TOOLS = all(shutil.which(name) for name in ("setfacl", "getfacl"))
_XATTR_TOOLS = all(shutil.which(name) for name in ("setfattr", "getfattr"))

pytestmark = [
    pytest.mark.integration,
    pytest.mark.slow,
]


def _create_archive(archive: Path, source: Path) -> None:
    """Create a real FULL DAR archive rooted at source.

    Args:
        archive: Archive base path without a slice suffix.
        source: Source directory whose contents are archived.

    Returns:
        None.

    Raises:
        AssertionError: If DAR cannot create the archive.
    """
    result = subprocess.run(
        ["dar", "-c", str(archive), "-R", str(source), "--noconf", "-Q"],
        check=False,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, (
        f"DAR archive creation failed (rc={result.returncode}): "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )


@pytest.mark.skipif(
    os.geteuid() != 0 or not _ACL_TOOLS or not _XATTR_TOOLS,
    reason="metadata-fidelity test requires root plus setfacl/getfacl/setfattr/getfattr",
)
def test_pitr_restore_preserves_acl_xattr_sparse_and_hardlinks(
    tmp_path: Path,
) -> None:
    """Prove that a real DAR restore keeps security and layout metadata.

    The goal is to verify mode bits, a named-user ACL, an extended attribute,
    sparse-file allocation, hardlink identity, and a symlink target survive a
    complete archive and restore cycle.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If any metadata or layout property is lost.
    """
    source = tmp_path / "source"
    source.mkdir(mode=0o700)

    regular = source / "regular.txt"
    regular.write_text("metadata content", encoding="utf-8")
    regular.chmod(0o640)
    subprocess.run(
        ["setfacl", "-m", "u:nobody:r--", str(regular)],
        check=True,
    )
    subprocess.run(
        ["setfattr", "-n", "user.darbackup_test", "-v", "hello", str(regular)],
        check=True,
    )

    hard_a = source / "hard-a.txt"
    hard_a.write_text("hardlink content", encoding="utf-8")
    os.link(hard_a, source / "hard-b.txt")

    sparse = source / "sparse.bin"
    with sparse.open("wb") as handle:
        handle.seek(1024 * 1024 - 1)
        handle.write(b"\0")
    source_sparse = sparse.stat()
    assert source_sparse.st_blocks * 512 < source_sparse.st_size

    link = source / "link.txt"
    link.symlink_to(regular.name)

    backup_dir = tmp_path / "backups"
    backup_dir.mkdir(mode=0o700)
    backup_name = "example_FULL_2026-07-27"
    _create_archive(backup_dir / backup_name, source)

    target = tmp_path / "restore"
    target.mkdir()
    darrc = tmp_path / ".darrc"
    darrc.write_text("restore-options:\n", encoding="utf-8")
    config = SimpleNamespace(
        backup_dir=str(backup_dir),
        command_timeout_secs=120,
    )
    real_runner = CommandRunner(
        logger=logging.getLogger("metadata_fidelity_main"),
        command_logger=logging.getLogger("metadata_fidelity_commands"),
        default_timeout=120,
    )
    previous_runner = dar_backup_module.runner
    previous_logger = dar_backup_module.logger
    dar_backup_module.runner = real_runner
    dar_backup_module.logger = logging.getLogger("metadata_fidelity_main")
    try:
        restore_backup(
            backup_name,
            config,
            str(target),
            str(darrc),
            ignore_ownership=True,
        )
    finally:
        dar_backup_module.runner = previous_runner
        dar_backup_module.logger = previous_logger

    restored_regular = target / "regular.txt"
    assert stat.S_IMODE(restored_regular.stat().st_mode) == 0o640

    acl_result = subprocess.run(
        ["getfacl", "-cp", str(restored_regular)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "user:nobody:r--" in acl_result.stdout

    xattr_result = subprocess.run(
        ["getfattr", "--only-values", "-n", "user.darbackup_test", str(restored_regular)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert xattr_result.stdout.strip() == "hello"

    restored_hard_a = target / "hard-a.txt"
    restored_hard_b = target / "hard-b.txt"
    assert restored_hard_a.stat().st_ino == restored_hard_b.stat().st_ino
    assert restored_hard_a.stat().st_ino != restored_regular.stat().st_ino

    restored_sparse = (target / "sparse.bin").stat()
    assert restored_sparse.st_blocks * 512 < restored_sparse.st_size

    restored_link = target / "link.txt"
    assert restored_link.is_symlink()
    assert os.readlink(restored_link) == regular.name
