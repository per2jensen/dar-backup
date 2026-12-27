"""Tests for disk-backed DAR XML and slicing reconciliation."""

# Ruff's S101 rule is inappropriate for pytest assertions.
# ruff: noqa: S101

import logging
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest

from dar_backup.command_runner import CommandResult
from dar_backup.command_runner import CommandRunner
from dar_backup.restoretest_catalog import (
    CatalogRecord,
    DarCatalogueError,
    RestoreTestCatalogIndex,
    _canonicalize_dar_listing_text,
    _is_selectable_dar_path,
    _is_xml_10_character,
    _parse_slice_numbers,
    _read_bounded_excerpt,
    parse_slicing_listing_evidence,
    parse_slicing_listing_line,
    read_slicing_listing,
)

pytestmark = pytest.mark.unit

_FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "dar"


class _CaptureFailureRunner(CommandRunner):
    """CommandRunner test double that succeeds for XML and fails for slicing.

    Args:
        xml_text: Raw XML catalogue text delivered line by line.
    """

    def __init__(self, xml_text: str) -> None:
        """Initialize the runner with its XML capture payload.

        Args:
            xml_text: Raw XML catalogue text delivered line by line.

        Returns:
            None.

        Raises:
            None.
        """
        super().__init__(
            logger=logging.getLogger("test_restoretest_catalog.capture.main"),
            command_logger=logging.getLogger("test_restoretest_catalog.capture.commands"),
        )
        self.xml_text = xml_text

    def stream_command(
        self,
        cmd: list[str],
        line_callback: Callable[[str], None],
        *,
        timeout: int | None = None,
    ) -> CommandResult:
        """Feed a valid XML capture, then fail the slicing capture.

        Args:
            cmd: DAR command argument list.
            line_callback: Callback receiving decoded stdout lines.
            timeout: Timeout value accepted for interface compatibility.

        Returns:
            A synthetic successful XML result or failed slicing result.

        Raises:
            None.
        """
        del timeout
        if "-Txml" in cmd:
            for line in self.xml_text.splitlines():
                line_callback(line)
            return CommandResult(0, "", "")
        return CommandResult(1, "", "slicing capture failed")


class _MalformedXmlRunner(CommandRunner):
    """CommandRunner test double that returns malformed XML successfully."""

    def stream_command(
        self,
        cmd: list[str],
        line_callback: Callable[[str], None],
        *,
        timeout: int | None = None,
    ) -> CommandResult:
        """Deliver malformed XML for the XML command and fail other commands.

        Args:
            cmd: DAR command argument list.
            line_callback: Callback receiving decoded stdout lines.
            timeout: Timeout value accepted for interface compatibility.

        Returns:
            A synthetic result.

        Raises:
            None.
        """
        del timeout
        if "-Txml" in cmd:
            for line in ["<DARArchive>", "<File name='broken'"]:
                line_callback(line)
            return CommandResult(0, "", "")
        return CommandResult(1, "", "unexpected command")


class _FailingStreamRunner(CommandRunner):
    """CommandRunner test double whose streamed command always fails."""

    def stream_command(
        self,
        cmd: list[str],
        line_callback: Callable[[str], None],
        *,
        timeout: int | None = None,
    ) -> CommandResult:
        """Return a synthetic nonzero streaming result without output.

        Args:
            cmd: Command argument list.
            line_callback: Callback receiving decoded stdout lines.
            timeout: Timeout value accepted for interface compatibility.

        Returns:
            A synthetic failure result.

        Raises:
            None.
        """
        del cmd, line_callback, timeout
        return CommandResult(1, "", "slicing failed")


class _FixedStreamingRunner(CommandRunner):
    """CommandRunner test double that streams a fixed output sequence.

    Args:
        lines: Lines delivered to the streaming callback in order.
        returncode: Exit code reported after the callback finishes.
        stderr: Standard-error text reported with the command result.
    """

    def __init__(
        self,
        lines: list[str],
        *,
        returncode: int = 0,
        stderr: str = "",
    ) -> None:
        """Initialize the runner with fixed streamed output.

        Args:
            lines: Lines delivered to the streaming callback in order.
            returncode: Exit code reported after the callback finishes.
            stderr: Standard-error text reported with the command result.

        Returns:
            None.

        Raises:
            None.
        """
        super().__init__(
            logger=logging.getLogger("test_restoretest_catalog.fixed.main"),
            command_logger=logging.getLogger("test_restoretest_catalog.fixed.commands"),
        )
        self._lines = lines
        self._returncode = returncode
        self._stderr = stderr

    def stream_command(
        self,
        cmd: list[str],
        line_callback: Callable[[str], None],
        *,
        timeout: int | None = None,
    ) -> CommandResult:
        """Deliver the configured lines and return the configured result.

        Args:
            cmd: DAR command argument list.
            line_callback: Callback receiving decoded stdout lines.
            timeout: Timeout value accepted for interface compatibility.

        Returns:
            Command result containing the configured exit status and stderr.

        Raises:
            None.
        """
        del cmd, timeout
        for line in self._lines:
            line_callback(line)
        return CommandResult(self._returncode, "", self._stderr)


def _index_slice_coverage_records(
    index: RestoreTestCatalogIndex,
    records: dict[str, tuple[frozenset[int], int | None]],
) -> None:
    """Populate one open catalogue index for coverage-selection tests.

    Args:
        index: Open disk-backed catalogue index.
        records: Paths mapped to payload slices and eligible byte sizes. A
            byte size of None marks the file as ineligible.

    Returns:
        None.
    """
    for path, (slices, eligible_size) in records.items():
        size_text = f"{eligible_size if eligible_size is not None else 1} o"
        index.add_catalog_record(
            CatalogRecord(
                path=path,
                entry_type="file",
                data_state="saved",
                metadata_state="absent",
                size_text=size_text,
            )
        )
        index.add_slicing_record(path, slices)

    def eligibility(path: str, _size_text: str | None) -> int | None:
        """Return the configured eligible size for one indexed path.

        Args:
            path: Normalized archive path.
            _size_text: Unused DAR-formatted catalogue size.

        Returns:
            Eligible byte size, or None when the path is filtered out.
        """
        return records[path][1]

    index.index_eligible_files(eligibility)


def _write_catalogue(path: Path) -> None:
    """Write a representative full/differential XML catalogue.

    Args:
        path: Destination file path.

    Returns:
        None.
    """
    path.write_text(
        """<?xml version="1.0" ?>
<!DOCTYPE Catalog SYSTEM "dar-catalog.dtd">
<Catalog format="1.3">
  <Directory name="data">
    <Attributes data="saved" metadata="saved" user="u" group="g" permissions="drwxr-xr-x" atime="1" mtime="1" ctime="1" />
    <File name="saved.bin" size="2 kio" stored="2 kio">
      <Attributes data="saved" metadata="absent" user="u" group="g" permissions="-rw-r--r--" atime="1" mtime="1" ctime="1" />
    </File>
    <File name="reference.bin" size="1 kio" stored="0">
      <Attributes data="referenced" metadata="referenced" user="u" group="g" permissions="-rw-r--r--" atime="1" mtime="1" ctime="1" />
    </File>
    <File name="deleted.bin" size="0" stored="0">
      <Attributes data="deleted" metadata="absent" user="u" group="g" permissions="-rw-r--r--" atime="1" mtime="1" ctime="1" />
    </File>
  </Directory>
</Catalog>
""",
        encoding="utf-8",
    )


def _write_slicing(path: Path, *, include_saved_file: bool = True) -> None:
    """Write representative raw DAR slicing output.

    Args:
        path: Destination file path.
        include_saved_file: Include the saved regular-file mapping when true.

    Returns:
        None.
    """
    rows = ["Slice(s) [Data ][D][ EA ][Compr][S] Permission  File"]
    if include_saved_file:
        rows.append("1-2 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/saved.bin")
    rows.append("    [-----][ ] [-L-][     ][ ] -rw-r--r-- data/reference.bin")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def test_catalog_index_reconciles_saved_payload_and_ignores_nonpayload_states(
    tmp_path: Path,
) -> None:
    """Require mappings only for XML entries whose payload is saved.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    xml_path = tmp_path / "catalog.xml"
    slicing_path = tmp_path / "slicing.txt"
    _write_catalogue(xml_path)
    _write_slicing(slicing_path)

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        assert index.load_xml_file(xml_path) == 4
        assert index.load_slicing_file(slicing_path) == 1
        report = index.reconcile(frozenset({1, 2, 3}))
        saved_files = list(index.iter_saved_files())

    assert saved_files == [("data/saved.bin", "2 kio")]
    assert report.expected_saved_files == 1
    assert report.mapped_saved_files == 1
    assert report.data_slices == frozenset({1, 2})
    assert report.non_data_slices == frozenset({3})


def test_load_archive_capture_failure_cleans_artifacts_and_preserves_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fail a slicing capture while retaining XML and slicing diagnostics.

    The goal is to prove that a failed DAR slicing listing removes the temporary
    database and raw capture files, while still reporting the DAR version and
    bounded XML and slicing excerpts needed to diagnose the failure.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Pytest monkeypatch fixture.

    Returns:
        None.

    Raises:
        AssertionError: If cleanup or diagnostics are incomplete.
    """
    xml_path = tmp_path / "catalogue.xml"
    _write_catalogue(xml_path)
    xml_text = xml_path.read_text(encoding="utf-8")

    # Isolate tempfile.mkstemp so cleanup assertions are deterministic and the
    # test cannot leave artifacts in the host temporary directory.
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    with pytest.raises(DarCatalogueError) as raised:
        with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
            index.load_archive(
                "example_FULL_2026-01-01",
                _CaptureFailureRunner(xml_text),
                frozenset({1, 2}),
            )

    message = str(raised.value)
    assert "slicing listing failed" in message
    assert "DAR version=" in message
    assert "XML excerpt:" in message
    assert "slicing excerpt:" in message

    artifacts = [
        path
        for path in tmp_path.iterdir()
        if path.name.startswith("dar-backup-catalog-")
        or path.name.startswith("dar-backup-catalog")
    ]
    assert artifacts == []


def test_load_archive_malformed_xml_cleans_artifacts_and_reports_excerpt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fail malformed XML capture while retaining diagnostics and cleaning up.

    The goal is to prove that a syntactically invalid XML catalogue produces a
    bounded diagnostic excerpt and leaves no temporary database or capture.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Pytest monkeypatch fixture.

    Returns:
        None.

    Raises:
        AssertionError: If cleanup or diagnostics are incomplete.
    """
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    with pytest.raises(DarCatalogueError) as raised:
        with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
            index.load_archive(
                "example_FULL_2026-01-01",
                _MalformedXmlRunner(),
                frozenset({1}),
            )

    message = str(raised.value)
    assert "Could not parse DAR XML catalogue" in message
    assert "XML excerpt:" in message
    artifacts = [
        path
        for path in tmp_path.iterdir()
        if path.name.startswith("dar-backup-catalog-")
        or path.name.startswith("dar-backup-catalog")
    ]
    assert artifacts == []


def test_read_slicing_listing_capture_failure_cleans_temp_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Remove the standalone slicing capture even when DAR fails.

    The goal is to ensure the raw temporary slicing file is never left behind
    after a failed listing command.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Pytest monkeypatch fixture.

    Returns:
        None.

    Raises:
        AssertionError: If the temporary capture remains on disk.
    """
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    with pytest.raises(DarCatalogueError, match="slicing listing failed"):
        read_slicing_listing(
            "example_FULL_2026-01-01",
            _FailingStreamRunner(),
            logging.getLogger(__name__),
            timeout=5,
        )

    artifacts = [
        path
        for path in tmp_path.iterdir()
        if path.name.startswith("dar-backup-slicing-")
    ]
    assert artifacts == []


def test_catalog_index_missing_saved_payload_mapping_raises(tmp_path: Path) -> None:
    """Reject partial slicing parses that omit a saved XML file.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    xml_path = tmp_path / "catalog.xml"
    slicing_path = tmp_path / "slicing.txt"
    _write_catalogue(xml_path)
    _write_slicing(slicing_path, include_saved_file=False)

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        index.load_xml_file(xml_path)
        index.load_slicing_file(slicing_path)
        with pytest.raises(DarCatalogueError, match="missing mappings=.*saved.bin"):
            index.reconcile(frozenset({1, 2, 3}))


def test_catalog_index_conflicting_duplicate_slicing_mapping_raises(tmp_path: Path) -> None:
    """Reject two different slicing ranges for the same archive path.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    slicing_path = tmp_path / "slicing.txt"
    slicing_path.write_text(
        "1 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/saved.bin\n"
        "2 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/saved.bin\n",
        encoding="utf-8",
    )

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(DarCatalogueError, match="Conflicting DAR slice mappings"):
            index.load_slicing_file(slicing_path)


def test_catalog_index_mapping_to_nonphysical_slice_raises(tmp_path: Path) -> None:
    """Reject a syntactically valid mapping outside the archive inventory.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    xml_path = tmp_path / "catalog.xml"
    slicing_path = tmp_path / "slicing.txt"
    _write_catalogue(xml_path)
    slicing_path.write_text(
        "4 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/saved.bin\n",
        encoding="utf-8",
    )

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        index.load_xml_file(xml_path)
        index.load_slicing_file(slicing_path)
        with pytest.raises(DarCatalogueError, match=r"non-physical slices=\[4\]"):
            index.reconcile(frozenset({1, 2, 3}))


def test_slicing_parser_accepts_whitespace_and_added_column_mutations() -> None:
    """Parse saved rows despite harmless spacing and pre-permission columns.

    Returns:
        None.
    """
    parsed = parse_slicing_listing_line(
        "  1-2,4   [Saved] [ ] [-L-] [     ] [ ] [future]   "
        "-rw-r--r--   data/file with spaces.bin  "
    )

    assert parsed == (
        "data/file with spaces.bin",
        frozenset({1, 2, 4}),
    )


def test_slicing_parser_fedora_saved_data_and_saved_ea_returns_mapping() -> None:
    """Map Fedora payload when both data and SELinux EA states are saved.

    Returns:
        None.
    """
    parsed = parse_slicing_listing_line(
        "1-3 [Saved][ ][Saved][-L-][     ][ ] -rw-r--r-- data/payload.bin"
    )

    assert parsed == ("data/payload.bin", frozenset({1, 2, 3}))


def test_slicing_parser_referenced_data_with_saved_ea_returns_none() -> None:
    """Do not mistake a saved SELinux EA for referenced file payload.

    Returns:
        None.
    """
    parsed = parse_slicing_listing_line(
        "1-5 [InRef][ ][Saved][-L-][-----][ ] -rw-r--r-- payload.bin"
    )

    assert parsed is None


def test_slicing_parser_blank_data_directory_returns_none() -> None:
    """Ignore DAR 2.7.21 directory rows without file payload state.

    Returns:
        None.
    """
    parsed = parse_slicing_listing_line(
        "\t [     ][-]       [---][   1%][ ] drwxr-xr-x IT"
    )

    assert parsed is None


def test_slicing_evidence_keeps_fedora_data_ea_and_fsa_states_separate() -> None:
    """Expose the positional states that explain Fedora SELinux behavior.

    Returns:
        None.
    """
    evidence = parse_slicing_listing_evidence(
        "1-5 [InRef][ ][Saved][-L-][-----][ ] -rw-r--r-- payload.bin"
    )

    assert evidence is not None
    assert evidence.path == "payload.bin"
    assert evidence.data_state == "InRef"
    assert evidence.ea_state == "Saved"
    assert evidence.fsa_state == "-L-"
    assert evidence.slice_spec == "1-5"
    assert evidence.later_saved_markers == 1


def test_slicing_parser_rejects_descending_slice_range() -> None:
    """Reject a saved row whose inclusive slice range runs backwards.

    Returns:
        None.
    """
    with pytest.raises(ValueError, match="Invalid DAR slice range"):
        parse_slicing_listing_line(
            "3-1 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/saved.bin"
        )


def test_slicing_parser_unknown_data_state_raises() -> None:
    """Fail closed when DAR emits an unfamiliar file data state.

    Returns:
        None.
    """
    with pytest.raises(ValueError, match="Unknown DAR slicing data state"):
        parse_slicing_listing_line(
            "1 [Future][ ][Saved][-L-][-----][ ] -rw-r--r-- data/file.bin"
        )


def test_slicing_parser_later_saved_marker_with_missing_data_state_raises() -> None:
    """Never promote a later saved marker when the data state is empty.

    Returns:
        None.
    """
    with pytest.raises(ValueError, match="Unknown DAR slicing data state"):
        parse_slicing_listing_line(
            "1 [ ][ ][Saved][-L-][-----][ ] -rw-r--r-- data/file.bin"
        )


def test_slicing_parser_unterminated_data_state_raises() -> None:
    """Reject a file-shaped row whose first state has no closing bracket.

    Returns:
        None.
    """
    with pytest.raises(ValueError, match="Unterminated DAR slicing data state"):
        parse_slicing_listing_line(
            "1 [Saved malformed-columns -rw-r--r-- data/file.bin"
        )


def test_catalog_index_unexpected_saved_mapping_raises(tmp_path: Path) -> None:
    """Reject a slicing path absent from the saved-file XML set.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    xml_path = tmp_path / "catalog.xml"
    slicing_path = tmp_path / "slicing.txt"
    _write_catalogue(xml_path)
    slicing_path.write_text(
        "1-2 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/saved.bin\n"
        "3 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/unexpected.bin\n",
        encoding="utf-8",
    )

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        index.load_xml_file(xml_path)
        index.load_slicing_file(slicing_path)
        with pytest.raises(
            DarCatalogueError,
            match="unexpected mappings=.*unexpected.bin",
        ):
            index.reconcile(frozenset({1, 2, 3}))


def test_catalog_index_xml_saved_but_slicing_inref_with_saved_ea_raises(
    tmp_path: Path,
) -> None:
    """Do not let a later saved EA marker conceal missing saved payload.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    xml_path = tmp_path / "catalog.xml"
    slicing_path = tmp_path / "slicing.txt"
    _write_catalogue(xml_path)
    slicing_path.write_text(
        "1-2 [InRef][ ][Saved][-L-][-----][ ] "
        "-rw-r--r-- data/saved.bin\n",
        encoding="utf-8",
    )

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        index.load_xml_file(xml_path)
        assert index.load_slicing_file(slicing_path) == 0
        with pytest.raises(DarCatalogueError, match="missing mappings=.*saved.bin"):
            index.reconcile(frozenset({1, 2, 3}))


def test_catalog_index_unrecognized_saved_row_fails_parsing(
    tmp_path: Path,
) -> None:
    """Fail immediately when a changed saved row cannot be parsed.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    xml_path = tmp_path / "catalog.xml"
    slicing_path = tmp_path / "slicing.txt"
    _write_catalogue(xml_path)
    slicing_path.write_text(
        "1-2 [Saved][ ] [-L-][     ][ ] no-permission-column data/saved.bin\n",
        encoding="utf-8",
    )

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        index.load_xml_file(xml_path)
        with pytest.raises(DarCatalogueError, match="Unrecognized saved DAR slicing row"):
            index.load_slicing_file(slicing_path)


def test_catalog_index_slice_coverage_selects_widest_smallest_and_first_path() -> None:
    """Exercise production SQL selection and its deterministic tie-breaks.

    Returns:
        None.
    """
    records = {
        "initial.bin": (frozenset({1}), 10),
        "wide-large.bin": (frozenset({2, 3}), 500),
        "wide-small.bin": (frozenset({2, 3}), 100),
        "alpha.bin": (frozenset({4}), 50),
        "beta.bin": (frozenset({4}), 50),
    }

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        _index_slice_coverage_records(index, records)
        selection = index.select_slice_coverage_files(["initial.bin"])

    assert selection.additional_files == ("wide-small.bin", "alpha.bin")
    assert selection.data_slices == frozenset({1, 2, 3, 4})
    assert selection.covered_slices == selection.data_slices
    assert selection.unavailable_slices == frozenset()


def test_catalog_index_slice_coverage_reports_ineligible_slice_unavailable() -> None:
    """Leave a slice uncovered when only a filtered file contains its data.

    Returns:
        None.
    """
    records = {
        "eligible.bin": (frozenset({1}), 10),
        "filtered.bin": (frozenset({2}), None),
    }

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        _index_slice_coverage_records(index, records)
        selection = index.select_slice_coverage_files([])

    assert selection.additional_files == ("eligible.bin",)
    assert selection.data_slices == frozenset({1, 2})
    assert selection.covered_slices == frozenset({1})
    assert selection.unavailable_slices == frozenset({2})


def test_malformed_saved_path_uses_valid_alternative_on_same_slice(
    tmp_path: Path,
) -> None:
    """Keep malformed payload slices while selecting only a valid pathname.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    malformed_path = "data/bad-\x1c\ufffd.bin (invalid encoding)"
    canonical_path = "data/bad-\ufffd\ufffd.bin (invalid encoding)"
    xml_path = tmp_path / "catalog.xml"
    slicing_path = tmp_path / "slicing.txt"
    xml_path.write_text(
        """<?xml version="1.0" ?>
<Catalog format="1.2">
  <Directory name="data">
    <Attributes data="saved" metadata="saved" />
    <File name="good.bin" size="2 kio">
      <Attributes data="saved" metadata="absent" />
    </File>
    <File name="bad-\x1c\ufffd.bin (invalid encoding)" size="1 kio">
      <Attributes data="saved" metadata="absent" />
    </File>
  </Directory>
</Catalog>
""",
        encoding="utf-8",
    )
    slicing_path.write_text(
        "1 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/good.bin\n"
        f"1 [Saved][ ] [-L-][     ][ ] -rw-r--r-- {malformed_path}\n",
        encoding="utf-8",
    )

    def eligible(_path: str, _size_text: str | None) -> int:
        """Make every selectable path eligible for this focused test.

        Args:
            _path: Unused selectable archive path.
            _size_text: Unused DAR size text.

        Returns:
            Fixed positive byte size.
        """
        return 1

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        index.load_xml_file(xml_path)
        index.load_slicing_file(slicing_path)
        report = index.reconcile(frozenset({1}))
        assert index.index_eligible_files(eligible) == 1
        selection = index.select_slice_coverage_files([])
        unselectable = index.get_unselectable_saved_files()

    assert report.expected_saved_files == 2
    assert report.mapped_saved_files == 2
    assert report.unselectable_saved_files == 1
    assert unselectable == {canonical_path: frozenset({1})}
    assert selection.additional_files == ("data/good.bin",)
    assert selection.covered_slices == frozenset({1})
    assert selection.unavailable_slices == frozenset()


def test_malformed_only_payload_slice_is_reported_unavailable(tmp_path: Path) -> None:
    """Do not claim coverage when a slice has only malformed pathnames.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    xml_path = tmp_path / "catalog.xml"
    slicing_path = tmp_path / "slicing.txt"
    xml_path.write_text(
        """<?xml version="1.0" ?>
<Catalog format="1.2">
  <File name="bad-\x1c\ufffd.bin (invalid encoding)" size="1 kio">
    <Attributes data="saved" metadata="absent" />
  </File>
</Catalog>
""",
        encoding="utf-8",
    )
    slicing_path.write_text(
        "2 [Saved][ ] [-L-][     ][ ] -rw-r--r-- "
        "bad-\x1c\ufffd.bin (invalid encoding)\n",
        encoding="utf-8",
    )

    def eligible(_path: str, _size_text: str | None) -> int:
        """Make any selectable path eligible for this focused test.

        Args:
            _path: Unused selectable archive path.
            _size_text: Unused DAR size text.

        Returns:
            Fixed positive byte size.
        """
        return 1

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        index.load_xml_file(xml_path)
        index.load_slicing_file(slicing_path)
        index.reconcile(frozenset({1, 2}))
        assert index.index_eligible_files(eligible) == 0
        selection = index.select_slice_coverage_files([])

    assert selection.data_slices == frozenset({2})
    assert selection.covered_slices == frozenset()
    assert selection.unavailable_slices == frozenset({2})


def test_malformed_paths_with_ambiguous_canonical_names_raise(tmp_path: Path) -> None:
    """Reject distinct raw names that collapse to one diagnostic pathname.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    xml_path = tmp_path / "catalog.xml"
    xml_path.write_text(
        """<?xml version="1.0" ?>
<Catalog format="1.2">
  <File name="bad-\x1c.bin" size="1 kio">
    <Attributes data="saved" metadata="absent" />
  </File>
  <File name="bad-\ufffd.bin" size="1 kio">
    <Attributes data="saved" metadata="absent" />
  </File>
</Catalog>
""",
        encoding="utf-8",
    )

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(
            DarCatalogueError,
            match="Duplicate path in DAR XML catalogue",
        ):
            index.load_xml_file(xml_path)


def test_catalog_index_removes_temporary_database_after_context() -> None:
    """Remove the per-operation database even after normal completion."""
    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        database_path = index.database_path
        assert database_path.exists()

    assert database_path.exists() is False


@pytest.mark.parametrize("fixture_version", ["2.7.21", "2.8.6"])
def test_captured_dar_version_fixture_reconciles(fixture_version: str) -> None:
    """Keep the parser compatible with captured DAR 2.7 and 2.8 interfaces.

    Args:
        fixture_version: Captured DAR release fixture to reconcile.

    Returns:
        None.
    """
    fixture_dir = _FIXTURE_ROOT / fixture_version

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        index.load_xml_file(fixture_dir / "catalog.xml")
        index.load_slicing_file(fixture_dir / "slicing.txt")
        report = index.reconcile(frozenset({1, 2, 3, 4}))

    assert report.expected_saved_files == 2
    assert report.mapped_saved_files == 2
    assert report.data_slices == frozenset({1, 2, 3, 4})


def test_captured_fedora_selinux_isolated_catalogue_is_non_data() -> None:
    """Ignore saved SELinux EA state when isolated file data is referenced.

    Returns:
        None.
    """
    fixture_dir = _FIXTURE_ROOT / "2.8.6-fedora-selinux"

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        index.load_xml_file(fixture_dir / "catalog.xml")
        assert index.load_slicing_file(fixture_dir / "slicing.txt") == 0
        report = index.reconcile(frozenset({1}))
        saved_files = list(index.iter_saved_files())

    assert saved_files == []
    assert report.expected_saved_files == 0
    assert report.mapped_saved_files == 0
    assert report.data_slices == frozenset()
    assert report.non_data_slices == frozenset({1})


def test_catalog_index_lifecycle_and_properties_are_strict() -> None:
    """Keep index properties and context-manager use fail-closed.

    Returns:
        None.
    """
    logger = logging.getLogger(__name__)
    invalid_logger = cast(logging.Logger, object())

    with pytest.raises(ValueError, match="operation_logger must be a Logger"):
        RestoreTestCatalogIndex(invalid_logger)

    index = RestoreTestCatalogIndex(logger)
    assert index.dar_version == "unknown"
    assert index.xml_excerpt == ""
    assert index.slicing_excerpt == ""

    index.close()
    with pytest.raises(RuntimeError, match="is not open"):
        _ = index.database_path
    with pytest.raises(RuntimeError, match="is not open"):
        index.add_catalog_record(
            CatalogRecord(
                path="data/file.bin",
                entry_type="file",
                data_state="saved",
                metadata_state="saved",
                size_text="1 o",
            )
        )

    with index:
        with pytest.raises(RuntimeError, match="already open"):
            index.__enter__()


def test_catalog_index_rejects_non_catalog_record() -> None:
    """Reject a catalogue insertion whose value has the wrong type.

    Returns:
        None.
    """
    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        invalid_record = cast(CatalogRecord, object())
        with pytest.raises(ValueError, match="record must be a CatalogRecord"):
            index.add_catalog_record(invalid_record)


@pytest.mark.parametrize(
    ("record", "message"),
    [
        (
            CatalogRecord(
                path="",
                entry_type="file",
                data_state="saved",
                metadata_state="saved",
                size_text=None,
            ),
            "path must not be empty",
        ),
        (
            CatalogRecord(
                path="data/file.bin",
                entry_type="unexpected",
                data_state="saved",
                metadata_state="saved",
                size_text=None,
            ),
            "Unsupported DAR XML entry type",
        ),
        (
            CatalogRecord(
                path="data/file.bin",
                entry_type="file",
                data_state="unexpected",
                metadata_state="saved",
                size_text=None,
            ),
            "Unsupported DAR data state",
        ),
        (
            CatalogRecord(
                path="data/file.bin",
                entry_type="file",
                data_state="saved",
                metadata_state="",
                size_text=None,
            ),
            "metadata state must not be empty",
        ),
    ],
)
def test_catalog_index_rejects_invalid_catalog_records(
    record: CatalogRecord,
    message: str,
) -> None:
    """Reject catalogue records with missing or unsupported fields.

    Args:
        record: Invalid record to insert.
        message: Expected validation message fragment.

    Returns:
        None.
    """
    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(ValueError, match=message):
            index.add_catalog_record(record)


def test_catalog_index_slicing_record_validation_and_idempotent_repeat() -> None:
    """Validate slicing inputs while accepting an identical repeated mapping.

    Returns:
        None.
    """
    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(ValueError, match="path must not be empty"):
            index.add_slicing_record("", frozenset({1}))
        with pytest.raises(ValueError, match="at least one slice"):
            index.add_slicing_record("data/file.bin", cast(frozenset[int], [1]))
        with pytest.raises(ValueError, match="at least one slice"):
            index.add_slicing_record("data/file.bin", frozenset())
        with pytest.raises(ValueError, match="invalid slice number"):
            index.add_slicing_record("data/file.bin", frozenset({0}))

        index.add_slicing_record("data/file.bin", frozenset({1, 2}))
        index.add_slicing_record("data/file.bin", frozenset({1, 2}))

        assert index.get_slice_map() == {
            "data/file.bin": frozenset({1, 2}),
        }


def test_catalog_index_loaders_reject_invalid_paths(tmp_path: Path) -> None:
    """Reject non-Path arguments and missing files before loading.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    missing_path = tmp_path / "missing"
    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(ValueError, match="xml_path must be a Path"):
            index.load_xml_file(cast(Path, str(missing_path)))
        with pytest.raises(ValueError, match="XML catalogue does not exist"):
            index.load_xml_file(missing_path)
        with pytest.raises(ValueError, match="slicing_path must be a Path"):
            index.load_slicing_file(cast(Path, str(missing_path)))
        with pytest.raises(ValueError, match="slicing listing does not exist"):
            index.load_slicing_file(missing_path)


@pytest.mark.parametrize(
    ("xml_text", "message"),
    [
        (
            '<Catalog format="1.2"><Directory>'
            '<Attributes data="saved" metadata="saved"/></Directory></Catalog>',
            "Directory entry has no name",
        ),
        (
            '<Catalog format="1.2"><File>'
            '<Attributes data="saved" metadata="saved"/></File></Catalog>',
            "File entry has no name",
        ),
        (
            '<Catalog format="1.2"><File name="file.bin"/></Catalog>',
            "has no Attributes",
        ),
        (
            '<Catalog format="1.2"><File name="file.bin">'
            '<Attributes data="saved"/></File></Catalog>',
            "incomplete Attributes",
        ),
    ],
)
def test_catalog_index_rejects_malformed_xml_records(
    tmp_path: Path,
    xml_text: str,
    message: str,
) -> None:
    """Reject well-formed XML entries that omit required DAR fields.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.
        xml_text: Malformed catalogue XML content.
        message: Expected error message fragment.

    Returns:
        None.
    """
    xml_path = tmp_path / "catalog.xml"
    xml_path.write_text(xml_text, encoding="utf-8")

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(DarCatalogueError, match=message):
            index.load_xml_file(xml_path)


def test_catalog_index_load_slicing_reports_invalid_utf8(tmp_path: Path) -> None:
    """Report invalid UTF-8 with file and line context.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    slicing_path = tmp_path / "slicing.txt"
    slicing_path.write_bytes(b"\xff\n")

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(
            DarCatalogueError,
            match="Could not parse DAR slicing listing.*near line",
        ):
            index.load_slicing_file(slicing_path)


def test_load_archive_validates_arguments_without_running_commands() -> None:
    """Reject invalid archive-load inputs before invoking DAR.

    Returns:
        None.
    """
    runner = CommandRunner(
        logger=logging.getLogger(__name__),
        command_logger=logging.getLogger(f"{__name__}.commands"),
    )
    invalid_runner = cast(CommandRunner, object())

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(ValueError, match="archive_path must not be empty"):
            index.load_archive(" ", runner, frozenset({1}))
        with pytest.raises(ValueError, match="command_runner must be a CommandRunner"):
            index.load_archive("archive", invalid_runner, frozenset({1}))
        with pytest.raises(ValueError, match="timeout must be a positive integer"):
            index.load_archive("archive", runner, frozenset({1}), timeout=0)
        with pytest.raises(ValueError, match="non-empty frozenset"):
            index.load_archive(
                "archive",
                runner,
                cast(frozenset[int], set()),
            )
        with pytest.raises(ValueError, match="positive integers"):
            index.load_archive("archive", runner, frozenset({0}))


def test_load_xml_archive_validates_arguments_and_rejects_second_load(
    tmp_path: Path,
) -> None:
    """Validate XML capture inputs and reject indexing XML twice.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    xml_path = tmp_path / "catalog.xml"
    _write_catalogue(xml_path)
    runner = _CaptureFailureRunner(xml_path.read_text(encoding="utf-8"))
    invalid_runner = cast(CommandRunner, object())

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(ValueError, match="archive_path must not be empty"):
            index.load_xml_archive("", runner)
        with pytest.raises(ValueError, match="command_runner must be a CommandRunner"):
            index.load_xml_archive("archive", invalid_runner)
        with pytest.raises(ValueError, match="timeout must be a positive integer"):
            index.load_xml_archive("archive", runner, timeout=0)

        assert index.load_xml_archive("archive", runner) == 4
        with pytest.raises(RuntimeError, match="already contains XML records"):
            index.load_xml_archive("archive", runner)


def test_catalog_index_capture_helpers_validate_and_report_cleanup_failure(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Reject invalid capture arguments and report failed artifact cleanup.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.
        caplog: Pytest fixture capturing emitted log records.

    Returns:
        None.
    """
    runner = _FixedStreamingRunner([])
    destination = tmp_path / "capture.txt"

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(ValueError, match="suffix must not be empty"):
            index._new_capture_path("")
        with pytest.raises(ValueError, match="non-empty strings"):
            index._capture_listing([], destination, runner, None, "XML")
        with pytest.raises(ValueError, match="destination must be a Path"):
            index._capture_listing(
                ["dar"],
                cast(Path, str(destination)),
                runner,
                None,
                "XML",
            )
        with pytest.raises(ValueError, match="representation must not be empty"):
            index._capture_listing(["dar"], destination, runner, None, "")

        with caplog.at_level(logging.WARNING):
            index._remove_capture(tmp_path)

    assert tmp_path.is_dir()
    assert "Could not delete temporary DAR catalogue capture" in caplog.text


def test_catalog_index_public_queries_return_selected_data() -> None:
    """Return complete slice, size, and selection data for indexed files.

    Returns:
        None.
    """
    records = {
        "data/a.bin": (frozenset({1, 2}), 100),
        "data/b.bin": (frozenset({2, 3}), 200),
        "data/c.bin": (frozenset({4}), 300),
    }

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        _index_slice_coverage_records(index, records)

        assert index.get_slice_map() == {
            "data/a.bin": frozenset({1, 2}),
            "data/b.bin": frozenset({2, 3}),
            "data/c.bin": frozenset({4}),
        }
        assert index.get_selected_size_texts(
            ["/data/a.bin", "data/missing.bin"]
        ) == {"/data/a.bin": "100 o"}
        assert index.get_selected_slice_map(
            ["/data/a.bin", "data/missing.bin"]
        ) == {"data/a.bin": frozenset({1, 2})}

        sampled = index.sample_eligible_files(2)

    assert len(sampled) == 2
    assert set(sampled) <= set(records)


def test_catalog_index_eligibility_and_sampling_reject_invalid_calls() -> None:
    """Reject invalid eligibility callbacks, repeat indexing, and sample sizes.

    Returns:
        None.
    """
    invalid_callback = cast(
        Callable[[str, str | None], int | None],
        "not-callable",
    )

    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(ValueError, match="eligibility must be callable"):
            index.index_eligible_files(invalid_callback)

        index.add_catalog_record(
            CatalogRecord(
                path="data/file.bin",
                entry_type="file",
                data_state="saved",
                metadata_state="saved",
                size_text="1 o",
            )
        )

        def invalid_size(_path: str, _size_text: str | None) -> int:
            return -1

        def valid_size(_path: str, _size_text: str | None) -> int:
            return 1

        with pytest.raises(ValueError, match="invalid size"):
            index.index_eligible_files(invalid_size)

        assert index.index_eligible_files(valid_size) == 1
        with pytest.raises(RuntimeError, match="already been indexed"):
            index.index_eligible_files(valid_size)
        with pytest.raises(ValueError, match="non-negative integer"):
            index.sample_eligible_files(-1)
        assert index.sample_eligible_files(0) == []


def test_catalog_index_selection_and_reconciliation_validate_inputs() -> None:
    """Reject empty, duplicate, and non-positive selection inputs.

    Returns:
        None.
    """
    with RestoreTestCatalogIndex(logging.getLogger(__name__)) as index:
        with pytest.raises(ValueError, match="non-empty paths"):
            index.select_slice_coverage_files([""])
        with pytest.raises(ValueError, match="duplicate paths"):
            index.select_slice_coverage_files(["data/file.bin", "/data/file.bin"])
        with pytest.raises(ValueError, match="non-empty paths"):
            index.get_selected_size_texts([""])
        with pytest.raises(ValueError, match="non-empty paths"):
            index.get_selected_slice_map([""])
        with pytest.raises(ValueError, match="non-empty frozenset"):
            index.reconcile(cast(frozenset[int], set()))
        with pytest.raises(ValueError, match="positive integers"):
            index.reconcile(frozenset({0}))


def test_catalog_parsing_helpers_reject_invalid_inputs() -> None:
    """Reject malformed values passed to pure catalogue helpers.

    Returns:
        None.
    """
    assert _canonicalize_dar_listing_text("a\x1cb") == "a\ufffdb"

    with pytest.raises(ValueError, match="Invalid DAR slice range"):
        _parse_slice_numbers("not-a-range")
    with pytest.raises(ValueError, match="exactly one Unicode character"):
        _is_xml_10_character("")
    with pytest.raises(ValueError, match="listing text must be a string"):
        _canonicalize_dar_listing_text(cast(str, None))
    with pytest.raises(ValueError, match="path must be non-empty text"):
        _is_selectable_dar_path("")
    with pytest.raises(ValueError, match="slicing line must be text"):
        parse_slicing_listing_evidence(cast(str, None))


def test_slicing_parser_rejects_missing_fields_and_skips_non_file_rows() -> None:
    """Reject incomplete saved rows while ignoring saved non-file rows.

    Returns:
        None.
    """
    assert parse_slicing_listing_evidence("1 [Saved malformed") is None

    with pytest.raises(ValueError, match="Missing file path"):
        parse_slicing_listing_line(
            "1 [Saved][ ] [-L-][     ][ ] -rw-r--r--    "
        )

    assert parse_slicing_listing_line(
        "1 [Saved][ ] [-L-][     ][ ] drwxr-xr-x data/directory"
    ) is None

    with pytest.raises(ValueError, match="Missing slice range"):
        parse_slicing_listing_line(
            " [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/file.bin"
        )


def test_read_bounded_excerpt_truncates_long_output_and_rejects_small_limit(
    tmp_path: Path,
) -> None:
    """Keep excerpts bounded by retaining head and tail lines.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    raw_path = tmp_path / "raw.txt"
    raw_path.write_text("\n".join(str(number) for number in range(1, 7)), encoding="utf-8")

    excerpt = _read_bounded_excerpt(raw_path, line_limit=3)

    assert excerpt.splitlines() == [
        "1",
        "... 3 line(s) omitted ...",
        "5",
        "6",
    ]
    with pytest.raises(ValueError, match="line_limit must be at least 2"):
        _read_bounded_excerpt(raw_path, line_limit=1)


def test_read_slicing_listing_validates_arguments() -> None:
    """Reject invalid standalone slicing-capture arguments before file creation.

    Returns:
        None.
    """
    logger = logging.getLogger(__name__)
    runner = _FixedStreamingRunner([])
    invalid_runner = cast(CommandRunner, object())
    invalid_logger = cast(logging.Logger, object())

    with pytest.raises(ValueError, match="archive_path must not be empty"):
        read_slicing_listing(" ", runner, logger)
    with pytest.raises(ValueError, match="command_runner must be a CommandRunner"):
        read_slicing_listing("archive", invalid_runner, logger)
    with pytest.raises(ValueError, match="operation_logger must be a Logger"):
        read_slicing_listing("archive", runner, invalid_logger)
    with pytest.raises(ValueError, match="timeout must be a positive integer"):
        read_slicing_listing("archive", runner, logger, timeout=0)


def test_read_slicing_listing_parses_streamed_rows() -> None:
    """Capture and parse streamed saved-file slicing rows.

    Returns:
        None.
    """
    runner = _FixedStreamingRunner(
        [
            "Slice(s) [Data ][D][ EA ][Compr][S] Permission  File",
            "1-2 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/saved.bin",
        ]
    )

    listing = read_slicing_listing(
        "archive",
        runner,
        logging.getLogger(__name__),
    )

    assert listing.slice_map == {
        "data/saved.bin": frozenset({1, 2}),
    }
    assert listing.raw_line_count == 2
    assert "data/saved.bin" in listing.raw_excerpt


def test_read_slicing_listing_reports_conflicting_streamed_mappings() -> None:
    """Wrap conflicting mappings from one streamed capture with diagnostics.

    Returns:
        None.
    """
    runner = _FixedStreamingRunner(
        [
            "1 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/saved.bin",
            "2 [Saved][ ] [-L-][     ][ ] -rw-r--r-- data/saved.bin",
        ]
    )

    with pytest.raises(
        DarCatalogueError,
        match="Conflicting DAR slice mappings.*raw excerpt",
    ):
        read_slicing_listing(
            "archive",
            runner,
            logging.getLogger(__name__),
        )
