"""Tests for disk-backed DAR XML and slicing reconciliation."""

# Ruff's S101 rule is inappropriate for pytest assertions.
# ruff: noqa: S101

import logging
import tempfile
from collections.abc import Callable
from pathlib import Path

import pytest

from dar_backup.command_runner import CommandResult
from dar_backup.command_runner import CommandRunner
from dar_backup.restoretest_catalog import (
    CatalogRecord,
    DarCatalogueError,
    RestoreTestCatalogIndex,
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
