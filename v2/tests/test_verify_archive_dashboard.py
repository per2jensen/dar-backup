"""Tests for the archive-verification Datasette dashboard view."""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
from contextlib import closing
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from dar_backup.util import ensure_metrics_db

pytestmark = pytest.mark.component

_DATA_ROOT = Path(__file__).parent.parent / "src" / "dar_backup" / "data"
_VERIFY_HTML = (_DATA_ROOT / "verify-archive.html").read_text(encoding="utf-8")
_RESTORE_HTML = (_DATA_ROOT / "restore-tests.html").read_text(encoding="utf-8")
_OVERVIEW_HTML = (_DATA_ROOT / "dashboard.html").read_text(encoding="utf-8")
_COMMON_JS = (_DATA_ROOT / "dashboard-common.js").read_text(encoding="utf-8")

_DOM_STUB = r"""
globalThis.document = {
  getElementById() { return null; },
  querySelectorAll() { return []; },
};
globalThis.window = {
  location: { search: '', pathname: '/dashboard/verify-archive.html' },
  history: { replaceState() {} },
};
"""


class _InlineScriptCollector(HTMLParser):
    """Collect inline script bodies from dashboard HTML."""

    def __init__(self) -> None:
        """Initialize an empty inline-script collection."""
        super().__init__(convert_charrefs=False)
        self.scripts: list[str] = []
        self._buffer: list[str] = []
        self._inside_inline_script = False

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        """Begin buffering an inline script element.

        Args:
            tag: Parsed HTML tag name.
            attrs: Parsed attribute name/value pairs.

        Returns:
            None.
        """
        if tag != "script":
            return
        attributes = dict(attrs)
        if "src" in attributes:
            return
        self._inside_inline_script = True
        self._buffer = []

    def handle_data(self, data: str) -> None:
        """Collect character data from an inline script element.

        Args:
            data: Script character data.

        Returns:
            None.
        """
        if self._inside_inline_script:
            self._buffer.append(data)

    def handle_endtag(self, tag: str) -> None:
        """Finish buffering an inline script element.

        Args:
            tag: Parsed HTML tag name.

        Returns:
            None.
        """
        if tag != "script" or not self._inside_inline_script:
            return
        self.scripts.append("".join(self._buffer))
        self._buffer = []
        self._inside_inline_script = False


def _inline_scripts(html: str) -> list[str]:
    """Extract inline script bodies in document order.

    Args:
        html: Complete HTML document.

    Returns:
        Inline script bodies, excluding external script elements.
    """
    parser = _InlineScriptCollector()
    parser.feed(html)
    parser.close()
    return parser.scripts


def _run_node(script: str) -> Any:
    """Execute JavaScript in Node and parse its JSON stdout.

    Args:
        script: Complete JavaScript program that writes JSON to stdout.

    Returns:
        Parsed JSON value.

    Raises:
        pytest.skip.Exception: If Node is unavailable.
        RuntimeError: If Node fails.
    """
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is required for verification dashboard tests")
    completed = subprocess.run(  # noqa: S603 -- resolved local node binary
        [node, "-"],
        input=script,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"Node failed: {completed.stderr}")
    return json.loads(completed.stdout)


def _run_common_js(body: str) -> Any:
    """Run shared dashboard JavaScript followed by a test body.

    Args:
        body: JavaScript statements that print JSON.

    Returns:
        Parsed JSON result.
    """
    script = f"""
const vm = require('vm');
const context = vm.createContext({{ URLSearchParams, Intl, console }});
const common = {json.dumps(_COMMON_JS)};
const dom = {json.dumps(_DOM_STUB)};
vm.runInContext(dom + "\\n" + common + "\\n" + {json.dumps(body)}, context);
"""
    return _run_node(script)


def _run_page_js(body: str, html: str = _VERIFY_HTML) -> Any:
    """Run shared JavaScript and verify-page functions without initializing DOM.

    Args:
        body: JavaScript statements that print JSON.
        html: Complete dashboard HTML document.

    Returns:
        Parsed JSON result.
    """
    inline_scripts = _inline_scripts(html)
    if not inline_scripts:
        raise AssertionError("verify-archive.html has no inline script")
    inline = "\n".join(inline_scripts).replace(
        "\ninitializeVerifyArchiveDashboard();",
        "",
    )
    script = f"""
const vm = require('vm');
const context = vm.createContext({{ URLSearchParams, Intl, console }});
const common = {json.dumps(_COMMON_JS)};
const page = {json.dumps(inline)};
const dom = {json.dumps(_DOM_STUB)};
vm.runInContext(dom + "\\n" + common + "\\n" + page + "\\n" + {json.dumps(body)}, context);
"""
    return _run_node(script)


def _state(**overrides: Any) -> dict[str, Any]:
    """Return a complete filter state with optional overrides.

    Args:
        **overrides: State fields to replace.

    Returns:
        Complete filter-state dictionary.
    """
    state: dict[str, Any] = {
        "definition": "",
        "backupType": "",
        "runs": 3,
        "timeRange": {"from": None, "to": None},
        "includePrereq": True,
        "includePostreq": True,
        "maxSamples": 2,
    }
    state.update(overrides)
    return state


def _create_verification_fixture(tmp_path: Path) -> Path:
    """Create verification runs and linked file samples for SQL tests.

    Args:
        tmp_path: Temporary directory supplied by pytest.

    Returns:
        Path to the initialized metrics database.
    """
    db_path = tmp_path / "metrics.db"
    ensure_metrics_db(str(db_path))
    with closing(sqlite3.connect(db_path)) as conn:
        conn.executemany(
            """
            INSERT INTO verification_runs
                (run_id, backup_definition, archive_name, archive_type,
                 archive_path, started_at, status, prereq_status,
                 postreq_status, integrity_passed, restore_test_passed,
                 restore_test_files_selected, restore_test_files_passed,
                 restore_test_files_failed, restore_test_files_skipped,
                 restore_test_slices_total, restore_test_slices_verified,
                 restore_test_slices_unavailable,
                 restore_test_unavailable_slice_numbers,
                 restore_test_reason_code)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("v-a1", "def-a", "def-a_INCR_2026-12-16", "INCR",
                 "/backups/def-a_INCR_2026-12-16", "2026-12-16T10:00:00+00:00",
                 "SUCCESS", "SUCCESS", "SUCCESS", 1, 1, 4, 2, 1, 1,
                 16, 11, 5, "[8,9,10,11,12]", "PARTIAL_COVERAGE"),
                ("v-a0", "def-a", "def-a_INCR_2026-12-10", "INCR",
                 "/backups/def-a_INCR_2026-12-10", "2026-12-10T10:00:00+00:00",
                 "SUCCESS", "SUCCESS", "SUCCESS", 1, 1, 1, 1, 0, 0,
                 1, 1, 0, "[]", "COMPLETED"),
                ("v-a2", "def-a", "def-a_DIFF_2026-12-15", "DIFF",
                 "/backups/def-a_DIFF_2026-12-15", "2026-12-15T10:00:00+00:00",
                 "WARNING", "SUCCESS", "FAILURE", 1, 1, 2, 2, 0, 0,
                 2, 2, 0, "[]", "COMPLETED"),
                ("v-a3", "def-a", "def-a_INCR_2026-12-14", "INCR",
                 "/backups/def-a_INCR_2026-12-14", "2026-12-14T10:00:00+00:00",
                 "FAILURE", "FAILURE", "SUCCESS", 0, None, 0, 0, 0, 0,
                 None, None, None, None, "FAILURE"),
                ("v-b1", "def-b", "def-b_FULL_2026-12-13", "FULL",
                 "/backups/def-b_FULL_2026-12-13", "2026-12-13T10:00:00+00:00",
                 "SUCCESS", "SUCCESS", "SUCCESS", 1, 1, 1, 1, 0, 0,
                 1, 1, 0, "[]", "COMPLETED"),
            ],
        )
        conn.executemany(
            """
            INSERT INTO restore_test_samples
                (run_id, backup_definition, archive_name, file_path,
                 file_size_bytes, result, fail_reason_id, fail_detail, tested_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("v-a1", "def-a", "def-a_INCR_2026-12-16", "/a-pass.txt",
                 100, "PASS", None, None, "2026-12-16T10:00:05+00:00"),
                ("v-a1", "def-a", "def-a_INCR_2026-12-16", "/b-fail.txt",
                 200, "FAIL", 1, "<script>alert(1)</script>",
                 "2026-12-16T10:00:05+00:00"),
                ("v-a1", "def-a", "def-a_INCR_2026-12-16", "/c-skip.txt",
                 300, "SKIP", 1, None, "2026-12-16T10:00:05+00:00"),
                ("v-a1", "def-a", "def-a_INCR_2026-12-16", "/d-pass.txt",
                 400, "PASS", None, None, "2026-12-16T10:00:05+00:00"),
                ("v-a2", "def-a", "def-a_DIFF_2026-12-15", "/diff-pass.txt",
                 500, "PASS", None, None, "2026-12-15T10:00:05+00:00"),
                ("v-b1", "def-b", "def-b_FULL_2026-12-13", "/other.txt",
                 600, "PASS", None, None, "2026-12-13T10:00:05+00:00"),
            ],
        )
        conn.commit()
    return db_path


def test_verify_archive_page_structure_and_navigation() -> None:
    """The third page uses shared assets, filters, navigation, and cap control."""
    assert 'src="dashboard-common.js"' in _VERIFY_HTML
    assert 'href="dashboard.css"' in _VERIFY_HTML
    assert 'id="nav-verify-archive"' in _VERIFY_HTML
    assert 'id="filter-max-samples"' in _VERIFY_HTML
    assert "Max restored files / verification" in _VERIFY_HTML
    assert "tableName: 'verification_runs'" in _VERIFY_HTML
    assert 'id="nav-verify-archive"' in _OVERVIEW_HTML
    assert 'id="nav-verify-archive"' in _RESTORE_HTML


def test_inline_scripts_mixed_case_script_returns_body() -> None:
    """Mixed-case inline script tags must be extracted without regex parsing."""
    assert _inline_scripts("<SCRIPT>const marker = 42;</SCRIPT>") == [
        "const marker = 42;",
    ]


def test_run_page_js_external_script_only_raises_assertion() -> None:
    """A page without inline script must fail before invoking Node."""
    with pytest.raises(AssertionError, match="no inline script"):
        _run_page_js("", '<script src="dashboard-common.js"></script>')


def test_verification_sql_filters_and_run_limit(tmp_path: Path) -> None:
    """Definition, type, PRE/POST, date, and run-limit filters work."""
    db_path = _create_verification_fixture(tmp_path)
    state_json = json.dumps(_state(definition="def-a", backupType="INCR", runs=2))
    sql = _run_common_js(
        f"const state = {state_json};"
        "console.log(JSON.stringify(buildVerificationRunsSql(state, true)));"
    )
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = [dict(row) for row in conn.execute(sql)]
    assert [row["run_id"] for row in rows] == ["v-a1", "v-a3"]
    assert rows[0]["samples_total"] == 4
    assert rows[0]["samples_pass"] == 2
    assert rows[0]["samples_fail"] == 1
    assert rows[0]["samples_skip"] == 1

    no_failed_pre = json.dumps(_state(runs=None, includePrereq=False))
    no_failed_post = json.dumps(_state(runs=None, includePostreq=False))
    filtered = _run_common_js(
        f"const state = {no_failed_pre};"
        "console.log(JSON.stringify(buildVerificationRunsSql(state, false)));"
    )
    post_filtered = _run_common_js(
        f"const state = {no_failed_post};"
        "console.log(JSON.stringify(buildVerificationRunsSql(state, false)));"
    )
    with closing(sqlite3.connect(db_path)) as conn:
        pre_rows = conn.execute(filtered).fetchall()
        post_rows = conn.execute(post_filtered).fetchall()
    assert "v-a3" not in {row[1] for row in pre_rows}
    assert "v-a2" not in {row[1] for row in post_rows}


def test_verification_samples_cap_orders_failures_first(tmp_path: Path) -> None:
    """The per-run cap preserves failure visibility without changing summaries."""
    db_path = _create_verification_fixture(tmp_path)
    state_json = json.dumps(_state(runs=None))
    capped = _run_common_js(
        f"const state = {state_json};"
        "console.log(JSON.stringify(buildVerificationSamplesSql(state, 2, true)));"
    )
    uncapped = _run_common_js(
        f"const state = {state_json};"
        "console.log(JSON.stringify(buildVerificationSamplesSql(state, null, true)));"
    )
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        capped_rows = [dict(row) for row in conn.execute(capped)]
        all_rows = [dict(row) for row in conn.execute(uncapped)]
    a1_capped = [row for row in capped_rows if row["verification_id"] == 1]
    a1_all = [row for row in all_rows if row["verification_id"] == 1]
    assert len(a1_capped) == 2
    assert [row["result"] for row in a1_capped] == ["FAIL", "SKIP"]
    assert len(a1_all) == 4


def test_verify_archive_rendering_is_escaped_and_complete() -> None:
    """Rendering shows counts, coverage, outcomes, and safely escapes details."""
    result = _run_page_js(
        """
const run = {
  id: 1,
  backup_definition: 'media',
  archive_name: 'media_INCR_2026-12-16',
  archive_type: 'INCR',
  archive_path: '/mnt/dar/media_INCR_2026-12-16',
  started_at: '2026-12-16T10:00:00+00:00',
  duration_secs: 140,
  status: 'WARNING',
  prereq_status: 'SUCCESS',
  postreq_status: 'SUCCESS',
  integrity_passed: 1,
  restore_test_passed: 1,
  restore_test_files_selected: 4,
  restore_test_files_passed: 2,
  restore_test_files_failed: 1,
  restore_test_files_skipped: 1,
  restore_test_slices_total: 16,
  restore_test_slices_verified: 11,
  restore_test_slices_unavailable: 5,
  restore_test_unavailable_slice_numbers: '[8,9,10,11,12]',
  restore_test_reason_code: 'PARTIAL_COVERAGE',
  error_summary: '<img src=x onerror=alert(1)> warning',
  samples_total: 4,
};
const sample = {
  verification_id: 1,
  file_path: '/tmp/<script>alert(2)</script>',
  file_size_bytes: 10,
  result: 'FAIL',
  fail_reason: 'CONTENT_MISMATCH',
  fail_detail: '<b>detail</b>',
  tested_at: '2026-12-16T10:00:05+00:00',
};
console.log(JSON.stringify(buildVerificationBlock(run, [sample], true)));
"""
    )
    assert "4 selected · 2 PASS · 1 FAIL · 1 SKIP" in result
    assert "11/16 slices verified" in result
    assert "unavailable: 8, 9, 10, 11, 12" in result
    assert "PARTIAL_COVERAGE" in result
    assert "Duration: 2m 20s" in result
    assert "<script>" not in result
    assert "<img src=x" not in result
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in result


def test_dashboard_view_constant_includes_verification_page() -> None:
    """Shared view mapping routes the new CLI view to its bundled page."""
    result = _run_common_js(
        "console.log(JSON.stringify(DASHBOARD_VIEW_PAGES));"
    )
    assert result["verify-archive"] == "verify-archive.html"
