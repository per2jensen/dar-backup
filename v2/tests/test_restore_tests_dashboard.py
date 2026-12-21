# SPDX-License-Identifier: GPL-3.0-or-later
"""Static and real-database tests for the restore-test dashboard."""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
from contextlib import closing
from datetime import date, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from dar_backup.util import ensure_metrics_db


pytestmark = pytest.mark.component

_DATA_ROOT = Path(__file__).parent.parent / "src" / "dar_backup" / "data"
_OVERVIEW_HTML = (_DATA_ROOT / "dashboard.html").read_text(encoding="utf-8")
_RESTORE_HTML = (_DATA_ROOT / "restore-tests.html").read_text(encoding="utf-8")
_COMMON_JS_PATH = _DATA_ROOT / "dashboard-common.js"
_COMMON_JS = _COMMON_JS_PATH.read_text(encoding="utf-8")
_OVERVIEW_JS_PATH = _DATA_ROOT / "dashboard-overview.js"
_OVERVIEW_JS = _OVERVIEW_JS_PATH.read_text(encoding="utf-8")
_RESTORE_JS_PATH = _DATA_ROOT / "dashboard-restore-tests.js"
_RESTORE_JS = _RESTORE_JS_PATH.read_text(encoding="utf-8")
_CSS = (_DATA_ROOT / "dashboard.css").read_text(encoding="utf-8")

_DASHBOARD_DOM_STUB = r"""
const _defaultElements = {
  'ds-url': { value: 'http://127.0.0.1:8001' },
  'ds-db': { value: 'dar-backup-metrics' },
  'filter-def': { value: '' },
  'filter-type': { value: '' },
  'filter-runs': { value: '3', disabled: false },
  'filter-all': { checked: false },
  'filter-from': { value: '' },
  'filter-to': { value: '' },
  'filter-prereq': { checked: true },
  'filter-postreq': { checked: true },
  'filter-max-samples': { value: '5', disabled: false },
  'filter-max-samples-all': { checked: false },
};
globalThis.document = {
  getElementById(id) { return _defaultElements[id] || null; },
  querySelectorAll() { return []; },
};
globalThis.window = {
  location: {
    search: '',
    pathname: '/dashboard/dashboard.html',
    origin: 'http://127.0.0.1:8001',
  },
  history: { replaceState() {} },
};
"""


class _ElementCollector(HTMLParser):
    """Collect element IDs, tags, and inline script content from one page."""

    def __init__(self) -> None:
        """Initialize empty element and script collections."""
        super().__init__()
        self.by_id: dict[str, dict[str, str]] = {}
        self.script_sources: list[str] = []
        self._in_script = False
        self._buffer = ""
        self.script_blocks: list[str] = []

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        """Record element IDs and external script sources.

        Args:
            tag: HTML tag name.
            attrs: Parsed attribute pairs.

        Returns:
            None.
        """
        attributes = {key: value or "" for key, value in attrs}
        if "id" in attributes:
            self.by_id[attributes["id"]] = attributes
        if tag == "script":
            if attributes.get("src"):
                self.script_sources.append(attributes["src"])
            else:
                self._in_script = True
                self._buffer = ""

    def handle_endtag(self, tag: str) -> None:
        """Finish collecting an inline script block.

        Args:
            tag: HTML tag name.

        Returns:
            None.
        """
        if tag == "script" and self._in_script:
            self.script_blocks.append(self._buffer)
            self._in_script = False
            self._buffer = ""

    def handle_data(self, data: str) -> None:
        """Collect data while inside an inline script.

        Args:
            data: Character data.

        Returns:
            None.
        """
        if self._in_script:
            self._buffer += data

    @property
    def inline_js(self) -> str:
        """Return all inline JavaScript joined together."""
        return "\n".join(self.script_blocks)


def _parse_page(html: str) -> _ElementCollector:
    """Parse one bundled dashboard page.

    Args:
        html: Complete HTML document.

    Returns:
        Element collector populated from the page.
    """
    parser = _ElementCollector()
    parser.feed(html)
    return parser


def _run_node(script: str) -> Any:
    """Execute JavaScript in Node and parse its JSON output.

    Args:
        script: Complete JavaScript program that writes JSON to stdout.

    Returns:
        Parsed JSON value.

    Raises:
        pytest.skip.Exception: If Node is not installed.
        RuntimeError: If the Node subprocess fails.
    """
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is required for dashboard SQL-builder tests")
    completed = subprocess.run(  # noqa: S603 — resolved local node binary and test-controlled script input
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
    """Run shared dashboard JavaScript followed by a test body in Node.

    Args:
        body: JavaScript statements that print JSON to stdout.

    Returns:
        Parsed JSON result.
    """
    script = f"""
const vm = require('vm');
const context = vm.createContext({{
  URL,
  URLSearchParams,
  AbortController,
  setTimeout,
  clearTimeout,
  console,
}});
const source = {json.dumps(_COMMON_JS)};
vm.runInContext(source + "\\n" + {json.dumps(body)}, context);
"""
    return _run_node(script)


def _run_restore_page_js(body: str) -> Any:
    """Run shared code plus restore-page functions without initializing the DOM.

    Args:
        body: JavaScript statements that print JSON to stdout.

    Returns:
        Parsed JSON result.
    """
    page = _RESTORE_JS.replace("\ninitializeRestoreDashboard();", "")
    script = f"""
const vm = require('vm');
const context = vm.createContext({{
  URL,
  URLSearchParams,
  AbortController,
  setTimeout,
  clearTimeout,
  Intl,
  console,
}});
const common = {json.dumps(_COMMON_JS)};
const page = {json.dumps(page)};
const dom = {json.dumps(_DASHBOARD_DOM_STUB)};
vm.runInContext(dom + "\\n" + common + "\\n" + page + "\\n" + {json.dumps(body)}, context);
"""
    return _run_node(script)


def _run_overview_page_js(body: str) -> Any:
    """Run shared code plus overview-page functions without initializing the DOM.

    Args:
        body: JavaScript statements that print JSON to stdout.

    Returns:
        Parsed JSON result.
    """
    page = _OVERVIEW_JS.replace("\ninitializeDashboard();", "")
    script = f"""
const vm = require('vm');
const context = vm.createContext({{
  URL,
  URLSearchParams,
  AbortController,
  setTimeout,
  clearTimeout,
  Intl,
  console,
}});
const common = {json.dumps(_COMMON_JS)};
const page = {json.dumps(page)};
const dom = {json.dumps(_DASHBOARD_DOM_STUB)};
vm.runInContext(dom + "\\n" + common + "\\n" + page + "\\n" + {json.dumps(body)}, context);
"""
    return _run_node(script)


def _state(**overrides: Any) -> dict[str, Any]:
    """Return a complete dashboard filter state with optional overrides.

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


def _create_metrics_fixture(tmp_path: Path) -> Path:
    """Create a metrics database with shared-run and restore-sample edge cases.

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
            INSERT INTO backup_runs
                (backup_definition, backup_type, archive_name, archive_deleted_at,
                 run_started_at, status, restore_test_passed, files_verified,
                 run_id, prereq_status, postreq_status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("def-a", "FULL", "def-a_FULL_2026-01-03", None,
                 "2026-01-03T10:00:00+00:00", "SUCCESS", 0, 3, "inv-shared",
                 "SUCCESS", "SUCCESS"),
                ("def-b", "FULL", "def-b_FULL_2026-01-03", None,
                 "2026-01-03T10:01:00+00:00", "SUCCESS", 1, 1, "inv-shared",
                 "SUCCESS", "SUCCESS"),
                ("def-a", "FULL", "def-a_FULL_2026-01-02", None,
                 "2026-01-02T10:00:00+00:00", "SUCCESS", 1, 1, "inv-old",
                 "SUCCESS", "SUCCESS"),
                ("def-a", "FULL", "def-a_FULL_2026-01-01", None,
                 "2026-01-01T10:00:00+00:00", "SUCCESS", None, None, "inv-older",
                 "SUCCESS", "SUCCESS"),
                ("def-a", "FULL", "def-a_FULL_2026-01-04", "2026-01-05T00:00:00+00:00",
                 "2026-01-04T10:00:00+00:00", "SUCCESS", 1, 1, "inv-deleted",
                 "SUCCESS", "SUCCESS"),
                ("def-a", "DIFF", "def-a_DIFF_2026-01-02", None,
                 "2026-01-02T12:00:00+00:00", "SUCCESS", None, None, "inv-diff",
                 "SUCCESS", "SUCCESS"),
                ("def-a", "FULL", "def-a_FULL_2026-01-03b", None,
                 "2026-01-03T11:00:00+00:00", "WARNING", 1, None, "inv-pre-failed",
                 "FAILURE", "SUCCESS"),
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
                ("inv-shared", "def-a", "def-a_FULL_2026-01-03", "/pass-a.txt",
                 100, "PASS", None, None, "2026-01-03T10:00:05+00:00"),
                ("inv-shared", "def-a", "def-a_FULL_2026-01-03", "/fail-a.txt",
                 200, "FAIL", 1, '<script>alert("detail")</script>',
                 "2026-01-03T10:00:05+00:00"),
                ("inv-shared", "def-a", "def-a_FULL_2026-01-03", "/skip-a.txt",
                 300, "SKIP", 1, None, "2026-01-03T10:00:05+00:00"),
                ("inv-shared", "def-b", "def-b_FULL_2026-01-03", "/other-b.txt",
                 400, "PASS", None, None, "2026-01-03T10:01:05+00:00"),
                ("inv-old", "def-a", "def-a_FULL_2026-01-02", "/old-pass.txt",
                 50, "PASS", None, None, "2026-01-02T10:00:05+00:00"),
                ("inv-deleted", "def-a", "def-a_FULL_2026-01-04", "/deleted.txt",
                 50, "PASS", None, None, "2026-01-04T10:00:05+00:00"),
            ],
        )
        conn.commit()
    return db_path


class TestRestoreDashboardStructure:
    """The restore-test page exposes shared controls, links, and empty states."""

    def test_restore_page_loads_shared_assets(self) -> None:
        """The page uses the shared theme and query/filter JavaScript."""
        parser = _parse_page(_RESTORE_HTML)
        assert parser.script_sources == [
            "dashboard-common.js",
            "dashboard-restore-tests.js",
        ]
        assert 'href="dashboard.css"' in _RESTORE_HTML

    def test_restore_page_exposes_overview_filter_controls(self) -> None:
        """All overview selection controls and the sample limit are present."""
        parser = _parse_page(_RESTORE_HTML)
        required_ids = {
            "ds-url", "ds-db", "filter-def", "filter-type", "filter-runs",
            "filter-all", "filter-from", "filter-to", "filter-prereq",
            "filter-postreq", "filter-max-samples",
            "filter-max-samples-all", "refresh-btn",
        }
        assert required_ids <= set(parser.by_id)

    def test_date_filters_use_date_inputs_on_both_pages(self) -> None:
        """From/To controls accept complete local dates without partial times."""
        for page in (_RESTORE_HTML, _OVERVIEW_HTML):
            parser = _parse_page(page)
            assert parser.by_id["filter-from"]["type"] == "date"
            assert parser.by_id["filter-to"]["type"] == "date"
            assert 'type="datetime-local"' not in page

    def test_overview_restore_phase_is_an_accessible_anchor(self) -> None:
        """Every backup row links its RESTORE phase to the focused page."""
        assert '<a class="phase phase-link" href="${restoreLink.url}"' in _OVERVIEW_JS
        assert 'aria-label="${restoreLink.label}"' in _OVERVIEW_JS
        assert "DASHBOARD_VIEW_PAGES['restore-tests']" in _OVERVIEW_JS
        assert "{ backupId: run.id }" in _OVERVIEW_JS

    def test_restore_page_has_navigation_and_focus_actions(self) -> None:
        """Users can return to the overview or clear focused backup mode."""
        parser = _parse_page(_RESTORE_HTML)
        assert {"nav-overview", "nav-restore-tests", "focus-back", "focus-all"} <= set(parser.by_id)
        assert "buildDashboardUrl(DASHBOARD_VIEW_PAGES.overview, { backupId: null })" in _RESTORE_JS
        assert (
            "buildDashboardUrl(DASHBOARD_VIEW_PAGES['restore-tests'], { backupId: null })"
            in _RESTORE_JS
        )

    def test_restore_backup_blocks_link_to_focused_overview(self) -> None:
        """Each restore-test backup block links to its exact backup overview."""
        assert "function backupOverviewLinkForRun(run)" in _RESTORE_JS
        assert "buildDashboardUrl(DASHBOARD_VIEW_PAGES.overview, { backupId: run.id })" in _RESTORE_JS
        assert 'class="backup-overview-link"' in _RESTORE_JS
        assert "Backup overview →" in _RESTORE_JS

    def test_overview_exposes_focused_backup_mode(self) -> None:
        """The overview page has focused-mode navigation, query, and detail UI."""
        parser = _parse_page(_OVERVIEW_HTML)
        assert {"focus-banner", "focus-back", "focus-all", "focused-backup-detail"} <= set(parser.by_id)
        assert "buildFocusedBackupSql(focus.id)" in _OVERVIEW_JS
        assert "renderFocusedBackup(rows[0])" in _OVERVIEW_JS
        assert "function buildFocusedBackupDetail(run)" in _OVERVIEW_JS
        assert "Failed phase:" in _OVERVIEW_JS
        assert "{ backupId: focus.id }" in _OVERVIEW_JS
        assert "{ backupId: null }" in _OVERVIEW_JS
        assert "keepBackupId: focus.present" in _OVERVIEW_JS
        assert "Backup not found or no longer active" in _OVERVIEW_JS

    def test_sample_limit_is_display_only_and_failure_first(self) -> None:
        """SQL ranks failures first while aggregate counts remain complete."""
        assert "ROW_NUMBER() OVER (" in _COMMON_JS
        assert "WHEN 'FAIL' THEN 0" in _COMMON_JS
        assert "WHEN 'SKIP' THEN 1" in _COMMON_JS
        assert "WHERE sample_rank <= CAST(:sample_limit AS INTEGER)" in _COMMON_JS
        assert "function buildSampleLimitSqlParams(maxSamples)" in _COMMON_JS
        assert "samples.length < samplesTotal" in _RESTORE_JS
        assert "Showing ${samples.length} of ${samplesTotal} recorded samples" in _RESTORE_JS

    def test_restore_samples_use_complete_backup_join_key(self) -> None:
        """Samples cannot leak between definitions sharing an invocation ID."""
        assert "s.run_id = r.run_id" in _COMMON_JS
        assert "s.backup_definition = r.backup_definition" in _COMMON_JS
        assert "s.archive_name = r.archive_name" in _COMMON_JS

    def test_empty_states_are_explicit_and_do_not_throw(self) -> None:
        """The page provides dedicated states for every no-data condition."""
        for message in (
            "No backup metrics are available in this database",
            "No restore-test results are available for the selected backups",
            "Restore testing was not run for this backup",
            "Backup not found or no longer active",
            "Per-file restore-test sample rows are unavailable in this database",
        ):
            assert message in _RESTORE_JS

    def test_restore_rows_do_not_mislabel_backup_failure_as_restore_failure(self) -> None:
        """Restore rows render only restore outcomes, never the backup status pill."""
        assert "statusPill(run.status)" not in _RESTORE_JS
        assert "restoreResultPill(run.restore_test_passed)" in _RESTORE_JS
        assert "result-pill NOT_RUN\">NOT RUN</span>" in _COMMON_JS
        assert ".result-pill.NOT_RUN" in _CSS

    def test_css_styles_focused_detail_and_cross_view_link(self) -> None:
        """Focused overview details and reverse links have dedicated styling."""
        assert ".focus-detail.FAILURE" in _CSS
        assert ".focus-detail-message" in _CSS
        assert ".backup-overview-link" in _CSS

    def test_zero_denominator_rate_displays_na(self) -> None:
        """An empty cohort produces N/A rather than NaN or a division error."""
        assert "const rate = recordedRuns > 0 ? Math.round(passedRuns * 100 / recordedRuns) : null" in _RESTORE_JS
        assert "const rateText = rate == null ? 'N/A' : `${rate}%`" in _RESTORE_JS

    def test_hostile_sample_data_is_escaped(self) -> None:
        """Paths, reasons, and diagnostics are escaped before innerHTML use."""
        assert "const safePath = escapeHtml(sample.file_path)" in _RESTORE_JS
        assert "const safeReason = escapeHtml(sample.fail_reason || '')" in _RESTORE_JS
        assert "const safeDetail = escapeHtml(sample.fail_detail || '')" in _RESTORE_JS
        assert "${sample.file_path}" not in _RESTORE_JS
        assert "${sample.fail_detail}" not in _RESTORE_JS

    def test_css_hides_focused_selection_controls_and_styles_links(self) -> None:
        """Hidden controls stay hidden despite flex rules and links are styled."""
        assert "[hidden] { display: none !important; }" in _CSS
        assert "a.phase-link:hover" in _CSS
        assert "#nav-overview" not in _CSS


class TestRestoreDashboardSql:
    """The shared JavaScript SQL builders produce correct SQLite results."""

    def test_shared_run_id_samples_attach_only_to_matching_backup(
        self,
        tmp_path: Path,
    ) -> None:
        """The full logical join prevents cross-definition sample duplication."""
        db_path = _create_metrics_fixture(tmp_path)
        state_json = json.dumps(_state(runs=None))
        queries = _run_common_js(
            f"const state = {state_json};"
            "const params = buildSelectionSqlParams(state);"
            "console.log(JSON.stringify({"
            "runs: { sql: buildRestoreRunsSql(state, null, true), params },"
            "samples: { sql: buildRestoreSamplesSql(state, null, null, true), params }"
            "}));"
        )
        with closing(sqlite3.connect(db_path)) as conn:
            conn.row_factory = sqlite3.Row
            runs = {
                row["archive_name"]: dict(row)
                for row in conn.execute(
                    queries["runs"]["sql"],
                    queries["runs"]["params"],
                )
            }
            samples = [
                dict(row)
                for row in conn.execute(
                    queries["samples"]["sql"],
                    queries["samples"]["params"],
                )
            ]

        assert runs["def-a_FULL_2026-01-03"]["samples_total"] == 3
        assert runs["def-a_FULL_2026-01-03"]["samples_fail"] == 1
        assert runs["def-b_FULL_2026-01-03"]["samples_total"] == 1
        assert runs["def-a_DIFF_2026-01-02"]["samples_total"] == 0
        assert "def-a_FULL_2026-01-04" not in runs
        assert not any(sample["file_path"] == "/deleted.txt" for sample in samples)

        other_samples = [
            sample for sample in samples
            if sample["backup_id"] == runs["def-b_FULL_2026-01-03"]["id"]
        ]
        assert [sample["file_path"] for sample in other_samples] == ["/other-b.txt"]

    def test_sample_cap_prioritises_failures_without_changing_counts(
        self,
        tmp_path: Path,
    ) -> None:
        """A cap of two returns FAIL then SKIP while aggregates still total three."""
        db_path = _create_metrics_fixture(tmp_path)
        state_json = json.dumps(_state(definition="def-a", backupType="FULL", runs=3))
        queries = _run_common_js(
            f"const state = {state_json};"
            "const params = buildSelectionSqlParams(state);"
            "console.log(JSON.stringify({"
            "runs: { sql: buildRestoreRunsSql(state, null, true), params },"
            "samples: {"
            "  sql: buildRestoreSamplesSql(state, null, 2, true),"
            "  params: { ...params, ...buildSampleLimitSqlParams(2) },"
            "}"
            "}));"
        )
        with closing(sqlite3.connect(db_path)) as conn:
            conn.row_factory = sqlite3.Row
            runs = [
                dict(row)
                for row in conn.execute(
                    queries["runs"]["sql"],
                    queries["runs"]["params"],
                )
            ]
            samples = [
                dict(row)
                for row in conn.execute(
                    queries["samples"]["sql"],
                    queries["samples"]["params"],
                )
            ]

        target = next(row for row in runs if row["archive_name"] == "def-a_FULL_2026-01-03")
        target_samples = [
            sample for sample in samples
            if sample["backup_id"] == target["id"]
        ]
        assert target["samples_total"] == 3
        assert target["samples_pass"] == 1
        assert target["samples_skip"] == 1
        assert [sample["result"] for sample in target_samples] == ["FAIL", "SKIP"]
        assert target_samples[0]["fail_reason"] == "CONTENT_MISMATCH"

    def test_filters_apply_before_per_definition_run_limit(
        self,
        tmp_path: Path,
    ) -> None:
        """Type and PREREQ filters determine which FULL runs consume limit slots."""
        db_path = _create_metrics_fixture(tmp_path)
        included_query = _run_common_js(
            f"const state = {json.dumps(_state(definition='def-a', backupType='FULL', runs=2))};"
            "console.log(JSON.stringify({"
            "sql: buildRestoreRunsSql(state, null, true),"
            "params: buildSelectionSqlParams(state)"
            "}));"
        )
        excluded_query = _run_common_js(
            f"const state = {json.dumps(_state(definition='def-a', backupType='FULL', runs=2, includePrereq=False))};"
            "console.log(JSON.stringify({"
            "sql: buildRestoreRunsSql(state, null, true),"
            "params: buildSelectionSqlParams(state)"
            "}));"
        )

        with closing(sqlite3.connect(db_path)) as conn:
            conn.row_factory = sqlite3.Row
            included_rows = [
                dict(row)
                for row in conn.execute(
                    included_query["sql"],
                    included_query["params"],
                )
            ]
            excluded_rows = [
                dict(row)
                for row in conn.execute(
                    excluded_query["sql"],
                    excluded_query["params"],
                )
            ]

        assert [row["archive_name"] for row in included_rows] == [
            "def-a_FULL_2026-01-03b",
            "def-a_FULL_2026-01-03",
        ]
        assert [row["archive_name"] for row in excluded_rows] == [
            "def-a_FULL_2026-01-03",
            "def-a_FULL_2026-01-02",
        ]

    def test_focused_backup_id_returns_only_that_backup(
        self,
        tmp_path: Path,
    ) -> None:
        """Focused mode ignores shared filters and targets one active backup row."""
        db_path = _create_metrics_fixture(tmp_path)
        queries = _run_common_js(
            f"const state = {json.dumps(_state(definition='different'))};"
            "const params = buildSelectionSqlParams(state, 2);"
            "console.log(JSON.stringify({"
            "runs: { sql: buildRestoreRunsSql(state, 2, true), params },"
            "samples: { sql: buildRestoreSamplesSql(state, 2, null, true), params }"
            "}));"
        )
        with closing(sqlite3.connect(db_path)) as conn:
            conn.row_factory = sqlite3.Row
            runs = [
                dict(row)
                for row in conn.execute(
                    queries["runs"]["sql"],
                    queries["runs"]["params"],
                )
            ]
            samples = [
                dict(row)
                for row in conn.execute(
                    queries["samples"]["sql"],
                    queries["samples"]["params"],
                )
            ]

        assert [row["id"] for row in runs] == [2]
        assert [row["archive_name"] for row in runs] == ["def-b_FULL_2026-01-03"]
        assert [row["file_path"] for row in samples] == ["/other-b.txt"]

    def test_focused_overview_sql_returns_exact_active_backup(
        self,
        tmp_path: Path,
    ) -> None:
        """The overview focus query returns one active row and excludes deletion."""
        db_path = _create_metrics_fixture(tmp_path)
        queries = _run_common_js(
            "console.log(JSON.stringify({"
            "active: { sql: buildFocusedBackupSql(2), params: buildFocusedSqlParams(2) },"
            "deleted: { sql: buildFocusedBackupSql(5), params: buildFocusedSqlParams(5) }"
            "}));"
        )
        with closing(sqlite3.connect(db_path)) as conn:
            conn.row_factory = sqlite3.Row
            active = [
                dict(row)
                for row in conn.execute(
                    queries["active"]["sql"],
                    queries["active"]["params"],
                )
            ]
            deleted = [
                dict(row)
                for row in conn.execute(
                    queries["deleted"]["sql"],
                    queries["deleted"]["params"],
                )
            ]

        assert [row["id"] for row in active] == [2]
        assert active[0]["archive_name"] == "def-b_FULL_2026-01-03"
        assert deleted == []

    def test_missing_sample_table_uses_zero_counts_without_sql_failure(
        self,
        tmp_path: Path,
    ) -> None:
        """A database without restore_test_samples still lists backup rows."""
        db_path = tmp_path / "runs-only.db"
        ensure_metrics_db(str(db_path))
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute("DROP TABLE restore_test_samples")
            conn.commit()

        query = _run_common_js(
            f"const state = {json.dumps(_state())};"
            "console.log(JSON.stringify({"
            "sql: buildRestoreRunsSql(state, null, false),"
            "params: buildSelectionSqlParams(state)"
            "}));"
        )
        with closing(sqlite3.connect(db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = [
                dict(row)
                for row in conn.execute(query["sql"], query["params"])
            ]
        assert rows == []

        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute(
                """
                INSERT INTO backup_runs
                    (backup_definition, backup_type, archive_name, run_started_at,
                     status, restore_test_passed, files_verified, run_id)
                VALUES ('def-a', 'FULL', 'def-a_FULL_2026-01-01',
                        '2026-01-01T00:00:00+00:00', 'SUCCESS', NULL, NULL, 'run-1')
                """
            )
            conn.commit()
            conn.row_factory = sqlite3.Row
            rows = [
                dict(row)
                for row in conn.execute(query["sql"], query["params"])
            ]
        assert rows[0]["samples_total"] == 0
        assert rows[0]["restore_test_passed"] is None

    def test_empty_database_returns_empty_cohort(self, tmp_path: Path) -> None:
        """A valid empty metrics database returns no runs and no error."""
        db_path = tmp_path / "empty.db"
        ensure_metrics_db(str(db_path))
        query = _run_common_js(
            f"const state = {json.dumps(_state())};"
            "console.log(JSON.stringify({"
            "sql: buildRestoreRunsSql(state, null, true),"
            "params: buildSelectionSqlParams(state)"
            "}));"
        )
        with closing(sqlite3.connect(db_path)) as conn:
            rows = conn.execute(query["sql"], query["params"]).fetchall()
        assert rows == []

    def test_restore_runs_sql_selects_accurate_metrics_when_columns_exist(
        self,
        tmp_path: Path,
    ) -> None:
        """New restore metrics columns are exposed when the schema provides them."""
        db_path = _create_metrics_fixture(tmp_path)
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute(
                """
                UPDATE backup_runs
                SET restore_test_files_selected = 3,
                    restore_test_files_passed = 2,
                    restore_test_files_failed = 1,
                    restore_test_files_skipped = 0,
                    restore_test_slices_total = 4,
                    restore_test_slices_verified = 3,
                    restore_test_slices_unavailable = 1,
                    restore_test_unavailable_slice_numbers = '[4]',
                    restore_test_reason_code = 'PARTIAL_COVERAGE'
                WHERE id = 2
                """
            )
            conn.commit()
        query = _run_common_js(
            f"const state = {json.dumps(_state())};"
            "console.log(JSON.stringify({"
            "sql: buildRestoreRunsSql(state, 2, true, true),"
            "params: buildSelectionSqlParams(state, 2)"
            "}));"
        )
        with closing(sqlite3.connect(db_path)) as conn:
            conn.row_factory = sqlite3.Row
            row = dict(
                conn.execute(query["sql"], query["params"]).fetchone()
            )

        assert row["restore_test_files_selected"] == 3
        assert row["restore_test_files_passed"] == 2
        assert row["restore_test_files_failed"] == 1
        assert row["restore_test_slices_total"] == 4
        assert row["restore_test_slices_unavailable"] == 1
        assert row["restore_test_unavailable_slice_numbers"] == "[4]"
        assert row["restore_test_reason_code"] == "PARTIAL_COVERAGE"

    def test_sql_builders_reject_invalid_numeric_limits(self) -> None:
        """Invalid limits fail fast instead of reaching generated SQL."""
        result = _run_common_js(
            f"""
const state = {json.dumps(_state(runs=0))};
const errors = {{}};
try {{ buildRunLimitClause(state); }} catch (error) {{ errors.runs = error.message; }}
try {{ buildSelectedRunsCte({json.dumps(_state())}, 0); }} catch (error) {{ errors.backupId = error.message; }}
try {{ buildFocusedBackupSql(0); }} catch (error) {{ errors.focused = error.message; }}
try {{ buildRestoreSamplesSql({json.dumps(_state())}, null, 'all', true); }} catch (error) {{ errors.samples = error.message; }}
console.log(JSON.stringify(errors));
"""
        )
        assert result == {
            "runs": "Run limit must be a positive integer",
            "backupId": "Backup ID must be a positive integer",
            "focused": "Backup ID must be a positive integer",
            "samples": "Sample limit must be a positive integer",
        }


class TestRestoreDashboardRendering:
    """Page rendering functions handle empty, escaped, and missing data."""

    def test_empty_and_missing_state_rendering_is_defensive(self) -> None:
        """Rendering produces N/A and explanatory text without exceptions."""
        result = _run_restore_page_js(
            """
const noResultRun = {
  id: 42,
  backup_definition: 'def-a',
  backup_type: 'FULL',
  archive_name: 'def-a_FULL_2026-01-01',
  run_started_at: '2026-01-01T00:00:00+00:00',
  status: 'FAILURE',
  restore_test_passed: null,
  files_verified: 0,
  samples_total: 0,
  samples_pass: 0,
  samples_fail: 0,
  samples_skip: 0,
};
console.log(JSON.stringify({
  emptySummary: buildRestoreSummaryCards([]),
  noResultSummary: buildRestoreSummaryCards([noResultRun]),
  noResultBlock: buildBackupRestoreBlock(noResultRun, [], true),
  missingSamplesBlock: buildBackupRestoreBlock(noResultRun, [], false),
}));
"""
        )
        assert "N/A" in result["emptySummary"]
        assert "NaN" not in result["emptySummary"]
        assert "Infinity" not in result["noResultSummary"]
        assert "NOT RUN" in result["noResultBlock"]
        assert "FAILURE" not in result["noResultBlock"]
        assert "Restore testing was not run for this backup." in result["noResultBlock"]
        assert "This is not a restore-test failure" in result["noResultBlock"]
        assert "Backup overview →" in result["noResultBlock"]
        assert "backup_id=42" in result["noResultBlock"]
        assert (
            "Per-file restore-test sample rows are unavailable in this database."
            in result["missingSamplesBlock"]
        )

    def test_restore_outcomes_distinguish_real_failure_from_not_run(self) -> None:
        """Only an actual restore comparison failure renders the red FAIL state."""
        result = _run_restore_page_js(
            """
const baseRun = {
  backup_definition: 'def-a',
  backup_type: 'FULL',
  archive_name: 'def-a_FULL_2026-01-01',
  run_started_at: '2026-01-01T00:00:00+00:00',
  status: 'FAILURE',
  files_verified: 1,
  samples_total: 0,
  samples_pass: 0,
  samples_fail: 0,
  samples_skip: 0,
};
console.log(JSON.stringify({
  failed: buildBackupRestoreBlock({...baseRun, restore_test_passed: 0}, [], true),
  passed: buildBackupRestoreBlock({...baseRun, restore_test_passed: 1}, [], true),
  notRun: buildBackupRestoreBlock({...baseRun, restore_test_passed: null}, [], true),
}));
"""
        )
        assert 'class="result-pill FAIL">FAIL</span>' in result["failed"]
        assert 'class="result-pill PASS">PASS</span>' in result["passed"]
        assert 'class="result-pill NOT_RUN">NOT RUN</span>' in result["notRun"]
        assert "FAILURE" not in result["notRun"]

    def test_restore_block_renders_accurate_counts_and_coverage(self) -> None:
        """The restore block shows selected/pass/fail and slice coverage."""
        result = _run_restore_page_js(
            """
const run = {
  id: 42,
  backup_definition: 'media',
  backup_type: 'DIFF',
  archive_name: 'media_DIFF_2026-12-19',
  run_started_at: '2026-12-19T10:20:00+00:00',
  status: 'WARNING',
  restore_test_passed: 1,
  files_verified: 3,
  restore_test_files_selected: 3,
  restore_test_files_passed: 2,
  restore_test_files_failed: 1,
  restore_test_files_skipped: 0,
  restore_test_slices_total: 16,
  restore_test_slices_verified: 11,
  restore_test_slices_unavailable: 5,
  restore_test_unavailable_slice_numbers: '[8,9,10,11,12]',
  restore_test_reason_code: 'PARTIAL_COVERAGE',
  samples_total: 3,
  samples_pass: 2,
  samples_fail: 1,
  samples_skip: 0,
};
console.log(JSON.stringify(buildBackupRestoreBlock(run, [], true)));
"""
        )
        assert "3 selected · 2 PASS · 1 FAIL · 0 SKIP" in result
        assert "11/16 slices verified" in result
        assert "unavailable: 8, 9, 10, 11, 12" in result

    def test_focused_overview_renders_full_escaped_failure_details(self) -> None:
        """Focused overview shows untruncated escaped diagnostics and navigation."""
        result = _run_overview_page_js(
            """
const run = {
  id: 42,
  backup_definition: 'def-a',
  backup_type: 'DIFF',
  archive_name: 'def-a_DIFF_2026-12-01',
  reference_archive_name: 'def-a_FULL_2026-11-01',
  run_started_at: '2026-12-01T20:07:00+00:00',
  status: 'FAILURE',
  failed_phase: 'VERIFY',
  dar_exit_code: 1,
  error_summary: '<script>alert("full detail")</script> full restore coverage diagnostic',
  inodes_failed: 0,
  inodes_not_saved: 10,
  inodes_excluded: 2,
  restore_test_passed: null,
};
console.log(JSON.stringify({
  detail: buildFocusedBackupDetail(run),
  section: buildDefSection('def-a', [run], 'focused backup'),
}));
"""
        )
        detail = result["detail"]
        section = result["section"]
        assert "Failed phase: VERIFY" in detail
        assert "DAR exit code: 1" in detail
        assert "Reference archive: def-a_FULL_2026-11-01" in detail
        assert "&lt;script&gt;alert(&quot;full detail&quot;)&lt;/script&gt;" in detail
        assert "<script>" not in detail
        assert "full restore coverage diagnostic" in detail
        assert "focused backup" in section
        assert "restore-tests.html" in section
        assert "backup_id=42" in section

    def test_hostile_paths_and_details_render_as_text(self) -> None:
        """Markup in filesystem paths or diagnostics cannot become HTML."""
        result = _run_restore_page_js(
            """
const run = {
  backup_definition: 'def-a',
  backup_type: 'FULL',
  archive_name: '<img src=x onerror=alert(1)>',
  run_started_at: '2026-01-01T00:00:00+00:00',
  status: 'SUCCESS',
  restore_test_passed: 0,
  files_verified: 1,
  samples_total: 1,
  samples_pass: 0,
  samples_fail: 1,
  samples_skip: 0,
};
const sample = {
  backup_id: 1,
  file_path: '/tmp/<script>alert(1)</script>',
  file_size_bytes: 10,
  result: 'FAIL',
  fail_reason: 'CONTENT_MISMATCH',
  fail_detail: '<img src=x onerror=alert(2)>',
  tested_at: '2026-01-01T00:00:01+00:00',
};
console.log(JSON.stringify(buildBackupRestoreBlock(run, [sample], true)));
"""
        )
        assert "<script>" not in result
        assert "<img src=x" not in result
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in result
        assert "&lt;img src=x onerror=alert(2)&gt;" in result


class TestRestoreDashboardUrlState:
    """Filter and focused-backup state round-trips through URL parameters."""

    def test_dropdown_initial_load_uses_url_definition(self) -> None:
        """Initial dropdown population still honours URL definition and type."""
        result = _run_common_js(
            """
const definitionSelect = {
  value: '',
  options: [{ value: '' }],
  remove(index) { this.options.splice(index, 1); },
  appendChild(option) { this.options.push(option); },
};
const typeSelect = { value: 'FULL' };
const elements = {
  'ds-url': { value: 'http://127.0.0.1:8001' },
  'ds-db': { value: 'metrics' },
  'filter-def': definitionSelect,
  'filter-type': typeSelect,
};
globalThis.document = {
  getElementById(id) { return elements[id] || null; },
  createElement() { return { value: '', textContent: '', selected: false }; },
};
globalThis.window = {
  location: {
    search: '?definition=def-b&type=FULL',
    pathname: '/dashboard/dashboard.html',
  },
  history: { replaceState() {} },
};
globalThis.fetch = async () => ({
  ok: true,
  json: async () => ({
    rows: [{ backup_definition: 'def-a' }, { backup_definition: 'def-b' }],
  }),
});
(async () => {
  await populateDefDropdown({ useUrlDefinition: true });
  applyDashboardFilterParams();
  console.log(JSON.stringify({
    definition: filterDef(),
    backupType: filterBackupType(),
    selectedDefinition: definitionSelect.value,
    selectedType: typeSelect.value,
  }));
})();
"""
        )
        assert result == {
            "definition": "def-b",
            "backupType": "FULL",
            "selectedDefinition": "def-b",
            "selectedType": "FULL",
        }

    def test_dropdown_refresh_preserves_all_selection(self) -> None:
        """Selecting --all-- survives refresh for definition and backup type."""
        result = _run_common_js(
            """
const definitionSelect = {
  value: 'def-a',
  options: [{ value: '' }, { value: 'def-a' }, { value: 'def-b' }],
  remove(index) { this.options.splice(index, 1); },
  appendChild(option) { this.options.push(option); },
};
const typeSelect = { value: 'FULL' };
const elements = {
  'ds-url': { value: 'http://127.0.0.1:8001' },
  'ds-db': { value: 'metrics' },
  'filter-def': definitionSelect,
  'filter-type': typeSelect,
};
globalThis.document = {
  getElementById(id) { return elements[id] || null; },
  createElement() { return { value: '', textContent: '', selected: false }; },
};
globalThis.window = {
  location: {
    search: '?definition=def-a&type=FULL',
    pathname: '/dashboard/dashboard.html',
  },
  history: { replaceState() {} },
};
globalThis.fetch = async () => ({
  ok: true,
  json: async () => ({
    rows: [{ backup_definition: 'def-a' }, { backup_definition: 'def-b' }],
  }),
});
(async () => {
  applyDashboardFilterParams();
  definitionSelect.value = 'def-b';
  await populateDefDropdown();
  const preservedDefinition = filterDef();

  definitionSelect.value = '';
  typeSelect.value = '';
  await populateDefDropdown();
  const state = readDashboardFilterState();
  const url = buildDashboardUrl('dashboard.html', { backupId: null });
  console.log(JSON.stringify({
    preservedDefinition,
    definition: state.definition,
    backupType: state.backupType,
    selectedDefinition: definitionSelect.value,
    selectedType: typeSelect.value,
    url,
  }));
})();
"""
        )
        assert result["preservedDefinition"] == "def-b"
        assert result["definition"] == ""
        assert result["backupType"] == ""
        assert result["selectedDefinition"] == ""
        assert result["selectedType"] == ""
        assert "definition=" not in result["url"]
        assert "type=" not in result["url"]

    def test_date_filters_use_inclusive_local_day_boundaries_and_roundtrip(self) -> None:
        """Date inputs map to local day boundaries and URL values map back to dates."""
        result = _run_common_js(
            """
const elements = {
  'ds-url': { value: 'http://127.0.0.1:8001' },
  'ds-db': { value: 'metrics' },
  'filter-def': { value: '' },
  'filter-type': { value: '' },
  'filter-runs': { value: '3' },
  'filter-all': { checked: false },
  'filter-from': { value: '2026-11-26' },
  'filter-to': { value: '2026-12-03' },
  'filter-prereq': { checked: true },
  'filter-postreq': { checked: true },
};
globalThis.document = {
  getElementById(id) { return elements[id] || null; },
};
globalThis.window = {
  location: { search: '', pathname: '/dashboard/dashboard.html' },
  history: { replaceState() {} },
};
const expectedFrom = new Date(2026, 10, 26, 0, 0, 0, 0).toISOString();
const expectedTo = new Date(2026, 11, 3, 23, 59, 59, 999).toISOString();
const state = readDashboardFilterState();
const sql = buildRestoreRunsSql(state, null, true);
const params = buildSelectionSqlParams(state);

elements['filter-from'].value = '2026-02-30';
elements['filter-to'].value = 'not-a-date';
const invalidRange = readDashboardFilterState().timeRange;

window.location.search = new URLSearchParams({
  from: expectedFrom,
  to: expectedTo,
}).toString();
elements['filter-from'].value = '';
elements['filter-to'].value = '';
applyDashboardFilterParams();

console.log(JSON.stringify({
  expectedFrom,
  expectedTo,
  from: state.timeRange.from,
  to: state.timeRange.to,
  sql,
  params,
  invalidRange,
  appliedFrom: elements['filter-from'].value,
  appliedTo: elements['filter-to'].value,
}));
"""
        )
        assert result["from"] == result["expectedFrom"]
        assert result["to"] == result["expectedTo"]
        assert "datetime(:from_ts)" in result["sql"]
        assert "datetime(:to_ts)" in result["sql"]
        assert result["params"]["from_ts"] == result["expectedFrom"]
        assert result["params"]["to_ts"] == result["expectedTo"]
        assert result["invalidRange"] == {"from": None, "to": None}
        assert result["appliedFrom"] == "2026-11-26"
        assert result["appliedTo"] == "2026-12-03"

    def test_dashboard_url_preserves_filters_and_backup_focus(self) -> None:
        """Cross-page links carry connection, filters, samples, and backup ID."""
        result = _run_common_js(
            """
globalThis.document = {
  getElementById(id) {
    const elements = {
      'ds-url': { value: 'http://127.0.0.1:9000' },
      'ds-db': { value: 'custom_metrics' },
      'filter-def': { value: "backup's" },
      'filter-type': { value: 'FULL' },
      'filter-runs': { value: '4' },
      'filter-all': { checked: false },
      'filter-from': { value: '2026-01-02' },
      'filter-to': { value: '2026-01-03' },
      'filter-prereq': { checked: false },
      'filter-postreq': { checked: true },
      'filter-max-samples': { value: '7' },
      'filter-max-samples-all': { checked: false },
    };
    return elements[id] || null;
  },
};
globalThis.window = {
  location: {
    search: '?query_timeout_ms=22000',
    pathname: '/dashboard/restore-tests.html',
    origin: 'http://127.0.0.1:8001',
  },
  history: { replaceState() {} },
};
applyDashboardConnectionParams();
const focused = buildDashboardUrl('restore-tests.html', { backupId: 42 });
const overview = buildDashboardUrl('dashboard.html', { backupId: null });
console.log(JSON.stringify({
  focused,
  overview,
}));
"""
        )
        focused = urlsplit(result["focused"])
        overview = urlsplit(result["overview"])
        focused_query = parse_qs(focused.query)
        overview_query = parse_qs(overview.query)

        assert focused.path == "restore-tests.html"
        assert overview.path == "dashboard.html"
        assert focused_query["database"] == ["custom_metrics"]
        assert "datasette" not in focused_query
        assert focused_query["query_timeout_ms"] == ["22000"]
        assert overview_query["query_timeout_ms"] == ["22000"]
        assert focused_query["definition"] == ["backup's"]
        assert focused_query["type"] == ["FULL"]
        assert focused_query["runs"] == ["4"]
        assert focused_query["prereq"] == ["0"]
        assert focused_query["postreq"] == ["1"]
        assert focused_query["samples"] == ["7"]
        assert focused_query["backup_id"] == ["42"]
        local_from = datetime.fromisoformat(focused_query["from"][0]).astimezone()
        local_to = datetime.fromisoformat(focused_query["to"][0]).astimezone()
        assert local_from.tzinfo is not None
        assert local_to.tzinfo is not None
        assert (
            local_from.date(),
            local_from.hour,
            local_from.minute,
            local_from.second,
            local_from.microsecond,
        ) == (date(2026, 1, 2), 0, 0, 0, 0)
        assert (
            local_to.date(),
            local_to.hour,
            local_to.minute,
            local_to.second,
            local_to.microsecond,
        ) == (date(2026, 1, 3), 23, 59, 59, 999000)
        assert "backup_id" not in overview_query
        assert overview_query["samples"] == ["7"]

    def test_malformed_url_values_fall_back_without_failing(self) -> None:
        """Bad enum, numeric, date, and backup IDs do not reach SQL or throw."""
        result = _run_common_js(
            """
const elements = {
  'ds-url': { value: 'http://127.0.0.1:8001' },
  'ds-db': { value: 'metrics' },
  'filter-def': { value: '', options: [{ value: '' }] },
  'filter-type': { value: 'FULL' },
  'filter-runs': { value: '3', disabled: false },
  'filter-all': { checked: false, disabled: false },
  'filter-from': { value: '' },
  'filter-to': { value: '' },
  'filter-prereq': { checked: true },
  'filter-postreq': { checked: true },
  'filter-max-samples': { value: '5', disabled: false },
  'filter-max-samples-all': { checked: false, disabled: false },
};
globalThis.document = {
  getElementById(id) { return elements[id] || null; },
};
globalThis.window = {
  location: {
    search: '?backup_id=bogus&runs=0&type=BAD&samples=-1&from=not-a-date&prereq=whatever',
    pathname: '/dashboard/restore-tests.html',
  },
  history: { replaceState() {} },
};
applyDashboardFilterParams();
const focus = parseBackupFocus();
const state = readDashboardFilterState();
console.log(JSON.stringify({
  focus,
  definition: state.definition,
  backupType: state.backupType,
  runs: state.runs,
  from: state.timeRange.from,
  includePrereq: state.includePrereq,
  maxSamples: state.maxSamples,
}));
"""
        )
        assert result["focus"]["present"] is True
        assert result["focus"]["invalid"] is True
        assert result["focus"]["id"] is None
        assert result["backupType"] == ""
        assert result["runs"] == 3
        assert result["from"] is None
        assert result["includePrereq"] is True
        assert result["maxSamples"] == 5


class TestDashboardInputValidation:
    """Connection, API, and grouping inputs must be validated defensively."""

    def test_connection_parameter_ignores_datasette_url_override(self) -> None:
        """A crafted datasette query parameter cannot redirect dashboard requests."""
        result = _run_common_js(
            """
const elements = {
  'ds-url': { value: '' },
  'ds-db': { value: 'dar-backup-metrics' },
};
globalThis.document = {
  getElementById(id) { return elements[id] || null; },
};
globalThis.window = {
  location: {
    search: '?datasette=https%3A%2F%2Fattacker.example&database=metrics',
    pathname: '/dashboard/dashboard.html',
    origin: 'http://127.0.0.1:8001',
  },
  history: { replaceState() {} },
};
applyDashboardConnectionParams();
console.log(JSON.stringify({
  resolved: dsUrl(),
  databaseValue: elements['ds-db'].value,
}));
"""
        )
        assert result["resolved"] == {
            "base": "http://127.0.0.1:8001",
            "db": "metrics",
        }
        assert result["databaseValue"] == "metrics"

    def test_datasette_url_rejects_unsafe_schemes_credentials_and_queries(self) -> None:
        """Only clean HTTP(S) endpoints without embedded secrets are accepted."""
        result = _run_common_js(
            """
const values = {
  javascript: 'javascript:alert(1)',
  credentials: 'http://user:secret@127.0.0.1:8001',
  query: 'http://127.0.0.1:8001/?target=other',
};
const outcomes = {};
globalThis.document = {
  getElementById(id) {
    if (id === 'ds-db') return { value: 'metrics' };
    return { value: values[id] || '' };
  },
};
globalThis.window = {
  location: { origin: 'http://127.0.0.1:8001', search: '', pathname: '/dashboard/dashboard.html' },
  history: { replaceState() {} },
};
for (const key of Object.keys(values)) {
  globalThis.document.getElementById = () => ({ value: key === 'javascript' ? values.javascript : values[key] });
  try {
    normalizeDatasetteBase(values[key]);
    outcomes[key] = 'accepted';
  } catch (error) {
    outcomes[key] = error.message;
  }
}
console.log(JSON.stringify(outcomes));
"""
        )
        assert "http or https" in result["javascript"]
        assert "credentials" in result["credentials"]
        assert "query string or fragment" in result["query"]

    def test_manual_https_datasette_base_is_validated_and_normalized(self) -> None:
        """An operator-entered HTTPS base remains supported without URL propagation."""
        result = _run_common_js(
            """
globalThis.document = {
  getElementById(id) {
    if (id === 'ds-url') return { value: 'https://metrics.example.test/datasette///' };
    if (id === 'ds-db') return { value: 'metrics' };
    return null;
  },
};
globalThis.window = {
  location: { origin: 'https://dashboard.example.test', search: '', pathname: '/dashboard/dashboard.html' },
  history: { replaceState() {} },
};
console.log(JSON.stringify(dsUrl()));
"""
        )
        assert result == {
            "base": "https://metrics.example.test/datasette",
            "db": "metrics",
        }

    def test_database_name_rejects_control_characters(self) -> None:
        """Database names with control characters cannot reach the request URL."""
        result = _run_common_js(
            """
const valid = normalizeDatabaseName('metrics-2026.db');
const invalid = normalizeDatabaseName('metrics\\u0000.db');
const traversal = normalizeDatabaseName('../other');
console.log(JSON.stringify({ valid, invalid, traversal }));
"""
        )
        assert result == {
            "valid": "metrics-2026.db",
            "invalid": "",
            "traversal": "",
        }

    def test_query_omits_credentials_and_validates_rows(self) -> None:
        """Datasette requests omit ambient credentials and validate response rows."""
        result = _run_common_js(
            """
globalThis.document = {
  getElementById(id) {
    if (id === 'ds-url') return { value: 'http://127.0.0.1:8001' };
    if (id === 'ds-db') return { value: 'metrics' };
    return null;
  },
};
globalThis.window = {
  location: { origin: 'http://127.0.0.1:8001', search: '', pathname: '/dashboard/dashboard.html' },
  history: { replaceState() {} },
};
let captured = {};
globalThis.fetch = async (url, options) => {
  captured = {
    url,
    credentials: options.credentials,
    hasSignal: Boolean(options.signal),
  };
  return {
    ok: true,
    status: 200,
    json: async () => ({ rows: [{ value: 1 }] }),
  };
};
(async () => {
  const definition = "backup's; DROP TABLE backup_runs;";
  const rows = await query(
    'SELECT :definition AS value',
    { definition },
  );
  console.log(JSON.stringify({ rows, captured }));
})();
"""
        )
        assert result["rows"] == [{"value": 1}]
        assert result["captured"]["credentials"] == "omit"
        assert result["captured"]["hasSignal"] is True
        assert result["captured"]["url"].startswith(
            "http://127.0.0.1:8001/metrics.json?"
        )
        query = parse_qs(urlsplit(result["captured"]["url"]).query)
        assert query["sql"] == ["SELECT :definition AS value"]
        assert query["definition"] == ["backup's; DROP TABLE backup_runs;"]

    def test_query_rejects_non_object_rows(self) -> None:
        """Malformed rows fail before reaching HTML or number formatters."""
        result = _run_common_js(
            """
globalThis.document = {
  getElementById(id) {
    if (id === 'ds-url') return { value: 'http://127.0.0.1:8001' };
    if (id === 'ds-db') return { value: 'metrics' };
    return null;
  },
};
globalThis.window = {
  location: { origin: 'http://127.0.0.1:8001', search: '', pathname: '/dashboard/dashboard.html' },
  history: { replaceState() {} },
};
globalThis.fetch = async () => ({
  ok: true,
  status: 200,
  json: async () => ({ rows: ['<img src=x onerror=alert(1)>'] }),
});
(async () => {
  try {
    await query('SELECT 1');
    console.log(JSON.stringify({ accepted: true }));
  } catch (error) {
    console.log(JSON.stringify({ accepted: false, message: error.message }));
  }
})();
"""
        )
        assert result["accepted"] is False
        assert "rows must be objects" in result["message"]

    def test_query_parameter_validation_rejects_reserved_and_structured_values(self) -> None:
        """Reserved names and non-scalar parameter values fail before fetch."""
        result = _run_common_js(
            """
globalThis.document = {
  getElementById(id) {
    if (id === 'ds-url') return { value: 'http://127.0.0.1:8001' };
    if (id === 'ds-db') return { value: 'metrics' };
    return null;
  },
};
globalThis.window = {
  location: { origin: 'http://127.0.0.1:8001', search: '', pathname: '/dashboard/dashboard.html' },
  history: { replaceState() {} },
};
globalThis.fetch = async () => {
  throw new Error('fetch must not run for invalid parameters');
};
(async () => {
  const outcomes = {};
  for (const [name, params] of Object.entries({
    reserved: { sql: 'SELECT 1' },
    invalidName: { 'bad-name': 'x' },
    structured: { value: { nested: true } },
  })) {
    try {
      await query('SELECT :value', params);
      outcomes[name] = 'accepted';
    } catch (error) {
      outcomes[name] = error.message;
    }
  }
  console.log(JSON.stringify(outcomes));
})();
"""
        )
        assert "Invalid Datasette query parameter name: sql" in result["reserved"]
        assert "Invalid Datasette query parameter name: bad-name" in result["invalidName"]
        assert "Invalid Datasette query parameter value for value" in result["structured"]

    def test_sql_builder_binds_definition_instead_of_interpolating_it(self) -> None:
        """Hostile definition text remains a parameter value, never SQL syntax."""
        hostile = "backup's; DROP TABLE backup_runs; --"
        result = _run_common_js(
            f"""
const state = {json.dumps(_state(definition=hostile, backupType='FULL', runs=3))};
console.log(JSON.stringify({{
  sql: buildRestoreRunsSql(state, null, true),
  params: buildSelectionSqlParams(state),
}}));
"""
        )
        assert hostile not in result["sql"]
        assert "= :definition" in result["sql"]
        assert ":backup_type" in result["sql"]
        assert ":run_limit" in result["sql"]
        assert result["params"] == {
            "definition": hostile,
            "backup_type": "FULL",
            "run_limit": 3,
        }

    def test_query_times_out_aborted_requests(self) -> None:
        """A stalled response is aborted and reported with a bounded timeout."""
        result = _run_common_js(
            """
globalThis.document = {
  getElementById(id) {
    if (id === 'ds-url') return { value: 'http://127.0.0.1:8001' };
    if (id === 'ds-db') return { value: 'metrics' };
    return null;
  },
};
globalThis.window = {
  location: { origin: 'http://127.0.0.1:8001', search: '', pathname: '/dashboard/dashboard.html' },
  history: { replaceState() {} },
};
globalThis.fetch = (url, options) => new Promise((resolve, reject) => {
  options.signal.addEventListener('abort', () => {
    const error = new Error('aborted');
    error.name = 'AbortError';
    reject(error);
  });
});
(async () => {
  try {
    await query('SELECT 1', {}, { timeoutMs: 5 });
    console.log(JSON.stringify({ timedOut: false }));
  } catch (error) {
    console.log(JSON.stringify({ timedOut: true, message: error.message }));
  }
})();
"""
        )
        assert result["timedOut"] is True
        assert result["message"] == "Datasette request timed out after 5 ms"

    def test_configured_query_timeout_parameter_drives_requests(self) -> None:
        """The launcher-provided timeout parameter controls ordinary query calls."""
        result = _run_common_js(
            """
const elements = {
  'ds-url': { value: '' },
  'ds-db': { value: 'metrics' },
};
globalThis.document = {
  getElementById(id) { return elements[id] || null; },
};
globalThis.window = {
  location: {
    origin: 'http://127.0.0.1:8001',
    search: '?database=metrics&query_timeout_ms=5',
    pathname: '/dashboard/dashboard.html',
  },
  history: { replaceState() {} },
};
applyDashboardConnectionParams();
globalThis.fetch = (url, options) => new Promise((resolve, reject) => {
  options.signal.addEventListener('abort', () => {
    const error = new Error('aborted');
    error.name = 'AbortError';
    reject(error);
  });
});
(async () => {
  try {
    await query('SELECT 1');
    console.log(JSON.stringify({ timedOut: false }));
  } catch (error) {
    console.log(JSON.stringify({
      timedOut: true,
      configured: dashboardQueryTimeoutMs(),
      message: error.message,
    }));
  }
})();
"""
        )
        assert result == {
            "timedOut": True,
            "configured": 5,
            "message": "Datasette request timed out after 5 ms",
        }

    def test_invalid_query_timeout_parameter_falls_back_to_default(self) -> None:
        """Malformed timeout values are ignored and never propagated into links."""
        result = _run_common_js(
            """
const elements = {
  'ds-url': { value: '' },
  'ds-db': { value: 'metrics' },
};
globalThis.document = {
  getElementById(id) { return elements[id] || null; },
};
globalThis.window = {
  location: {
    origin: 'http://127.0.0.1:8001',
    search: '',
    pathname: '/dashboard/dashboard.html',
  },
  history: { replaceState() {} },
};
const outcomes = {};
for (const value of ['0', '-1', 'bogus', '2147483648']) {
  globalThis.window.location.search = new URLSearchParams({
    query_timeout_ms: value,
  }).toString();
  applyDashboardConnectionParams();
  outcomes[value] = {
    timeout: dashboardQueryTimeoutMs(),
    url: buildDashboardUrl('dashboard.html', { backupId: null }),
  };
}
console.log(JSON.stringify(outcomes));
"""
        )
        for value, outcome in result.items():
            assert outcome["timeout"] == 15000, value
            assert "query_timeout_ms" not in outcome["url"], value

    def test_group_rows_by_allows_prototype_property_names(self) -> None:
        """Definition and ID keys such as __proto__ cannot corrupt grouping."""
        result = _run_common_js(
            """
const rows = [
  { key: '__proto__', value: 1 },
  { key: 'constructor', value: 2 },
  { key: 'toString', value: 3 },
  { key: '__proto__', value: 4 },
];
const grouped = groupRowsBy(rows, row => row.key);
console.log(JSON.stringify([...grouped.entries()]));
"""
        )
        assert result == [
            ["__proto__", [{"key": "__proto__", "value": 1}, {"key": "__proto__", "value": 4}]],
            ["constructor", [{"key": "constructor", "value": 2}]],
            ["toString", [{"key": "toString", "value": 3}]],
        ]

    def test_set_trusted_html_uses_the_configured_trusted_types_policy(self) -> None:
        """Markup assignment must pass through the CSP-approved Trusted Types policy."""
        result = _run_common_js(
            """
let policyName = '';
let created = false;
globalThis.trustedTypes = {
  createPolicy(name, rules) {
    policyName = name;
    return {
      createHTML(value) {
        created = true;
        return { trusted: rules.createHTML(value) };
      },
    };
  },
};
const element = { innerHTML: null };
setTrustedHtml(element, '<div class="safe">ok</div>');
console.log(JSON.stringify({ policyName, created, assignment: element.innerHTML }));
"""
        )
        assert result == {
            "policyName": "dar-backup-dashboard",
            "created": True,
            "assignment": {"trusted": '<div class="safe">ok</div>'},
        }

    def test_number_helpers_reject_markup_like_values(self) -> None:
        """Size, count, and inode renderers never echo nonnumeric HTML."""
        result = _run_common_js(
            """
const hostile = '<img src=x onerror=alert(1)>';
console.log(JSON.stringify({
  bytes: fmtBytes(hostile),
  count: fmtCount(hostile),
  inode: inodeCell(hostile, hostile),
}));
"""
        )
        assert result["bytes"] == "—"
        assert result["count"] == "—"
        assert "<img" not in result["inode"]
        assert "onerror=" not in result["inode"]


class TestDashboardRenderingHardening:
    """All renderer field categories must remain inert for hostile values."""

    def test_overview_renderers_escape_and_coerce_every_field_category(self) -> None:
        """Overview summaries and rows do not trust numeric, status, or ID fields."""
        result = _run_overview_page_js(
            """
const hostile = '<img src=x onerror=alert(1)>';
const run = {
  id: '<script>alert(2)</script>',
  backup_definition: '__proto__',
  backup_type: '<svg onload=alert(3)>',
  run_started_at: hostile,
  status: hostile,
  archive_size_bytes: hostile,
  duration_secs: hostile,
  dar_duration_secs: hostile,
  verify_duration_secs: hostile,
  par2_duration_secs: hostile,
  inodes_saved: hostile,
  inodes_failed: hostile,
  inodes_not_saved: hostile,
  inodes_excluded: hostile,
  error_summary: hostile,
  failed_phase: hostile,
  dar_exit_code: hostile,
  reference_archive_name: hostile,
  restore_test_passed: hostile,
};
console.log(JSON.stringify({
  summary: buildSummaryCards([run], [run]),
  details: buildFocusedBackupDetail(run),
  section: buildDefSection('__proto__', [run]),
}));
"""
        )
        combined = "\n".join(result.values())
        assert "<img" not in combined
        assert "<svg" not in combined
        assert "<script" not in combined
        assert "&lt;img src=x onerror=alert(1)&gt;" in combined
        assert "Total failed inodes" in result["summary"]

    def test_restore_renderers_escape_and_coerce_every_field_category(self) -> None:
        """Restore rows remain inert when every non-path field contains markup."""
        result = _run_restore_page_js(
            """
const hostile = '<img src=x onerror=alert(1)>';
const run = {
  id: hostile,
  backup_definition: '__proto__',
  backup_type: hostile,
  archive_name: hostile,
  run_started_at: hostile,
  status: hostile,
  restore_test_passed: hostile,
  files_verified: hostile,
  restore_test_files_selected: hostile,
  restore_test_files_passed: hostile,
  restore_test_files_failed: hostile,
  restore_test_files_skipped: hostile,
  restore_test_slices_total: hostile,
  restore_test_slices_verified: hostile,
  restore_test_slices_unavailable: hostile,
  restore_test_unavailable_slice_numbers: '["<img src=x onerror=alert(2)>"]',
  samples_total: hostile,
  samples_pass: hostile,
  samples_fail: hostile,
  samples_skip: hostile,
};
const sample = {
  backup_id: hostile,
  file_path: hostile,
  file_size_bytes: hostile,
  result: hostile,
  fail_reason: hostile,
  fail_detail: hostile,
  tested_at: hostile,
};
console.log(JSON.stringify({
  block: buildBackupRestoreBlock(run, [sample], true),
  sections: buildRestoreSections([run], [sample], true),
}));
"""
        )
        combined = "\n".join(result.values())
        assert "<img" not in combined
        assert "<script" not in combined
        assert "&lt;img src=x onerror=alert(1)&gt;" in combined
