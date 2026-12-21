# SPDX-License-Identifier: GPL-3.0-or-later
"""Licence, integrity, and offline checks for packaged dashboard JavaScript."""

import hashlib
import json
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest


pytestmark = pytest.mark.unit
DATA_ROOT = Path(__file__).parent.parent / "src" / "dar_backup" / "data"
MANIFEST_PATH = DATA_ROOT / "vendor" / "vendor-manifest.json"


class _ScriptCollector(HTMLParser):
    """Collect script source attributes from dashboard HTML."""

    def __init__(self) -> None:
        """Initialize an empty script-source list."""
        super().__init__()
        self.sources: list[str] = []
        self.inline_script_count = 0
        self.inline_event_handlers: list[str] = []

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        """Record the source of each external script tag.

        Args:
            tag: Parsed HTML tag name.
            attrs: Parsed attribute name/value pairs.

        Returns:
            None.
        """
        if tag == "script":
            attributes = dict(attrs)
            source = attributes.get("src")
            if source is not None:
                self.sources.append(source)
            else:
                self.inline_script_count += 1
        for name, _value in attrs:
            if name.lower().startswith("on"):
                self.inline_event_handlers.append(name)


def _load_manifest() -> dict[str, Any]:
    """Load the committed vendor manifest.

    Returns:
        Parsed vendor manifest.
    """
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def test_every_vendored_javascript_asset_has_exact_manifest_entry() -> None:
    """Every vendored JavaScript asset must have an exact manifest entry."""
    manifest_paths = {
        artifact["path"] for artifact in _load_manifest()["artifacts"]
    }
    javascript_paths = {
        path.relative_to(DATA_ROOT).as_posix()
        for path in (DATA_ROOT / "vendor").rglob("*.js")
    }
    assert javascript_paths == manifest_paths


def test_vendor_checksums_and_licence_files_are_current() -> None:
    """Manifest checksums and every declared licence must match package contents."""
    for artifact in _load_manifest()["artifacts"]:
        asset_path = DATA_ROOT / artifact["path"]
        assert asset_path.is_file()
        assert hashlib.sha256(asset_path.read_bytes()).hexdigest() == artifact["sha256"]
        assert artifact["license"] == "MIT"
        assert artifact["source_url"].startswith("https://registry.npmjs.org/")
        assert len(artifact["source_tarball_sha256"]) == 64
        for licence_path in artifact["license_files"]:
            licence = DATA_ROOT / licence_path
            assert licence.is_file()
            assert "MIT License" in licence.read_text(encoding="utf-8")


def test_chart_bundles_identify_pinned_version_and_embedded_dependency() -> None:
    """Both runtime and readable source identify audited component versions."""
    for filename in ("chart.umd.js", "chart.umd.min.js"):
        contents = (DATA_ROOT / "vendor" / filename).read_text(encoding="utf-8")
        assert "Chart.js v4.6.1" in contents
        assert "Released under the MIT License" in contents
        assert "@kurkle/color v0.3.2" in contents


def test_dashboard_uses_only_local_script_and_system_fonts() -> None:
    """Dashboard rendering must not require a CDN or remote font request."""
    page_scripts = {
        "dashboard.html": "dashboard-overview.js",
        "restore-tests.html": "dashboard-restore-tests.js",
        "verify-archive.html": "dashboard-verify-archive.js",
    }
    for page, page_script in page_scripts.items():
        html = (DATA_ROOT / page).read_text(encoding="utf-8")
        collector = _ScriptCollector()
        collector.feed(html)
        assert "dashboard-common.js" in collector.sources
        assert page_script in collector.sources
        assert all(
            not source.startswith(("http://", "https://"))
            for source in collector.sources
        )
        assert set(collector.sources) <= {
            "dashboard-common.js",
            page_script,
            "vendor/chart.umd.min.js",
        }
        assert "@import url(" not in html
        assert "fonts.googleapis.com" not in html
        assert "cdn.jsdelivr.net" not in html

    css = (DATA_ROOT / "dashboard.css").read_text(encoding="utf-8")
    assert "@import url(" not in css
    assert "fonts.googleapis.com" not in css
    assert "cdn.jsdelivr.net" not in css
    assert "system-ui" in css
    assert "ui-monospace" in css
    assert "IBM Plex" not in css


def test_dashboard_pages_enforce_script_csp_without_inline_code() -> None:
    """Every dashboard page must use same-origin scripts under strict Trusted Types CSP."""
    for page in ("dashboard.html", "restore-tests.html", "verify-archive.html"):
        html = (DATA_ROOT / page).read_text(encoding="utf-8")
        collector = _ScriptCollector()
        collector.feed(html)
        assert collector.inline_script_count == 0
        assert collector.inline_event_handlers == []
        assert "Content-Security-Policy" in html
        assert "script-src 'self'" in html
        assert "trusted-types dar-backup-dashboard" in html
        assert "require-trusted-types-for 'script'" in html


def test_project_javascript_asset_is_local_and_gpl_licensed() -> None:
    """Project-written dashboard JavaScript must carry its own SPDX notice."""
    project_scripts = (
        "dashboard-common.js",
        "dashboard-overview.js",
        "dashboard-restore-tests.js",
        "dashboard-verify-archive.js",
    )
    for filename in project_scripts:
        contents = (DATA_ROOT / filename).read_text(encoding="utf-8")
        assert "SPDX-License-Identifier: GPL-3.0-or-later" in contents
        assert "https://" not in contents
        assert "http://" not in contents


def test_project_dashboard_scripts_are_packaged_in_the_wheel() -> None:
    """Hatch must include every project-written dashboard script in wheels."""
    pyproject = (DATA_ROOT.parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    for filename in (
        "dashboard-common.js",
        "dashboard-overview.js",
        "dashboard-restore-tests.js",
        "dashboard-verify-archive.js",
    ):
        assert f"src/dar_backup/data/{filename}" in pyproject
