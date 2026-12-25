"""Tests for the large-scale resource-report summary helper."""

# Ruff's S101 rule is inappropriate for pytest assertions.
# ruff: noqa: S101

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from scripts import large_scale_resource as resource
from scripts import show_large_scale_results as results_view


pytestmark = pytest.mark.component

V2_DIR = Path(__file__).resolve().parents[1]
SCRIPT_PATH = V2_DIR / "scripts" / "large_scale_resource.py"


def _monitor_report() -> dict[str, Any]:
    """Build a realistic finalized resource-monitor report.

    Returns:
        Schema-v2 monitor report with four tools and host-memory evidence.
    """
    return {
        "schema_version": 2,
        "metadata": {
            "tool": "dar-backup-resource-monitor",
            "mode": "scope",
            "tools": ["dar-backup", "dar", "par2", "manager"],
        },
        "samples": [],
        "summary": {
            "status": "interrupted",
            "termination_reason": "signal:SIGTERM",
            "monitoring_duration_s": 123.0,
            "sample_count": 123,
            "host_memory": {
                "total_mib": 63027.17,
                "available_avg_mib": 50000.0,
                "available_min_mib": 48000.0,
                "available_min_pct": 76.16,
                "available_min_sequence": 17,
            },
            "tools": {
                "dar-backup": {
                    "active_duration_s": 60.0,
                    "avg_cpu_pct": 0.5,
                    "peak_cpu_pct": 8.0,
                    "cpu_seconds": 0.3,
                    "full_window_cpu_pct": 0.24,
                    "peak_rss_mib": 33.0,
                },
                "dar": {
                    "active_duration_s": 50.0,
                    "avg_cpu_pct": 12.0,
                    "peak_cpu_pct": 100.0,
                    "cpu_seconds": 6.0,
                    "full_window_cpu_pct": 4.88,
                    "peak_rss_mib": 59.0,
                },
                "par2": {
                    "active_duration_s": 20.0,
                    "avg_cpu_pct": 250.0,
                    "peak_cpu_pct": 800.0,
                    "cpu_seconds": 50.0,
                    "full_window_cpu_pct": 40.65,
                    "peak_rss_mib": 135.0,
                },
                "manager": {
                    "active_duration_s": 2.0,
                    "avg_cpu_pct": 4.0,
                    "peak_cpu_pct": 9.0,
                    "cpu_seconds": 0.08,
                    "full_window_cpu_pct": 0.07,
                    "peak_rss_mib": 37.0,
                },
            },
        },
    }


def _run_helper(
    *arguments: str,
) -> subprocess.CompletedProcess[str]:
    """Run the real helper script as a subprocess.

    Args:
        arguments: Command-line arguments for the helper.

    Returns:
        Completed subprocess result.
    """
    return subprocess.run(  # noqa: S603 -- repository-controlled command
        [sys.executable, str(SCRIPT_PATH), *arguments],
        check=False,
        capture_output=True,
        text=True,
    )


def test_build_resource_metrics_four_tool_report_returns_normalized_data() -> None:
    """Normalize monitor tool names and preserve CPU and host-memory fields."""
    metrics = resource.build_resource_metrics(_monitor_report())

    assert metrics["schema_version"] == 2
    assert metrics["status"] == "interrupted"
    assert set(metrics["tools"]) == {
        "dar_backup",
        "dar",
        "par2",
        "manager",
    }
    assert metrics["tools"]["par2"]["peak_cpu_pct"] == 800.0
    assert metrics["tools"]["par2"]["peak_rss_mib"] == 135.0
    assert metrics["tools"]["manager"]["peak_rss_mib"] == 37.0
    assert metrics["host_memory"]["available_min_mib"] == 48000.0
    assert metrics["host_memory"]["available_min_sequence"] == 17


def test_format_resource_summary_four_tool_report_includes_cpu_and_memory() -> None:
    """Render CPU averages/peaks, peak RSS, and host-memory evidence."""
    metrics = resource.build_resource_metrics(_monitor_report())

    output = resource.format_resource_summary(metrics)

    assert output.startswith("Resource Consumption:\n")
    assert "dar-backup" in output
    assert "dar backend" in output
    assert "par2 engine" in output
    assert "db manager" in output
    assert "avg CPU" in output
    assert "peak CPU" in output
    assert "peak RSS" in output
    assert "Host memory :" in output
    assert "48000.00 MiB" in output
    assert "at seq 17" in output


def test_build_memory_mb_four_tool_report_preserves_legacy_keys() -> None:
    """Build peak-RSS fields compatible with historical large-scale JSONL."""
    metrics = resource.build_resource_metrics(_monitor_report())

    assert resource.build_memory_mb(metrics) == {
        "dar_backup": 33.0,
        "dar": 59.0,
        "par2": 135.0,
        "manager": 37.0,
    }


def test_legacy_results_view_reads_new_memory_peak_mapping() -> None:
    """Keep the existing results table compatible with schema-v3 records."""
    metrics = resource.build_resource_metrics(_monitor_report())
    record = {
        "date": "2026-12-25",
        "git_commit": "abc123",
        "passed": True,
        "full_elapsed_s": 100,
        "full_size_gb": 1.0,
        "diff_elapsed_s": 10,
        "diff_size_gb": 0.1,
        "memory_mb": resource.build_memory_mb(metrics),
        "failures": 0,
    }

    headers, rows = results_view.build_rows([record])

    assert "manager" in headers
    assert rows[0][headers.index("dar-backup")] == "33.0 MB"
    assert rows[0][headers.index("par2")] == "135.0 MB"
    assert rows[0][headers.index("manager")] == "37.0 MB"


def test_format_resource_summary_unavailable_host_values_prints_na() -> None:
    """Render N/A for a schema-one report without host-memory evidence."""
    report = _monitor_report()
    del report["summary"]["host_memory"]
    report["summary"]["tools"]["manager"] = {
        "active_duration_s": 0.0,
        "avg_cpu_pct": None,
        "peak_cpu_pct": None,
        "cpu_seconds": 0.0,
        "full_window_cpu_pct": 0.0,
        "peak_rss_mib": None,
    }

    output = resource.format_resource_summary(
        resource.build_resource_metrics(report)
    )

    assert "avg CPU     N/A%" in output
    assert "peak RSS     N/A MiB" in output
    assert "avg available N/A MiB" in output
    assert "min available N/A MiB" in output


def test_load_resource_report_truncated_document_raises_value_error(
    tmp_path: Path,
) -> None:
    """Reject a recovered partial timeline because it has no summary."""
    path = tmp_path / "truncated.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "metadata": {},
                "samples": [],
                "_recovered_truncated": True,
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="truncated"):
        resource.load_resource_report(path)


def test_build_resource_metrics_missing_summary_raises_value_error() -> None:
    """Reject monitor output without a finalized summary."""
    with pytest.raises(ValueError, match="missing its summary"):
        resource.build_resource_metrics(
            {"schema_version": 2, "metadata": {}, "samples": []}
        )


def test_build_resource_metrics_non_numeric_metric_raises_value_error() -> None:
    """Reject corrupt resource metrics rather than writing invalid history."""
    report = _monitor_report()
    report["summary"]["tools"]["par2"]["peak_cpu_pct"] = "fast"

    with pytest.raises(ValueError, match="peak_cpu_pct"):
        resource.build_resource_metrics(report)


def test_cli_record_format_valid_report_returns_normalized_json(
    tmp_path: Path,
) -> None:
    """Emit one JSON record suitable for the harness shell to capture.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    path = tmp_path / "resource.json"
    path.write_text(json.dumps(_monitor_report()), encoding="utf-8")

    result = _run_helper("--resource-json", str(path), "--format", "record")

    assert result.returncode == 0, result.stderr
    bundle = json.loads(result.stdout)
    metrics = bundle["resource_metrics"]
    assert metrics["tools"]["dar_backup"]["peak_rss_mib"] == 33.0
    assert metrics["host_memory"]["available_min_pct"] == 76.16
    assert bundle["memory_mb"] == {
        "dar_backup": 33.0,
        "dar": 59.0,
        "par2": 135.0,
        "manager": 37.0,
    }


def test_cli_missing_report_returns_error(tmp_path: Path) -> None:
    """Report a missing resource file without emitting shell data.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    path = tmp_path / "missing.json"

    result = _run_helper("--resource-json", str(path), "--format", "record")

    assert result.returncode == 1
    assert result.stdout == ""
    assert "Could not read resource report" in result.stderr
