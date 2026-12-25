"""Tests for the resource-monitor summary and plotting helper."""

# Ruff's S101 rule is inappropriate for pytest assertions.
# ruff: noqa: S101

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")

import pytest

from dar_backup import resource_monitor_plot as plot


pytestmark = pytest.mark.component


def _document(
    *,
    schema_version: int = 2,
    include_host_memory: bool = True,
) -> dict[str, Any]:
    """Build a minimal monitor document for summary and plotting tests.

    Args:
        schema_version: Requested monitor schema version.
        include_host_memory: Whether to include schema-v2 host memory data.

    Returns:
        JSON-serializable monitor document with two samples.
    """
    samples: list[dict[str, Any]] = []
    for sequence, elapsed in ((1, 1.0), (2, 2.0)):
        sample: dict[str, Any] = {
            "sequence": sequence,
            "timestamp": f"2026-12-25T09:00:0{sequence}+00:00",
            "elapsed_s": elapsed,
            "window_s": 1.0,
            "tools": {
                "dar-backup": {
                    "process_count": 1,
                    "cpu_pct": 0.5,
                    "rss_mib": 20.0,
                },
                "dar": {
                    "process_count": 1,
                    "cpu_pct": 25.0,
                    "rss_mib": 40.0,
                },
                "par2": {
                    "process_count": 0,
                    "cpu_pct": 0.0,
                    "rss_mib": 0.0,
                },
            },
        }
        if include_host_memory:
            sample["host_memory"] = {
                "mem_available_mib": 50000.0 - sequence,
                "mem_available_pct": 80.0,
            }
        samples.append(sample)

    metadata: dict[str, Any] = {
        "target_command": ["dar-backup", "-I"],
        "tools": ["dar-backup", "dar", "par2"],
        "started_at": "2026-12-25T09:00:00+00:00",
    }
    if include_host_memory:
        metadata["host_memory_total_mib"] = 63000.0

    summary_tools: dict[str, Any] = {
        "dar-backup": {
            "active_duration_s": 2.0,
            "avg_cpu_pct": 0.5,
            "peak_cpu_pct": 0.5,
            "cpu_seconds": 0.01,
            "peak_rss_mib": 20.0,
        },
        "dar": {
            "active_duration_s": 2.0,
            "avg_cpu_pct": 25.0,
            "peak_cpu_pct": 25.0,
            "cpu_seconds": 0.5,
            "peak_rss_mib": 40.0,
        },
        "par2": {
            "active_duration_s": 0.0,
            "avg_cpu_pct": None,
            "peak_cpu_pct": None,
            "cpu_seconds": 0.0,
            "peak_rss_mib": None,
        },
    }
    summary: dict[str, Any] = {
        "status": "completed",
        "target_exit_code": 0,
        "monitoring_duration_s": 2.0,
        "tools": summary_tools,
    }
    if include_host_memory:
        summary["host_memory"] = {
            "total_mib": 63000.0,
            "available_start_mib": 49999.0,
            "available_end_mib": 49998.0,
            "available_avg_mib": 49998.5,
            "available_min_mib": 49998.0,
            "available_min_pct": 79.36,
            "available_min_sequence": 2,
            "available_min_timestamp": "2026-12-25T09:00:02+00:00",
        }
    return {
        "schema_version": schema_version,
        "metadata": metadata,
        "samples": samples,
        "summary": summary,
    }


def test_load_monitor_json_valid_schema_v2_returns_document(
    tmp_path: Path,
) -> None:
    """Load valid schema-v2 JSON without marking it as recovered.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    path = tmp_path / "monitor.json"
    expected = _document()
    path.write_text(json.dumps(expected), encoding="utf-8")

    loaded = plot.load_monitor_json(path)

    assert loaded == expected
    assert "_recovered_truncated" not in loaded


@pytest.mark.parametrize("trailing_comma", [False, True])
def test_load_monitor_json_truncated_sample_boundary_recovers_document(
    tmp_path: Path,
    trailing_comma: bool,
) -> None:
    """Recover truncated JSON when the final sample object is complete.

    Args:
        tmp_path: Isolated pytest temporary directory.
        trailing_comma: Whether the simulated crash left the writer's comma.
    """
    path = tmp_path / "truncated.json"
    document = _document()
    raw = (
        "{\n"
        '  "schema_version": 2,\n'
        '  "metadata": {"target_command": ["dar-backup", "-I"]},\n'
        '  "samples": [\n'
        f"    {json.dumps(document['samples'][0], indent=2)}"
        + ("," if trailing_comma else "")
    )
    path.write_text(raw, encoding="utf-8")

    loaded = plot.load_monitor_json(path)

    assert loaded["_recovered_truncated"] is True
    assert loaded["samples"] == [document["samples"][0]]
    assert "summary" not in loaded


def test_load_monitor_json_mid_sample_truncation_raises_json_error(
    tmp_path: Path,
) -> None:
    """Reject truncation partway through a sample instead of inventing data.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    path = tmp_path / "bad-truncated.json"
    path.write_text(
        (
            "{\n"
            '  "schema_version": 2,\n'
            '  "metadata": {"target_command": ["dar-backup"]},\n'
            '  "samples": [\n'
            '    {"sequence": 1, "tools": {"dar": {"process_count": 1,'
        ),
        encoding="utf-8",
    )

    with pytest.raises(json.JSONDecodeError):
        plot.load_monitor_json(path)


@pytest.mark.parametrize(
    ("elapsed_s", "divisor", "label"),
    [
        (0.0, 1.0, "Elapsed Time (seconds)"),
        (299.9, 1.0, "Elapsed Time (seconds)"),
        (300.0, 60.0, "Elapsed Time (minutes)"),
        (7199.9, 60.0, "Elapsed Time (minutes)"),
        (7200.0, 3600.0, "Elapsed Time (hours)"),
    ],
)
def test_choose_time_scale_thresholds_returns_expected_axis(
    elapsed_s: float,
    divisor: float,
    label: str,
) -> None:
    """Apply documented seconds, minutes, and hours thresholds.

    Args:
        elapsed_s: Maximum run duration in seconds.
        divisor: Expected x-axis divisor.
        label: Expected x-axis label.
    """
    assert plot.choose_time_scale(elapsed_s) == (divisor, label)


@pytest.mark.parametrize("elapsed_s", [-1.0, float("nan"), float("inf")])
def test_choose_time_scale_invalid_duration_raises_value_error(
    elapsed_s: float,
) -> None:
    """Reject negative and non-finite axis durations.

    Args:
        elapsed_s: Invalid duration.
    """
    with pytest.raises(ValueError):
        plot.choose_time_scale(elapsed_s)


def test_print_summary_unavailable_metrics_prints_na(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Format null host and per-tool metrics as N/A without raising.

    Args:
        capsys: Pytest output capture fixture.
    """
    data = _document()
    data["summary"]["host_memory"].update(
        {
            "available_avg_mib": None,
            "available_min_mib": None,
            "available_min_pct": None,
            "available_min_sequence": None,
        }
    )

    plot.print_summary(data)
    output = capsys.readouterr().out

    assert "avg_avail=N/A" in output
    assert "min_avail=N/A" in output
    assert "N/A% at seq N/A" in output
    assert "par2" in output
    assert output.count("N/A") >= 5


def test_print_summary_truncated_without_summary_reports_status(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Report a recovered document that has no final summary object.

    Args:
        capsys: Pytest output capture fixture.
    """
    data = _document()
    data["_recovered_truncated"] = True
    del data["summary"]

    plot.print_summary(data)
    output = capsys.readouterr().out

    assert "Samples : 2" in output
    assert "Status  : TRUNCATED" in output
    assert "Per-Tool Summary" not in output


def test_build_plot_schema_v2_creates_png(tmp_path: Path) -> None:
    """Create a three-panel PNG from a valid schema-v2 document.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    output = tmp_path / "monitor.png"

    plot.build_plot(_document(), output)

    assert output.is_file()
    assert output.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


def test_build_plot_schema_v1_creates_png_without_host_memory(
    tmp_path: Path,
) -> None:
    """Keep schema-v1 documents plottable for CPU and RSS panels.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    output = tmp_path / "monitor-v1.png"

    plot.build_plot(
        _document(schema_version=1, include_host_memory=False),
        output,
    )

    assert output.is_file()
    assert output.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


def test_build_plot_no_samples_raises_value_error(tmp_path: Path) -> None:
    """Reject an empty sample list instead of creating an empty chart.

    Args:
        tmp_path: Isolated pytest temporary directory.
    """
    data = _document()
    data["samples"] = []

    with pytest.raises(ValueError, match="No samples"):
        plot.build_plot(data, tmp_path / "empty.png")
