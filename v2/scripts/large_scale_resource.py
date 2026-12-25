#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Summarize resource-monitor JSON for the large-scale test harness.

The helper validates a resource-monitor document, produces human-readable
terminal lines, and emits a normalized JSON record containing all collected
tools and host-memory evidence.
"""

from __future__ import annotations

import argparse
import json
import logging
import math
from pathlib import Path
from typing import Any, Sequence


LOGGER = logging.getLogger(__name__)
TOOL_ORDER = ("dar-backup", "dar", "par2", "manager")
NORMALIZED_TOOL_KEYS = {
    "dar-backup": "dar_backup",
    "dar": "dar",
    "par2": "par2",
    "manager": "manager",
}
TOOL_LABELS = {
    "dar-backup": "dar-backup",
    "dar": "dar backend",
    "par2": "par2 engine",
    "manager": "db manager",
}


def load_resource_report(path: Path) -> dict[str, Any]:
    """Load and validate a finalized resource-monitor JSON report.

    Args:
        path: Path to resource-monitor JSON output.

    Returns:
        Parsed monitor document.

    Raises:
        ValueError: If ``path`` or the document structure is invalid.
        OSError: If the file cannot be read.
        json.JSONDecodeError: If the file is not valid JSON.
    """
    if not isinstance(path, Path):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            "path must be a pathlib.Path"
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            "Resource report root must be an object"
        )
    if data.get("_recovered_truncated"):
        raise ValueError("Resource report is truncated and has no final summary")
    summary = data.get("summary")
    if not isinstance(summary, dict):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            "Resource report is missing its summary object"
        )
    if not isinstance(summary.get("tools"), dict):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            "Resource report summary is missing tool metrics"
        )
    return data


def _optional_number(value: Any, label: str) -> float | int | None:
    """Validate an optional numeric resource metric.

    Args:
        value: Raw metric value.
        label: Human-readable field path for error messages.

    Returns:
        Validated number, or ``None`` for an unavailable metric.

    Raises:
        ValueError: If the value is present but not a finite number.
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            f"{label} must be numeric or null"
        )
    if not math.isfinite(value):
        raise ValueError(f"{label} must be finite")
    return value


def build_resource_metrics(report: dict[str, Any]) -> dict[str, Any]:
    """Normalize a monitor report for summary display and JSONL history.

    Args:
        report: Parsed resource-monitor report.

    Returns:
        Dictionary with normalized per-tool and host-memory metrics.

    Raises:
        ValueError: If required structures or numeric values are invalid.
    """
    summary = report.get("summary")
    if not isinstance(summary, dict):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            "Resource report is missing its summary object"
        )
    raw_tools = summary.get("tools")
    if not isinstance(raw_tools, dict):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            "Resource report summary is missing tool metrics"
        )

    tools: dict[str, dict[str, float | int | None]] = {}
    for monitor_name in TOOL_ORDER:
        raw_stats = raw_tools.get(monitor_name)
        if raw_stats is None:
            continue
        if not isinstance(raw_stats, dict):
            raise ValueError(  # noqa: TRY004 -- project input-validation convention
                f"Tool metrics for {monitor_name!r} must be an object"
            )
        normalized_name = NORMALIZED_TOOL_KEYS[monitor_name]
        tools[normalized_name] = {
            "active_duration_s": _optional_number(
                raw_stats.get("active_duration_s"),
                f"tools.{monitor_name}.active_duration_s",
            ),
            "avg_cpu_pct": _optional_number(
                raw_stats.get("avg_cpu_pct"),
                f"tools.{monitor_name}.avg_cpu_pct",
            ),
            "peak_cpu_pct": _optional_number(
                raw_stats.get("peak_cpu_pct"),
                f"tools.{monitor_name}.peak_cpu_pct",
            ),
            "cpu_seconds": _optional_number(
                raw_stats.get("cpu_seconds"),
                f"tools.{monitor_name}.cpu_seconds",
            ),
            "full_window_cpu_pct": _optional_number(
                raw_stats.get("full_window_cpu_pct"),
                f"tools.{monitor_name}.full_window_cpu_pct",
            ),
            "peak_rss_mib": _optional_number(
                raw_stats.get("peak_rss_mib"),
                f"tools.{monitor_name}.peak_rss_mib",
            ),
        }

    raw_host_memory = summary.get("host_memory")
    if raw_host_memory is not None and not isinstance(raw_host_memory, dict):
        raise ValueError("summary.host_memory must be an object")
    host_memory = {
        "total_mib": _optional_number(
            raw_host_memory.get("total_mib") if raw_host_memory else None,
            "host_memory.total_mib",
        ),
        "available_avg_mib": _optional_number(
            raw_host_memory.get("available_avg_mib") if raw_host_memory else None,
            "host_memory.available_avg_mib",
        ),
        "available_min_mib": _optional_number(
            raw_host_memory.get("available_min_mib") if raw_host_memory else None,
            "host_memory.available_min_mib",
        ),
        "available_min_pct": _optional_number(
            raw_host_memory.get("available_min_pct") if raw_host_memory else None,
            "host_memory.available_min_pct",
        ),
        "available_min_sequence": _optional_number(
            raw_host_memory.get("available_min_sequence") if raw_host_memory else None,
            "host_memory.available_min_sequence",
        ),
    }
    return {
        "schema_version": report.get("schema_version"),
        "status": summary.get("status"),
        "termination_reason": summary.get("termination_reason"),
        "monitoring_duration_s": _optional_number(
            summary.get("monitoring_duration_s"),
            "summary.monitoring_duration_s",
        ),
        "sample_count": _optional_number(
            summary.get("sample_count"),
            "summary.sample_count",
        ),
        "tools": tools,
        "host_memory": host_memory,
    }


def _format_value(value: float | int | None, precision: int = 2) -> str:
    """Format an optional numeric resource value.

    Args:
        value: Numeric value or ``None``.
        precision: Decimal places for numeric values.

    Returns:
        Formatted number or ``N/A``.

    Raises:
        None.
    """
    if value is None:
        return "N/A"
    return f"{value:.{precision}f}"


def build_memory_mb(metrics: dict[str, Any]) -> dict[str, float | int | None]:
    """Build the legacy ``memory_mb`` mapping from normalized resource metrics.

    Args:
        metrics: Output from :func:`build_resource_metrics`.

    Returns:
        Peak RSS mapping keyed by the historical JSONL tool names.

    Raises:
        None.
    """
    tools = metrics.get("tools")
    if not isinstance(tools, dict):
        tools = {}
    memory_mb: dict[str, float | int | None] = {}
    for monitor_name in TOOL_ORDER:
        normalized_name = NORMALIZED_TOOL_KEYS[monitor_name]
        stats = tools.get(normalized_name)
        peak = stats.get("peak_rss_mib") if isinstance(stats, dict) else None
        memory_mb[normalized_name] = (
            peak if isinstance(peak, (int, float)) and not isinstance(peak, bool) else None
        )
    return memory_mb


def format_resource_summary(metrics: dict[str, Any]) -> str:
    """Format normalized resource metrics for the harness terminal summary.

    Args:
        metrics: Output from :func:`build_resource_metrics`.

    Returns:
        Multi-line human-readable summary.

    Raises:
        None.
    """
    lines = ["Resource Consumption:"]
    tools = metrics.get("tools", {})
    if not isinstance(tools, dict):
        tools = {}
    present_keys = [
        NORMALIZED_TOOL_KEYS[name]
        for name in TOOL_ORDER
        if NORMALIZED_TOOL_KEYS[name] in tools
    ]
    for index, normalized_name in enumerate(present_keys):
        monitor_name = next(
            name
            for name, normalized in NORMALIZED_TOOL_KEYS.items()
            if normalized == normalized_name
        )
        stats = tools.get(normalized_name, {})
        if not isinstance(stats, dict):
            stats = {}
        branch = "└──" if index == len(present_keys) - 1 else "├──"
        lines.append(
            f"  {branch} {TOOL_LABELS[monitor_name]:<11} : "
            f"avg CPU {_format_value(stats.get('avg_cpu_pct')):>7}% | "
            f"peak CPU {_format_value(stats.get('peak_cpu_pct')):>8}% | "
            f"peak RSS {_format_value(stats.get('peak_rss_mib')):>7} MiB"
        )

    host_memory = metrics.get("host_memory", {})
    if not isinstance(host_memory, dict):
        host_memory = {}
    minimum_sequence = host_memory.get("available_min_sequence")
    sequence_text = "N/A" if minimum_sequence is None else str(minimum_sequence)
    lines.append(
        "Host memory : "
        f"avg available {_format_value(host_memory.get('available_avg_mib'))} MiB | "
        f"min available {_format_value(host_memory.get('available_min_mib'))} MiB "
        f"({_format_value(host_memory.get('available_min_pct'))}% "
        f"at seq {sequence_text})"
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Build the large-scale resource helper parser.

    Returns:
        Configured argument parser.

    Raises:
        None.
    """
    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False,
    )
    parser.add_argument(
        "--resource-json",
        required=True,
        type=Path,
        help="Path to the large-scale resource-monitor JSON report.",
    )
    parser.add_argument(
        "--format",
        choices=("summary", "record"),
        default="summary",
        help="Print human-readable summary lines or one normalized JSON record.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the large-scale resource summary helper.

    Args:
        argv: Optional argument sequence. Defaults to ``sys.argv[1:]``.

    Returns:
        Zero on success and one on invalid input or report data.

    Raises:
        SystemExit: For invalid command-line arguments.
    """
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        report = load_resource_report(args.resource_json)
        metrics = build_resource_metrics(report)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        LOGGER.error(  # noqa: TRY400 -- expected input failure
            "Could not read resource report %s: %s",
            args.resource_json,
            exc,
        )
        return 1

    if args.format == "record":
        print(
            json.dumps(
                {
                    "memory_mb": build_memory_mb(metrics),
                    "resource_metrics": metrics,
                },
                separators=(",", ":"),
            )
        )
    else:
        print(format_resource_summary(metrics))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
