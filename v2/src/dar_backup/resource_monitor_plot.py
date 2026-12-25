#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Summarize and plot ``dar-backup-resource-monitor`` JSON telemetry.

The module prints a compact command/resource summary and creates a three-panel
PNG containing per-tool CPU usage, per-tool RSS, and host ``MemAvailable``.
Schema-v1 monitor documents contain no host-memory samples, so their third plot
panel is empty. The plot command requires Matplotlib, which is an optional
development dependency rather than a runtime dependency of ``dar-backup``.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any, Sequence

import matplotlib.pyplot as plt


def _recover_truncated_document(raw: str) -> dict[str, Any] | None:
    """Recover a monitor document truncated at a complete sample boundary.

    Args:
        raw: Complete or partially written JSON document text.

    Returns:
        Recovered document when ``raw`` ends after a complete sample (optionally
        followed by a comma), otherwise ``None``.

    Raises:
        None.
    """
    candidate = raw.rstrip()
    if candidate.endswith(","):
        candidate = candidate[:-1].rstrip()
    if candidate.endswith("]"):
        candidate = f"{candidate}\n}}"
    elif candidate.endswith("}"):
        candidate = f"{candidate}\n  ]\n}}"
    else:
        return None

    try:
        data = json.loads(candidate)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    if not isinstance(data.get("metadata"), dict):
        return None
    if not isinstance(data.get("samples"), list):
        return None
    return data


def load_monitor_json(path: Path) -> dict[str, Any]:
    """Load monitor JSON with best-effort recovery of a truncated samples array.

    A process killed by OOM may stop after a complete sample without writing the
    closing ``samples`` array or ``summary`` object. Recovery is performed only
    when the remaining text forms a valid monitor document with metadata and a
    samples array. Truncation partway through a sample is rejected.

    Args:
        path: Path to resource-monitor JSON output.

    Returns:
        Parsed monitor document. A recovered document contains the internal
        marker ``_recovered_truncated`` set to true.

    Raises:
        ValueError: If ``path`` is not a ``pathlib.Path``.
        OSError: If the file cannot be read.
        json.JSONDecodeError: If the document is invalid and cannot be safely
            recovered.
    """
    if not isinstance(path, Path):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            "path must be a pathlib.Path"
        )
    raw = path.read_text(encoding="utf-8").strip()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        # OOM can stop the writer after a complete sample without closing the
        # enclosing samples array. Fail normally for mid-object truncation.
        recovered = _recover_truncated_document(raw)
        if recovered is None:
            raise
        data = recovered
        data["_recovered_truncated"] = True
        return data
    if not isinstance(data, dict):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            "Monitor JSON root must be an object"
        )
    return data


def choose_time_scale(max_elapsed_s: float) -> tuple[float, str]:
    """Choose a readable time divisor and axis label for a run duration.

    Args:
        max_elapsed_s: Maximum elapsed time in seconds.

    Returns:
        Tuple of divisor and x-axis label. Runs below 300 seconds use seconds,
        runs below 7,200 seconds use minutes, and longer runs use hours.

    Raises:
        ValueError: If ``max_elapsed_s`` is negative or not finite.
    """
    if (
        isinstance(max_elapsed_s, bool)
        or not isinstance(max_elapsed_s, (int, float))
        or not math.isfinite(max_elapsed_s)
        or max_elapsed_s < 0
    ):
        raise ValueError("max_elapsed_s must be a finite non-negative number")
    if max_elapsed_s >= 7200:
        return 3600.0, "Elapsed Time (hours)"
    if max_elapsed_s >= 300:
        return 60.0, "Elapsed Time (minutes)"
    return 1.0, "Elapsed Time (seconds)"


def format_optional_metric(
    value: float | int | None,
    *,
    width: int | None = None,
    precision: int = 2,
) -> str:
    """Format a numeric metric or an explicit ``N/A`` for unavailable data.

    Args:
        value: Numeric metric, or ``None`` when the monitor did not collect it.
        width: Optional minimum field width for tabular output.
        precision: Number of digits after the decimal point.

    Returns:
        Right-aligned formatted number or ``N/A``.

    Raises:
        ValueError: If ``width`` is negative or ``precision`` is negative.
    """
    if width is not None and width < 0:
        raise ValueError("width must be non-negative")
    if precision < 0:
        raise ValueError("precision must be non-negative")
    if value is None:
        text = "N/A"
    else:
        text = f"{value:.{precision}f}"
    return f"{text:>{width}}" if width is not None else text


def print_summary(data: dict[str, Any]) -> None:
    """Print command status, host memory, and per-tool metrics.

    Args:
        data: Parsed resource-monitor document.

    Returns:
        None.

    Raises:
        ValueError: If ``data`` is not a dictionary.
    """
    if not isinstance(data, dict):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            "data must be a dictionary"
        )
    raw_meta = data.get("metadata", {})
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    summary = data.get("summary")
    raw_samples = data.get("samples", [])
    samples = raw_samples if isinstance(raw_samples, list) else []
    cmd = " ".join(meta.get("target_command", []))

    print(f"Command : {cmd}")
    print(f"Started : {meta.get('started_at', 'unknown')}")
    print(f"Samples : {len(samples)}")
    if data.get("_recovered_truncated"):
        print("Status  : TRUNCATED (likely interrupted/OOM before summary)")
    elif isinstance(summary, dict) and summary:
        print(
            f"Status  : {summary.get('status')} "
            f"(exit={summary.get('target_exit_code')}, "
            f"duration={summary.get('monitoring_duration_s')}s)"
        )

    if isinstance(summary, dict) and isinstance(summary.get("host_memory"), dict):
        hm = summary["host_memory"]
        minimum_sequence = hm.get("available_min_sequence")
        sequence_text = "N/A" if minimum_sequence is None else str(minimum_sequence)
        print(
            "Host RAM: "
            f"total={format_optional_metric(hm.get('total_mib'), precision=1)} MiB | "
            f"avg_avail={format_optional_metric(hm.get('available_avg_mib'), precision=1)} MiB | "
            f"min_avail={format_optional_metric(hm.get('available_min_mib'), precision=1)} MiB "
            f"({format_optional_metric(hm.get('available_min_pct'))}% "
            f"at seq {sequence_text})"
        )

    if isinstance(summary, dict) and isinstance(summary.get("tools"), dict):
        print("\nPer-Tool Summary:")
        header = f"{'Tool':<12} {'Active(s)':>9} {'AvgCPU%':>8} {'PeakCPU%':>9} {'CPU-sec':>9} {'PeakRSS(MiB)':>13}"
        print(header)
        print("-" * len(header))
        for tool, stats in summary["tools"].items():
            if not isinstance(stats, dict):
                continue
            print(
                f"{str(tool):<12} "
                f"{format_optional_metric(stats.get('active_duration_s'), width=9, precision=1)} "
                f"{format_optional_metric(stats.get('avg_cpu_pct'), width=8)} "
                f"{format_optional_metric(stats.get('peak_cpu_pct'), width=9)} "
                f"{format_optional_metric(stats.get('cpu_seconds'), width=9)} "
                f"{format_optional_metric(stats.get('peak_rss_mib'), width=13)}"
            )


def build_plot(data: dict[str, Any], output_path: Path) -> None:
    """Build and save the CPU, RSS, and host-memory plot.

    Args:
        data: Parsed resource-monitor document containing samples.
        output_path: Destination PNG path.

    Returns:
        None.

    Raises:
        ValueError: If the document contains no samples or an invalid path is
            supplied.
        OSError: If Matplotlib cannot save the image.
    """
    if not isinstance(output_path, Path):
        raise ValueError(  # noqa: TRY004 -- project input-validation convention
            "output_path must be a pathlib.Path"
        )
    samples = data.get("samples", [])
    if not isinstance(samples, list) or not samples:
        raise ValueError("No samples found in JSON file.")

    meta = data.get("metadata", {})
    tools = meta.get("tools", ["dar-backup", "dar", "par2"])
    total_mib = meta.get("host_memory_total_mib")

    raw_t = [s["elapsed_s"] for s in samples]
    divisor, xlabel = choose_time_scale(max(raw_t))
    t = [x / divisor for x in raw_t]

    colors = {
        "dar-backup": "#4C78A8",
        "dar": "#F58518",
        "par2": "#54A24B",
    }

    fig, axes = plt.subplots(
        3, 1, figsize=(12, 9), sharex=True, constrained_layout=True
    )
    cmd_str = " ".join(meta.get("target_command", []))
    fig.suptitle(
        f"dar-backup Resource Profile — `{cmd_str}` ({meta.get('started_at', '')})",
        fontsize=12,
        fontweight="bold",
    )

    # Panel 1: CPU %
    ax_cpu = axes[0]
    for tool in tools:
        cpu = [s["tools"].get(tool, {}).get("cpu_pct", 0.0) for s in samples]
        ax_cpu.plot(
            t,
            cpu,
            label=tool,
            color=colors.get(tool),
            linewidth=1.3,
        )
    ax_cpu.set_ylabel("CPU Usage (%)\n(100% = 1 core)")
    ax_cpu.grid(True, linestyle="--", alpha=0.35)
    ax_cpu.legend(loc="upper right")

    # Panel 2: Per-tool RSS (MiB)
    ax_rss = axes[1]
    for tool in tools:
        rss = [s["tools"].get(tool, {}).get("rss_mib", 0.0) for s in samples]
        ax_rss.plot(
            t,
            rss,
            label=f"{tool} RSS",
            color=colors.get(tool),
            linewidth=1.5,
        )
    ax_rss.set_ylabel("Process RSS (MiB)")
    ax_rss.grid(True, linestyle="--", alpha=0.35)
    ax_rss.legend(loc="upper left")

    # Panel 3: Host MemAvailable (GiB)
    ax_mem = axes[2]
    avail_gib = [
        s["host_memory"]["mem_available_mib"] / 1024.0
        for s in samples
        if s.get("host_memory", {}).get("mem_available_mib") is not None
    ]
    t_mem = [
        s["elapsed_s"] / divisor
        for s in samples
        if s.get("host_memory", {}).get("mem_available_mib") is not None
    ]
    ax_mem.plot(
        t_mem,
        avail_gib,
        label="Host MemAvailable (GiB)",
        color="#E45756",
        linewidth=1.5,
    )
    if total_mib:
        ax_mem.axhline(
            total_mib / 1024.0,
            color="#888888",
            linestyle=":",
            linewidth=1.1,
            label=f"Total RAM ({total_mib / 1024.0:.1f} GiB)",
        )
    if avail_gib:
        min_val = min(avail_gib)
        min_idx = avail_gib.index(min_val)
        ax_mem.scatter([t_mem[min_idx]], [min_val], color="#B22222", zorder=5)
        ax_mem.annotate(
            f"Min: {min_val:.2f} GiB",
            xy=(t_mem[min_idx], min_val),
            xytext=(10, 10),
            textcoords="offset points",
            fontsize=9,
            fontweight="bold",
            color="#B22222",
        )
    ax_mem.set_ylabel("Host Available RAM (GiB)")
    ax_mem.set_xlabel(xlabel)
    ax_mem.grid(True, linestyle="--", alpha=0.35)
    ax_mem.legend(loc="lower right")

    fig.savefig(output_path, dpi=150)
    plt.close(fig)
    print(f"\nSaved chart to: {output_path}")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the resource-monitor plot command.

    Args:
        argv: Optional argument sequence. Defaults to ``sys.argv[1:]``.

    Returns:
        Zero on success.

    Raises:
        SystemExit: For invalid command-line arguments.
        ValueError: If the monitor document contains no samples.
        OSError: If input cannot be read or output cannot be written.
        json.JSONDecodeError: If input JSON is invalid and unrecoverable.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("json_file", type=Path, help="Path to monitor JSON output")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output PNG path (defaults to <json_file>.png)",
    )
    args = parser.parse_args(argv)

    out = args.output or args.json_file.with_suffix(".png")
    data = load_monitor_json(args.json_file)
    print_summary(data)
    build_plot(data, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


