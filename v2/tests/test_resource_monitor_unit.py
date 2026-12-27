"""Unit tests for resource-monitor data parsing."""

# Ruff's S101 rule is inappropriate for pytest assertions.
# ruff: noqa: S101

from __future__ import annotations

import pytest

from dar_backup.resource_monitor import (
    ProcessSnapshot,
    RootIdentity,
    _collect_scoped_processes,
    _parse_meminfo,
)


pytestmark = pytest.mark.unit


def test_parse_meminfo_valid_content_returns_kib_values() -> None:
    """Parse MemTotal and MemAvailable while ignoring unrelated fields."""
    content = (
        "MemTotal:       64539820 kB\n"
        "MemFree:         1052628 kB\n"
        "MemAvailable:   52711960 kB\n"
        "Cached:         50455472 kB\n"
    )

    assert _parse_meminfo(content) == (64539820, 52711960)


def test_parse_meminfo_zero_available_returns_zero() -> None:
    """Accept zero MemAvailable because zero is a valid OOM-pressure reading."""
    content = "MemTotal: 1024 kB\nMemAvailable: 0 kB\n"

    assert _parse_meminfo(content) == (1024, 0)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "MemTotal: 1024 kB\n",
        "MemAvailable: 512 kB\n",
        "MemTotal: 1024 kB\nMemAvailable: 512 MB\n",
        "MemTotal: 1024\nMemAvailable: 512 kB\n",
        "MemTotal: many kB\nMemAvailable: 512 kB\n",
        "MemTotal: -1 kB\nMemAvailable: 512 kB\n",
        "MemTotal: 1024 kB\nMemAvailable: -1 kB\n",
        "MemTotal: 0 kB\nMemAvailable: 0 kB\n",
        "MemTotal: 1024 kB\nMemAvailable: 2048 kB\n",
        "MemTotal: 1024 kB\nMemTotal: 2048 kB\nMemAvailable: 512 kB\n",
    ],
)
def test_parse_meminfo_invalid_content_raises_value_error(content: str) -> None:
    """Reject missing, malformed, negative, or inconsistent memory fields."""
    with pytest.raises(ValueError):
        _parse_meminfo(content)


def test_collect_scoped_processes_detects_pid_reuse() -> None:
    """Abort process collection when the root PID start time has changed.

    The goal is to prove that a recycled PID is never mistaken for the original
    monitored process tree.

    Returns:
        None.

    Raises:
        AssertionError: If a reused PID is accepted.
    """
    original_identity = RootIdentity(pid=42, start_time_ticks=100)
    reused_snapshot = ProcessSnapshot(
        pid=42,
        parent_pid=1,
        name="python",
        state="R",
        cpu_ticks=0,
        rss_bytes=0,
        start_time_ticks=999,
    )

    scoped = _collect_scoped_processes(
        original_identity,
        {42: reused_snapshot},
    )

    assert scoped is None
