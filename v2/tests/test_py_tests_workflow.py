"""Tests for the manual and automatic job selection in the Pytest workflow."""

# ruff: noqa: S101 - pytest uses assert for test expectations.

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml


pytestmark = pytest.mark.unit

WORKFLOW_PATH = Path(__file__).parents[2] / ".github" / "workflows" / "py-tests.yml"


def _load_workflow() -> dict[str, Any]:
    """Load the Pytest workflow as a mapping.

    Returns:
        Parsed workflow document.

    Raises:
        AssertionError: If the workflow does not contain top-level mapping data.
    """
    workflow = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict)
    return workflow


def _workflow_triggers(workflow: dict[str, Any]) -> dict[str, Any]:
    """Return the workflow trigger mapping.

    PyYAML follows YAML 1.1 and parses an unquoted ``on`` key as boolean true.
    Accept both representations so the test reflects the actual YAML file.

    Args:
        workflow: Parsed workflow document.

    Returns:
        Workflow trigger mapping.

    Raises:
        AssertionError: If no trigger mapping is present.
    """
    triggers = workflow.get("on")
    if triggers is None:
        triggers = workflow.get(True)
    assert isinstance(triggers, dict)
    return triggers


def _normalize_expression(expression: str) -> str:
    """Normalize insignificant whitespace in a GitHub Actions expression.

    Args:
        expression: Raw expression from the workflow.

    Returns:
        Single-line expression with normalized spacing.
    """
    return " ".join(expression.split())


def test_manual_dispatch_exposes_false_by_default_full_test_input() -> None:
    """Manual runs must opt in to the full suite through a false-by-default boolean.

    Returns:
        None.
    """
    workflow = _load_workflow()
    dispatch = _workflow_triggers(workflow)["workflow_dispatch"]

    full_tests_input = dispatch["inputs"]["full_tests"]
    assert full_tests_input["type"] == "boolean"
    assert full_tests_input["default"] is False


def test_manual_full_test_opt_in_selects_only_full_tests_job() -> None:
    """Enabling full_tests during manual dispatch must route to the full job.

    Returns:
        None.
    """
    workflow = _load_workflow()
    jobs = workflow["jobs"]

    smoke_condition = _normalize_expression(jobs["smoke-tests"]["if"])
    full_condition = _normalize_expression(jobs["full-tests"]["if"])

    assert (
        "github.event_name == 'workflow_dispatch' && !inputs.full_tests"
        in smoke_condition
    )
    assert (
        "github.event_name == 'workflow_dispatch' && inputs.full_tests"
        in full_condition
    )


def test_merged_pull_request_runs_full_tests_without_manual_opt_in() -> None:
    """Merged pull requests must retain the automatic full-suite behavior.

    Returns:
        None.
    """
    workflow = _load_workflow()
    full_condition = _normalize_expression(workflow["jobs"]["full-tests"]["if"])

    assert "github.event_name == 'pull_request'" in full_condition
    assert "github.event.action == 'closed'" in full_condition
    assert "github.event.pull_request.merged == true" in full_condition


def test_push_and_open_pull_request_do_not_select_full_tests() -> None:
    """Push and non-merged PR updates must not trigger the full suite.

    Returns:
        None.
    """
    workflow = _load_workflow()
    jobs = workflow["jobs"]
    smoke_condition = _normalize_expression(jobs["smoke-tests"]["if"])
    full_condition = _normalize_expression(jobs["full-tests"]["if"])

    assert "github.event_name == 'push'" in smoke_condition
    assert "github.event_name == 'push'" not in full_condition
    assert "github.event.action != 'closed'" in smoke_condition
    assert "github.event.action != 'closed'" not in full_condition
