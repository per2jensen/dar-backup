from pathlib import Path

import pytest

from dar_backup.util import validate_backup_definition_path_arguments


pytestmark = pytest.mark.unit


def _write_definition(tmp_path: Path, content: str, name: str = "example") -> str:
    """Write a temporary backup definition and return its path."""
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return str(path)


def test_validate_path_arguments_accepts_quoted_whitespace_paths(tmp_path: Path) -> None:
    """Quoted paths with spaces are accepted, with and without indentation."""
    path = _write_definition(
        tmp_path,
        "\n".join(
            (
                "# leading comment",
                '  -g "source with spaces"',
                "  -P 'excluded with spaces'",
                "  -P `also excluded with spaces`",
                "-g /plain/without/spaces",
                "",
            )
        ),
    )

    assert validate_backup_definition_path_arguments(path, "example") is None


@pytest.mark.parametrize("directive", ["-g", "-P"])
def test_validate_path_arguments_rejects_unquoted_whitespace(
    tmp_path: Path,
    directive: str,
) -> None:
    """An unquoted -g or -P path containing whitespace fails with line detail."""
    path = _write_definition(
        tmp_path,
        f"-R /\n{directive} 2026-12-19 11-13-26.jpeg\n",
    )

    error = validate_backup_definition_path_arguments(path, "media")

    assert error is not None
    assert "Backup definition 'media' line 2" in error
    assert "unquoted whitespace" in error
    assert f"{directive} 2026-12-19 11-13-26.jpeg" in error
    assert f'{directive} "2026-12-19 11-13-26.jpeg"' in error


def test_validate_path_arguments_rejects_unterminated_quote(tmp_path: Path) -> None:
    """A quoted path with no closing quote is rejected before dar runs."""
    path = _write_definition(tmp_path, '-g "unfinished path\n')

    error = validate_backup_definition_path_arguments(path, "example")

    assert error is not None
    assert "line 1" in error
    assert "unterminated quoted argument" in error


def test_validate_path_arguments_rejects_text_after_closing_quote(tmp_path: Path) -> None:
    """Trailing tokens after a complete quoted path are rejected."""
    path = _write_definition(tmp_path, '-P "excluded dir" trailing\n')

    error = validate_backup_definition_path_arguments(path, "example")

    assert error is not None
    assert "unexpected text after closing quote" in error


def test_validate_path_arguments_reports_unreadable_definition(tmp_path: Path) -> None:
    """A missing definition file yields a clear preflight diagnostic."""
    missing = str(tmp_path / "missing")

    error = validate_backup_definition_path_arguments(missing, "example")

    assert error is not None
    assert "Backup definition 'example'" in error
    assert "could not be read during preflight validation" in error


@pytest.mark.parametrize(
    ("path_value", "definition_name"),
    [("", "example"), ("example", "")],
)
def test_validate_path_arguments_rejects_empty_inputs(
    path_value: str,
    definition_name: str,
) -> None:
    """Empty caller inputs fail fast with ValueError."""
    with pytest.raises(ValueError, match="must not be empty"):
        validate_backup_definition_path_arguments(path_value, definition_name)
