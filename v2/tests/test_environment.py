import logging

import pytest

from dar_backup.command_runner import CommandRunner
from dar_backup.environment import (
    AppEnvironment,
    build_child_environment,
    build_command_environment,
    log_child_environment_policy,
)


pytestmark = pytest.mark.component


def test_build_child_environment_copies_allowlist_only_and_leaves_source() -> None:
    """Explicit strict mode copies the allowlist and never mutates its source.

    Allowlisted variables are copied and blocked variables are omitted. The
    source mapping must remain untouched so callers do not share mutable state.
    """
    source = {
        "HOME": "/tmp/dar-home",
        "PATH": "/usr/bin:/bin",
        "OUTPUT_CHARSET": "UTF-7",
        "LD_PRELOAD": "/tmp/evil.so",
        "PYTHONPATH": "/tmp/evil-python",
    }

    child = build_child_environment(source, restrict=True)

    assert child == {
        "HOME": "/tmp/dar-home",
        "PATH": "/usr/bin:/bin",
    }
    assert "OUTPUT_CHARSET" in source
    assert "LD_PRELOAD" in source
    assert "PYTHONPATH" in source


def test_build_child_environment_inherit_mode_copies_everything() -> None:
    """Inherit mode is the default and copies everything into a fresh dict."""
    source = {
        "HOME": "/tmp/dar-home",
        "OUTPUT_CHARSET": "UTF-7",
    }

    child = build_child_environment(source, restrict=False)

    assert child == source
    assert child is not source


def test_build_child_environment_defaults_to_inherit_mode() -> None:
    """The default is inherit mode when no config or override is supplied."""
    source = {
        "HOME": "/tmp/dar-home",
        "OUTPUT_CHARSET": "UTF-7",
    }

    child = build_child_environment(source)

    assert child == source
    assert child is not source


def test_build_child_environment_env_override_enables_restriction() -> None:
    """The standalone override can enable strict filtering without config."""
    source = {
        "HOME": "/tmp/dar-home",
        "OUTPUT_CHARSET": "UTF-7",
        "DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT": "true",
    }

    child = build_child_environment(source)

    assert "OUTPUT_CHARSET" not in child


def test_build_command_environment_app_entrypoints_inherit_full() -> None:
    """App entry points keep full env; external tools can be made strict."""
    source = {
        "HOME": "/tmp/dar-home",
        "OUTPUT_CHARSET": "UTF-7",
        "DAR_BACKUP_CONFIG_FILE": "/tmp/backup.conf",
    }

    app_child = build_command_environment(["dar-backup", "--full-backup"], source)
    tool_child = build_command_environment(
        ["dar", "-c", "backup"], source, restrict=True
    )

    assert app_child == source
    assert "DAR_BACKUP_CONFIG_FILE" in app_child
    assert "OUTPUT_CHARSET" not in tool_child


def test_app_environment_reads_expected_values() -> None:
    """AppEnvironment exposes exactly the variables dar-backup reads directly."""
    app_env = AppEnvironment.from_environ(
        {
            "DAR_BACKUP_CONFIG_FILE": "/tmp/backup.conf",
            "DAR_BACKUP_COMMAND_TIMEOUT_SECS": "90",
            "DAR_BACKUP_LOCK_DIR": "/tmp/locks",
            "DAR_BACKUP_DISCORD_WEBHOOK_URL": "https://example.invalid/hook",
            "LANG": "en_US.UTF-8",
            "SHELL": "/bin/bash",
            "COMP_LINE": "dar-backup -d example",
            "CLEANUP_TEST_DELETE_FULL": "yes",
        }
    )

    assert app_env.config_file == "/tmp/backup.conf"
    assert app_env.command_timeout_secs == "90"
    assert app_env.lock_dir == "/tmp/locks"
    assert app_env.discord_webhook_url == "https://example.invalid/hook"
    assert app_env.lang == "en_US.UTF-8"
    assert app_env.shell == "/bin/bash"
    assert app_env.comp_line == "dar-backup -d example"
    assert app_env.cleanup_test_delete_full == "yes"


def test_command_runner_drops_blocked_variable_and_keeps_home(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A real subprocess sees the allowlist but not blocked variables."""
    monkeypatch.setenv("OUTPUT_CHARSET", "UNIQUE_OUTPUT_CHARSET_VALUE")
    monkeypatch.setenv("LD_PRELOAD", "UNIQUE_LD_PRELOAD_VALUE")

    result = CommandRunner(
        default_timeout=10,
        restrict_child_environment=True,
    ).run(["env"])

    assert result.returncode == 0, result.stderr
    assert "UNIQUE_OUTPUT_CHARSET_VALUE" not in result.stdout
    assert "UNIQUE_LD_PRELOAD_VALUE" not in result.stdout
    assert "HOME=" in result.stdout


def test_command_runner_inherit_override_keeps_blocked_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The standalone override lets future tools inherit blocked variables."""
    monkeypatch.setenv("OUTPUT_CHARSET", "UNIQUE_OUTPUT_CHARSET_VALUE")
    monkeypatch.setenv("DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT", "false")

    result = CommandRunner(default_timeout=10).run(["env"])

    assert result.returncode == 0, result.stderr
    assert "UNIQUE_OUTPUT_CHARSET_VALUE" in result.stdout


def test_log_child_environment_policy_notice_when_disabled(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Disabled strict filtering is reported as an INFO-level NOTICE."""
    logger = logging.getLogger("test_env_policy_disabled")
    caplog.set_level(logging.INFO, logger=logger.name)

    log_child_environment_policy(logger, False)

    assert "NOTICE:" in caplog.text
    assert "disabled" in caplog.text


def test_log_child_environment_policy_silent_when_enabled(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Enabled strict filtering does not emit a startup notice."""
    logger = logging.getLogger("test_env_policy_enabled")
    caplog.set_level(logging.INFO, logger=logger.name)

    log_child_environment_policy(logger, True)

    assert "NOTICE:" not in caplog.text
