# SPDX-FileCopyrightText: 2021-2027 Per Jensen
#
# SPDX-License-Identifier: GPL-3.0-or-later
#
# This file is part of dar-backup:
#
# https://github.com/per2jensen/dar-backup
#
# License terms and warranty disclaimer:
# https://github.com/per2jensen/dar-backup-image/blob/main/LICENSE
# or see the included `LICENSE` file.

"""Centralised environment-variable handling for dar-backup.

The module separates two concerns:

1. The variables dar-backup itself reads from the environment are exposed
   through :class:`AppEnvironment`.
2. The environment passed to external processes is built by
   :func:`build_child_environment`, which defaults to a strict allowlist and
   never mutates ``os.environ``.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Mapping, Sequence


_CHILD_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "HOME",
        "PATH",
        "TMPDIR",
        "TMP",
        "TEMP",
        "TZ",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_CTYPE",
        "LC_NUMERIC",
        "LC_TIME",
        "LC_COLLATE",
        "LC_MONETARY",
        "LC_MESSAGES",
        "LC_PAPER",
        "LC_NAME",
        "LC_ADDRESS",
        "LC_TELEPHONE",
        "LC_MEASUREMENT",
        "LC_IDENTIFICATION",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "VIRTUAL_ENV",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    }
)

_DAR_BACKUP_ENTRY_POINTS: frozenset[str] = frozenset(
    {
        "dar-backup",
        "cleanup",
        "clean-log",
        "manager",
        "installer",
        "demo",
        "dar-backup-systemd",
        "dar-backup-dashboard",
        "archive-verification",
        "dar-backup-resource-monitor",
    }
)


def _optional_value(source: Mapping[str, str], name: str) -> str | None:
    """Return one optional value from an environment mapping.

    Args:
        source: Environment mapping to read from.
        name: Environment variable name.

    Returns:
        The variable value, or ``None`` when the variable is absent.
    """
    return source.get(name)


def _required_value(source: Mapping[str, str], name: str, default: str) -> str:
    """Return one value with a default from an environment mapping.

    Args:
        source: Environment mapping to read from.
        name: Environment variable name.
        default: Value to return when the variable is absent or empty.

    Returns:
        The variable value, or *default*.
    """
    value = source.get(name)
    return value if value is not None else default


@dataclass(frozen=True)
class AppEnvironment:
    """Environment variables consumed directly by dar-backup."""

    config_file: str | None
    command_timeout_secs: str | None
    lock_dir: str | None
    discord_webhook_url: str | None
    lang: str
    shell: str
    comp_line: str
    cleanup_test_delete_full: str
    restrict_child_environment: str | None

    @classmethod
    def from_environ(
        cls,
        source: Mapping[str, str] | None = None,
    ) -> AppEnvironment:
        """Read dar-backup's application environment variables.

        Args:
            source: Environment mapping to read from. When omitted, the real
                process environment is read at call time.

        Returns:
            A frozen snapshot of the variables dar-backup reads directly.
        """
        env = os.environ if source is None else source
        return cls(
            config_file=_optional_value(env, "DAR_BACKUP_CONFIG_FILE"),
            command_timeout_secs=_optional_value(
                env, "DAR_BACKUP_COMMAND_TIMEOUT_SECS"
            ),
            lock_dir=_optional_value(env, "DAR_BACKUP_LOCK_DIR"),
            discord_webhook_url=_optional_value(
                env, "DAR_BACKUP_DISCORD_WEBHOOK_URL"
            ),
            lang=_required_value(env, "LANG", ""),
            shell=_required_value(env, "SHELL", ""),
            comp_line=_required_value(env, "COMP_LINE", ""),
            cleanup_test_delete_full=_required_value(
                env, "CLEANUP_TEST_DELETE_FULL", ""
            ),
            restrict_child_environment=_optional_value(
                env, "DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT"
            ),
        )


def build_child_environment(
    source: Mapping[str, str] | None = None,
    *,
    restrict: bool | None = None,
) -> dict[str, str]:
    """Build the environment passed to an external process.

    The result is always a new dictionary. With *restrict* true, only variables
    on the safe allowlist are copied. With *restrict* false (the default),
    the complete source environment is copied so future or specialised
    external tools can inherit additional variables.

    Args:
        source: Environment mapping to copy from. When omitted, the real
            process environment is read at call time.
        restrict: When true, apply the strict allowlist. When false, inherit
            the complete environment. When omitted, honour the
            ``DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT`` override and default to
            inherit mode.

    Returns:
        A fresh child environment dictionary.
    """
    env = os.environ if source is None else source
    if restrict is None:
        restrict = child_environment_restriction(env)
    if not restrict:
        return dict(env)
    return {
        name: value for name, value in env.items() if name in _CHILD_ENV_ALLOWLIST
    }


def build_command_environment(
    command: Sequence[str],
    source: Mapping[str, str] | None = None,
    *,
    restrict: bool | None = None,
) -> dict[str, str]:
    """Build the environment for a command run by ``CommandRunner``.

    dar-backup's own console entry points inherit the complete environment
    because they are the same trust domain as the current process and support
    documented environment-variable expansion in config paths. External tools
    such as ``dar``, ``dar_manager``, and ``par2`` receive the strict child
    environment allowlist.

    Args:
        command: Command and arguments to execute.
        source: Environment mapping to copy from. When omitted, the real
            process environment is read at call time.
        restrict: Strict filtering flag passed to
            :func:`build_child_environment`.

    Returns:
        A fresh environment dictionary for the child process.
    """
    env = os.environ if source is None else source
    if _is_dar_backup_entrypoint(command):
        return dict(env)
    return build_child_environment(env, restrict=restrict)


def _is_dar_backup_entrypoint(command: Sequence[str]) -> bool:
    """Return whether a command invokes one of dar-backup's entry points.

    Args:
        command: Command and arguments to inspect.

    Returns:
        ``True`` when the command basename is a dar-backup console script.
    """
    if not command or not command[0]:
        return False
    return os.path.basename(command[0]) in _DAR_BACKUP_ENTRY_POINTS


def restriction_enabled(value: str) -> bool:
    """Interpret the environment override for child environment restriction.

    Args:
        value: Raw value of ``DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT``.

    Returns:
        ``False`` for values that request full environment inheritance.
    """
    return value.strip().lower() not in {"0", "false", "no", "off", "inherit"}


def child_environment_restriction(
    source: Mapping[str, str] | None = None,
) -> bool:
    """Resolve the effective strict filtering default from the environment.

    Args:
        source: Environment mapping to read from. When omitted, the real
            process environment is read at call time.

    Returns:
        ``True`` when ``DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT`` explicitly
        enables strict filtering, otherwise ``False``.
    """
    env = os.environ if source is None else source
    override = env.get("DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT")
    if override is None:
        return False
    return restriction_enabled(override)


def log_child_environment_policy(
    logger: logging.Logger,
    restrict_child_environment: bool,
) -> None:
    """Log a startup notice when strict child filtering is disabled.

    Args:
        logger: Configured logger for the running program.
        restrict_child_environment: Effective strict filtering setting.

    Returns:
        None.
    """
    if restrict_child_environment:
        return
    logger.info(
        "NOTICE: child environment filtering is disabled; external tools "
        "such as dar, dar_manager, and par2 inherit the complete environment. "
        "Set RESTRICT_CHILD_ENVIRONMENT = true to enable the strict allowlist."
    )
