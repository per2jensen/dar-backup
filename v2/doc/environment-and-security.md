# Environment handling and security

SPDX-FileCopyrightText: 2021-2027 Per Jensen

SPDX-License-Identifier: GPL-3.0-or-later

This file is part of dar-backup:

https://github.com/per2jensen/dar-backup

License terms and warranty disclaimer:
https://github.com/per2jensen/dar-backup-image/blob/main/LICENSE

or see the included `LICENSE` file.

This document describes how dar-backup reads environment variables and how it
prepares the environment for external programs such as `dar`, `dar_manager`,
`par2`, `systemctl`, `datasette`, and the configured `PREREQ` and `POSTREQ`
scripts.

## Trust model

Environment variables are input. They can influence file paths, locale
handling, executable lookup, shell startup, and dynamic loader behaviour.
dar-backup therefore treats them as untrusted by default for child processes.

There are two important limits to what application-level filtering can protect:

1. Values such as `LD_PRELOAD`, `PYTHONPATH`, and `PYTHONHOME` are consumed by
   the dynamic loader or the Python interpreter before dar-backup code runs.
   An application cannot reliably sanitize these for its own startup.
2. dar-backup is not designed to be installed as a setuid, setgid, or
   file-capability executable. The privilege boundary must remain in the
   launcher: a controlled systemd service, sudoers policy, or equivalent.

Filtering child environments is defence in depth. It reduces the variables a
misconfigured launcher can leak into backup tools, but it is not a substitute
for keeping glibc, Python, and the operating system patched.

## Variables read directly by dar-backup

The following variables are read from the environment and are never passed
through automatically unless a child environment rule includes them:

| Variable | Purpose |
| --- | --- |
| `DAR_BACKUP_CONFIG_FILE` | Alternative config file path |
| `DAR_BACKUP_COMMAND_TIMEOUT_SECS` | Timeout override, must be `-1` or greater than zero |
| `DAR_BACKUP_LOCK_DIR` | Lock directory override, must be an absolute path |
| `DAR_BACKUP_DISCORD_WEBHOOK_URL` | Discord webhook override, must start with `http://` or `https://` |
| `LANG` | Locale warning and filename encoding context |
| `SHELL` | Used by the installer to choose an autocompletion startup file |
| `COMP_LINE` | Used by shell completion support |
| `CLEANUP_TEST_DELETE_FULL` | Test-only cleanup answer, read only with `--test-mode` |

`PYTEST_CURRENT_TEST` is no longer treated as a production behaviour switch.
Test-only behaviour requires the explicit `--test-mode` option.

## Child environment allowlist

`CommandRunner`, `PREREQ` and `POSTREQ` execution, version probes, and the
other production subprocess launchers build a fresh environment for every
child. The parent environment is never modified.

One exception is intentional: when `CommandRunner` starts another dar-backup
entry point, such as `dar-backup`, `manager`, `cleanup`, `clean-log`, or
`installer`, the child receives the complete parent environment. These entry
points are the same trust domain as the current process and support documented
environment-variable expansion in config paths, so filtering them would break
that contract without adding a meaningful boundary. External tools such as
`dar`, `dar_manager`, and `par2` receive the strict allowlist only when strict
filtering is enabled.

When strict mode is enabled, only these variables are copied:

| Group | Variables |
| --- | --- |
| Identity and home | `HOME`, `USER`, `LOGNAME` |
| Executable lookup | `PATH` |
| Temporary files | `TMPDIR`, `TMP`, `TEMP` |
| Timezone | `TZ` |
| Locale | `LANG`, `LC_CTYPE`, `LC_NUMERIC`, `LC_TIME`, `LC_COLLATE`, `LC_MONETARY`, `LC_MESSAGES`, `LC_PAPER`, `LC_NAME`, `LC_ADDRESS`, `LC_TELEPHONE`, `LC_MEASUREMENT`, `LC_IDENTIFICATION` |
| User systemd access | `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS` |
| Virtual environment marker | `VIRTUAL_ENV` |
| TLS trust roots | `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` |
| Proxy configuration | `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, and their lowercase forms |

`CommandRunner` additionally forces `LC_ALL=C` so `dar` and `par2` diagnostic
output remains parseable. Generated systemd units set `LC_MESSAGES=C` for the
same reason.

Variables outside the allowlist are omitted. This includes dynamic loader
controls, Python startup controls, and shell startup controls such as
`LD_PRELOAD`, `LD_LIBRARY_PATH`, `GCONV_PATH`, `LOCPATH`, `NLSPATH`,
`LANGUAGE`, `OUTPUT_CHARSET`, `PYTHONPATH`, `PYTHONHOME`, `BASH_ENV`, and
`ENV`.

## Enabling strict filtering

Strict filtering is disabled by default. Two mechanisms enable it.

### Configuration file

Set `RESTRICT_CHILD_ENVIRONMENT` to `true` in `[MISC]`:

```ini
[MISC]
RESTRICT_CHILD_ENVIRONMENT = true
```

This affects the config-aware entry points: `dar-backup`, `cleanup`, `manager`,
`installer`, their `CommandRunner` calls, `PREREQ` and `POSTREQ` scripts, and
their binary version probes.

### Standalone environment override

Set `DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT=true` in the process environment.
This applies to standalone commands that do not read `dar-backup.conf`, such
as `archive-verification`, `dar-backup-dashboard`, `dar-backup-systemd`, and
`dar-backup-resource-monitor`. Config-aware paths use the config value when one
is available, and also use this environment variable as their default when no
config key is present.

When strict filtering is enabled, only the allowlist variables above are copied
into child environments. The copy is still fresh per child and the parent
environment is not mutated.

Config-aware entry points log an `INFO`-level notice at program start whenever
strict filtering is disabled. The notice explains that external tools inherit
the complete environment and names `RESTRICT_CHILD_ENVIRONMENT = true` as the
way to enable the allowlist.

## Compatibility notes for PREREQ and POSTREQ scripts

When strict filtering is enabled, `PREREQ` and `POSTREQ` scripts receive the
restricted environment. A script that depends on an inherited custom variable
must either export the variable inside the script or disable strict filtering.
For example:

```sh
export BACKUP_VOLUME_LABEL
test -n "$BACKUP_VOLUME_LABEL"
```

This is intentional. Trusted scripts should be explicit about the state they
need rather than relying on whatever happened to be present in the service
manager environment.

## What is not sanitized

Config file paths still support tilde and arbitrary environment variable
expansion, as described in the configuration reference. A configuration file
that references `$SOME_VARIABLE` is trusted to make that reference. dar-backup
validates the resulting paths where required, but it does not rewrite the
config file's expansion rules.

Root deployments should also pin `PATH`, use `NoNewPrivileges=yes`, and use
`RestrictSUIDSGID=yes` where appropriate, as shown in the existing systemd
examples. This repository does not create setuid, setgid, or file-capability
executables.

## CVE-2026-136270

When strict filtering is enabled, this policy removes `OUTPUT_CHARSET` from
child environments. Strict filtering is disabled by default, so a system must
opt in for this protection to be active. Because dar-backup itself is not a
setuid or capability-bearing program, it does not enter the glibc `AT_SECURE`
execution path. The system-wide fix for this vulnerability remains a patched
glibc.
