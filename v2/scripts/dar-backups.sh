#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2021-2027 Per Jensen
# SPDX-License-Identifier: GPL-3.0-or-later
#
# This file is part of dar-backup:
# https://github.com/per2jensen/dar-backup
#
# License terms and warranty disclaimer:
# https://github.com/per2jensen/dar-backup-image/blob/main/LICENSE
# or see the included `LICENSE` file.
#
# dar-backups.sh - run FULL, DIFF, or INCR backups for every definition
#
# Purpose
#   Run one explicitly selected backup type for every backup definition
#   discovered by dar-backup, one definition at a time. Starting a separate
#   dar-backup process for each definition bounds peak memory use compared with
#   a single all-definitions invocation and lets every definition run even if
#   one fails.
#
# Operation
#   - Accepts `-h` or `--help` and exits without accessing the backup system.
#   - Requires `--backup-type VALUE` with one of:
#       -F, --full-backup            run a FULL backup
#       -D, --differential-backup    run a DIFF backup
#       -I, --incremental-backup     run an INCR backup
#   - Has no default backup type. A missing, invalid, or duplicate backup type
#     is rejected before discovery, preventing an unintended FULL backup.
#   - Discovers definitions with `dar-backup --list-definitions`.
#   - Fails before running any backup if discovery fails or finds no definitions.
#   - Runs each definition sequentially as:
#       dar-backup BACKUP_FLAG -d DEFINITION -c CONFIG \
#         --preserve-ownership --log-stdout
#   - Exit status 0 is success; exit status 2 is a logged, non-fatal soft failure;
#     every other status is logged as a hard failure.
#   - All discovered definitions are attempted even after a hard failure. The
#     script exits 2 for invalid command-line arguments, 1 if startup or
#     discovery fails or any definition has a hard failure; otherwise it exits 0.
#
# Configuration
#   DAR_BACKUP_CONFIG_FILE  Config file path
#                           (default: /opt/dar-backup/dar-backup.conf)
#   DAR_BACKUP_EXECUTABLE   dar-backup executable
#                           (default: /opt/dar-backup/venv/bin/dar-backup)
#
# Intended use
#   Install as /usr/local/sbin/dar-backups.sh and start it from a root
#   systemd service:
#     ExecStart=/usr/local/sbin/dar-backups.sh --backup-type -F
#
set -euo pipefail

print_usage() {
  cat <<'EOF'
Usage: dar-backups.sh --backup-type TYPE

Run a FULL, DIFF, or INCR backup for every definition discovered by
dar-backup. Each definition runs sequentially in its own process.

Required options:
  --backup-type TYPE           Select the backup type; there is no default:
    -F, --full-backup          Perform a full backup
    -D, --differential-backup  Perform a differential backup
    -I, --incremental-backup   Perform an incremental backup

Other options:
  -h, --help  Show this help and exit.

A backup type must be supplied on every run. Without one, no definitions are
discovered and no backups are started.

Environment:
  DAR_BACKUP_CONFIG_FILE  Config file path
                          (default: /opt/dar-backup/dar-backup.conf)
  DAR_BACKUP_EXECUTABLE   dar-backup executable
                          (default: /opt/dar-backup/venv/bin/dar-backup)

Exit status:
  0  All definitions succeeded or reported a non-fatal soft failure (rc=2).
  1  Startup or discovery failed, or at least one definition failed hard.
  2  Invalid command-line arguments; no backups were started.
EOF
}

backup_flag=""
backup_label=""

if (( $# == 0 )); then
  printf 'ERROR: missing required option: --backup-type\n' >&2
  print_usage >&2
  exit 2
fi

if (( $# == 1 )); then
  case "$1" in
    -h | --help)
      print_usage
      exit 0
      ;;
    --backup-type)
      printf 'ERROR: --backup-type requires a value\n' >&2
      print_usage >&2
      exit 2
      ;;
    *)
      printf 'ERROR: unknown argument: %s\n' "$1" >&2
      print_usage >&2
      exit 2
      ;;
  esac
fi

if (( $# != 2 )); then
  printf 'ERROR: expected exactly: --backup-type VALUE\n' >&2
  print_usage >&2
  exit 2
fi

if [[ "$1" == "-h" || "$1" == "--help" ]]; then
  printf 'ERROR: --help cannot be combined with other arguments\n' >&2
  print_usage >&2
  exit 2
fi

if [[ "$1" != "--backup-type" ]]; then
  printf 'ERROR: unknown argument: %s\n' "$1" >&2
  print_usage >&2
  exit 2
fi

case "$2" in
  -F | --full-backup)
    backup_flag="-F"
    backup_label="FULL"
    ;;
  -D | --differential-backup)
    backup_flag="-D"
    backup_label="DIFF"
    ;;
  -I | --incremental-backup)
    backup_flag="-I"
    backup_label="INCR"
    ;;
  *)
    printf 'ERROR: unsupported --backup-type value: %s\n' "$2" >&2
    print_usage >&2
    exit 2
    ;;
esac

readonly CONF="${DAR_BACKUP_CONFIG_FILE:-/opt/dar-backup/dar-backup.conf}"
readonly DAR_BACKUP="${DAR_BACKUP_EXECUTABLE:-/opt/dar-backup/venv/bin/dar-backup}"
readonly BACKUP_FLAG="$backup_flag"
readonly BACKUP_LABEL="$backup_label"

if [[ ! -f "$CONF" || ! -r "$CONF" ]]; then
  printf 'ERROR: configuration file is not readable: %s\n' "$CONF" >&2
  exit 1
fi

if [[ ! -f "$DAR_BACKUP" || ! -x "$DAR_BACKUP" ]]; then
  printf 'ERROR: dar-backup executable is not executable: %s\n' "$DAR_BACKUP" >&2
  exit 1
fi

# Capture the discovery status explicitly. Process substitution does not expose
# the command's exit status, so `mapfile < <(...)` could turn a failed discovery
# into an empty list and a false-success exit status.
discovery_rc=0
definitions_output="$("$DAR_BACKUP" --config-file "$CONF" --list-definitions)" \
  || discovery_rc=$?

if (( discovery_rc != 0 )); then
  printf 'ERROR: backup-definition discovery failed (rc=%d): %s\n' \
    "$discovery_rc" "$DAR_BACKUP" >&2
  exit 1
fi

if [[ -z "$definitions_output" ]]; then
  printf 'ERROR: no backup definitions were discovered using %s\n' "$CONF" >&2
  exit 1
fi

mapfile -t definitions <<< "$definitions_output"

for definition in "${definitions[@]}"; do
  if [[ -z "${definition//[[:space:]]/}" ]]; then
    printf 'ERROR: definition discovery returned an empty name using %s\n' "$CONF" >&2
    exit 1
  fi
done

result=0

for definition in "${definitions[@]}"; do
  printf '==> running %s backup: %s\n' "$BACKUP_LABEL" "$definition"

  backup_rc=0
  "$DAR_BACKUP" \
    "$BACKUP_FLAG" \
    -d "$definition" \
    -c "$CONF" \
    --preserve-ownership \
    --log-stdout \
    || backup_rc=$?

  case "$backup_rc" in
    0)
      printf '==> success: %s\n' "$definition"
      ;;
    2)
      printf '==> soft failure (ignored, rc=2): %s\n' "$definition" >&2
      ;;
    *)
      printf '==> HARD FAILURE (rc=%d): %s\n' "$backup_rc" "$definition" >&2
      result=1
      ;;
  esac
done

exit "$result"
