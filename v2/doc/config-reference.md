# Configuration Reference

Back to [README](../../README.md)

## Config file

The configuration file's default location is: `~/.config/dar-backup/dar-backup.conf`

If you have your config file somewhere else, use the `--config-file` option to point to it.

Tilde `~` and environment variables can be used in the paths for various file locations.

```text
[MISC]
LOGFILE_LOCATION=~/.dar-backup.log
# optional parameters
# LOGFILE_MAX_BYTES = 26214400  # 25 MB max file size is default, change as neeeded
# LOGFILE_BACKUP_COUNT = 5      # 5 backup log files is default, change as needed
MAX_SIZE_VERIFICATION_MB = 20    # must be > 0
MIN_SIZE_VERIFICATION_MB = 1     # must be >= 0 and <= MAX_SIZE_VERIFICATION_MB
NO_FILES_VERIFICATION = 5        # must be >= 1; 0 makes restore tests vacuously pass
# Optional large-backup restore testing. 0.1 means 0.1%, not 10%.
# If RESTORETEST_PERCENT is absent, the existing fixed-count behaviour is unchanged.
# RESTORETEST_PERCENT = 0.1       # > 0 and <= 100
# RESTORETEST_MAX_FILES = 100     # percentage-sample cap; must be >= NO_FILES_VERIFICATION
# RESTORETEST_COVER_SLICES = false # add files needed to cover every reachable data-bearing slice
# timeout in seconds for backup, test, restore and par2 operations
# The author has such `dar` tasks running for 10-15 hours on the yearly backups, so a value of 24 hours is used.
# If a timeout is not specified when using the util.run_command(), a default timeout of 30 secs is used.
# Use -1 to disable timeouts. Must be -1 or > 0 — 0 or other negative values are rejected.
COMMAND_TIMEOUT_SECS = 86400
# Optional shared instance-lock directory. Omit it to use /run/lock as root or
# private state storage below the registered home directory as a normal user.
# LOCK_DIR = /run/lock/dar-backup

[DIRECTORIES]
BACKUP_DIR = /some/where/dar-backup/backups/
# Optional: fail closed if BACKUP_DIR is not on the expected mounted filesystem.
# Inspect values with: findmnt -T /some/where/dar-backup/backups -no SOURCE,FSTYPE,TARGET
# BACKUP_DIR_MOUNT_SOURCE = server:/export/backups
# BACKUP_DIR_MOUNT_FSTYPE = nfs4
BACKUP.D_DIR = /some/where/dar-backup/backup.d
TEST_RESTORE_DIR = /tmp/dar-backup/restore/
# Optional parameter
# If you want to store the catalog databases away from the BACKUP_DIR, use the MANAGER_DB_DIR variable.
#MANAGER_DB_DIR = /some/where/else/
# MANAGER_DB_DIR_MOUNT_SOURCE = server:/export/catalogs
# MANAGER_DB_DIR_MOUNT_FSTYPE = nfs4

[AGE]
# age settings are in days
# `cleanup` script removes archives and their .par redundancy files if older than configured.
# `cleanup` does not remove FULL archives, unless specifically told to and a "y" is answered to "are you sure?".
DIFF_AGE = 100   # must be >= 1; values > 365 are accepted but logged as a warning
INCR_AGE = 40    # must be >= 1; values > 31 are accepted but logged as a warning

[PAR2]
ERROR_CORRECTION_PERCENT = 5   # must be 1–90; 0 gives no redundancy, >90 is rejected
ENABLED = True
# Optional PAR2 configuration
# PAR2_DIR = /path/to/par2-store
# PAR2_DIR_MOUNT_SOURCE = server:/export/par2
# PAR2_DIR_MOUNT_FSTYPE = nfs4
# PAR2_RATIO_FULL = 10
# PAR2_RATIO_DIFF = 5
# PAR2_RATIO_INCR = 5
# PAR2_RUN_VERIFY = false

# Optional per-backup overrides (section name = backup definition)
[media-files]
PAR2_DIR = /mnt/par2/media-files
PAR2_DIR_MOUNT_SOURCE = server:/export/media-par2
PAR2_DIR_MOUNT_FSTYPE = nfs4
PAR2_RATIO_FULL = 10

# scripts to run before the backup to setup the environment
[PREREQ]
SCRIPT_1 = ls -l /tmp
#SCRIPT_2 = another_script.sh

[POSTREQ]
SCRIPT_1 = df -h
#SCRIPT_2 = another_script.sh
```

When `BACKUP_DIR` is backed by NFS or another mounted filesystem, configure
`BACKUP_DIR_MOUNT_SOURCE`, `BACKUP_DIR_MOUNT_FSTYPE`, or both. Preflight reads
the kernel mount table and verifies the filesystem containing `BACKUP_DIR`
before it checks whether today's archive already exists. A missing or incorrect
mount is therefore recorded as `FAILURE` with reason `PREFLIGHT_FAILED`; it is
never reported as `SKIPPED`. Exact source and filesystem-type matching is used.
For strongest validation, configure both values.

The same optional suffixes apply to separate catalog and PAR2 destinations:
`MANAGER_DB_DIR_MOUNT_SOURCE`, `MANAGER_DB_DIR_MOUNT_FSTYPE`,
`PAR2_DIR_MOUNT_SOURCE`, and `PAR2_DIR_MOUNT_FSTYPE`. Mount settings must be
declared beside their associated directory. A definition that inherits the
global `PAR2_DIR` also inherits its mount expectations; a definition that
overrides `PAR2_DIR` must declare any expectations in that definition section.

### Command timeout

`COMMAND_TIMEOUT_SECS` is a per-command wall-clock limit for backup, restore,
verification, and PAR2 operations. The default is `86400` seconds (24 hours).
For a FULL backup that can approach 15–16 hours, an explicit setting such as
`COMMAND_TIMEOUT_SECS = 100000` provides 27 hours 46 minutes 40 seconds of
headroom. Values must be positive integers or `-1` to disable the timeout.
`DAR_BACKUP_COMMAND_TIMEOUT_SECS` overrides the configured value for one
invocation. See the
[Standalone Resource Monitor](resource-monitor.md#long-full-backups-and-command_timeout_secs)
for an example and measurement details.

A `MANAGER_DB_DIR` mount mismatch is a required-preflight failure for both
`dar-backup` and standalone `manager` commands. A PAR2 mount mismatch is
deliberately different: the verified archive remains usable and cataloged,
PAR2 generation is skipped without writing to the exposed underlying directory,
and the run is recorded as `WARNING` with `PAR2_PREFLIGHT_FAILED`,
`failed_phase=PAR2`, and `par2_passed=0`.

`RESTORETEST_PERCENT` applies after the existing size and exclusion filters. The
calculated percentage is rounded up, `NO_FILES_VERIFICATION` remains the minimum,
and `RESTORETEST_MAX_FILES` caps only the random percentage sample. Files added
for slice coverage may exceed that cap.

`RESTORETEST_COVER_SLICES` uses DAR's slicing catalogue to select additional
eligible files whose stored data collectively covers every slice containing
regular-file data. Archive-only metadata and catalogue slices remain covered by
the normal `dar -t` integrity test. If a data-bearing slice can only be reached
through files rejected by the configured size or exclusion filters while other
eligible files exist, the filters remain authoritative. dar-backup still runs
the percentage sample and adds eligible files for every reachable data-bearing
slice; it cannot cover the unavailable slices. After `dar -t` archive integrity
passes, the backup records a non-fatal slice-coverage `WARNING`, records the
actual restore comparison outcome (`restore_test_passed = 1` when every selected
file and every reachable data slice verifies), and continues catalogue
registration and PAR2 generation. Because coverage is partial, the overall
backup remains `WARNING`. The warning identifies the uncovered slice numbers,
prints the configured inclusive
`MIN_SIZE_VERIFICATION_MB` through `MAX_SIZE_VERIFICATION_MB` range, and notes
that `RESTORETEST_EXCLUDE_*` filters also apply. If no valid saved file in the
entire archive is eligible, restore testing is not applicable: the run records a
successful backup, leaves `restore_test_passed` unset, logs the reason at `INFO`,
and continues catalogue registration and PAR2 generation after the successful
archive integrity test.

This feature uses only the standard DAR command-line interfaces. It treats a
saved-payload `dar -Txml` catalogue as the authoritative inventory and reconciles
every regular file with `dar -Tslicing`. Referenced
and deleted DIFF/INCR entries have no payload in the current archive and therefore
do not require a slice mapping. Missing, unexpected, conflicting, malformed, or
out-of-range mappings prevent restore-test coverage, produce a non-fatal warning
after archive integrity passes, and report the detected DAR version plus bounded
raw-output evidence. DAR versions do not select parser branches.

The opt-in inventory, eligibility calculation, and greedy coverage selection use
a fresh temporary SQLite database that is removed after each verification. Only
the bounded selected-file set is retained in memory. Percentage-only sampling
does not invoke `-Tslicing`; it therefore remains independent of slicing-format
compatibility.

When either option is enabled, selected files are extracted in batches of at most
100. A failed batch is retried with the established one-file-at-a-time restore
path so individual failures remain diagnosable. Slice reporting distinguishes
predicted coverage from files selected through `-Tslicing`, extraction coverage
from files that actually appeared in the restore target, and verified coverage
from files whose contents and configured metadata matched. When
`RESTORETEST_COVER_SLICES` is enabled, verified coverage is required for every
reachable data slice before claiming a positive restore-test result. A failure
to extract or verify any selected file, or any slice that eligible files were
expected to cover, remains a backup `FAILURE`.

### Instance lock directory

Backup runs sharing one configuration must acquire the same advisory lock.
By default, root always uses the historical `/run/lock` location. A non-root
process always uses `.local/state/dar-backup/locks` below its registered home
directory from the system account database. The environment variables `HOME`
and `XDG_RUNTIME_DIR` do not affect this choice. The private directory is
created with mode `0700`; a pre-existing directory with another owner or
broader permissions is rejected. If the selected location cannot be created or
used safely, dar-backup fails immediately and does not search for another one.

Set optional `LOCK_DIR` in `[MISC]` when an administrator has provisioned a
specific lock directory. `DAR_BACKUP_LOCK_DIR` overrides the config value.
Configured paths must be absolute, must already exist, and are never silently
replaced by a fallback if validation or lock creation fails. Directory symlinks
and world-writable directories without the sticky bit are rejected.

All processes that must exclude each other must resolve the same configuration
path and lock directory. The automatic default coordinates processes belonging
to one effective user. A deployment that runs the same configuration under
multiple accounts must provide one shared lock directory with suitable
ownership and traversal permissions.

### Child environment filtering

Strict child environment filtering is disabled by default. When enabled,
dar-backup passes a restricted set of environment variables to `dar`,
`dar_manager`, `par2`, `PREREQ` and `POSTREQ` scripts, and the other external
commands it starts. This removes dynamic loader, Python startup, shell startup,
and gettext/locale-injection variables unless they are explicitly allowed. The
parent environment is never modified.

Set `RESTRICT_CHILD_ENVIRONMENT = true` in `[MISC]` to enable strict filtering.
The default is `false`, so external commands inherit the complete parent
environment unless strict filtering is explicitly enabled.

Standalone commands that do not read `dar-backup.conf` honour the
`DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT=true` environment override instead.

The full allowlist and trust model are documented in
[environment-and-security.md](environment-and-security.md).

PAR2 notes:

- If `PAR2_DIR` is unset, par2 files are created next to the archive slices (legacy behavior) and no manifest is written
- When `PAR2_DIR` is set, dar-backup writes a manifest next to the par2 set:
  `archive_base.par2.manifest.ini`
- When generating a par2 set, par2 reads all archive slices before writing any output files; for large backups, this initial read can take hours
- Verify or repair using:
  `par2 verify -B <archive_dir> <par2_set.par2>`
  `par2 repair -B <archive_dir> <par2_set.par2>`

## .darrc

The package includes a default `darrc` file which configures `dar`.

You can override the default `.darrc` using the `--darrc` option.

The default `.darrc` contents are as follows:

```text
#  .darrc configuration file for `dar` as used by the `dar-backup` script.
#  `dar-backup` lives here: https://github.com/per2jensen/dar-backup


##############################################################

#  target: verbose

#  remove comments belov for dar being more verbose

verbose:

# shows files teated due to filtering inclusion or no filtering at all

# -vt

# shows skipped files du to exclusion

# -vs

# shows diretory currently being processed
# dar-backup logs `dar` stdout in real time, so directories being processed are now shown in the log file.
# this is quite useful in long running jobs
 -vd

# shows detailed messages, not related to files and directories
# -vm

# shows summary of each treated directory, including average compression
# dar-backup logs `dar` stdout in real time, so directories being processed are now shown in the log file.
# this is quite useful in long running jobs
 -vf

# equivalent to "-vm -vs -vt"
# -va


restore-options:
# don't restore File Specific Attributes
#--fsa-scope none

# Ownership handling is controlled by RESTORE_OWNERSHIP and the
# --preserve-ownership / --ignore-ownership command-line overrides.
# Do not add --comparison-field=ignore-owner here; dar-backup injects it when
# RESTORE_OWNERSHIP = no (the default).
#--comparison-field=ignore-owner


# Exclude specific file types from compression
compress-exclusion:

# First setting case insensitive mode on:
-an
-ag

-Z    "*.gz"
-Z    "*.bz2"
-Z    "*.xz"
-Z    "*.zip"
-Z    "*.rar"
-Z    "*.7z"
-Z    "*.tar"
-Z    "*.tgz"
-Z    "*.tbz2"
-Z    "*.txz"
# Exclude common image file types from compression
-Z    "*.jpg"
-Z    "*.jpeg"
-Z    "*.png"
-Z    "*.gif"
-Z    "*.bmp"
-Z    "*.tiff"
-Z    "*.svg"
-Z    "*.ico"
-Z    "*.webp"
# The author uses Nikon compressed NEFs raw files
-Z    "*.NEF"
# Exclude common movie file types from compression
-Z    "*.mp4"
-Z    "*.avi"
-Z    "*.mkv"
-Z    "*.mov"
-Z    "*.wmv"
-Z    "*.flv"
-Z    "*.mpeg"
-Z    "*.mpg"

# These are zip files. Not all are compressed, but considering that they can
# get quite large it is probably more prudent to leave this uncommented.
-Z    "*.pk3"
-Z    "*.zip"

-Z    "*.lz4"
-Z    "*.zoo"

-Z    "*.Po"
-Z    "*.aar"
-Z    "*.bx"
-Z    "*.chm"
-Z    "*.doc"
-Z    "*.epub"
-Z    "*.f3d"
-Z    "*.gpg"
-Z    "*.htmlz"
-Z    "*.iix"
-Z    "*.iso"
-Z    "*.jin"
-Z    "*.ods"
-Z    "*.odt"
-Z    "*.ser"
-Z    "*.svgz"
-Z    "*.swx"
-Z    "*.sxi"
-Z    "*.whl"
-Z    "*.wings"


# Dar archives (may be compressed).
-Z    "*.dar"

# Now we swap back to case sensitive mode for masks which is the default
#mode:
-acase
```

## Backup definition example

This piece of configuration is a backup definition. It is placed in the `BACKUP.D_DIR` (see config file description).
The name of the file is the name of the backup definition.

Backup definition naming rules:
- Must contain only letters, numbers, spaces, or hyphens (`-`).
- No underscores (`_`).
- Must start and end with a letter or number (no leading/trailing spaces or hyphens).
If you need to keep legacy names, run `dar-backup` with `--allow-unsafe-definition-names` to disable the check.

You can use as many backup definitions as you need.

> Note
>
> Environment variables and tilde (~) not allowed here. `dar` does not expand them.

`-g` selection paths and `-P` exclusion paths that contain spaces must be
quoted so `dar` treats them as one argument when it reads the definition
through `-B`. Indentation before the directive is allowed. Use matching
single, double, or back quotes:

```text
-g "Documents/old photos"
-P 'System Volume Information'
-P `temporary files`
```

An unquoted path such as `-g 2026-12-19 11-13-26.jpeg` is rejected during
preflight before `dar` runs, and the affected backup definition is recorded
with `failed_phase=PREFLIGHT`.

After that check, `dar-backup` runs a fast `dar -e` dry-run parse probe. It
removes the definition's `-R` line, passes an empty temporary directory as
`-R` on the command line, and lets `dar` parse the definition and `.darrc`
without reading the real source tree. Other syntax errors in those files are
therefore reported as `failed_phase=PREFLIGHT` instead of surfacing as an
opaque `dar` exit code 1 during the backup.

```text
 # Switch to ordered selection mode, which means that the following
 # options will be considered top to bottom
 -am

# Backup Root Dir
# This is the top directory, where the backups start.
#Directories mentioned below, are relative to the Root Dir.
 -R /home/user/

# Directories to backup below the Root dir
# uncomment the next line to backup only the Documents directory
# -g Documents

# Directories to exclude below the Root dir
 -P mnt
 -P tmp
 -P .cache
 -P .config/Code/CachedData

# compression level
 -z5

# no overwrite, if you rerun a backup, 'dar' halts and asks what to do
# due to the -Q option given to `dar`, the program will terminate and give en error.
 -n

# size of each slice in the archive
 --slice 7G

# bypass directores marked as cache directories
# http://dar.linux.free.fr/doc/Features.html
# https://bford.info/cachedir/
--cache-directory-tagging
```

---

## Config history

This section documents configuration changes introduced in each version.

### 1.0.1

#### DISCORD WEBHOOK

For Discord notifications use the `DAR_BACKUP_DISCORD_WEBHOOK_URL` environment variable. It should not be placed in the config file.

DAR_BACKUP_DISCORD_WEBHOOK_URL is the entire endpoint like this:

```bash
export DAR_BACKUP_DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/\<userId\>/\<uuid\>
```

#### Restore test config

Restore tests choose random files from the archive and compare them with the live filesystem.
To avoid noisy paths (caches, temp files, logs), you can exclude candidates before the random
selection happens. All matching is case-insensitive.

Config keys (in [MISC]):

- RESTORETEST_EXCLUDE_PREFIXES: comma-separated path prefixes to skip. Matches from the start of
  the path (after trimming a leading "/"). Use trailing "/" for directories.
- RESTORETEST_EXCLUDE_SUFFIXES: comma-separated filename suffixes to skip.
- RESTORETEST_EXCLUDE_REGEX: optional regex to skip anything matching the path.

Example:

```ini
[MISC]
RESTORETEST_EXCLUDE_PREFIXES = .cache/, .local/share/Trash/, .mozilla/, snap/firefox/common/.mozilla/
RESTORETEST_EXCLUDE_SUFFIXES = .sqlite-wal, .sqlite-shm, .log, .tmp, .lock, .journal
RESTORETEST_EXCLUDE_REGEX = (^|/)(Cache|cache|Logs|log)/
```

Regex tips (case-insensitive):

- Match common cache/log directories anywhere:
  `(^|/)(cache|logs)/`
- Skip thumbnails and temp dirs:
  `(^|/)(thumbnails|tmp|temp)/`
- Exclude browser profile noise while keeping other files:
  `(^|/)\.mozilla/|/snap/firefox/common/\.mozilla/`

#### Par2

New optional PAR2 settings were added to the config file. If none of these keys are added, dar-backup behaves exactly as before (PAR2 files next to archives, per-slice parity).

| Name | Description | When it is in effect | Suggested value |
|------|-------------|----------------------|-----------------|
| PAR2_DIR | Directory to store .par2 and .vol*.par2 files | When set | A different device or mount from BACKUP_DIR |
| PAR2_RATIO_FULL | Redundancy percent for FULL | When set | 10 (%) |
| PAR2_RATIO_DIFF | Redundancy percent for DIFF | When set | 5  (%)|
| PAR2_RATIO_INCR | Redundancy percent for INCR | When set | 5  (%)|
| PAR2_RUN_VERIFY | Verify after create | When set | false |

Notes:

- PAR2_RATIO_*, and PAR2_RUN_VERIFY apply even if PAR2_DIR is not set (i.e. par2 output stays next to the archives).

Per-backup overrides use a section named after the backup definition with the same PAR2_* keys:

```text

######################################################################
# Per-backup configuration example overrides
######################################################################

# --------------------------------------------------------------------
# Per-backup overrides (section name must match backup.d filename stem)
# Example: backup.d/home.conf  ->  [home]
# --------------------------------------------------------------------

#[home]
# Disable PAR2 entirely for this backup definition
PAR2_ENABLED = false
#
#[media]
# Store PAR2 files in a separate location for this backup definition
#PAR2_DIR = /samba/par2/media
# Raise redundancy only for FULL
#
[documents]
# Run verify par2 sets after creation
PAR2_RUN_VERIFY = true
#
#[etc]
# Keep global PAR2 settings but tweak ratios for this backup definition
# RATIO is given in percent (%)
#PAR2_RATIO_FULL = 15
#PAR2_RATIO_DIFF = 8
#PAR2_RATIO_INCR = 8
```

[Per-backup override test case: `tests/test_par2_overrides.py`](../tests/test_par2_overrides.py)

### 1.0.2

#### Trace Logging

To support debugging without cluttering the main log file, a secondary trace log is now created (e.g., `dar-backup.trace.log`).
This file captures all `DEBUG` level messages and full exception stack traces.

You can configure its rotation in the `[MISC]` section:

- `TRACE_LOG_MAX_BYTES`: Max size of the trace log file in bytes. Default is `10485760` (10 MB).
- `TRACE_LOG_BACKUP_COUNT`: Number of rotated trace log files to keep. Default is `1`.

Example:

```ini
[MISC]
TRACE_LOG_MAX_BYTES = 10485760
TRACE_LOG_BACKUP_COUNT = 1
```

#### Command output Capture

- New optional `[MISC]` setting: `COMMAND_CAPTURE_MAX_BYTES` (default 102400).
  - Limits how much stdout/stderr is kept in memory per command while still logging full output.
  - Set to `0` to disable buffering entirely. Command output is still streamed to dar-backup-commands.log
  - If set to `0`, the calling function cannot rely on output from the executed command. The exit value is the only result provided.

Example:

```ini
[MISC]
COMMAND_CAPTURE_MAX_BYTES = 102400
```

### 1.1.0

COMMAND_TIMEOUT_SECS=-1 now disables timeout for commands executed.

### 1.1.1

Env var `DAR_BACKUP_COMMAND_TIMEOUT_SECS` now overrides config file var `COMMAND_TIMEOUT_SECS`.

### 1.1.2

#### METRICS_DB_PATH

Optional. When set, dar-backup records a row of operational metrics into a SQLite database after each backup run.

```ini
[MISC]
METRICS_DB_PATH = ~/.config/dar-backup/dar-backup-metrics.db
```

Tilde and environment variable expansion are supported:

```ini
METRICS_DB_PATH = ~/dar-backup/metrics.db
METRICS_DB_PATH = $XDG_DATA_HOME/dar-backup/metrics.db
```

If `METRICS_DB_PATH` is absent or empty, metrics collection is silently disabled — no database is created and backups are unaffected.

`METRICS_DB_PATH` must be outside `BACKUP_DIR`. If the database is stored below
the backup destination and that destination is an NFS or other mounted
filesystem, losing the mount exposes the underlying local directory. Metrics
can then be written to a second database under the same pathname. Restoring the
mount hides that database again, making recorded failures appear to disappear.
dar-backup rejects this configuration at startup.

Keeping the database beside `dar-backup.conf` is recommended. It remains
available when backup storage is offline and is included automatically when
that configuration directory is itself covered by a backup definition. The
backup that captures the database may not contain its own final metrics row,
because that row is committed after the backup finishes; a later backup will
contain it.

The database is created automatically on first use. If an older database exists
(created before this version), schema updates are applied automatically while
preserving its existing rows and recorded outcomes.

Cleanup also preserves metrics history. When an archive is removed, its active
metrics row is marked with an `archive_deleted_at` timestamp rather than being
deleted. Dashboard queries hide marked rows. If a new backup later reuses the
same archive name, its new row remains active until that archive is cleaned up.
Dry runs and attempts that remove no DAR slices do not mark a row deleted.

The database uses SQLite WAL mode. When copying or restoring it manually, copy
the main database and its `-wal` file as one set while no dar-backup process is
writing to them. A `-shm` file may also be present, but it is transient and
SQLite can rebuild it.

Metrics recorded per run include timing (total, dar, verify, PAR2), archive size, free disk space, hostname, inode statistics from dar's summary output (files saved, failed, excluded, not saved, deleted, etc.), and the outcome (SUCCESS / WARNING / SKIPPED / FAILURE). `SKIPPED` records an invocation that created no archive because its target archive already existed.

A metrics write failure never aborts or affects the backup — errors are logged at WARNING level and swallowed.

### 1.1.6

#### RESTORE_OWNERSHIP

Optional. Controls whether dar restores the original uid/gid of files during a restore operation.

- `no` (default) — dar ignores uid/gid. Safe for non-root users and preserves backward compatibility.
- `yes` — dar restores the original uid/gid. Only meaningful when running as root; non-root restores will fail or prompt.

```ini
[MISC]
RESTORE_OWNERSHIP = no
```

When `RESTORE_OWNERSHIP = no` and dar-backup is run as root, a warning is logged reminding you that ownership will not be restored.

The setting can be overridden per-run on the command line (both `dar-backup` and `manager`):

- `--preserve-ownership` — force uid/gid restoration for this run (equivalent to `RESTORE_OWNERSHIP = yes`).
- `--ignore-ownership` — force uid/gid to be ignored for this run (overrides `RESTORE_OWNERSHIP = yes`).

The two flags are mutually exclusive.
