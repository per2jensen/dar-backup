# Troubleshooting

Back to [README](../../README.md)

## Limitations on File Names with Special Characters

`dar-backup` strictly validates all command-line arguments passed to its internal execution engine to protect against command injection and shell-based attacks. As part of this security measure, certain characters are disallowed in user-provided inputs — particularly those that carry special meaning in shell environments:

Disallowed characters include:

```text
; & | > < ` $ \n \r \x00
```

### Why this matters

When restoring specific files using the --selection argument or similar mechanisms, filenames that contain one or more of these characters (e.g., file_with_currency$.txt) cannot be safely passed as command-line arguments. As a result, attempting to restore such a file by name using the CLI will result in a validation error.

- These files are still backed up and restored automatically as part of normal FULL, DIFF, or INCR operations.
- They cannot be explicitly specified for restore using CLI options like --selection="-g path/to/file_with_currency$.txt".

### Blocked characters

| Character | Reason Blocked                                              |
|----------:|-------------------------------------------------------------|
| `;`       | Shell command separator                                     |
| `&`       | Background execution / command chaining operator            |
| `\|`      | Pipe operator                                               |
| `<` / `>` | Redirection operators                                       |
| `` ` ``   | Command substitution                                        |
| `$`       | Variable expansion                                          |
| `\n`      | Newline — can inject additional shell commands              |
| `\r`      | Carriage return — enables terminal-overwrite attacks        |
| `\x00`    | Null byte — truncates strings in C-based programs           |

### Workaround: restore the parent directory

If you need to restore such a file, perform a restore of the entire directory using a more general selection (e.g., --selection="-g path/to/parent-directory") and manually retrieve the restored file afterward.

### Workaround: use `dar` directly

You can always restore the file manually using the `dar` command-line utility itself, bypassing any CLI restrictions imposed by dar-backup.

Example:

```bash
    dar -x /path/to/backup/example -g "weird#name.txt"
```

Where:

- `/path/to/backup/example` is the base name of the archive (without `.dar`, `.1.dar`, etc.).
- `"weird#name.txt"` is the exact filename with the special character(s).

You may need to quote the argument or escape characters depending on your shell.

### How to locate files with forbidden characters

To search for such files inside the archive:

```bash
    dar -l /path/to/backup/example | grep '[;&|><`$]'
```

This will help you identify files that require manual restoration.

### Summary

- Forbidden characters are blocked **only** in CLI arguments to maintain safety.
- Files containing these characters are **still archived and restorable**.
- Use `dar` directly for full manual control when restoring such files.

---

## ConfigSettingsError on startup

`dar-backup` validates your configuration file when it starts. If a required key is missing, a value is out of the allowed range, or a value cannot be parsed, it raises a `ConfigSettingsError` and exits immediately.

### Common causes and fixes

| Error message contains | Cause | Fix |
| --- | --- | --- |
| `missing mandatory configuration key` | A required key is absent from the config file | Add the missing key — check the [config reference](config-reference.md) for the full template |
| `diff_age must be >= 1` | `DIFF_AGE = 0` or negative | Set `DIFF_AGE` to a positive integer (e.g. `30`) |
| `incr_age must be >= 1` | `INCR_AGE = 0` or negative | Set `INCR_AGE` to a positive integer (e.g. `7`) |
| `no_files_verification must be >= 1` | `NO_FILES_VERIFICATION = 0` or negative | Set `NO_FILES_VERIFICATION` to a positive integer (e.g. `5`) |
| `error_correction_percent must be between 1 and 90` | `ERROR_CORRECTION_PERCENT` is 0 or above 90 | Set a value in the range 1–90 (e.g. `5`) |
| `invalid boolean value for 'enabled'` | `ENABLED` in `[PAR2]` is not `true/false/yes/no/1/0` | Correct the value (e.g. `ENABLED = true`) |
| `command_timeout_secs must be -1` | `COMMAND_TIMEOUT_SECS` in the config file is `0` or a negative value other than `-1` | Set it to `-1` (no timeout) or a positive integer |
| `max_size_verification_mb must be > 0` | `MAX_SIZE_VERIFICATION_MB` is `0` or negative | Set it to a positive integer (MB) |
| `min_size_verification_mb must be` | `MIN_SIZE_VERIFICATION_MB` is negative, or greater than `MAX_SIZE_VERIFICATION_MB` | Set it to `0` or a positive integer that does not exceed `MAX_SIZE_VERIFICATION_MB` |
| `invalid dar_backup_command_timeout_secs` | The environment variable is set to an invalid value | Unset it or set it to `-1` (no timeout) or a positive integer |
| `invalid regex` | `RESTORETEST_EXCLUDE_REGEX` contains a malformed regex | Fix or remove the regex pattern |
| `invalid boolean value for 'restrict_child_environment'` | `RESTRICT_CHILD_ENVIRONMENT` in `[MISC]` is not a recognised boolean | Set it to `true` or `false`, or remove it to use the disabled default |
| `configuration file not found` | The config file path does not exist | Check `--config-file` or the default path `~/.config/dar-backup/dar-backup.conf` |

### Warning-only conditions (config still loads)

These do not cause an error but produce a warning in the log:

- `DIFF_AGE > 365` — unusually long; cleanup will keep DIFF archives for over a year
- `INCR_AGE > 31` — unusually long; cleanup will keep INCR archives for over a month

If a future or specialised version of `dar`, `dar_manager`, or `par2` fails
while strict filtering is enabled because it needs an environment variable
outside the allowlist, see
[environment-and-security.md](environment-and-security.md) and either export
the variable inside `PREREQ`/`POSTREQ`, set
`RESTRICT_CHILD_ENVIRONMENT = false` in `[MISC]`, or unset
`DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT` for standalone commands.

---

## Backup fails with error code 2

If you see something like this in the log file

````bash
2026-02-07 20:03:45,763 - INFO - ===> Starting INCR backup for /opt/dar-backup/backup.d/user-homedir
2026-02-07 20:03:45,878 - ERROR - Unexpected error during backup
2026-02-07 20:03:45,880 - ERROR - Error during INCR backup process for user-homedir: Unexpected error during backup: CommandResult:
  Return code: 2
  Note: <none>
  STDOUT: Error met while opening the last slice: Data corruption met at end of slice, unknown flag found. Trying to open the archive using the first slice.
````

it could be the DIFF file the INCR job is inspecting that has an error.

In this instance it was due to me doing a hard reboot during the DIFF backup due to a nfs issue, and did not clean up afterwards.

I looked at the trace log file to get more information and found this

````bash
2026-02-07 20:03:45,763 - DEBUG - Executing command: dar -c /mnt/dar/user-homedir_INCR_2026-02-07 -N -B /opt/dar-backup/venv/lib/python3.12/site-packages/dar_backup/.darrc -B /opt/dar-backup/backup.d/user-homedir -Q compress-exclusion verbose -A /mnt/dar/user-homedir_DIFF_2026-02-01 (timeout=86400s)
2026-02-07 20:03:45,764 - DEBUG - Process started pid=93372 cwd=/root
2026-02-07 20:03:45,840 - ERROR - FATAL error, aborting operation: Data corruption met at end of slice, unknown flag found
````

Running a test of the DIFF archive showed the error

````bash
dar -t /mnt/dar/user-homedir_DIFF_2026-02-01
````

which showed the archive is not healthy, so instead of making an INCR, I did a DIFF

````bash
dar-backup -D -d user-homedir --log-stdout
````

Now all is well again :-)

---

## Backup failure with DAR error code 4

DAR returns code 4 when an operation is aborted. This commonly happens when DAR asks a
question while running non-interactively—for example, a passphrase or slice-confirmation
prompt—or when the process receives an interrupt or termination signal.

`dar-backup` treats code 4 as a hard failure. It does not verify, register, or generate
PAR2 files for the aborted archive, so PITR cannot select it. DAR may leave partial `.dar`
slices on disk; keep them only for diagnosis and do not add them manually to the manager
catalog. After correcting the prompt or configuration problem, move or remove the partial
slices before retrying the same dated backup.

## Manager fails to add an archive with error code 5

This is different from a backup operation returning DAR error code 5. If the archive
completed verification but `manager --add-specific-archive` failed, inspect the command
output log. It is named `dar-backup-commands.log` and is stored alongside the configured
main log. A corrupt catalog database typically reports:

```text
Corrupted database :reached End of File before all expected data could be read
```

Confirm the affected manager database with a read-only integrity check:

```bash
dar_manager --base /path/to/manager/<definition>.db --check
```

`dar_manager --list` may still succeed because it does not necessarily read every part of
the database. Treat a failed `--check` as authoritative. If the backup log says the DAR
archive passed integrity and restore verification, the archive remains independently
usable; only its manager registration failed. Retrying `--add-specific-archive` cannot
repair an already-corrupt database.

Stop any backup, cleanup, restore, or manager process that could be using the affected
database. Then rebuild only that backup definition:

```bash
manager --create-db \
  --backup-def <definition> \
  --config-file /path/to/dar-backup.conf

manager --add-dir /path/to/archive-directory \
  --backup-def <definition> \
  --config-file /path/to/dar-backup.conf
```

`--create-db` checks the existing database, renames a corrupt one with a
`.corrupted.<timestamp>` suffix, and creates a fresh database. `--add-dir` then rebuilds it
from the existing DAR archive catalogs in chronological order. The DAR archives themselves
are not modified.

Verify the rebuilt database and confirm that the newest expected archive is listed:

```bash
dar_manager --base /path/to/manager/<definition>.db --check

manager --list-catalogs \
  --backup-def <definition> \
  --config-file /path/to/dar-backup.conf
```

Keep the preserved `.corrupted.<timestamp>` file until the rebuilt catalog has passed the
integrity check and its archive list has been reviewed.

## Backup definition with spaces fails preflight (dar exit code 1)

If a backup definition contains an unquoted `-g` or `-P` path with spaces,
`dar-backup` rejects that definition during preflight before starting `dar`.
The error names the definition and line and includes a correction example:

```txt
Backup definition 'media' line 3: unquoted whitespace in
'-g 2026-12-19 11-13-26.jpeg' — quote paths containing spaces
(e.g. -g "2026-12-19 11-13-26.jpeg").
```

The affected definition is recorded in `backup_runs` with
`failed_phase=PREFLIGHT`, and remaining definitions still run. Fix the
definition by wrapping the path in matching single, double, or back quotes.
Indentation before the directive is allowed.

When `dar` still exits with code 1 because of a command-line or included
`-B` syntax error, `dar-backup` appends a hint to review the definition and
its quoting. Search the command output log for the exact `dar` message if the
cause is not visible in the preflight error.

Other definition or `.darrc` syntax errors are caught before the backup too.
`dar-backup` runs a fast `dar -e` dry-run probe after the `-g` and `-P`
quoting check. It removes the definition's `-R` line and passes an empty
temporary directory as `-R` on the command line, so `dar` parses the
definition and `.darrc` without reading the real source tree. A syntax error
is recorded as `failed_phase=PREFLIGHT`, while a successful dry run is treated
as a successful parse.

## Backup warning about error code 5

`dar-backup` treats this as a warning because a usable dar backup (usually) is the result.

It is good practice to check up on such warnings, to get a sense of the amount of errors and
make sure the backup is useful to you.

During a backup, `dar` may report exit code 5 alongside a summary like:

```txt
13 inode(s) failed to be saved (filesystem error)
```

without making it immediately obvious which files were affected. To find the
failing files, search the `dar-backup` command output log for I/O errors:

```bash
grep -i "error\|failed\|cannot\|permission" ~/dar-backup/dar-backup-commands.log
```

You will see lines like:

```txt
Error while saving /path/to/file.pdf: Error while reading from file: Input/output error
```

### FUSE-mounted filesystems (pCloud, rclone, sshfs, etc.)

A common cause of exit code 5 is a stale or corrupt local cache in a
FUSE-mounted filesystem. This is a known issue with the pCloud Linux client's
Crypto Folder in particular: the FUSE driver reports a file as present (and
`file` or `ls` will show it), but reading its  contents fails mid-stream
with an I/O error. The file itself is healthy on the server — the fault lies
in the local cache.

**Diagnosis:**

```bash
# ls shows the file with correct size
ls -lh "/path/to/pCloudDrive/Crypto Folder/somefile.pdf"

# but reading it fails
cat "/path/to/pCloudDrive/Crypto Folder/somefile.pdf" > /dev/null
# cat: ...: Input/output error
```

If the file downloads correctly via the cloud provider's web interface, the
cache is the culprit.

**Fix — clear the pCloud cache before backup:**

Kill the pCloud client, clear its cache, and restart it before running
`dar-backup`. The pre-backup hook is the right place for this. A script is
provided in `scripts/pre-backup-pcloud-cache-clear.sh`.

The script:

1. Sends SIGTERM to pCloud and waits for it to exit cleanly, releasing all
   file handles before the cache is touched
2. Falls back to SIGKILL if pCloud does not stop within a few seconds
3. Clears the cache directory
4. Restarts pCloud and waits until the Crypto Folder is accessible, with a
   configurable timeout — exiting with code 1 if the folder is not ready
   (e.g. because the Crypto Folder has not been unlocked), which will abort
   the backup cleanly rather than proceeding against an inaccessible mount

See [`scripts/pre-backup-pcloud-cache-clear.sh`](../../scripts/pre-backup-pcloud-cache-clear.sh)
for the full script and configuration notes.

---

## Overwrite restore preflight rejects directory permissions

Do not immediately run recursive `chmod`, `chown`, or `setfacl` on the restore
tree. Modes `0770` and `0775` are accepted when NSS proves that each
directory's owner is the corresponding group's sole member. A rejection means
the group is shared, empty, missing, ambiguous, or unresolved; other-write is
set; an owner is untrusted; an extended ACL exists; or part of the tree could
not be inspected.

Inspect without changing the tree:

```bash
target="/path/to/restore-target"
find "${target}" -xdev -type d -perm -0002 -printf 'OTHER-WRITE %m %u:%g %p\n'
find "${target}" -xdev -type d -perm -0020 -printf 'REVIEW-GROUP %m %u:%g %p\n'
getent passwd
getent group
getfacl -R -p -- "${target}"
```

Prefer stopping writers and using private staging. If staging is impossible,
root's `--force-unsafe-restore-target` is a logged last resort and requires
`--overwrite-restore-target`; it does not bypass selected-path symlinks,
target replacement/type/lock failures, unsafe selections, option injection, or
protected targets such as `/etc`. Follow the complete
[in-place overwrite and break-glass runbook](restoring-advanced.md#root-only-break-glass-override).

---

## Why was a data-bearing slice not restore-tested?

Percentage restore-test selection happens only after the existing eligibility
filters have been applied. Both the random percentage sample and files added by
`RESTORETEST_COVER_SLICES` must:

- have a size within the inclusive `MIN_SIZE_VERIFICATION_MB` through
  `MAX_SIZE_VERIFICATION_MB` range; and
- pass the configured `RESTORETEST_EXCLUDE_PREFIXES`,
  `RESTORETEST_EXCLUDE_SUFFIXES`, and `RESTORETEST_EXCLUDE_REGEX` filters.

`RESTORETEST_MAX_FILES` caps only the random percentage sample. Files added to
cover data-bearing slices may take the final selection above that cap, but they
do not bypass the size or exclusion filters.

When `RESTORETEST_COVER_SLICES = true` and the archive passes `dar -t` integrity
verification, the configured filters remain authoritative. If one or more
data-bearing slices can only be reached through excluded files while other
eligible files exist, dar-backup does not skip restore testing altogether. It
tests the percentage sample, adds eligible files covering every reachable data
slice, records the restore comparison result, and continues catalogue
registration and PAR2 generation. The unavailable slices produce a non-fatal
coverage `WARNING`, so the backup remains `WARNING` when the executed restore
comparisons pass; `restore_test_passed` is `1`, `files_verified` is populated,
and the warning log shows the slice number(s), the configured inclusive minimum
and maximum sizes, and that exclusion filters may also be responsible. For
example:

```text
RESTORETEST_COVER_SLICES could not cover data-bearing slice(s) 4: no eligible file remained after restore-test filtering. The configured inclusive size range is MIN_SIZE_VERIFICATION_MB=1 through MAX_SIZE_VERIFICATION_MB=20; files outside that range, and files matching configured RESTORETEST_EXCLUDE_* filters, are not selected. Archive integrity passed; restore testing is limited to eligible files and cannot cover these unavailable slice(s).
```

Review the named settings in the active configuration. Expanding the size range
or narrowing an exclusion can make a file eligible, but may increase restore-test
runtime and temporary disk usage.

To rerun restore testing on an existing archive without creating another backup,
use the archive base name or full base path:

```bash
dar-backup --verify-archive media-files_DIFF_2026-12-19 \
  --verbose \
  --log-stdout
```

The backup definition is inferred from the archive filename, so `-d` is not
required. This command still compares restored files with the current live
source tree, so legitimate post-backup changes can cause comparison failures.

If no valid saved file in the entire archive is eligible, there is no restore
candidate to test. This is recorded as `SUCCESS`: `dar -t` integrity has passed,
restore testing is marked not attempted, and catalogue registration and PAR2
generation continue. The reason is logged at `INFO`. A slice containing only a
malformed or unrepresentable saved pathname is recorded as the same non-fatal
`WARNING` coverage gap, because such a pathname cannot be extracted for
restore comparison.

Archive integrity failures from `dar -t`, and failed file comparisons after a
restore test actually runs, remain backup `FAILURE`s. Missing or corrupt archive
slices therefore still fail verification rather than being downgraded. A
failure to verify any slice that eligible files were expected to cover also
remains a `FAILURE`, even when unrelated slices are unavailable due to filters.

Without `RESTORETEST_COVER_SLICES`, percentage sampling does not inspect DAR's
slicing catalogue and therefore makes no per-slice coverage guarantee. If no
file is eligible at all, the log instead reports that verification was skipped
after the size and restore-test filters.

See [Restore test config](config-reference.md#restore-test-config) for all related
settings.

---

## Restore test fails with exit code 4

By default, `RESTORE_OWNERSHIP = no` makes dar-backup add
`--comparison-field=ignore-owner` to each restore command. This prevents a
non-root restore from failing when it cannot recreate archived uid/gid
ownership. The supplied `.darrc` leaves that option commented out so the
configuration and per-run command-line overrides remain authoritative.

Check the startup settings and generated DAR command. Use
`--ignore-ownership` to force this behavior for one run, or set
`RESTORE_OWNERSHIP = no` in `dar-backup.conf`. Original uid/gid ownership will
not be restored. Use `RESTORE_OWNERSHIP = yes` or `--preserve-ownership` only
when running as root and preserving the archived identities is required.

---

## Restore test fails with exit code 5

If exit code 5 is emitted on the restore test, FSA (File System specific Attributes) could be the cause.

That (might) occur if you backup a file stored on one type of filesystem, and restore it on another type.
My home directory is on a btrfs filesystem, while /tmp (for the restore test) is on zfs.

The restore test can result in an exit code 5, due to the different filesystems used. In order to avoid the errors, the option `--fsa-scope none` can be used. That will restult in FSA's not being restored.

If you need to use this option, un-comment it in the [.darrc](config-reference.md#darrc) file (located in the virtual environment where dar-backup is installed)

---

## LANG=en_US.UTF-8

LANG should be set to `en_US.UTF-8` in the environment in which `dar-backup` runs.

This is to ensure that `dar-backup` can read the metadata `dar` emits after a backup.

---

## Cleanup reports unchanged free space on Btrfs

The cleanup metrics `backup_dir_free_bytes_before` and
`backup_dir_free_bytes_after` are immediate `shutil.disk_usage(...).free`
snapshots taken around the cleanup operation. On Btrfs, deleting files can
therefore complete successfully while both snapshots report the same value.
Btrfs may defer updating the visible free-space accounting until transaction
commit, asynchronous discard, or space-cache processing completes.

In one observed test, a cleanup reported:

- `bytes_deleted = 284307628`
- `slices_deleted = 1`
- `par2_files_deleted = 8`
- `backup_dir_free_bytes_before = 951904169984`
- `backup_dir_free_bytes_after = 951904169984`

The cleanup was successful, and the archive was absent afterwards. A later
`df -B1` reported about 277 MB more available space, confirming that the
storage had reclaimed the deleted data after the immediate metric samples.
The mounted filesystem used `space_cache=v2` and `discard=async`.

To investigate a similar result:

```bash
findmnt -T /path/to/backup-dir
df -B1 /path/to/backup-dir
cleanup --cleanup-specific-archives <archive-name>
df -B1 /path/to/backup-dir
```

Wait briefly and run `df -B1` again. On a shared filesystem such as `$HOME`,
other write activity can also hide the freed-space difference. Confirm that
the cleanup itself succeeded by checking its `status`, `slices_deleted`,
`par2_files_deleted`, and `bytes_deleted` metrics. Identical before/after
snapshots alone do not mean that the cleanup failed.

## Known Limitations / Edge Cases

- Does not currently encrypt data (by design — relies on encrypted storage)
  - PKI contemplated for a future release

- One backup definition per file in backups.d/
  - this assumption is built deep into `dar-backup`
