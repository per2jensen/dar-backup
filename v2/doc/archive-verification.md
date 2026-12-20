# Standalone Archive Verification

Back to [README](../../README.md)

`archive-verification` verifies a DAR archive that may be stored anywhere on
disk. It runs `dar -t`, selects a random set of files saved in that archive,
and restores them into a directory that you explicitly designate.

The command does **not** read a dar-backup configuration file and does not
require access to `BACKUP_DIR`, `BACKUP.D_DIR`, the metrics database, PAR2
files, or the backup definitions. It can therefore be used on a portable
drive, copied archive set, or recovery workstation where only DAR and the
archive are available.

DAR is invoked with `-N` (`--noconf`), so user or system `.darrc` files do not
change the verification operations.

`archive-verification` is distinct from
[`dar-backup --verify-archive`](cli-reference.md#--verify-archive-archive):

| | `archive-verification` | `dar-backup --verify-archive` |
| --- | --- | --- |
| Access to `BACKUP_DIR` | Not required | Required by normal dar-backup startup |
| Configuration file | Not required | Required |
| Backup definition | Not required | Inferred and loaded from `BACKUP.D_DIR` |
| Integrity check | `dar -t` | `dar -t` |
| Restore check | Random files restored from the archive | Random files restored and compared with live source files |
| Restored files | Left in `--restore-dir` | Written to the configured test restore directory |
| Result | Versioned JSON summary | dar-backup logs and optional metrics database row |

## Quick start

Choose a dedicated restore directory and pass both the archive and that
directory:

```bash
archive-verification \
  /mnt/portable/backups/media_FULL_2026-12-19 \
  --restore-dir /tmp/archive-check
```

The archive argument may omit or include the `.1.dar` suffix:

```bash
archive-verification /mnt/portable/backups/media_FULL_2026-12-19.1.dar \
  --restore-dir /tmp/archive-check
```

Both forms resolve to the same archive base. Passing `.2.dar` or a PAR2 file
is rejected.

By default the command:

1. Runs `dar -t` against the selected archive.
2. Lists saved files in that archive.
3. Keeps files between 0 bytes and 20 MB, inclusive.
4. Randomly selects up to five eligible files.
5. Restores those files into `--restore-dir`.
6. Prints an indented JSON summary to stdout.

The restored files are intentionally left in `--restore-dir` for inspection.
The command never removes them. Delete the directory yourself when you no
longer need the restored copies.

## Options

```text
archive-verification ARCHIVE --restore-dir DIR
                     [--files 5]
                     [--min-size 0]
                     [--max-size "20 MB"]
                     [--summary FILE]
```

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `ARCHIVE` | Yes | — | Archive base path or `.1.dar` path anywhere on the filesystem |
| `--restore-dir DIR` | Yes | — | Destination for the random restore test; created when absent |
| `--files N` | No | `5` | Maximum number of random eligible files to restore; must be at least 1 |
| `--min-size SIZE` | No | `0` | Inclusive minimum original file size |
| `--max-size SIZE` | No | `20 MB` | Inclusive maximum original file size |
| `--summary FILE` | No | — | Atomically write the same JSON summary to `FILE` |

Long options must be written in full. Abbreviations such as `--file` and
unknown options are rejected with exit code `2`.

### Size syntax

Size values use **1024-based** units:

| Unit | Multiplier |
| --- | --- |
| no unit or `B` | 1 byte |
| `kB` or `KiB` | 1,024 bytes |
| `MB` or `MiB` | 1,048,576 bytes |
| `GB` or `GiB` | 1,073,741,824 bytes |

Units are case-insensitive. Whitespace between the number and unit is
optional. Values must be whole, non-negative numbers.

```bash
# All equivalent to 20 MiB
--max-size 20971520
--max-size "20971520"
--max-size "20480 kB"
--max-size "20 MB"
--max-size 20mb
--max-size "20   MiB"
```

Invalid examples:

```text
-1                  negative values are rejected
1.5 MB              fractional values are rejected
10 TB               unsupported unit
10 megabytes         unsupported unit spelling
```

The limits apply to each file's original size reported by DAR. Both ends of
the range are inclusive. If `--min-size` is larger than `--max-size`, the
command returns a failure summary. DAR is queried with `-ay`
(`--alter=byte`), so filtering and summary values use exact byte counts rather
than units rounded to kB or MB.

### Random file count

`--files N` applies after the size filter:

- If at least `N` saved files are inside the size range, `N` files are
  selected randomly without duplicates.
- If fewer than `N` eligible files exist, every eligible file is selected.
- If no saved file is inside the size range, integrity verification still
  succeeds, the restore phase is marked `SKIPPED`, and the summary reason is
  `NO_ELIGIBLE_FILES`.

Use a deliberately large count when you want to restore every eligible file:

```bash
archive-verification /mnt/backups/media_FULL_2026-12-19 \
  --restore-dir /tmp/archive-check-all \
  --files 1000000
```

## Restore-directory safety

`--restore-dir` is mandatory so that the operator consciously chooses where
restored files may be written. The selected directory can require substantial
free space when `--files` and `--max-size` allow large files.

The command uses dar-backup's shared restore-target protection:

- Protected system locations such as `/`, `/etc`, `/usr`, `/var`, and `/root`
  are rejected. Temporary areas such as `/tmp` and `/var/tmp` are permitted.
- The target is opened without following its final symlink, locked against
  concurrent restores, and passed to DAR through a descriptor-bound
  `/proc/self/fd/<fd>` path.
- Symlinks along a selected restore path are rejected.
- An existing target directory may contain unrelated files.
- If any selected archive path already exists below the target, the restore
  is aborted before DAR starts and the existing file is not changed.
- The command has no overwrite mode.
- Selected files are restored with `--deleted=ignore` and
  `--comparison-field=ignore-owner`, so DIFF/INCR deletion records do not
  remove target content and original file ownership is not recreated.
- A failed restore does not trigger automatic deletion or rollback. Inspect
  the target before retrying.

Use a fresh private directory whenever possible:

```bash
restore_target="/tmp/archive-verification-$(date +%Y%m%d-%H%M%S)"
install -d -m 0700 -- "${restore_target}"

archive-verification \
  /mnt/backups/media_FULL_2026-12-19 \
  --restore-dir "${restore_target}"
```

The command creates a missing `--restore-dir` only after archive integrity
and file selection succeed. When no file matches the size filter, the
directory is not created.

## JSON summary

The summary is always printed to stdout as indented JSON. Human diagnostics
and failure messages are written to stderr, so stdout remains safe to pipe or
redirect into a JSON parser.

Use `--summary FILE` to write an identical copy atomically. The parent
directory must already exist:

```bash
archive-verification \
  /mnt/backups/media_FULL_2026-12-19 \
  --restore-dir /tmp/archive-check \
  --summary /tmp/archive-check-summary.json
```

Example success summary:

```json
{
  "schema_version": 1,
  "tool": {
    "name": "archive-verification",
    "version": "1.1.13"
  },
  "status": "SUCCESS",
  "exit_code": 0,
  "started_at": "2026-12-20T09:30:00.123456+00:00",
  "finished_at": "2026-12-20T09:30:02.456789+00:00",
  "duration_seconds": 2.333333,
  "message": "Archive integrity passed and 2 selected file(s) were restored successfully.",
  "archive": {
    "requested": "/mnt/backups/media_FULL_2026-12-19",
    "base_path": "/mnt/backups/media_FULL_2026-12-19",
    "first_slice": "/mnt/backups/media_FULL_2026-12-19.1.dar",
    "integrity": {
      "status": "PASSED",
      "dar_exit_code": 0,
      "duration_seconds": 1.1,
      "error": null
    }
  },
  "selection": {
    "requested_files": 2,
    "saved_files": 10,
    "eligible_files": 8,
    "selected_files": 2,
    "min_size_bytes": 0,
    "max_size_bytes": 20971520,
    "reason": "COMPLETED"
  },
  "restore": {
    "status": "COMPLETED",
    "requested_directory": "/tmp/archive-check",
    "canonical_directory": "/tmp/archive-check",
    "restored_files": 2,
    "failed_files": 0,
    "duration_seconds": 1.2,
    "reason": null
  },
  "files": [
    {
      "path": "photos/2026/sample.jpg",
      "size_bytes": 1843200,
      "status": "RESTORED",
      "error": null
    },
    {
      "path": "documents/notes.txt",
      "size_bytes": 4096,
      "status": "RESTORED",
      "error": null
    }
  ],
  "errors": [],
  "summary_file": "/tmp/archive-check-summary.json"
}
```

Important fields:

- `schema_version`: Summary schema version. Future additive sections, such as
  PAR2 verification, can be introduced without breaking existing consumers.
- `status` and `exit_code`: Overall outcome and matching process exit code.
- `archive.integrity.status`: `NOT_RUN`, `PASSED`, or `FAILED`.
- `selection`: Requested count, total saved files, size-eligible files, selected
  files, byte limits, and selection reason (`NOT_RUN`, `COMPLETED`,
  `LISTING_FAILED`, or `NO_ELIGIBLE_FILES`).
- `restore.status`: `NOT_RUN`, `SKIPPED`, `COMPLETED`, or `FAILED`.
- `restore.failed_files`: Number of selected files not marked `RESTORED`,
  including `NOT_ATTEMPTED` files when target safety checks stop a restore.
- `restore.reason`: `NO_ELIGIBLE_FILES` when restore was skipped, otherwise
  `null`.
- `files`: One result per selected file. Status is `RESTORED`, `FAILED`, or
  `NOT_ATTEMPTED`.
- `errors`: Structured entries with `phase` and `message`. Phases are
  `ARGUMENT`, `ARCHIVE`, `RESTORE_TARGET`, `INTEGRITY`, `LISTING`, `RESTORE`,
  `SUMMARY`, `INTERRUPTED`, or `UNEXPECTED`.
- `summary_file`: The requested output path, or `null` when `--summary` was
  omitted.

Machine-oriented consumers should read `schema_version`, `status`, `exit_code`,
and the structured phase fields rather than parsing `message`.

Example extraction with `jq`:

```bash
archive-verification /mnt/backups/media_FULL_2026-12-19 \
  --restore-dir /tmp/archive-check \
  --summary /tmp/archive-check-summary.json >/dev/null

jq -r '.status' /tmp/archive-check-summary.json
jq -r '.files[] | select(.status != "RESTORED") | [.path, .status, .error] | @tsv' \
  /tmp/archive-check-summary.json
```

## Exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | `dar -t` passed and either all selected files were restored or no file matched the size limits |
| `1` | Archive lookup, restore-target safety, `dar -t`, archive listing, restore, or summary-file writing failed |
| `2` | Invalid command-line arguments, such as a missing option, zero `--files`, an unsupported size unit, an unknown option, or an abbreviated option |

Use the exit code for automation and the JSON summary for details:

```bash
if archive-verification "$archive" \
  --restore-dir "$restore_dir" \
  --summary "$summary_file" >/dev/null; then
  echo "Archive verification passed"
else
  echo "Archive verification failed; inspect $summary_file" >&2
fi
```

## Size-filtered examples

Restore at most 10 files between 1 kB and 50 MB:

```bash
archive-verification /mnt/backups/media_FULL_2026-12-19 \
  --restore-dir /tmp/archive-check \
  --files 10 \
  --min-size "1 kB" \
  --max-size "50 MB"
```

Use byte counts with no unit:

```bash
archive-verification /mnt/backups/media_FULL_2026-12-19 \
  --restore-dir /tmp/archive-check \
  --min-size 1024 \
  --max-size 10485760
```

## DIFF and INCR archives

`archive-verification` verifies the archive passed to it and nothing else. For
a DIFF or INCR archive:

- `dar -t` verifies that specific archive's structure and stored data.
- The random selection considers only files actually saved in that archive.
- Files unchanged since the reference archive are not present in the DIFF or
  INCR archive and therefore cannot be selected.
- No reference archive is loaded, and the command does not validate a complete
  FULL/DIFF/INCR recovery chain.
- An archive created with DAR binary-delta patches may require reference data
  to reconstruct changed files. Such patches are outside the current scope of
  this command.

Use `archive-verification` for the portable full archive set when verifying
each archive independently. Use the appropriate recovery procedure when the
goal is to prove complete end-to-end restoration of an incremental chain.

## PAR2 status

This first version does not inspect or verify PAR2 files. The JSON summary is
versioned so a future `par2` section can be added additively for verifying both
the parity files and archive repair capability.
