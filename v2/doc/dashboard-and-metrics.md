# Dashboard and Metrics

Back to [README](../../README.md)

## Dashboard

`dar-backup` ships a purpose-built static metrics dashboard that
queries the metrics database through a local Datasette process and renders a
summary of your backup history directly in the browser. It needs no external
web service, front-end build step, or internet connection at runtime.

[![dar-backup dashboard](dar-backup-dashboard.png)](dar-backup-dashboard-full.png)

The full dashboard shows multiple backup definitions side by side. A failed
backup has a red `FAILURE` status; an amber row border separately calls attention
to a run in which DAR reported one or more failed inodes:

[![dar-backup full dashboard](dar-backup-dashboard-full.png)](dar-backup-dashboard-full.png)

### What the dashboard shows

At the top, summary metric cards give an instant health overview. Except for the
two latest-run cards described below, these cards summarize the matching rows in
the displayed recent-run window:

- Total matching runs displayed
- Non-failure rate across attempted backups, calculated as
  `(SUCCESS + WARNING) / (SUCCESS + WARNING + FAILURE)`; skipped runs are
  excluded from both numerator and denominator, and an all-skipped selection
  displays `N/A`
- Number of distinct backup definitions
- Total failed inodes across all runs shown — the key indicator for FUSE-mounted
  storage issues such as the pCloud Crypto Folder (see [Troubleshooting: error code 5](troubleshooting.md#backup-warning-about-error-code-5))
- Status, definition, type, and timestamp of the latest invocation
- Definition, type, and timestamp of the latest strictly successful backup

Below the summary, each backup definition gets its own section showing the
configured number of recent runs in a table with the following columns:

| Column | Description |
| --- | --- |
| Started | Timestamp of the run |
| Type | `FULL`, `DIFF`, or `INCR` |
| Status | `SUCCESS`, `WARNING`, `SKIPPED`, or `FAILURE` pill — colour coded |
| Duration | Total wall-clock time; hover for the dar / verify / par2 breakdown |
| Archive size | Total size of all `.dar` slices |
| Inodes saved / failed | Files saved and files that could not be saved — failed inodes are highlighted in amber or red |
| Not saved | Files unchanged since the last backup (expected for DIFF/INCR) |
| Excluded | Files skipped by filters |
| Phases | Results in execution order: PRE, VERIFY, RESTORE, CATALOG, PAR2, POST |
| Details | First warning, error, or skip reason from the run, if any |

Rows with failed inodes are highlighted with a left amber border so they stand
out at a glance without needing to read every cell.

Each phase uses ✓ for a recorded success, ✗ for a recorded failure, and — when
the phase did not run or no historical result exists. PRE and POST report the
configured invocation-level prerequisite and post-requisite scripts. RESTORE is
the sampled restore comparison within verification; it can be — when archive
integrity passed but no saved file was eligible under the configured size and
exclusion filters, or when `--do-not-compare` skipped restore testing entirely.
Every RESTORE phase entry is a link to the restore-test results for that exact
backup. PAR2 is — when PAR2 is disabled. DAR itself has no separate phase icon:
its outcome is represented by the row status, DAR exit code, inode statistics,
and Details text.

PRE and POST are shared by all definition rows produced by one command
invocation. POST runs after each per-definition metrics row is initially
written and is then back-filled into every row with the invocation's `run_id`.
Consequently a backup can have `SUCCESS` status while POST shows ✗: the archive
pipeline succeeded, but the independent post-requisite script failed.

#### Run outcomes

| Outcome | Meaning | Included in non-failure rate? |
| --- | --- | --- |
| `SUCCESS` | The backup completed and passed verification. | Yes, as a non-failure |
| `WARNING` | The archive remained usable, but a recoverable condition occurred—for example DAR exit code 5, PAR2 storage unavailable, no file eligible for restore sampling, or a historical import whose original outcome cannot be proven. | Yes, as a non-failure |
| `SKIPPED` | No backup was attempted because the target archive already existed (`ALREADY_CURRENT`). This is neither a successful nor a failed backup. | No |
| `FAILURE` | The backup pipeline failed and did not complete successfully. | Yes, as a failure |

`SKIPPED` retains the PREREQ and POSTREQ phase results because those phases still
ran. Backup-only phases that were not attempted are displayed as dashes. Existing
historical rows are not reclassified when the metrics schema gains `SKIPPED`;
only newly recorded duplicate-archive invocations use the distinct outcome.

### Filtering the dashboard

The filter bar can limit the dashboard by backup definition, backup type
(`FULL`, `DIFF`, or `INCR`), local start/end date, and whether PREREQ or POSTREQ
failures are included. These filters apply consistently to the summary cards,
recent-run tables, and trend charts.

**From** and **To** are inclusive local calendar dates. From selects the start
of that local day (`00:00:00`), and To selects the end of that local day
(`23:59:59.999`). Both boundaries are converted to UTC when compared with
stored run timestamps and when written to the URL, so date ranges remain
unambiguous across timezones and daylight-saving changes.

The **Runs** value controls how many of the most recent matching runs are shown
per backup definition. For example, selecting `FULL` with **Runs** set to `3`
shows the three most recent FULL backups for each definition; intervening DIFF
and INCR runs do not consume those three positions. Date and PRE/POST filters
are also applied before the per-definition limit. Equal timestamps are ordered
deterministically by the database row ID. Select **All** to remove the recent-run
limit. It therefore also defines the rows counted by **Total runs**,
**Non-failure rate**, **Backup definitions**, and **Total failed inodes**. The
**Last invocation** card, **Last successful backup** card, and trend charts
always use the full history matching the other filters and ignore the **Runs**
limit. The successful-backup card accepts only strict `SUCCESS` rows, so newer
`SKIPPED`, `WARNING`, or `FAILURE` invocations cannot hide the last clean backup.

Below the recent-run tables, one trend chart is rendered per backup definition,
covering the full run history in the database.  See
[Reading the trend charts](#reading-the-trend-charts) below.

### Restore-test dashboard

The companion restore-test dashboard shows the per-file evidence recorded in
`restore_test_samples`. Open it from the **Restore tests** link in the dashboard
header, by clicking any backup row's **RESTORE** phase entry, or directly with:

```bash
dar-backup-dashboard --view restore-tests
```

The standalone view supports the same definition, backup type, **Runs**, date
range, and PREREQ/POSTREQ filters as the backup overview. It derives the exact
same selected backup cohort before attaching restore-test samples. **Runs**
still controls how many backup invocations are selected per definition; the
additional **Max samples / backup** control limits only how many file rows are
displayed under each backup. It defaults to five; select **All** to display
every recorded sample.

Summary counts and pass rates always use every recorded sample, regardless of
the display limit. When a limit is active, sample rows are ordered `FAIL`,
`SKIP`, then `PASS`, so a failure cannot be hidden behind passing rows. The
page shows both the run-level `restore_test_passed` outcome and the separately
recorded PASS / FAIL / SKIP sample totals.

This page shows restore-test outcomes only: `PASS`, `FAIL`, or neutral
`NOT RUN`. It does not repeat the backup's overall pipeline status; genuine
backup failures remain visible on the backup overview. A missing restore-test
result is not a failure by itself and may mean testing was disabled or no
eligible files were available.

Clicking a backup's **RESTORE** phase opens a focused view for that
`backup_runs` row. The focused view keeps **← Backup overview** and **View all
matching backups** links with the original selection preserved.

The link works in both directions. Every backup block on the restore-test
dashboard has a **Backup overview →** link that opens the backup overview
focused on that exact `backup_id`. Focused overview hides cohort summaries,
trend charts, and selection controls; preserves the filters for the return
links; and shows the backup's full status, failed phase, DAR exit code, and
untruncated `error_summary`. **← Restore tests** returns to that backup's
restore-test details, while **View all matching backups** clears the focus and
restores the normal filtered overview.

Missing data is displayed as an explicit state rather than an error: no
matching backups, no restore-test outcomes or sample rows, a focused backup
that no longer exists, or a selected database without the restore-sample
tables. Zero recorded outcomes display a pass rate of `N/A`. Genuine
connectivity and query errors remain visible as errors.

### Archive verification dashboard

The third dashboard view shows standalone `dar-backup --verify-archive` history
from `verification_runs`. Open it from the **Archive verifications** link in the
dashboard header or directly with:

```bash
dar-backup-dashboard --view verify-archive
```

It supports the same definition, archive type, **Runs**, inclusive local-date
range, and PREREQ/POSTREQ filters as the other dashboard pages. **Runs** limits
how many recent verification runs are selected per definition.

The **Max restored files / verification** control limits only how many linked
`restore_test_samples` rows are displayed under each verification run. It
defaults to five; select **All** to show every recorded row. Summary counts,
file pass/fail totals, and slice coverage always use the complete run and
sample data. When a display cap is active, file rows are ordered `FAIL`, `SKIP`,
then `PASS`, so failures cannot be hidden.

Each verification run shows its archive type, status, integrity and
restore-test outcomes, selected/passed/failed/skipped file counts, verified and
unavailable slices, reason code, duration, archive name, and warning/error
summary. Missing tables, empty result sets, unmatched filters, and runs without
linked file rows each render an explicit empty state.

### Reading the trend charts

[![dar-backup trend panels](dar-backup-dashboard-trends.png)](dar-backup-dashboard-trends.png)

Each chart plots archive size over time, grouped by time period
(week / month / year — selectable via the toggle above the charts).

Every chart shows **two datasets** overlaid on the same axes:

#### Dataset 1 — FULL carry-forward (indigo stepped line)

The indigo line shows the size of the most recent FULL backup, stepped
forward into subsequent periods until the next FULL replaces it.

- A dot is drawn **only** at periods where a FULL backup actually ran.
- Carry-forward periods have the same Y value but no visible dot.
- This gives a stable archive-capacity baseline: the compressed size of the
  most recent FULL archive. It is not the logical size of the source files.

#### Dataset 2 — DIFF/INCR combined size (cyan scatter dots)

Each cyan dot represents the **sum** of all DIFF and INCR archive sizes
in that period.  Ten 24 GB INCR runs in one week appear as a single dot
at ~240 GB, not ten separate dots.

Comparing the cyan dot height against the indigo step shows at a glance
how much incremental activity happened relative to the full data set size.

#### Dot colour and size

Each dot reflects the **worst status** of the runs that make up that dot:

| Dot appearance | Meaning |
| --- | --- |
| Small green dot | All runs in the period succeeded |
| Medium amber dot | At least one run ended with a `WARNING` |
| Large red dot with white border | At least one run **failed** — investigate immediately |

The white border on failure dots makes them stand out even when the chart is
small or printed.

#### Hover tooltip

Hovering a dot (or anywhere on the chart area) shows a combined tooltip for
that period.  Two example tooltips:

A week with ten INCR runs and no FULL:

```text
2025-W11
FULL: 1.84 TB (carried fwd)
DIFF/INCR: 238.6 GB · 10 runs
Status: SUCCESS
10 runs (INCR)
```

A month where a FULL ran alongside some DIFFs, with one warning:

```text
2025-03
FULL: 1.91 TB
DIFF/INCR: 42.3 GB · 3 runs
Status: WARNING
4 runs (FULL, DIFF)
```

If any run in the period failed, an extra line appears:

```text
⚠ 1 failed run
```

#### Granularity

Use the **Weekly / Monthly / Yearly** buttons to zoom in or out.  Monthly is the
default and works well for most setups.  Yearly is useful when you have several
years of history and want to see the long-term growth trend at a glance.

### Installation

```bash
. venv/bin/activate  # activate the virtual environment dar-backup in installed in
pip install dar-backup[dashboard]
```

This installs `datasette` as an optional dependency alongside `dar-backup`.
The dashboard HTML, shared CSS/JavaScript, pinned Chart.js runtime, and
third-party license texts are bundled inside the package—no browser download
is needed.

### Starting the dashboard

```bash
# if venv is not activated
. venv/bin/activate  # activate the virtual environment dar-backup in installed in
dar-backup-dashboard
```

That is all.  The command:

1. Reads `METRICS_DB_PATH` from your dar-backup config file (same config
   resolution as `dar-backup` itself: `--config-file` → `DAR_BACKUP_CONFIG_FILE`
   env var → `~/.config/dar-backup/dar-backup.conf`)
2. Prints the canonical metrics database path so the data source is explicit
3. Starts Datasette on port 8001 (or the next free port if 8001 is taken)
4. Waits for Datasette to be ready, printing a dot per second so you know
   something is happening
5. Opens the dashboard in your default browser

### Examples

```bash
# Use config file from a non-default location
dar-backup-dashboard -c /etc/dar-backup/dar-backup.conf

# Point directly at a specific database
dar-backup-dashboard --db ~/dar-backup/dar-backup-metrics.db

# Start on a different port
dar-backup-dashboard --port 8010

# Open the restore-test dashboard
dar-backup-dashboard --view restore-tests

# Open the archive-verification dashboard
dar-backup-dashboard --view verify-archive

# Headless — print URL only, useful in scripts
dar-backup-dashboard --no-browser

# Headless restore-test URL
dar-backup-dashboard --view restore-tests --no-browser

# Print the dashboard command version
dar-backup-dashboard --version
```

### How it works

The dashboards are a self-contained static asset directory bundled below
`dar_backup/data/`. The directory contains the backup overview
(`dashboard.html`), the restore-test view (`restore-tests.html`), the
archive-verification view (`verify-archive.html`), their shared theme and
query/filter helpers (`dashboard.css` and `dashboard-common.js`), page-specific
same-origin scripts, a pinned local Chart.js runtime, and license notices.
System UI and monospace fonts are used, so no web font is requested. When
`dar-backup-dashboard` starts, it launches Datasette with
`--static dashboard:<html_dir>` and opens the page selected by `--view`. The
actual SQLite database name is appended as an encoded query parameter, so both
the standard database filename and custom `--db` filenames select the correct
data source automatically.

The dashboard queries the metrics database directly via Datasette's JSON API
(`/<db>.json?sql=...`) on the same origin. A `datasette` URL query parameter is
not accepted. If you intentionally need to point the page at another Datasette
instance, enter a clean `http://` or `https://` base URL without embedded
credentials, a query string, or a fragment in the Datasette URL field, then
click Refresh. The bundled launcher starts Datasette without `--cors`; enabling
Datasette's CORS flag would allow every website to read the local metrics
database while the viewer is running.

Dashboard pages declare a Content-Security-Policy that allows scripts only from
the same origin and requires Trusted Types for script sinks. All executable
JavaScript is loaded from packaged files rather than inline scripts or inline
event handlers. Database and API values are validated and escaped before
rendering, malformed responses are rejected, and requests time out after a
bounded interval. Filter values and limits are sent to Datasette as named
parameters rather than interpolated into SQL text.

#### Dashboard and Datasette timeouts

Two independent timeout settings are defined as constants at the top of
`dar_backup/dashboard.py`. Both values are in milliseconds and apply after
restarting `dar-backup-dashboard`:

```python
# Maximum time the browser waits for one Datasette response.
DASHBOARD_QUERY_TIMEOUT_MS = 15_000

# Server-side SQL execution limit passed to Datasette.
DATASETTE_SQL_TIME_LIMIT_MS = 1_000
```

- `DASHBOARD_QUERY_TIMEOUT_MS` controls the browser's per-request
  `AbortController` timeout. It covers waiting for Datasette, SQL execution,
  network-filesystem reads, JSON serialization, and transfer back to the
  browser. The launcher passes this value to dashboard pages as the validated
  `query_timeout_ms` URL option. A page opened directly without that option
  falls back to 15 seconds.
- `DATASETTE_SQL_TIME_LIMIT_MS` controls Datasette's `sql_time_limit_ms`
  setting. It limits server-side SQL execution independently of the browser.
  The launcher supplies it with
  `--setting sql_time_limit_ms <value>`.

Keep `DATASETTE_SQL_TIME_LIMIT_MS` lower than
`DASHBOARD_QUERY_TIMEOUT_MS`. That ordering lets Datasette interrupt an
overlong query and return a structured error before the browser aborts the
request. Both values must be positive integers. Startup fails on invalid
values and prints a warning when the Datasette limit is equal to or greater
than the browser timeout.

For a large metrics database on NFS, SMB, or another network filesystem, raise
both values together—for example:

```python
DASHBOARD_QUERY_TIMEOUT_MS = 60_000
DATASETTE_SQL_TIME_LIMIT_MS = 45_000
```

Timeouts can occur when SQLite I/O is delayed by a network filesystem or lock
contention, when broad date ranges or `All` run limits produce expensive
queries, when a large history must be serialized as JSON, or when a manually
configured remote Datasette instance has high latency. Datasette's SQL timer
does not fire while SQLite is blocked inside filesystem I/O, so the browser
timeout can trigger first on a stalled network drive. Aborting the browser
request does not guarantee that Datasette immediately stops work already in
progress.

Press `Ctrl+C` in the terminal to shut down Datasette when you are done.

#### Vendored JavaScript and licenses

Chart.js is pinned to version 4.6.1. The minified runtime and readable UMD
bundle are shipped under `dar_backup/data/vendor/`; Chart.js embeds
`@kurkle/color` 0.3.2. Both projects use the MIT license. Exact source URLs,
source-tarball hashes, packaged-file hashes, versions, and license paths are
recorded in `vendor/vendor-manifest.json`. Tests reject unlisted vendored
JavaScript, missing notices, version drift, and checksum drift. The
project-written dashboard scripts are `dashboard-common.js`,
`dashboard-overview.js`, `dashboard-restore-tests.js`, and
`dashboard-verify-archive.js`; each carries its own GPL license identifier and
is not part of the third-party vendor manifest.

Maintainers update the pinned files with:

```bash
python scripts/update-dashboard-vendor.py
```

The updater downloads only the exact versions declared in the script,
validates package identity, version, license, dependency metadata, and embedded
component markers, then regenerates the manifest. Review and test the resulting
asset, license, and checksum changes before committing them.

**Font review is a required part of every Chart.js update.** The dashboard must
not depend on upstream examples, named web fonts, or fonts that are absent on a
fresh installation. Inspect the Chart.js configuration in
`data/dashboard.html` after updating and replace any such font family with the
local system stack already used there:

```text
ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace
```

At minimum, review `tooltip.titleFont`, `tooltip.bodyFont`, `scales.x.ticks.font`,
and `scales.y.ticks.font`; a new Chart.js release may add or rename font-bearing
options. Keep these substitutions in `dashboard.html`—do not edit the vendored
Chart.js bundles, because doing so invalidates their audited upstream checksums.
Run `pytest tests/test_dashboard_vendor_assets.py` after the review; it rejects
remote font loading and known non-system dashboard font names.

---

## Metrics database

### Sqlite schema documentation

Every backup run appends one row to the `backup_runs` table in the SQLite
metrics database.  The database is created automatically on first use and
existing databases are migrated silently. Columns added in later releases use
`ALTER TABLE ADD COLUMN`; constraint changes use a transactional table rebuild
that copies existing rows without rewriting their recorded outcomes.

Errors writing metrics are logged as `WARNING` and never abort a backup.

Cleanup retains metrics history. After at least one DAR slice is removed,
`cleanup` timestamps every currently active row with the exact archive name in
`archive_deleted_at`; it does not delete database rows. The dashboard excludes
those rows from its summaries, recent-run tables, filters, and trend charts.
Dry runs and cleanups that fail before removing any slice leave the row active.

Archive names may be reused, for example when a backup is created, cleaned up,
and created again on the same date. A new backup appends a new row with
`archive_deleted_at` set to NULL, so it appears in the dashboard even though an
older row with the same archive name remains preserved as deleted history. A
later cleanup timestamps only rows that are active at that time.

#### Run identification

| Column | Type | Description |
| --- | --- | --- |
| `id` | INTEGER | Auto-incrementing primary key. |
| `run_id` | TEXT | UUID shared by every definition row created by one `dar-backup` invocation; also links restore samples and the later POST result. Historical imports may leave it NULL. |
| `backup_definition` | TEXT | Name of the backup definition file. |
| `backup_type` | TEXT | `FULL`, `DIFF`, or `INCR`. |
| `archive_name` | TEXT | Base name of the dar archive, e.g. `homedir_FULL_2025-11-22`. |
| `archive_deleted_at` | TEXT | ISO-8601 cleanup timestamp, or NULL while the archive remains active. |
| `reference_archive_name` | TEXT | Immediate FULL/DIFF parent selected for a DIFF or INCR backup; NULL for FULL archives, unresolved failures, and historical rows. |
| `hostname` | TEXT | Hostname of the machine that ran the backup (`socket.gethostname()`). |
| `dar_backup_version` | TEXT | dar-backup version string. |
| `dar_version` | TEXT | dar version string. |

#### Timing

| Column | Type | Description |
| --- | --- | --- |
| `run_started_at` | TEXT | ISO-8601 timestamp when processing this backup definition started, after the shared PRE phase. |
| `run_finished_at` | TEXT | ISO-8601 timestamp when processing this definition finished, before the shared POST phase. For an attempted backup this includes DAR, verify, catalog, and enabled PAR2 work; a skipped invocation finishes without backup-only phases. |
| `duration_secs` | REAL | Wall-clock seconds for this definition, excluding shared PRE and POST phases. |
| `dar_duration_secs` | REAL | Seconds spent in the dar backup phase only, or NULL when DAR did not run. |
| `verify_duration_secs` | REAL | Seconds spent in the verify phase, or NULL when verification did not run. |
| `par2_duration_secs` | REAL | Seconds spent generating par2 redundancy files, or NULL when par2 did not run. |

#### Outcome

| Column | Type | Description |
| --- | --- | --- |
| `status` | TEXT | `SUCCESS`, `WARNING`, `SKIPPED`, or `FAILURE`. `SKIPPED` means no archive was created because the target archive already existed (`ALREADY_CURRENT`). |
| `dar_exit_code` | INTEGER | Raw exit code returned by dar (0 = success, 5 = some files skipped due to filesystem errors, etc.), or NULL when DAR did not run. |
| `failed_phase` | TEXT | `PREFLIGHT`, `PREREQ`, `DAR`, `VERIFY`, `CATALOG`, or `PAR2` — set when a phase fails; NULL when no phase failed, including a skipped invocation. |
| `error_summary` | TEXT | Short human-readable description of the first error or skip reason encountered, or NULL. |
| `prereq_status` | TEXT | `SUCCESS`, `FAILURE`, or NULL when PRE was not configured or its outcome is unavailable. |
| `postreq_status` | TEXT | `SUCCESS`, `FAILURE`, or NULL when POST was not configured, has not yet been back-filled, or its outcome is unavailable. |
| `catalog_updated` | INTEGER | `1` if the verified archive was added to the dar manager catalog, `0` if registration failed or the attempted backup could not be published, and NULL when the catalog phase did not run. |
| `verify_passed` | INTEGER | `1` if the archive integrity test passed, `0` for an explicitly recorded failed result, and NULL when no result was recorded or verification did not run. |
| `restore_test_passed` | INTEGER | `1` if the restore comparison passed, `0` if it failed, and NULL when no restore comparison ran. |
| `par2_passed` | INTEGER | `1` if par2 generation succeeded, `0` for an explicitly recorded failed result, and NULL when PAR2 is disabled or the phase otherwise did not run. |

#### Archive size

| Column | Type | Description |
| --- | --- | --- |
| `archive_size_bytes` | INTEGER | Total size of all `.dar` slice files in bytes, or NULL when no archive was measured, including skipped invocations. |
| `num_slices` | INTEGER | Number of dar archive slices, or NULL when no archive was measured, including skipped invocations. |
| `par2_size_bytes` | INTEGER | Total size of all `.par2` files in bytes, or NULL when no par2 output was measured. |
| `files_verified` | INTEGER | Legacy selected-file count retained for compatibility. New queries should use the explicit `restore_test_files_*` columns below. |
| `backup_dir_free_bytes` | INTEGER | Free space on the backup destination when this definition finishes, after archive and enabled PAR2 work. NULL if the filesystem query fails. |

#### Restore-test metrics

| Column | Type | Description |
| --- | --- | --- |
| `restore_test_files_eligible` | INTEGER | Files remaining after restore-test size and exclusion filters, or NULL when eligibility was not evaluated. |
| `restore_test_files_selected` | INTEGER | Files selected for restore testing. |
| `restore_test_files_passed` | INTEGER | Files whose content and configured metadata comparison passed. |
| `restore_test_files_failed` | INTEGER | Files whose restore comparison failed. |
| `restore_test_files_skipped` | INTEGER | Files recorded as skipped. |
| `restore_test_slices_total` | INTEGER | Data-bearing DAR slices, or NULL when slice coverage was not evaluated. |
| `restore_test_slices_predicted` | INTEGER | Slices predicted to be covered by selected files. |
| `restore_test_slices_extracted` | INTEGER | Slices whose selected files appeared in the restore target. |
| `restore_test_slices_verified` | INTEGER | Slices whose selected files passed comparison. |
| `restore_test_slices_unavailable` | INTEGER | Data slices no eligible file could cover under the configured filters. |
| `restore_test_unavailable_slice_numbers` | TEXT | JSON array of unavailable slice numbers; `[]` for evaluated full coverage, NULL when coverage was not evaluated. |
| `restore_test_reason_code` | TEXT | Machine-readable reason such as `NOT_REQUESTED`, `NO_ELIGIBLE_FILES`, `COMPLETED`, `PARTIAL_COVERAGE`, `SLICE_INSPECTION_ERROR`, `SLICE_SEQUENCE_ERROR`, `CATALOGUE_ERROR`, or `FAILURE`. |

#### dar inode statistics

These columns are parsed from the summary block `dar` prints at the end of every
run (visible in the `*-commands.log`).  If dar changes its output format or the
run aborts before the summary is printed, the value is stored as `NULL` — the
backup is never affected.

```text
 --------------------------------------------
 6603 inode(s) saved
   including 0 hard link(s) treated
 0 inode(s) changed at the moment of the backup and could not be saved properly
 0 byte(s) have been wasted in the archive to resave changing files
 0 inode(s) with only metadata changed
 24695 inode(s) not saved (no inode/file change)
 5 inode(s) failed to be saved (filesystem error)
 9 inode(s) ignored (excluded by filters)
 0 inode(s) recorded as deleted from reference backup
 --------------------------------------------
 Total number of inode(s) considered: 31312
 --------------------------------------------
 EA saved for 0 inode(s)
 FSA saved for 0 inode(s)
```

| Column | Type | dar output line |
| --- | --- | --- |
| `inodes_saved` | INTEGER | `N inode(s) saved` |
| `hard_links_treated` | INTEGER | `including N hard link(s) treated` |
| `inodes_changed_during_backup` | INTEGER | `N inode(s) changed at the moment of the backup…` |
| `bytes_wasted` | INTEGER | `N byte(s) have been wasted in the archive…` |
| `inodes_metadata_only` | INTEGER | `N inode(s) with only metadata changed` |
| `inodes_not_saved` | INTEGER | `N inode(s) not saved (no inode/file change)` |
| `inodes_failed` | INTEGER | `N inode(s) failed to be saved (filesystem error)` — non-zero triggers dar exit code 5 |
| `inodes_excluded` | INTEGER | `N inode(s) ignored (excluded by filters)` |
| `inodes_deleted` | INTEGER | `N inode(s) recorded as deleted from reference backup` |
| `inodes_total` | INTEGER | `Total number of inode(s) considered: N` |
| `ea_saved` | INTEGER | `EA saved for N inode(s)` |
| `fsa_saved` | INTEGER | `FSA saved for N inode(s)` |

### Restore-test sample rows

When restore comparison selects files, `restore_test_samples` records one row per
selected path. `run_id` links a sample to its `backup_runs` or
`verification_runs` row;
`backup_definition` and `archive_name` retain useful context even when querying
the sample table directly.

| Column | Type | Description |
| --- | --- | --- |
| `id` | INTEGER | Auto-incrementing primary key. |
| `run_id` | TEXT | Invocation UUID shared with `backup_runs.run_id` or `verification_runs.run_id`. |
| `backup_definition` | TEXT | Definition tested. |
| `archive_name` | TEXT | Archive from which the path was restored. |
| `file_path` | TEXT | Selected path. |
| `file_size_bytes` | INTEGER | File size when known. |
| `result` | TEXT | `PASS`, `FAIL`, or `SKIP`. |
| `fail_reason_id` | INTEGER | Optional reference to `restore_test_fail_reasons.id`. |
| `fail_detail` | TEXT | Optional diagnostic detail. |
| `tested_at` | TEXT | ISO-8601 sample timestamp. |

`restore_test_fail_reasons` normalizes failure categories:
`CONTENT_MISMATCH`, `METADATA_MISMATCH`, `SOURCE_MISSING`,
`RESTORED_MISSING`, `PERMISSION_ERROR`, and `UNKNOWN_ERROR`. A run with no
eligible candidates has no sample rows and records `restore_test_passed` as
NULL. A run with filter-created partial slice coverage still writes sample rows
and records the restore comparison outcome while retaining the coverage warning
in `error_summary`.

### Standalone verification runs

Each `dar-backup --verify-archive` operation that resolves to a valid archive
appends one `verification_runs` row instead of creating a fabricated
`backup_runs` row.

| Column group | Columns |
| --- | --- |
| Identity | `id`, `run_id`, `backup_definition`, `archive_name`, `archive_type`, `archive_path` |
| Timing | `started_at`, `finished_at`, `duration_secs` |
| Outcome | `status` (`SUCCESS`, `WARNING`, `FAILURE`), `prereq_status`, `postreq_status`, `integrity_passed`, `restore_test_passed`, `error_summary` |
| Restore-test metrics | `restore_test_files_eligible`, `restore_test_files_selected`, `restore_test_files_passed`, `restore_test_files_failed`, `restore_test_files_skipped`, `restore_test_slices_total`, `restore_test_slices_predicted`, `restore_test_slices_extracted`, `restore_test_slices_verified`, `restore_test_slices_unavailable`, `restore_test_unavailable_slice_numbers`, `restore_test_reason_code` |
| Provenance | `hostname`, `dar_backup_version`, `dar_version` |

### Cleanup runs

`cleanup_runs` records one row per archive cleanup action. All rows produced by
one cleanup invocation share a `run_id`; `GROUP BY run_id` provides an
invocation-level summary.

| Column group | Columns |
| --- | --- |
| Identity and mode | `id`, `run_id`, `started_at`, `finished_at`, `duration_secs`, `mode` (`AGE_DIFF`, `AGE_INCR`, `SPECIFIC`), `dry_run`, `backup_definition`, `archive_name`, `archive_type`, `threshold_days` |
| Outcome | `status` (`SUCCESS`, `PARTIAL`, `FAILURE`, `DRY_RUN`, `SKIPPED`), `error_summary` |
| Deletion totals | `slices_matched`, `slices_deleted`, `slices_failed`, `par2_files_matched`, `par2_files_deleted`, `par2_files_failed`, `catalog_removed`, `metrics_marked`, `bytes_deleted` |
| Capacity and provenance | `backup_dir_free_bytes_before`, `backup_dir_free_bytes_after`, `hostname`, `dar_backup_version` |

Database migration backfills selected/passed/failed/skipped restore-test counts
from existing `restore_test_samples` rows when possible. Eligible-file counts,
slice coverage, and historical reference archives remain `NULL` because they
cannot be reconstructed reliably.

---

## Seeding historical archives into the metrics database

The metrics database is populated automatically going forward from the first
backup run after the feature was introduced.  Archives that predate the metrics
feature are invisible to the trend charts.

`v2/scripts/import-archive-metrics.py` fills that gap.  It scans a directory of
existing `.dar` archives and imports one row per archive into the metrics DB —
without re-running any backups.

### What is recovered

| Field | Source |
| --- | --- |
| `backup_definition`, `backup_type` | Parsed from the archive filename |
| `archive_name`, `run_started_at` | Parsed from the archive filename |
| `archive_size_bytes`, `num_slices` | Summed from the `.N.dar` slice files on disk |
| `status` | Always `WARNING` — the archive exists, but its original run outcome and integrity cannot be proven from filenames alone |
| `error_summary` | `HISTORICAL_IMPORT` explanation of that limitation |
| Inode stats (`inodes_saved` etc.) | Attempted via `dar -l`; left `NULL` if not available |

Timing fields (`duration_secs`, phase durations), verification results
(`verify_passed`, `restore_test_passed`, `par2_passed`), and original run error
details are unavailable for historical imports. The phase fields therefore
display as dashes; the importer-generated `error_summary` remains present by
design.

### Idempotency

Archives already present in the DB (matched by `archive_name`) are silently
skipped.  The script is safe to run repeatedly as new archives accumulate —
only genuinely new archives are inserted.

### Usage

Run the script from inside the dar-backup virtualenv so that
`dar_backup.util.ensure_metrics_db` is importable and the full schema
(including all migration columns) is guaranteed:

```bash
cd ~/git/dar-backup/v2
source venv/bin/activate

# Preview what would be imported (no DB changes)
python scripts/import-archive-metrics.py \
    --archive-dir /path/to/archives \
    --metrics-db  /path/to/dar-backup-metrics.db \
    --dar ~/.local/dar/bin/dar \
    --dry-run

# Import for real
python scripts/import-archive-metrics.py \
    --archive-dir /path/to/archives \
    --metrics-db  /path/to/dar-backup-metrics.db \
    --dar ~/.local/dar/bin/dar
```

The script processes archives in chronological order and commits each row
individually, so a failure partway through leaves the DB consistent.
Re-running picks up where it left off.

### Effect on the dashboard

Once imported, the historical archives appear in the trend charts alongside
live backup runs.  The chart always renders in chronological order regardless
of the order rows were inserted — so mixing old imports with new live rows
works correctly.

---

## Datasette

[Datasette](https://datasette.io) is a lightweight, zero-configuration tool for
exploring SQLite databases through a web browser.  It requires no server setup —
just point it at the metrics database and it renders tables and runs SQL
queries. The purpose-built dar-backup page—not Datasette itself—renders the
trend charts documented above.

### Installing Datasette

```bash
pip install datasette
```

### Starting the viewer

```bash
datasette ~/dar-backup/dar-backup-metrics.db
```

Open `http://127.0.0.1:8001` in a browser.  Datasette auto-detects all tables
and indexes.

### Useful queries

Browse all runs for a specific backup definition, newest first:

```sql
SELECT archive_name, backup_type, status, dar_exit_code,
       duration_secs, inodes_saved, inodes_failed, inodes_total
FROM   backup_runs
WHERE  backup_definition = 'homedir'
  AND  archive_deleted_at IS NULL
ORDER  BY run_started_at DESC;
```

Find all runs where files were skipped due to filesystem errors (dar exit code 5):

```sql
SELECT run_started_at, backup_definition, backup_type,
       inodes_failed, inodes_total, error_summary
FROM   backup_runs
WHERE  inodes_failed > 0
  AND  archive_deleted_at IS NULL
ORDER  BY run_started_at DESC;
```

Track backup size growth over time:

```sql
SELECT run_started_at, backup_type, archive_size_bytes,
       backup_dir_free_bytes
FROM   backup_runs
WHERE  backup_definition = 'homedir'
  AND  archive_deleted_at IS NULL
ORDER  BY run_started_at;
```

Show average backup duration per definition and type:

```sql
SELECT backup_definition, backup_type,
       ROUND(AVG(dar_duration_secs), 1)    AS avg_dar_secs,
       ROUND(AVG(verify_duration_secs), 1) AS avg_verify_secs,
       COUNT(*)                            AS runs
FROM   backup_runs
WHERE  archive_deleted_at IS NULL
GROUP  BY backup_definition, backup_type
ORDER  BY backup_definition, backup_type;
```

### Persistent configuration with metadata.yml

Datasette supports a `metadata.yml` file that adds titles, descriptions, and
canned queries so the same useful views are always one click away:

```yaml
title: dar-backup metrics
description: Backup run history
databases:
  metrics:
    tables:
      backup_runs:
        description: One row per backup run
    queries:
      failed_files:
        title: Runs with filesystem errors
        sql: >
          SELECT run_started_at, backup_definition, backup_type,
                 inodes_failed, inodes_total, dar_exit_code
          FROM   backup_runs
          WHERE  inodes_failed > 0
            AND  archive_deleted_at IS NULL
          ORDER  BY run_started_at DESC
      recent_runs:
        title: Last 20 runs
        sql: >
          SELECT run_started_at, backup_definition, backup_type,
                 status, duration_secs, inodes_saved, inodes_total
          FROM   backup_runs
          WHERE  archive_deleted_at IS NULL
          ORDER  BY run_started_at DESC
          LIMIT  20
```

Start datasette with the configuration file:

```bash
datasette ~/dar-backup/dar-backup-metrics.db --metadata metadata.yml
```
