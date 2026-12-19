<!-- markdownlint-disable MD024 -->
# dar-backup Changelog

High-level release summary. For detailed per-release notes see [v2/Changelog.md](v2/Changelog.md).

## v2-1.1.13 - not released

### Added

- The dashboard now includes a companion restore-test view with overview filter parity, per-backup sample limits, clickable RESTORE/Backup-overview links in both directions, focused single-backup URLs with full escaped diagnostics, defensive empty states, and `dar-backup-dashboard --view restore-tests`
- Dashboard definition and backup-type filters now return cleanly to `--all--` on Refresh without restoring stale definition state from the URL
- Dashboard From/To filters now use inclusive local calendar dates and no longer drop whole-day selections because a time component was left blank
- Restore-test coverage gaps no longer fail an otherwise verified backup: they record a `WARNING`, continue catalogue/PAR2 work, and appear as neutral `NOT RUN` on the restore-test dashboard while the backup overview retains genuine pipeline failures
- `--do-not-compare` help and documentation now state that it skips the entire restore-test phase—no sampling, restoration, comparison, or sample metrics—and only runs `dar -t` archive integrity verification
- scripts/dar-diff-size.sh prints a diff between two archives, useful when wondering   about archive sizes

## v2-1.1.12 - 2026-11-12

- Optional mount identity checks protect backup and separate manager/PAR2 destinations from writes to exposed underlying directories. Required backup/catalog mismatches record `PREFLIGHT_FAILED`; unavailable PAR2 storage preserves the verified backup as `WARNING` with `PAR2_PREFLIGHT_FAILED`; genuine current-archive skips carry `ALREADY_CURRENT`
- Optional disk-backed percentage sampling and strictly reconciled data-slice coverage strengthen restore verification for large backups, including SELinux-EA-aware DAR slicing parsing, without changing existing configurations
- Duplicate-archive invocations are now recorded and displayed as distinct `SKIPPED` outcomes without rewriting historical rows; skips remain visible, retain PRE/POST phase results, and are excluded from backup success statistics
- CLI completion and Discord reporting now distinguish skipped backups from warnings and failures while retaining exit code 2 for an already-existing archive
- The Datasette-backed metrics dashboard can now filter summaries, recent runs, and trends by FULL, DIFF, or INCR backup type, and separately identifies the latest invocation and latest strictly successful backup from complete filtered history
- Cleanup now retains metrics rows with a deletion timestamp while the dashboard shows only active archives and prints its database path
- Reject metrics databases inside `BACKUP_DIR` to prevent mount-dependent split histories
- Instance locks now use one deterministic directory per execution identity, with explicit shared-directory configuration available
- Full Linux VM matrix runs cover Ubuntu 24.04/26.04 and Fedora 44, recording the installed dar-backup version and mutually exclusive native SELinux/AppArmor evidence while updating the README compatibility table and Shields badge from validated evidence
- Full VM matrix runs now create independent 500 MB-sliced backups from one verified 1,000-file, approximately 2.5 GB corpus, exercise both percentage and complete data-slice restore verification, and record schema-v6 selected/restored/verified metrics only after corpus and slice evidence reconcile
- VM pytest reports retain compact structured evidence without duplicating verbose logs, and verified archived copies replace multi-megabyte extracted JSON files after evidence persistence
- Command output now preserves UTF-8 characters split across read boundaries; interrupted VM matrix runs clean up according to retention policy and no longer attempt status publication
- Successful PyPI publications now update the GitHub Pages version from an isolated `gh-pages` checkout
- The large-scale torture test now samples 3% of eligible files (capped at 1,000), covers every data-bearing slice, works from any caller directory, and clearly reports a non-editable installation
- Release preparation now validates and updates every dar-backup version shown in the Quick Guide

## v2-1.1.11 - 2026-08-16

- Many fixes after reviews
- Large scale tests via [my Docker image setup](https://github.com/per2jensen/dar-backup-image)

## v2-1.1.10 - 2026-07-07

- BUGFIX: PITR with dar Rootdir different from "/" failed
- dar-backup --doc option with completion emits chosen documentation
  - --doc-pretty emits rich text
- many small fixes after yet another review round, doing them iteratively  

## v2-1.1.9 - 2026-06-20

- PyPI package now includes all doc/*md user docs
- PyPI package now includes current README.md (!) and Changelog.md
- warnings about unusual retention times for INCR and DIFF removed - turned out to be a nuisance
- kernel lock(s) added, so multiple instances using the same config file cannot run simultaneously

## v2-1.1.8 - 2026-06-11

- Any UTF-8 locale now accepted
- Many small fixes and some refactoring after reviews
- `large_scale_test.sh` performs FULL & DIFF backups with mutating hardlinks, bitrot repair and PITR test of ~ 110GB data.
- `ruff` checks now in release pipeline

## v2-1.1.7 - 2026-06-06

### BUGFIX

- OOM tracked down to a bad code change in January 2026. Now par2 files are (again) performed per
  dar slice which keeps memory usage at reasonably sizes.
- Excessive memory usage in list_contents() and verify() also fixed.
- `large_scale_test.sh` to run real world FULL and DIFF work loads added to v2/scripts/

## v2-1.1.6 - 2026-06-05

- Config range validation with accepted ranges. Consult the [v2/Changelog.md](v2/Changelog.md) file for details
- Many fixes to test cases and docs found in a review
- More integration tests
- CI workflow now uses a subset of the full test suite, in order to conserve Github resources.
- Python 3.14 / Ubuntu 26.04 compatibility — fixed `continue`-in-`finally` SyntaxWarning, SQLite ResourceWarnings
- UTF-8 stdout encoding
- BUGFIX: global locale-corruption bug in `list_backups()` that caused `UnicodeEncodeError` on systems without `en_US.UTF-8` installed.
- New options `--no-deleted`, `--preserve-ownership`, `--ignore-ownership`
- New config var `RESTORE_OWNERSHIP`
- Results of restore tests after a backup now kept in metrics DB
- Root now a first class user of dar-backup :-)
- 1128 test cases passed

## v2-1.1.5 - 2026-05-17

- More PITR test cases
- Dashboard filter bar and PHASES columns extended with PRE and POST indicators
- Discord report refactored, now much more readable
- [BUGFIX] When a PREREQ script failed, the affected backup definitions were not recorded as FAILURE in the SQLite metrics DB or the Dashboard

## v2-1.1.4 - 2026-05-07

- set LANG=C in command_runner to ensure dar delivers stats

  test case to compare C and en_US.UTF-8 dar outputs for those locales added

  C locale used as it is always available, no matter what locales are installed on a computer

- preflight: list a directory to warm up stale NFS mounts before the real checks happen

- Bugs fixed around KeyboardExceptions, SIGINT & SIGTERM, see details in [v2/Changelog.md](v2/Changelog.md)

## v2-1.1.3 - 2026-03-22

- More robust PITR edge-case handling for file vs directory inodes.
- PITR integration tests extended to cover multi-slice archives, symlinks (relative, dangling, hard links), and special-character filenames; `dar_manager -w` file-version-restore documented.
- Dashboard trend charts redesigned: indigo stepped FULL carry-forward line + cyan DIFF/INCR sum scatter per period; `import-archive-metrics.py` script seeds the metrics DB from existing archives; 51 unit tests added for the import script.
- Unit tests prove backup never fails due to missing inode stats (graceful NULL degradation on dar < 2.7.21).
- `release.sh` now auto-stamps the release date in both changelogs and updates the README version — no more manual pre-release steps.

## v2-1.1.2 - 2026-03-15

- **SQLite metrics database** records every backup run with structured data; browse with `datasette`.
- **Dashboard** command (`dar-backup-dashboard`) launches `datasette` and opens an HTML overview in the browser.
- **Security fix:** path traversal in `generate_clone_dashboard.py` closed (symlink and `..` bypasses blocked).
- `manager --add-dir` and `manager --create-db` bug fixes for definition filtering and corrupt-database recovery.
- Preflight detects stale/unavailable backup storage earlier with write probes.

## v2-1.1.1 - 2026-02-14

- **Breaking:** Backup definition names are now validated (letters, numbers, spaces, hyphens). Use `--allow-unsafe-definition-names` to opt out.
- Improved Discord notifications, logging, and safe-deletion during cleanup.
- Configurable command timeout via `DAR_BACKUP_COMMAND_TIMEOUT_SECS`.

## v2-1.1.0 - 2026-02-05

- **Point-in-Time Recovery (PITR):** restore paths as of a specific time via `manager --restore-path --when --target`.
- PITR dry-run chain report (`--pitr-report`), fallback restore with Discord notifications, and preflight flag (`--pitr-report-first`).
- Archive path relocation inside catalog databases (`--relocate-archive-path`).
- Catalog rebuild now adds archives in correct FULL/DIFF/INCR order.

## v2-1.0.2 - 2026-01-25

- Streaming restore-test sampling (reservoir sampling) and streaming list output to reduce memory use.
- Configurable command output capture cap (`COMMAND_CAPTURE_MAX_BYTES`).
- Trace logger for always-on DEBUG logging with stacktraces (10 MB + 1 rollover).
- Cleanup reports PREREQ/POSTREQ failures and sends Discord notifications.
- **Security:** XML parsing now strips DTD to prevent XXE. Python 3.11 required.

## v2-1.0.1 - 2026-01-09

- Cleanup `--dry-run` preview and comma-separated archive lists.
- Discord webhook notifications with config-over-env precedence.
- Automatic preflight checks (directories, write access, binary availability).
- PAR2 enhancements: separate PAR2_DIR, per-archive parity, per-backup overrides.
- Restore-test file sampling filters (prefix/suffix/regex exclusions).
- Exit code 2 for warnings (verification failures, existing-backup skips).

## v2-1.0.0 - 2025-10-09

- Version 2 **1.0.0** declared stable.

## Pre-1.0 (beta/alpha)

Development history from v2-alpha-0.6.0 (2025-01-05) through v2-beta-0.8.4 (2025-08-23).
Key milestones:

- **0.8.x** — Security hardening (CommandRunner sanitization), nailing DIFF/INCR restore semantics.
- **0.7.x** — Build system refactor (`pyproject.toml`), Snyk enrollment, shell autocompletion, installer, `.deb` packaging (draft), clone stats dashboard.
- **0.6.x** — Core backup/restore/verify pipeline, `dar_manager` catalog integration, PAR2 parity, environment variable support, `cleanup` confirmation prompts, logging improvements, PyPI packaging.

See [v2/Changelog.md](v2/Changelog.md) for the full pre-1.0 history.

<!-- markdownlint-enable MD024 -->
