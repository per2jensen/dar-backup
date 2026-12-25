
# Large scale test run

This file documents runs of `[v2/scripts/large_scale_test.sh](https://github.com/per2jensen/dar-backup/blob/main/v2/scripts/large_scale_test.sh)`.

The summary shows FULL/DIFF/INCR elapsed time and archive sizes, plus average
and peak CPU, peak RSS, and host-memory evidence for `dar-backup`, `dar`,
`par2`, and `manager`.

Resource collection uses `dar-backup-resource-monitor --scope-pid <harness>`
with `--include-manager`. It follows this harness's own descendant tree, so
unrelated scheduled `dar-backup` jobs cannot pollute the measurements. The
complete one-second CPU, RSS, and `MemAvailable` timeline is retained beside
the other results as:

```text
${RESULTS_DIR}/resource-${DATESTAMP}.json
```

Historical rows before schema v3 contain peak RSS from the former shell
sampler; they remain readable, but did not include CPU or host-memory data.

Each backup phase's archive is located by finding the unique first slice matching
`<definition>_<FULL|DIFF|INCR>_<YYYY-MM-DD>.1.dar` in the run's private backup
directory. Archive lookup does not reuse the run-start date, so a phase created
after midnight is still found. Missing or ambiguous phase archives fail with an
explicit discovery error.

## 2026-06-20

Git commit: 4c03181

══════════════════════════════════════════
  Phase 3a — Point-In-Time Restore Validation (latest state)
══════════════════════════════════════════
  INFO  Cleaning restore target directory to satisfy manager safety checks...
  INFO  Invoking manager to process PITR extraction for diff-primer data...
  PASS  Restore sequence completed execution via manager
  PASS  link_original.txt correctly absent from latest-state restore
  PASS  Hard Link Inodes match (1016381)

══════════════════════════════════════════
  Summary
══════════════════════════════════════════
dar-backup test pass: 2026-06-20_15-40-11
FULL elapsed: 3914s (~116.23 GB)
DIFF elapsed: 6s (~0.29 GB)
Peak Engine Memory Consumption:
  ├── dar-backup : 33.1 MB
  ├── dar backend: 26.5 MB
  ├── par2 engine: 146.9 MB
  └── db manager : 37.2 MB
Failures:      0


## 2026-06-11

Git commit: 7c4e451

```text
══════════════════════════════════════════
  Phase 3a — Point-In-Time Restore Validation (latest state)
══════════════════════════════════════════
  INFO  Cleaning restore target directory to satisfy manager safety checks...
  INFO  Invoking manager to process PITR extraction for diff-primer data...
  PASS  Restore sequence completed execution via manager
  PASS  link_original.txt correctly absent from latest-state restore
  PASS  Hard Link Inodes match (1008480)

══════════════════════════════════════════
  Summary
══════════════════════════════════════════
dar-backup test pass: 2026-06-11_09-35-17
FULL elapsed: 4039s (~116.23 GB)
DIFF elapsed: 5s (~0.29 GB)
Peak Engine Memory Consumption:
  ├── dar-backup : 29.9 MB
  ├── dar backend: 26.5 MB
  ├── par2 engine: 147.0 MB
  └── db manager : 37.0 MB
Failures:      0

✓ ALL TESTS PASSED SUCCESSFULLY
```

## 2026-06-10

Git commit: c5e4e76

```text
══════════════════════════════════════════
  Phase 3 — Point-In-Time Restore Validation
══════════════════════════════════════════
  INFO  Cleaning restore target directory to satisfy manager safety checks...
  INFO  Invoking manager to process PITR extraction for diff-primer data...
  PASS  Restore sequence completed execution via manager
  PASS  Hard Link Inodes match (1003517)

══════════════════════════════════════════
  Summary
══════════════════════════════════════════
dar-backup test pass: 2026-06-10_19-37-43
FULL elapsed: 4180s (~116.23 GB)
DIFF elapsed: 5s (~0.29 GB)
Peak Engine Memory Consumption:
  ├── dar-backup : 30.1 MB
  ├── dar backend: 26.5 MB
  ├── par2 engine: 147.0 MB
  └── db manager : 37.1 MB
Failures:      0

✓ ALL TESTS PASSED SUCCESSFULLY
```

## 2026-06-09

Git commit: 37227c7

```text
══════════════════════════════════════════
  Summary
══════════════════════════════════════════
dar-backup test pass: 2026-06-09_16-10-04
FULL elapsed: 3742s (~116.23 GB)
DIFF elapsed: 5s (~0.29 GB)
Peak Engine Memory Consumption:
  ├── dar-backup : 33.8 MB
  ├── dar backend: 26.5 MB
  ├── par2 engine: 146.9 MB
  └── db manager : 37.1 MB
Failures:      0

✓ ALL TESTS PASSED SUCCESSFULLY
```

