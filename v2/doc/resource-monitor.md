# Standalone Resource Monitor

Back to [README](../../README.md)

`dar-backup-resource-monitor` records one-second CPU and memory measurements
for a `dar-backup` run or an orchestrating process tree. It normally reports
separate measurements for:

- `dar-backup`
- `dar`
- `par2`

`manager` can optionally be included with `--include-manager`.

The command is installed with the `dar-backup` Python package and requires
Linux `/proc`. It has no additional runtime dependencies and does not read the
dar-backup configuration or metrics database.

## Choosing how to start the monitor

| Backup situation | Recommended method |
| --- | --- |
| Managed by a systemd service | Attach using the service's `MainPID` |
| Already running manually | Inspect `pgrep -a -x dar-backup`, confirm the PID, then attach |
| Starting it manually from a shell | Launch the backup in the background, capture `$!`, and attach |
| A wrapper or test harness invokes several commands | Attach to the orchestrator with `--scope-pid` |
| You want one command to cover the complete target lifetime | Supervise the command after `--` |

For production backups, attach mode keeps the monitor outside the execution and
signal path of the backup. Mistyping `--pid` or interrupting the monitor cannot
stop the backup. Supervision is convenient for tests and controlled launches,
but makes the monitor the parent process responsible for forwarding signals.

## Supervise a new backup

Use supervision mode when you want measurements for the complete run:

```bash
dar-backup-resource-monitor \
  --output yearly-full-2027.json \
  -- dar-backup -F -d media \
  --config-file ~/.config/dar-backup/dar-backup.conf
```

Everything after `--` is executed as the target command. The monitor:

- starts the target in its own process group;
- follows the target and all descendants;
- forwards `SIGINT` and `SIGTERM` to the target process group;
- waits for the target to finish;
- returns the target's exit code unchanged.

If the target is terminated by a signal, the monitor returns `128` plus the
signal number and records that signal in the JSON summary.

## Attach to a running backup

Attach mode is recommended when `dar-backup` was started by another service,
timer, or terminal. Pass the PID of the actual `dar-backup` process, not the PID
of `dar` or `par2`:

```bash
dar-backup-resource-monitor \
  --pid 12345 \
  --output yearly-full-2027.json
```

The monitor verifies that the PID appears to be `dar-backup`, records its
start time to detect PID reuse, and follows its descendants until it exits.
Only data from the attachment point onward is measured. Starting the monitor
promptly after the backup begins limits this gap.

Stopping an attached monitor with `SIGINT` or `SIGTERM` finalizes the JSON
document but does **not** stop `dar-backup`.

### Inspect and attach to a manual backup

First list matching processes and inspect their command lines:

```bash
pgrep -a -x dar-backup
```

`-x` matches the exact Linux process name `dar-backup`; a broad
`pgrep -f dar-backup` can also match editors, shells, scripts, or the monitoring
command itself. Check that you selected the process for the intended backup
definition and time, then use its PID:

```bash
dar-backup-resource-monitor \
  --pid 12345 \
  --output yearly-full-2027.json
```

If only one matching process is running and its command line has been verified,
its PID may be captured directly:

```bash
backup_pid=$(pgrep -n -x dar-backup)
```

`-n` selects the newest exact-name match, but it is not a substitute for
reviewing the process list when more than one backup can run concurrently.

### Attach to a systemd-managed backup

For a system service, query the service unit that owns the backup:

```bash
unit=dar-backup-media.service
backup_pid=$(systemctl show -p MainPID --value "$unit")
test "$backup_pid" -gt 0 || {
  echo "ERROR: $unit is not running" >&2
  exit 1
}

dar-backup-resource-monitor \
  --pid "$backup_pid" \
  --output yearly-full-2027.json
```

For a user service, use the user manager consistently:

```bash
unit=dar-backup-media.service
backup_pid=$(systemctl --user show -p MainPID --value "$unit")
test "$backup_pid" -gt 0 || {
  echo "ERROR: user unit $unit is not running" >&2
  exit 1
}

dar-backup-resource-monitor \
  --pid "$backup_pid" \
  --output yearly-full-2027.json
```

`MainPID=0` means the unit is not running. Attach promptly after the service
starts so measurements cover nearly the complete backup.

### Launch and attach from the same shell

This pattern starts the backup in the background, captures its real PID in
`$!`, and then attaches as a separate foreground process:

```bash
dar-backup -F -d media \
  --config-file ~/.config/dar-backup/dar-backup.conf &
backup_pid=$!

dar-backup-resource-monitor \
  --pid "$backup_pid" \
  --output yearly-full-2027.json

wait "$backup_pid"
```

The monitor exits when `dar-backup` exits, and `wait` then reports the backup's
exit status. Interrupting the foreground monitor finalizes its JSON without
sending that interruption to the background backup. If the backup exits before
the monitor attaches, monitoring fails because there is no live PID left to
measure.

### Attach to an orchestrating script

`--scope-pid` follows an existing wrapper, scheduler, or test-harness process
without requiring that root process itself to be `dar-backup`:

```bash
dar-backup-resource-monitor \
  --scope-pid 12345 \
  --include-manager \
  --output orchestration-resource.json
```

The scope root is used only to identify the descendant tree. It is not counted
unless its own process name matches one of the selected tools. Descendants
whose process names match `dar-backup`, `dar`, `par2`, or—when
`--include-manager` is supplied—`manager` are collected. Commands in unrelated
process trees are excluded even when they have the same names.

This mode is useful when one script invokes multiple `dar-backup` jobs and
direct `dar`, `par2`, or `manager` checks. The monitor stops when the scope root
exits or when the monitor receives `SIGINT`/`SIGTERM`; signalling the monitor
does not signal the scope root.

Normal `--pid` attachment retains stricter validation: the supplied PID must
itself be the `dar-backup` process.

## Output

The output file must not already exist. The monitor refuses to overwrite an
existing file.

The document is a single pretty-printed JSON object containing:

```text
{
  "schema_version": 2,
  "metadata": { ... },
  "samples": [ ... ],
  "summary": { ... }
}
```

Each one-second sample contains the UTC timestamp, elapsed time, sampling
window duration, host memory availability, and one entry per tool:

```json
{
  "timestamp": "2026-12-25T07:54:44.336+00:00",
  "elapsed_s": 2223.0,
  "window_s": 1.0,
  "host_memory": {
    "mem_available_mib": 50355.45,
    "mem_available_pct": 79.89
  },
  "tools": {
    "dar-backup": {
      "process_count": 1,
      "cpu_pct": 0.0,
      "rss_mib": 19.72
    },
    "dar": {
      "process_count": 1,
      "cpu_pct": 20.0,
      "rss_mib": 36.92
    },
    "par2": {
      "process_count": 0,
      "cpu_pct": 0.0,
      "rss_mib": 0.0
    }
  }
}
```

The final summary provides, for each tool:

| Field | Meaning |
| --- | --- |
| `active_samples` | Samples in which at least one matching process existed |
| `active_duration_s` | Total sampling-window duration while the tool was active |
| `avg_cpu_pct` | CPU percentage averaged while the tool was active |
| `peak_cpu_pct` | Highest one-second CPU percentage |
| `cpu_seconds` | Total CPU time consumed by matching processes |
| `full_window_cpu_pct` | Total CPU time divided by the complete monitoring duration |
| `avg_rss_mib` | Time-weighted summed RSS while the tool was active |
| `peak_rss_mib` | Highest sampled summed RSS |

CPU is expressed relative to one logical CPU, matching `top`: `100%` means one
core fully occupied, while `250%` means 2.5 cores. RSS is summed across all
matching processes at each sample and reported in 1024-based MiB.

### Host memory and OOM context

Each sample also includes host `MemAvailable` from Linux `/proc/meminfo`. The
monitor converts the kernel's KiB values to 1024-based MiB and records the host
`MemTotal` in `metadata.host_memory_total_mib`.

The summary provides a `host_memory` object:

| Field | Meaning |
| --- | --- |
| `total_mib` | Host `MemTotal` in MiB |
| `available_start_mib` | First sampled `MemAvailable` |
| `available_end_mib` | Last sampled `MemAvailable` |
| `available_avg_mib` | Time-weighted average over sampled intervals |
| `available_min_mib` | Lowest sampled `MemAvailable` |
| `available_min_pct` | Minimum as a percentage of host `MemTotal` |
| `available_min_sequence` | Sample sequence containing the minimum |
| `available_min_timestamp` | UTC timestamp containing the minimum |

The minimum is normally more useful than the average when investigating OOM
events. Use `available_min_sequence` to inspect the per-tool RSS values from
the same second.

`MemAvailable` is a **host or VM-wide** estimate of memory that can be made
available without swapping, including reclaimable page cache. It is not a
per-tool value and does not replace RSS. It also does not expose cgroup limits,
cgroup OOM events, memory pressure stall information, or `systemd-oomd`
decisions. A backup can therefore be killed by a cgroup limit or
`systemd-oomd` while host `MemAvailable` remains high. If the minimum host
availability stayed healthy during a failed backup, inspect the relevant
cgroup and `systemd-oomd` logs instead.

The monitor flushes every sample as it is collected and finalizes the document
on normal exit, `SIGINT`, and `SIGTERM`. At one sample per second, a 16-hour run
produces approximately 57,600 samples and a roughly 30–40 MiB pretty-printed
JSON file.

## Plotting and summarizing results

`dar_backup.resource_monitor_plot` prints a compact terminal summary and saves
a three-panel PNG from a monitor JSON document.

The plotter requires Matplotlib. Matplotlib is an optional development
dependency, not part of the normal `dar-backup` runtime dependencies, and this
helper is not installed as a separate console command. Install Matplotlib in
the environment that will run the plotter:

```bash
python -m pip install matplotlib
```

Run the module from either the active virtual environment or an installation
that has Matplotlib available:

```bash
python -m dar_backup.resource_monitor_plot yearly-full-2027.json
python -m dar_backup.resource_monitor_plot \
  yearly-full-2027.json \
  -o yearly-full-2027-profile.png
```

Without `-o`/`--output`, the PNG is written beside the input by replacing its
suffix: `yearly-full-2027.json` becomes `yearly-full-2027.png`. An existing
output PNG is overwritten. At least one complete sample is required to create
the chart; a zero-sample document is rejected after its terminal summary is
printed.

The command prints:

- target command, start time, sample count, status, exit code, and duration;
- host RAM total, average available, minimum available, minimum percentage, and
  the sequence containing the minimum when schema-v2 host data is present;
- a per-tool table containing active seconds, average CPU, peak CPU,
  CPU-seconds, and peak RSS.

Unavailable metrics are shown as `N/A`.

The generated chart contains three vertically aligned panels:

1. Per-tool CPU usage, with `100%` representing one logical CPU.
2. Per-tool RSS in MiB.
3. Host `MemAvailable` in GiB, plus a dotted total-RAM reference line and an
   annotated minimum when schema-v2 host data is present.

The shared time axis uses seconds below 300 seconds, minutes from 300 seconds,
and hours from 7,200 seconds.

Schema-v1 monitor files, such as results produced before host `MemAvailable`
was added, remain readable. Their summary omits host memory and the host-memory
panel has no data; the CPU and RSS panels still render.

If an OOM kill or other abrupt termination leaves the monitor JSON without its
closing `samples` array and `summary`, the plotter attempts best-effort recovery
when the file ends at a complete sample boundary, optionally followed by the
writer's comma. Recovered output is reported as `TRUNCATED` and contains only
the samples that were fully written. Truncation partway through a sample is
rejected rather than filled with invented values.

## Measurement limitations

- This is operational telemetry, not profiling.
- Processes that start and exit entirely within one second can be missed.
- Peak CPU is the highest one-second interval average, not an instantaneous
  spike.
- RSS is sampled at the end of each interval; a short intra-second allocation
  spike can be missed.
- `MemAvailable` is sampled once per second and can miss a very short drop; it
  reports host pressure and cannot identify cgroup or `systemd-oomd` kills.
- Summed RSS can count shared memory pages in more than one process.
- Only the selected root process tree is included, so unrelated concurrent
  `dar-backup` jobs and their `dar` or `par2` children do not affect the result.
- The `manager` command is excluded unless `--include-manager` is supplied.

## Long FULL backups and `COMMAND_TIMEOUT_SECS`

`COMMAND_TIMEOUT_SECS` is a per-command wall-clock limit for `dar`, `par2`, and
manager operations. The default is `86400` seconds (24 hours).

For a FULL backup that historically takes 15–16 hours, an explicit limit of
`100000` seconds is valid and provides 27 hours 46 minutes 40 seconds of
headroom:

```ini
[MISC]
COMMAND_TIMEOUT_SECS = 100000
```

Use digits only—do not write `100.000`—and validate the value with the normal
configuration parser. `DAR_BACKUP_COMMAND_TIMEOUT_SECS` can override the file
value for one invocation. `-1` disables command timeouts, but leaves a hung
tool without an upper bound.

The resource monitor itself does not impose a timeout on a supervised
`dar-backup` command.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Monitoring and supervised target completed successfully |
| `1` | Monitoring, target startup, or output creation failed |
| `2` | Invalid command-line arguments |
| Other nonzero | In supervise mode, the target's exit code; with signals, `128 + signal` |
| `128 + signal` | Attach mode was interrupted by that signal |
