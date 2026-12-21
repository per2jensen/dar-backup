/* SPDX-License-Identifier: GPL-3.0-or-later */

/* ── summary cards ──────────────────────────────────────────────── */

function latestMatchingRun(rows, predicate) {
  let latest = null;
  for (const row of rows) {
    if (!predicate(row)) continue;
    const candidateTime = Date.parse(row.run_started_at);
    if (Number.isNaN(candidateTime)) continue;
    const latestTime = latest == null ? null : Date.parse(latest.run_started_at);
    const candidateId = Number(row.id) || 0;
    const latestId = latest == null ? 0 : Number(latest.id) || 0;
    if (latestTime == null || candidateTime > latestTime ||
        (candidateTime === latestTime && candidateId > latestId)) {
      latest = row;
    }
  }
  return latest;
}

function summaryStatusClass(status) {
  if (status === 'SUCCESS') return 'ok';
  if (status === 'WARNING') return 'warn';
  if (status === 'SKIPPED') return 'skip';
  if (status === 'FAILURE') return 'fail';
  return 'neutral';
}

function summaryRunDetail(run, emptyText) {
  if (run == null) return escapeHtml(emptyText);
  return `${escapeHtml(run.backup_definition)} · ${escapeHtml(run.backup_type)} · ${escapeHtml(fmtTs(run.run_started_at))}`;
}

function buildSummaryCards(recentRows, historyRows) {
  const total = recentRows.length;
  const successCount = recentRows.filter(r => r.status === 'SUCCESS').length;
  const warnCount    = recentRows.filter(r => r.status === 'WARNING').length;
  const skippedCount = recentRows.filter(r => r.status === 'SKIPPED').length;
  const failCount    = recentRows.filter(r => r.status === 'FAILURE').length;
  const attemptedCount = total - skippedCount;
  const rate = attemptedCount > 0
    ? Math.round((successCount + warnCount) * 100 / attemptedCount)
    : null;
  const rateClass = rate == null ? 'neutral' : rate >= 95 ? 'ok' : rate >= 80 ? 'warn' : 'fail';
  const rateText = rate == null ? 'N/A' : `${rate}%`;
  const totalFailed = recentRows.reduce(
    (acc, r) => acc + numberValue(r.inodes_failed),
    0,
  );
  const failedClass = totalFailed === 0 ? 'ok' : totalFailed <= 20 ? 'warn' : 'fail';

  const defs = [...new Set(recentRows.map(r => r.backup_definition))].length;
  const lastInvocation = latestMatchingRun(historyRows, () => true);
  const lastSuccess = latestMatchingRun(
    historyRows,
    row => row.status === 'SUCCESS',
  );
  const lastInvocationStatus = lastInvocation ? lastInvocation.status : 'N/A';
  const lastSuccessStatus = lastSuccess ? lastSuccess.status : 'N/A';

  return `
    <div class="summary-card">
      <div class="label">Total runs</div>
      <div class="value neutral">${total}</div>
      <div class="sub">${successCount} success · ${warnCount} warn · ${skippedCount} skipped · ${failCount} fail</div>
    </div>
    <div class="summary-card">
      <div class="label">Non-failure rate</div>
      <div class="value ${rateClass}">${rateText}</div>
      <div class="sub">${attemptedCount} backup attempts · skips excluded</div>
    </div>
    <div class="summary-card">
      <div class="label">Backup definitions</div>
      <div class="value accent">${defs}</div>
      <div class="sub">&nbsp;</div>
    </div>
    <div class="summary-card">
      <div class="label">Total failed inodes</div>
      <div class="value ${failedClass}">${totalFailed.toLocaleString()}</div>
      <div class="sub">across all runs shown</div>
    </div>
    <div class="summary-card">
      <div class="label">Last invocation</div>
      <div class="value ${summaryStatusClass(lastInvocationStatus)}">${escapeHtml(lastInvocationStatus)}</div>
      <div class="sub">${summaryRunDetail(lastInvocation, 'No matching runs')}</div>
    </div>
    <div class="summary-card">
      <div class="label">Last successful backup</div>
      <div class="value ${summaryStatusClass(lastSuccessStatus)}">${escapeHtml(lastSuccessStatus)}</div>
      <div class="sub">${summaryRunDetail(lastSuccess, 'No matching successful backup')}</div>
    </div>
  `;
}

/* ── trend panels ───────────────────────────────────────────────── */

let _allTrendRuns = [];
let _chartInstances = new Map();
let _currentGran = 'month';

function periodKey(tsStr, gran) {
  const d = new Date(tsStr);
  if (gran === 'year') {
    return d.getFullYear().toString();
  }
  if (gran === 'month') {
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
  }
  const tmp = new Date(d);
  tmp.setUTCHours(0, 0, 0, 0);
  tmp.setUTCDate(tmp.getUTCDate() + 4 - (tmp.getUTCDay() || 7));
  const yearStart = new Date(Date.UTC(tmp.getUTCFullYear(), 0, 1));
  const weekNum = Math.ceil((((tmp - yearStart) / 86400000) + 1) / 7);
  return `${tmp.getUTCFullYear()}-W${String(weekNum).padStart(2, '0')}`;
}

function worstStatus(runs) {
  const attemptedRuns = runs.filter(r => r.status !== 'SKIPPED');
  if (attemptedRuns.length === 0) return 'SKIPPED';
  if (attemptedRuns.some(r => r.status === 'FAILURE')) return 'FAILURE';
  if (attemptedRuns.some(r => r.status === 'WARNING')) return 'WARNING';
  return 'SUCCESS';
}

function statusColor(status) {
  if (status === 'FAILURE') return '#ef4444';
  if (status === 'WARNING') return '#f59e0b';
  if (status === 'SKIPPED') return '#38bdf8';
  return '#22c55e';
}

function buildTrendPanels(gran) {
  _currentGran = ['week', 'month', 'year'].includes(gran) ? gran : 'month';
  const container = document.getElementById('trend-panels');

  if (typeof Chart === 'undefined') {
    document.getElementById('trends-section-label').style.display = 'none';
    setTrustedHtml(container,
      '<p style="color:var(--warning);font-family:var(--mono);font-size:12px;' +
      'padding:0 0 1.5rem;border-left:2px solid var(--warning);padding-left:10px">' +
      'Trend charts unavailable — the packaged Chart.js asset could not be loaded.' +
      '</p>');
    return;
  }

  for (const chart of _chartInstances.values()) {
    chart.destroy();
  }
  _chartInstances = new Map();
  container.replaceChildren();

  if (!_allTrendRuns.length) {
    setTrustedHtml(
      container,
      '<p style="color:var(--muted);font-family:var(--mono);font-size:12px;padding:1rem 0">No run history available for trend charts.</p>',
    );
    return;
  }

  const byDef = groupRowsBy(_allTrendRuns, r => r.backup_definition);

  for (const [defName, runs] of [...byDef.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const byPeriod = new Map();
    for (const r of runs) {
      const key = periodKey(r.run_started_at, _currentGran);
      const bucket = byPeriod.get(key);
      if (bucket) {
        bucket.push(r);
      } else {
        byPeriod.set(key, [r]);
      }
    }

    const labels = [...byPeriod.keys()].sort();
    const fullSizes = [];
    const fullPointColors = [];
    const fullPointRadii = [];
    const fullPointBorder = [];
    const fullPointBorderW = [];
    let lastFullSize = null;
    for (const key of labels) {
      const periodRuns = byPeriod.get(key) || [];
      const fullRuns = periodRuns.filter(
        r => r.backup_type === 'FULL' && finiteNonNegativeNumber(r.archive_size_bytes) != null,
      );
      if (fullRuns.length > 0) {
        lastFullSize = finiteNonNegativeNumber(fullRuns[fullRuns.length - 1].archive_size_bytes);
        const worst = worstStatus(fullRuns);
        fullSizes.push(lastFullSize);
        fullPointColors.push(statusColor(worst));
        fullPointRadii.push(worst === 'FAILURE' ? 9 : worst === 'WARNING' ? 6 : 4);
        fullPointBorder.push(worst === 'FAILURE' ? '#fff' : 'transparent');
        fullPointBorderW.push(worst === 'FAILURE' ? 2 : 0);
      } else {
        fullSizes.push(lastFullSize);
        fullPointColors.push('transparent');
        fullPointRadii.push(0);
        fullPointBorder.push('transparent');
        fullPointBorderW.push(0);
      }
    }

    const incrSizes = [];
    const incrPointColors = [];
    const incrPointRadii = [];
    const incrPointBorder = [];
    const incrPointBorderW = [];
    for (const key of labels) {
      const periodRuns = byPeriod.get(key) || [];
      const incrRuns = periodRuns.filter(
        r => r.backup_type !== 'FULL' && finiteNonNegativeNumber(r.archive_size_bytes) != null,
      );
      if (incrRuns.length > 0) {
        const sum = incrRuns.reduce(
          (total, run) => total + numberValue(run.archive_size_bytes),
          0,
        );
        const worst = worstStatus(incrRuns);
        incrSizes.push(sum);
        incrPointColors.push(statusColor(worst));
        incrPointRadii.push(worst === 'FAILURE' ? 9 : worst === 'WARNING' ? 6 : 4);
        incrPointBorder.push(worst === 'FAILURE' ? '#fff' : 'transparent');
        incrPointBorderW.push(worst === 'FAILURE' ? 2 : 0);
      } else {
        incrSizes.push(null);
        incrPointColors.push('transparent');
        incrPointRadii.push(0);
        incrPointBorder.push('transparent');
        incrPointBorderW.push(0);
      }
    }

    const failureCount = labels.filter(
      key => worstStatus(byPeriod.get(key) || []) === 'FAILURE',
    ).length;
    const failureBadge = failureCount > 0
      ? `<span class="trend-failure-badge">✗ ${failureCount} failure${failureCount > 1 ? 's' : ''}</span>`
      : '';

    const panelId = `chart-${defName.replace(/\W/g, '_')}`;
    const panel = document.createElement('div');
    panel.className = 'trend-panel';
    setTrustedHtml(panel, `
      <div class="trend-panel-header">
        <span class="def-name">${escapeHtml(defName)}</span>
        ${failureBadge}
        <span class="trend-meta">${labels.length} ${gran}${labels.length !== 1 ? 's' : ''}</span>
      </div>
      <div class="trend-chart-wrap">
        <canvas id="${panelId}"></canvas>
      </div>
      <div class="trend-legend">
        <div class="trend-legend-item"><span style="display:inline-block;width:22px;height:2px;background:#6366f1;vertical-align:middle;margin-right:5px"></span>FULL (carry-forward)</div>
        <div class="trend-legend-item"><div class="legend-dot" style="background:#06b6d4"></div>DIFF/INCR sum</div>
        <div class="trend-legend-item"><div class="legend-dot" style="background:#f59e0b"></div>warning</div>
        <div class="trend-legend-item"><div class="legend-dot" style="background:#ef4444;border:2px solid #fff;box-sizing:border-box"></div>failure</div>
        <span style="margin-left:auto;color:var(--muted)">hover for details</span>
      </div>`);
    container.appendChild(panel);

    const ctx = document.getElementById(panelId).getContext('2d');
    const chart = new Chart(ctx, {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'FULL (carry-forward)',
            data: fullSizes,
            borderColor: '#6366f1',
            borderWidth: 2,
            pointBackgroundColor: fullPointColors,
            pointBorderColor: fullPointBorder,
            pointBorderWidth: fullPointBorderW,
            pointRadius: fullPointRadii,
            pointHoverRadius: fullPointRadii.map(radius => radius > 0 ? radius + 2 : 0),
            stepped: 'before',
            fill: {
              target: 'origin',
              above: 'rgba(99,102,241,0.06)',
            },
            spanGaps: true,
          },
          {
            label: 'DIFF/INCR sum',
            data: incrSizes,
            borderColor: 'transparent',
            borderWidth: 0,
            showLine: false,
            pointBackgroundColor: incrPointColors,
            pointBorderColor: incrPointBorder,
            pointBorderWidth: incrPointBorderW,
            pointRadius: incrPointRadii,
            pointHoverRadius: incrPointRadii.map(radius => radius > 0 ? radius + 2 : 0),
            spanGaps: false,
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#1e2333',
            borderColor: '#2a3045',
            borderWidth: 1,
            titleColor: '#e2e8f0',
            bodyColor: '#94a3b8',
            titleFont: { family: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace', size: 11 },
            bodyFont:  { family: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace', size: 11 },
            mode: 'index',
            intersect: false,
            callbacks: {
              title: items => items[0].label,
              label: item => {
                const key = labels[item.dataIndex];
                const periodRuns = byPeriod.get(key) || [];
                if (item.datasetIndex === 0) {
                  const fullRuns = periodRuns.filter(r => r.backup_type === 'FULL');
                  if (item.raw == null) return null;
                  const suffix = fullRuns.length > 0 ? '' : ' (carried fwd)';
                  return `FULL: ${fmtBytes(item.raw)}${suffix}`;
                }
                const incrRuns = periodRuns.filter(r => r.backup_type !== 'FULL');
                if (item.raw == null || incrRuns.length === 0) return null;
                return `DIFF/INCR: ${fmtBytes(item.raw)} · ${incrRuns.length} run${incrRuns.length > 1 ? 's' : ''}`;
              },
              afterLabel: item => {
                if (item.datasetIndex !== 0) return null;
                const key = labels[item.dataIndex];
                const periodRuns = byPeriod.get(key) || [];
                const worst = worstStatus(periodRuns);
                const lines = [`Status: ${worst}`];
                const failures = periodRuns.filter(r => r.status === 'FAILURE');
                if (failures.length) {
                  lines.push(`⚠ ${failures.length} failed run${failures.length > 1 ? 's' : ''}`);
                }
                const types = [...new Set(periodRuns.map(r => r.backup_type))].join(', ');
                lines.push(`${periodRuns.length} run${periodRuns.length > 1 ? 's' : ''} (${types})`);
                return lines;
              }
            }
          }
        },
        scales: {
          x: {
            grid: { color: '#2a3045' },
            ticks: {
              color: '#64748b',
              font: { family: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace', size: 10 },
              maxRotation: 45,
            }
          },
          y: {
            grid: { color: '#2a3045' },
            ticks: {
              color: '#64748b',
              font: { family: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace', size: 10 },
              callback: value => fmtBytes(value),
            },
            beginAtZero: false,
          }
        }
      }
    });
    _chartInstances.set(panelId, chart);
  }
}

/* ── recent-run table ───────────────────────────────────────────── */

function restoreLinkForRun(run) {
  const url = buildDashboardUrl(DASHBOARD_VIEW_PAGES['restore-tests'], { backupId: run.id });
  const label = `View restore-test details for ${run.backup_definition} ${run.backup_type} backup started ${fmtTs(run.run_started_at)}`;
  return {
    url: escapeHtml(url),
    label: escapeHtml(label),
  };
}

function buildRunRow(r) {
  const hasFail = numberValue(r.inodes_failed) > 0;
  const rowClass = hasFail ? 'has-failures' : '';
  const safeErrorSummary = escapeHtml(r.error_summary);
  const statusClass = normalizeStatus(r.status);
  const restoreLink = restoreLinkForRun(r);
  const detailCell = r.error_summary
    ? `<div class="detail-summary ${statusClass}" title="${safeErrorSummary}">${safeErrorSummary}</div>`
    : `<span style="color:var(--faint);font-size:11px;font-family:var(--mono)">—</span>`;

  return `<tr class="${rowClass}">
    <td class="ts">${escapeHtml(fmtTs(r.run_started_at))}</td>
    <td>${typeBadge(r.backup_type)}</td>
    <td>${statusPill(r.status)}</td>
    <td class="duration" title="dar: ${escapeHtml(fmtDuration(r.dar_duration_secs))} · verify: ${escapeHtml(fmtDuration(r.verify_duration_secs))} · par2: ${escapeHtml(fmtDuration(r.par2_duration_secs))}">${escapeHtml(fmtDuration(r.duration_secs))}</td>
    <td class="size">${escapeHtml(fmtBytes(r.archive_size_bytes))}</td>
    <td>${inodeCell(r.inodes_saved, r.inodes_failed)}</td>
    <td title="inodes not saved (unchanged)" style="font-family:var(--mono);font-size:12px;color:var(--muted)">${escapeHtml(fmtCount(r.inodes_not_saved))}</td>
    <td title="inodes excluded by filters" style="font-family:var(--mono);font-size:12px;color:var(--muted)">${escapeHtml(fmtCount(r.inodes_excluded))}</td>
    <td class="phases">
      <div class="phase">${chk(r.prereq_status == null ? null : r.prereq_status === 'SUCCESS' ? 1 : 0)}<span>pre</span></div>
      <div class="phase">${chk(r.verify_passed)}<span>verify</span></div>
      <a class="phase phase-link" href="${restoreLink.url}" title="View restore-test details for this backup" aria-label="${restoreLink.label}">${chk(r.restore_test_passed)}<span>restore</span></a>
      <div class="phase">${chk(r.catalog_updated)}<span>catalog</span></div>
      <div class="phase">${chk(r.par2_passed)}<span>par2</span></div>
      <div class="phase">${chk(r.postreq_status == null ? null : r.postreq_status === 'SUCCESS' ? 1 : 0)}<span>post</span></div>
    </td>
    <td class="detail-cell">${detailCell}</td>
  </tr>`;
}

function buildFocusedBackupDetail(run) {
  const failedPhase = run.failed_phase ? escapeHtml(run.failed_phase) : '—';
  const darExitCode = run.dar_exit_code != null ? escapeHtml(run.dar_exit_code) : '—';
  const referenceArchive = run.reference_archive_name
    ? escapeHtml(run.reference_archive_name)
    : '—';
  const hasSummary = Boolean(run.error_summary);
  const summary = hasSummary
    ? escapeHtml(run.error_summary)
    : 'No warning or error details were recorded.';
  return `
    <div class="focus-detail-header">
      <span class="focus-detail-title">Backup details</span>
      ${statusPill(run.status)}
    </div>
    <div class="focus-detail-meta">Failed phase: ${failedPhase} · DAR exit code: ${darExitCode} · Reference archive: ${referenceArchive}</div>
    <div class="focus-detail-message${hasSummary ? '' : ' muted'}">${summary}</div>`;
}

function buildDefSection(defName, runs, metaLabel = null) {
  const lastRun = runs[0];
  const anyFailed = runs.some(r => numberValue(r.inodes_failed) > 0);
  const totalFailedInDef = runs.reduce(
    (total, run) => total + numberValue(run.inodes_failed),
    0,
  );
  const failedBadge = anyFailed
    ? `<span style="font-size:11px;color:var(--warning);font-family:var(--mono);margin-left:4px" title="failed inodes in last ${runs.length} runs">⚠ ${totalFailedInDef} failed inodes</span>`
    : '';
  const rows = runs.map(buildRunRow).join('');
  const sectionMeta = metaLabel || `last ${runs.length} run${runs.length !== 1 ? 's' : ''}`;

  return `
    <div class="def-section">
      <div class="def-header">
        <span class="def-name">${escapeHtml(defName)}</span>
        ${lastRun ? typeBadge(lastRun.backup_type) : ''}
        ${failedBadge}
        <span class="def-meta">${escapeHtml(sectionMeta)}</span>
      </div>
      <div class="run-table-scroll">
      <table class="run-table">
        <thead><tr>
          <th>Started (${escapeHtml(localTzAbbr())})</th>
          <th>Type</th>
          <th>Status</th>
          <th title="Total · hover for breakdown">Duration</th>
          <th>Archive size</th>
          <th>Inodes saved / failed</th>
          <th title="Files unchanged since last backup">Not saved</th>
          <th title="Excluded by filters">Excluded</th>
          <th>Phases</th>
          <th>Details</th>
        </tr></thead>
        <tbody>${rows}</tbody>
      </table>
      </div>
    </div>`;
}

/* ── main load ──────────────────────────────────────────────────── */

function focusedStatusClass(status) {
  return ['SUCCESS', 'WARNING', 'SKIPPED', 'FAILURE'].includes(status)
    ? status
    : 'UNKNOWN';
}

function setFocusedLayout(focus) {
  document.querySelectorAll('.selection-only').forEach(element => {
    element.hidden = focus.present;
  });
  document.getElementById('focus-banner').style.display = focus.present ? 'flex' : 'none';
  if (!focus.present) return;
  document.getElementById('focus-title').textContent = focus.invalid
    ? 'Invalid backup link'
    : `Backup #${focus.id}`;
  document.getElementById('focus-meta').textContent = 'Focused backup overview';
}

function updateFocusHeading(run) {
  document.getElementById('focus-title').textContent =
    `${run.backup_definition} · ${run.backup_type} · ${fmtTs(run.run_started_at)}`;
  document.getElementById('focus-meta').textContent =
    run.archive_name || 'no archive produced';
}

function showOverviewEmptyState(title, message) {
  document.getElementById('summary-cards').style.display = 'none';
  document.getElementById('summary-cards').replaceChildren();
  document.getElementById('focused-backup-detail').style.display = 'none';
  document.getElementById('focused-backup-detail').replaceChildren();
  document.getElementById('recent-runs-label').style.display = 'none';
  document.getElementById('definitions').replaceChildren();
  document.getElementById('trends-section-label').style.display = 'none';
  document.getElementById('trend-panels').style.display = 'none';
  document.getElementById('trend-panels').replaceChildren();
  document.getElementById('empty-state-title').textContent = title;
  document.getElementById('empty-state-message').textContent = message;
  document.getElementById('empty-state').style.display = 'block';
  document.getElementById('loading').style.display = 'none';
  document.getElementById('content').style.display = 'block';
}

function renderFocusedBackup(run) {
  const detail = document.getElementById('focused-backup-detail');
  detail.className = `focus-detail ${focusedStatusClass(run.status)}`;
  setTrustedHtml(detail, buildFocusedBackupDetail(run));
  detail.style.display = 'block';
  document.getElementById('empty-state').style.display = 'none';
  document.getElementById('summary-cards').style.display = 'none';
  document.getElementById('summary-cards').replaceChildren();
  document.getElementById('trends-section-label').style.display = 'none';
  document.getElementById('trend-panels').style.display = 'none';
  document.getElementById('trend-panels').replaceChildren();
  document.getElementById('recent-runs-label').style.display = 'flex';
  document.getElementById('recent-runs-label').textContent = 'Selected backup';
  setTrustedHtml(
    document.getElementById('definitions'),
    buildDefSection(
      run.backup_definition,
      [run],
      'focused backup',
    ),
  );
  updateFocusHeading(run);
  document.getElementById('last-updated').textContent =
    'updated ' + new Date().toLocaleTimeString() + ' ' + localTzAbbr();
  document.getElementById('loading').style.display = 'none';
  document.getElementById('content').style.display = 'block';
}

function refreshDashboardNavigation() {
  const focus = parseBackupFocus();
  const overview = document.getElementById('nav-overview');
  const restore = document.getElementById('nav-restore-tests');
  const verifyArchive = document.getElementById('nav-verify-archive');
  const focusBack = document.getElementById('focus-back');
  const focusAll = document.getElementById('focus-all');
  if (overview) {
    overview.href = buildDashboardUrl(
      DASHBOARD_VIEW_PAGES.overview,
      { keepBackupId: focus.present },
    );
  }
  if (restore) {
    restore.href = buildDashboardUrl(
      DASHBOARD_VIEW_PAGES['restore-tests'],
      { keepBackupId: focus.present },
    );
  }
  if (verifyArchive) {
    verifyArchive.href = buildDashboardUrl(
      DASHBOARD_VIEW_PAGES['verify-archive'],
      { backupId: null },
    );
  }
  if (focusBack) {
    focusBack.href = buildDashboardUrl(
      DASHBOARD_VIEW_PAGES['restore-tests'],
      { backupId: focus.id },
    );
  }
  if (focusAll) {
    focusAll.href = buildDashboardUrl(
      DASHBOARD_VIEW_PAGES.overview,
      { backupId: null },
    );
  }
}

async function loadAll() {
  const focus = parseBackupFocus();
  setFocusedLayout(focus);
  refreshDashboardNavigation();
  document.getElementById('loading').style.display = 'block';
  document.getElementById('content').style.display = 'none';
  document.getElementById('error-msg').style.display = 'none';

  try {
    if (focus.invalid) {
      showOverviewEmptyState(
        'Invalid backup link',
        'The backup_id value must be a positive integer.',
      );
      return;
    }
    if (focus.present) {
      syncCurrentDashboardUrl({ keepBackupId: true });
      refreshDashboardNavigation();
      const rows = await query(
        buildFocusedBackupSql(focus.id),
        buildFocusedSqlParams(focus.id),
      );
      if (rows.length === 0) {
        showOverviewEmptyState(
          'Backup not found or no longer active',
          `No active backup with ID ${focus.id} exists in this database.`,
        );
        return;
      }
      renderFocusedBackup(rows[0]);
      return;
    }

    await populateDefDropdown();

    const state = readDashboardFilterState();
    syncCurrentDashboardUrl({ backupId: null });
    refreshDashboardNavigation();

    const limitClause = buildRunLimitClause(state, 'b', 'b2');
    const recentPredicates = buildBackupFilterPredicates(state, 'b');
    const recentSql = `
      SELECT b.*
      FROM backup_runs b
      WHERE 1=1
        ${limitClause ? `AND ${limitClause}` : ''}
        ${recentPredicates.map(clause => `AND ${clause}`).join('\n        ')}
      ORDER BY b.backup_definition, b.run_started_at DESC, b.id DESC
    `;

    const trendWhere = buildBackupFilterPredicates(state, '').join(' AND ');
    const trendSql = `
      SELECT id, run_started_at, backup_definition, backup_type,
             archive_size_bytes, status, inodes_saved, inodes_failed
      FROM backup_runs
      ${trendWhere ? 'WHERE ' + trendWhere : ''}
      ORDER BY backup_definition, run_started_at ASC
    `;

    const recentParams = {
      ...buildFilterSqlParams(state),
      ...buildRunLimitSqlParams(state),
    };
    const [recentRows, trendRows] = await Promise.all([
      query(recentSql, recentParams),
      query(trendSql, buildFilterSqlParams(state)),
    ]);

    document.getElementById('empty-state').style.display = 'none';
    document.getElementById('focused-backup-detail').style.display = 'none';
    document.getElementById('summary-cards').style.display = 'grid';
    document.getElementById('trends-section-label').style.display = 'flex';
    document.getElementById('trend-panels').style.display = 'grid';
    setTrustedHtml(
      document.getElementById('summary-cards'),
      buildSummaryCards(recentRows, trendRows),
    );
    _allTrendRuns = trendRows;
    buildTrendPanels(_currentGran);

    const grouped = groupRowsBy(recentRows, row => row.backup_definition);

    setTrustedHtml(
      document.getElementById('definitions'),
      [...grouped.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, runs]) => buildDefSection(name, runs))
      .join(''),
    );

    const limitLabel = state.runs != null ? `last ${state.runs} runs` : 'all runs';
    const defLabel = state.definition ? ` · ${state.definition}` : '';
    const typeLabel = state.backupType ? ` · ${state.backupType}` : '';
    const fromValue = document.getElementById('filter-from')?.value || '';
    const toValue = document.getElementById('filter-to')?.value || '';
    const fromLabel = state.timeRange.from ? ` · from ${fromValue}` : '';
    const toLabel = state.timeRange.to ? ` · to ${toValue}` : '';
    document.getElementById('recent-runs-label').textContent =
      `Recent runs (${limitLabel}${defLabel}${typeLabel}${fromLabel}${toLabel})`;

    document.getElementById('last-updated').textContent =
      'updated ' + new Date().toLocaleTimeString() + ' ' + localTzAbbr();

    document.getElementById('loading').style.display = 'none';
    document.getElementById('content').style.display = 'block';
  } catch (err) {
    console.error('Could not load dashboard data', err);
    document.getElementById('loading').style.display = 'none';
    document.getElementById('error-msg').style.display = 'block';
    showDashboardError(
      'error-msg',
      'Could not load data',
      err,
      'Make sure the dashboard is served from the Datasette origin, or enter a reachable Datasette URL and refresh.',
    );
  }
}

document.getElementById('refresh-btn')?.addEventListener('click', loadAll);

document.querySelectorAll('.gran-btn').forEach(button => {
  button.addEventListener('click', () => {
    document.querySelectorAll('.gran-btn').forEach(item => item.classList.remove('active'));
    button.classList.add('active');
    buildTrendPanels(button.dataset.gran);
  });
});

async function initializeDashboard() {
  applyDashboardConnectionParams();
  configureDashboardControls(loadAll);
  document.getElementById('config-bar').addEventListener('input', refreshDashboardNavigation);
  document.getElementById('config-bar').addEventListener('change', refreshDashboardNavigation);
  await populateDefDropdown({ useUrlDefinition: true });
  applyDashboardFilterParams();
  refreshDashboardNavigation();
  await loadAll();
}

initializeDashboard();
