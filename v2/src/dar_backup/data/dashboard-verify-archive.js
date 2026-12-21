/* SPDX-License-Identifier: GPL-3.0-or-later */

async function detectVerificationTables() {
  const rows = await query(
    `SELECT name
     FROM sqlite_master
     WHERE type = 'table'
       AND name IN ('verification_runs', 'restore_test_samples', 'restore_test_fail_reasons')`
  );
  return new Set(rows.map(row => row.name));
}

function buildVerificationSummaryCards(runs) {
  const total = runs.length;
  const successful = runs.filter(run => run.status === 'SUCCESS').length;
  const warnings = runs.filter(run => run.status === 'WARNING').length;
  const failures = runs.filter(run => run.status === 'FAILURE').length;
  const recorded = runs.filter(run => run.restore_test_passed === 1 || run.restore_test_passed === 0);
  const restorePassed = recorded.filter(run => run.restore_test_passed === 1).length;
  const restoreRate = recorded.length
    ? Math.round(restorePassed * 100 / recorded.length)
    : null;
  const restoreRateText = restoreRate == null ? 'N/A' : `${restoreRate}%`;
  const restoreRateClass = restoreRate == null ? 'neutral' : restoreRate >= 95 ? 'ok' : restoreRate >= 80 ? 'warn' : 'fail';
  const restoredFiles = runs.reduce((sum, run) => sum + numberValue(run.restore_test_files_passed), 0);
  const unavailableSlices = runs.reduce((sum, run) => sum + numberValue(run.restore_test_slices_unavailable), 0);

  return `
    <div class="summary-card">
      <div class="label">Archive verifications</div>
      <div class="value neutral">${total}</div>
      <div class="sub">${successful} success · ${warnings} warning · ${failures} failure</div>
    </div>
    <div class="summary-card">
      <div class="label">Integrity passed</div>
      <div class="value ${failures === 0 ? 'ok' : 'warn'}">${runs.filter(run => run.integrity_passed === 1).length}</div>
      <div class="sub">of ${total} selected verification runs</div>
    </div>
    <div class="summary-card">
      <div class="label">Restore pass rate</div>
      <div class="value ${restoreRateClass}">${restoreRateText}</div>
      <div class="sub">${recorded.length ? `${restorePassed} of ${recorded.length} recorded outcomes` : 'no recorded outcomes'}</div>
    </div>
    <div class="summary-card">
      <div class="label">Restored file comparisons</div>
      <div class="value neutral">${restoredFiles}</div>
      <div class="sub">passed across selected verification runs</div>
    </div>
    <div class="summary-card">
      <div class="label">Unavailable slices</div>
      <div class="value ${unavailableSlices > 0 ? 'warn' : 'ok'}">${unavailableSlices}</div>
      <div class="sub">excluded by restore-test filters</div>
    </div>`;
}

function coverageText(run) {
  if (run.restore_test_slices_total == null) return '';
  const verified = numberValue(run.restore_test_slices_verified);
  const total = numberValue(run.restore_test_slices_total);
  let text = `${verified}/${total} slices verified`;
  if (numberValue(run.restore_test_slices_unavailable) > 0) {
    const unavailable = parseSliceNumbers(run.restore_test_unavailable_slice_numbers);
    text += unavailable.length
      ? ` · unavailable: ${unavailable.join(', ')}`
      : ` · unavailable: ${numberValue(run.restore_test_slices_unavailable)}`;
  }
  return ` · ${text}`;
}

function buildRestoredFileRows(samples) {
  return samples.map(sample => {
    const safePath = escapeHtml(sample.file_path);
    const safeReason = escapeHtml(sample.fail_reason || '');
    const safeDetail = escapeHtml(sample.fail_detail || '');
    const reasonCell = safeReason
      ? `<span class="sample-reason">${safeReason}</span>`
      : '<span class="muted">—</span>';
    const detailCell = safeDetail
      ? `<div class="sample-detail" title="${safeDetail}">${safeDetail}</div>`
      : '<span class="muted">—</span>';
    return `<tr>
      <td>${sampleResultPill(sample.result)}</td>
      <td><div class="sample-path">${safePath}</div></td>
      <td class="size">${escapeHtml(fmtBytes(sample.file_size_bytes))}</td>
      <td>${reasonCell}</td>
      <td>${detailCell}</td>
      <td class="ts">${escapeHtml(fmtTs(sample.tested_at))}</td>
    </tr>`;
  }).join('');
}

function emptyRestoredFilesMessage(run, samplesAvailable) {
  if (!samplesAvailable) {
    return 'Per-file restored-file rows are unavailable in this database.';
  }
  const selected = numberValue(run.restore_test_files_selected);
  if (selected > 0) {
    return `The run recorded ${selected} restored file comparison(s), but no per-file rows are available.`;
  }
  if (run.restore_test_passed == null) {
    return 'Restore testing was not attempted for this verification run.';
  }
  return 'No files were selected for restore comparison.';
}

function buildVerificationBlock(run, samples, samplesAvailable) {
  const selected = numberValue(run.restore_test_files_selected);
  const passed = numberValue(run.restore_test_files_passed);
  const failed = numberValue(run.restore_test_files_failed);
  const skipped = numberValue(run.restore_test_files_skipped);
  const counts = `${selected} selected · ${passed} PASS · ${failed} FAIL · ${skipped} SKIP${coverageText(run)}`;
  const archiveName = run.archive_name || 'unknown archive';
  const reason = run.restore_test_reason_code
    ? `<span class="restore-counts">${escapeHtml(run.restore_test_reason_code)}</span>`
    : '';
  const summary = run.error_summary
    ? `<div class="focus-detail-message">${escapeHtml(run.error_summary)}</div>`
    : '';
  let sampleContent = '';
  if (samples.length > 0) {
    sampleContent = `
      <div class="sample-table-scroll">
        <table class="sample-table">
          <thead><tr>
            <th>Result</th>
            <th>File path</th>
            <th>Size</th>
            <th>Failure reason</th>
            <th>Detail</th>
            <th>Tested (${escapeHtml(localTzAbbr())})</th>
          </tr></thead>
          <tbody>${buildRestoredFileRows(samples)}</tbody>
        </table>
      </div>`;
  } else {
    sampleContent = `<div class="restore-empty">${escapeHtml(emptyRestoredFilesMessage(run, samplesAvailable))}</div>`;
  }
  const totalSamples = numberValue(run.samples_total);
  const limitNote = samples.length < totalSamples
    ? `<div class="sample-limit-note">Showing ${samples.length} of ${totalSamples} restored file rows. Increase Max restored files / verification or select All to see more.</div>`
    : '';
  return `
    <div class="backup-restore-block">
      <div class="backup-restore-header">
        <div class="backup-restore-title">
          <span class="ts">${escapeHtml(fmtTs(run.started_at))}</span>
          ${typeBadge(run.archive_type)}
          ${statusPill(run.status)}
          ${restoreResultPill(run.restore_test_passed)}
          <span class="archive-name" title="${escapeHtml(run.archive_path || archiveName)}">${escapeHtml(archiveName)}</span>
        </div>
        <span class="restore-counts">${escapeHtml(counts)}</span>
        ${reason}
      </div>
      <div class="focus-detail-meta">
        Duration: ${escapeHtml(fmtDuration(run.duration_secs))}
        · Integrity: ${chk(run.integrity_passed)}
        · PREREQ: ${chk(run.prereq_status == null ? null : run.prereq_status === 'SUCCESS' ? 1 : 0)}
        · POSTREQ: ${chk(run.postreq_status == null ? null : run.postreq_status === 'SUCCESS' ? 1 : 0)}
      </div>
      ${summary}
      ${sampleContent}
      ${limitNote}
    </div>`;
}

function buildVerificationSections(runs, samples, samplesAvailable) {
  const samplesByRun = groupRowsBy(samples, sample => sample.verification_id);
  const grouped = groupRowsBy(runs, run => run.backup_definition);
  return [...grouped.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([definition, definitionRuns]) => {
      const blocks = definitionRuns
        .map(run => buildVerificationBlock(
          run,
          samplesByRun.get(String(run.id)) || [],
          samplesAvailable,
        ))
        .join('');
      return `
        <div class="def-section">
          <div class="def-header">
            <span class="def-name">${escapeHtml(definition)}</span>
            <span class="def-meta">${definitionRuns.length} selected verification${definitionRuns.length === 1 ? '' : 's'}</span>
          </div>
          ${blocks}
        </div>`;
    }).join('');
}

function showPageEmptyState(title, message) {
  document.getElementById('summary-cards').replaceChildren();
  document.getElementById('verification-results').replaceChildren();
  document.getElementById('verification-runs-label').style.display = 'none';
  document.getElementById('empty-state-title').textContent = title;
  document.getElementById('empty-state-message').textContent = message;
  document.getElementById('empty-state').style.display = 'block';
  document.getElementById('loading').style.display = 'none';
  document.getElementById('content').style.display = 'block';
}

function showOptionalEmptyState(title, message) {
  const element = document.getElementById('empty-state');
  if (!title) {
    element.style.display = 'none';
    return;
  }
  document.getElementById('empty-state-title').textContent = title;
  document.getElementById('empty-state-message').textContent = message;
  element.style.display = 'block';
}

function refreshVerifyArchiveNavigation() {
  const overview = document.getElementById('nav-overview');
  const restore = document.getElementById('nav-restore-tests');
  const verify = document.getElementById('nav-verify-archive');
  if (overview) overview.href = buildDashboardUrl(DASHBOARD_VIEW_PAGES.overview, { backupId: null });
  if (restore) restore.href = buildDashboardUrl(DASHBOARD_VIEW_PAGES['restore-tests'], { backupId: null });
  if (verify) verify.href = buildDashboardUrl(DASHBOARD_VIEW_PAGES['verify-archive'], { backupId: null });
}

async function loadVerifyArchiveRuns() {
  document.getElementById('loading').style.display = 'block';
  document.getElementById('content').style.display = 'none';
  document.getElementById('error-msg').style.display = 'none';
  try {
    const state = readDashboardFilterState();
    syncCurrentDashboardUrl({ backupId: null });
    refreshVerifyArchiveNavigation();
    const tables = await detectVerificationTables();
    if (!tables.has('verification_runs')) {
      showPageEmptyState(
        'No archive verification metrics are available in this database',
        'No verification_runs table exists. Upgrade dar-backup and run --verify-archive with metrics enabled.',
      );
      return;
    }
    const samplesAvailable = tables.has('restore_test_samples');
    const selectionParams = buildSelectionSqlParams(state);
    const runs = await query(
      buildVerificationRunsSql(state, samplesAvailable),
      selectionParams,
    );
    if (runs.length === 0) {
      showPageEmptyState(
        'No archive verifications match the current selection',
        'Adjust the definition, archive type, run limit, date range, or phase filters.',
      );
      return;
    }
    let samples = [];
    if (samplesAvailable) {
      samples = await query(
        buildVerificationSamplesSql(
          state,
          state.maxSamples,
          tables.has('restore_test_fail_reasons'),
        ),
        {
          ...selectionParams,
          ...buildSampleLimitSqlParams(state.maxSamples),
        },
      );
    }
    document.getElementById('verification-runs-label').style.display = 'flex';
    setTrustedHtml(
      document.getElementById('summary-cards'),
      buildVerificationSummaryCards(runs),
    );
    setTrustedHtml(
      document.getElementById('verification-results'),
      buildVerificationSections(runs, samples, samplesAvailable),
    );
    const anySamples = runs.some(run => numberValue(run.samples_total) > 0);
    if (!samplesAvailable) {
      showOptionalEmptyState(
        'Per-file restored-file rows are unavailable in this database',
        'Run-level verification outcomes are shown, but the restore_test_samples table is absent.',
      );
    } else if (!anySamples) {
      showOptionalEmptyState(
        'No per-file restored rows were recorded for the selected verification runs',
        'Run-level outcomes are available, but no linked file comparison rows were found.',
      );
    } else {
      showOptionalEmptyState(null, '');
    }
    document.getElementById('last-updated').textContent =
      'updated ' + new Date().toLocaleTimeString() + ' ' + localTzAbbr();
    document.getElementById('loading').style.display = 'none';
    document.getElementById('content').style.display = 'block';
  } catch (err) {
    console.error('Could not load archive verification data', err);
    document.getElementById('loading').style.display = 'none';
    document.getElementById('content').style.display = 'none';
    document.getElementById('error-msg').style.display = 'block';
    showDashboardError(
      'error-msg',
      'Could not load archive verification data',
      err,
      'Make sure the dashboard is served from the Datasette origin, or enter a reachable Datasette URL and refresh.',
    );
  }
}

async function refreshVerifyArchiveDashboard() {
  await populateDefDropdown({ tableName: 'verification_runs' });
  await loadVerifyArchiveRuns();
}

document.getElementById('refresh-btn')?.addEventListener(
  'click',
  refreshVerifyArchiveDashboard,
);

async function initializeVerifyArchiveDashboard() {
  applyDashboardConnectionParams();
  configureDashboardControls(refreshVerifyArchiveDashboard);
  document.getElementById('config-bar').addEventListener('input', refreshVerifyArchiveNavigation);
  document.getElementById('config-bar').addEventListener('change', refreshVerifyArchiveNavigation);
  await populateDefDropdown({
    useUrlDefinition: true,
    tableName: 'verification_runs',
  });
  applyDashboardFilterParams();
  refreshVerifyArchiveNavigation();
  await loadVerifyArchiveRuns();
}

initializeVerifyArchiveDashboard();
