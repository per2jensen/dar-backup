/* SPDX-License-Identifier: GPL-3.0-or-later */

/* ── schema detection and SQL builders ──────────────────────────── */

async function detectMetricsTables() {
  const rows = await query(
    `SELECT name
     FROM sqlite_master
     WHERE type = 'table'
       AND name IN ('backup_runs', 'restore_test_samples', 'restore_test_fail_reasons')`
  );
  return new Set(rows.map(row => row.name));
}

async function detectBackupRunColumns() {
  const rows = await query(
    `SELECT name FROM pragma_table_info('backup_runs')`
  );
  return new Set(rows.map(row => row.name));
}

/* ── summary and result rendering ───────────────────────────────── */

function buildRestoreSummaryCards(runs) {
  const totalBackups = runs.length;
  const passedRuns = runs.filter(run => run.restore_test_passed === 1).length;
  const failedRuns = runs.filter(run => run.restore_test_passed === 0).length;
  const recordedRuns = passedRuns + failedRuns;
  const noResultRuns = totalBackups - recordedRuns;
  const rate = recordedRuns > 0 ? Math.round(passedRuns * 100 / recordedRuns) : null;
  const rateText = rate == null ? 'N/A' : `${rate}%`;
  const rateClass = rate == null ? 'neutral' : rate >= 95 ? 'ok' : rate >= 80 ? 'warn' : 'fail';

  const samplesTotal = runs.reduce((sum, run) => sum + numberValue(run.samples_total), 0);
  const samplesPass = runs.reduce((sum, run) => sum + numberValue(run.samples_pass), 0);
  const samplesFail = runs.reduce((sum, run) => sum + numberValue(run.samples_fail), 0);
  const samplesSkip = runs.reduce((sum, run) => sum + numberValue(run.samples_skip), 0);
  const backupsWithFailedSamples = runs.filter(run => numberValue(run.samples_fail) > 0).length;
  const failedSampleClass = samplesFail > 0 ? 'fail' : 'ok';

  return `
    <div class="summary-card">
      <div class="label">Backups selected</div>
      <div class="value neutral">${totalBackups}</div>
      <div class="sub">${recordedRuns} with restore result · ${noResultRuns} not run</div>
    </div>
    <div class="summary-card">
      <div class="label">Restore-tested backups</div>
      <div class="value ${recordedRuns > 0 ? 'accent' : 'neutral'}">${recordedRuns}</div>
      <div class="sub">${passedRuns} passed · ${failedRuns} failed · ${noResultRuns} not run</div>
    </div>
    <div class="summary-card">
      <div class="label">Restore pass rate</div>
      <div class="value ${rateClass}">${rateText}</div>
      <div class="sub">${recordedRuns > 0 ? `${passedRuns} of ${recordedRuns} recorded outcomes` : 'no recorded outcomes'}</div>
    </div>
    <div class="summary-card">
      <div class="label">Recorded samples</div>
      <div class="value neutral">${samplesTotal}</div>
      <div class="sub">${samplesPass} PASS · ${samplesFail} FAIL · ${samplesSkip} SKIP</div>
    </div>
    <div class="summary-card">
      <div class="label">Failed samples</div>
      <div class="value ${failedSampleClass}">${samplesFail}</div>
      <div class="sub">${backupsWithFailedSamples} backup${backupsWithFailedSamples === 1 ? '' : 's'} affected</div>
    </div>
  `;
}

function buildSampleRows(samples) {
  return samples.map(sample => {
    const safePath = escapeHtml(sample.file_path);
    const safeReason = escapeHtml(sample.fail_reason || '');
    const safeDetail = escapeHtml(sample.fail_detail || '');
    const detailCell = safeDetail
      ? `<div class="sample-detail" title="${safeDetail}">${safeDetail}</div>`
      : '<span class="muted">—</span>';
    const reasonCell = safeReason
      ? `<span class="sample-reason">${safeReason}</span>`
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

function emptySampleMessage(run, samplesAvailable) {
  if (!samplesAvailable) {
    return 'Per-file restore-test sample rows are unavailable in this database.';
  }
  if (run.status === 'SKIPPED') {
    return 'Backup was skipped; restore testing did not run.';
  }
  if (run.restore_test_passed == null) {
    return 'Restore testing was not run for this backup. This is not a restore-test failure; testing may be disabled or no eligible files may have been available.';
  }
  const selectedFiles = run.restore_test_files_selected != null
    ? numberValue(run.restore_test_files_selected)
    : numberValue(run.files_verified);
  if (selectedFiles > 0) {
    return `The run recorded ${selectedFiles} selected file(s), but no per-file sample rows are available.`;
  }
  return run.restore_test_passed === 0
    ? 'Restore testing failed, but no per-file sample rows are available.'
    : 'Restore testing passed, but no per-file sample rows are available.';
}

function backupOverviewLinkForRun(run) {
  const url = buildDashboardUrl(DASHBOARD_VIEW_PAGES.overview, { backupId: run.id });
  return `<a class="backup-overview-link" href="${escapeHtml(url)}" title="View this backup and its full details in the backup overview">Backup overview →</a>`;
}

function buildBackupRestoreBlock(run, samples, samplesAvailable) {
  const samplesTotal = numberValue(run.samples_total);
  const samplesPass = numberValue(run.samples_pass);
  const samplesFail = numberValue(run.samples_fail);
  const samplesSkip = numberValue(run.samples_skip);
  const archiveName = run.archive_name || 'no archive produced';
  const hasRestoreCounts = run.restore_test_files_selected != null;
  const selectedFiles = hasRestoreCounts
    ? numberValue(run.restore_test_files_selected)
    : numberValue(run.files_verified);
  const passedFiles = hasRestoreCounts
    ? numberValue(run.restore_test_files_passed)
    : samplesPass;
  const failedFiles = hasRestoreCounts
    ? numberValue(run.restore_test_files_failed)
    : samplesFail;
  const skippedFiles = hasRestoreCounts
    ? numberValue(run.restore_test_files_skipped)
    : samplesSkip;
  const fileCounts = hasRestoreCounts
    ? `${selectedFiles} selected · ${passedFiles} PASS · ${failedFiles} FAIL · ${skippedFiles} SKIP`
    : samplesTotal > 0
      ? `${samplesTotal} recorded · ${samplesPass} PASS · ${samplesFail} FAIL · ${samplesSkip} SKIP`
      : 'No recorded samples';
  let coverage = '';
  if (run.restore_test_slices_total != null) {
    const verifiedSlices = numberValue(run.restore_test_slices_verified);
    const totalSlices = numberValue(run.restore_test_slices_total);
    coverage = ` · ${verifiedSlices}/${totalSlices} slices verified`;
    if (numberValue(run.restore_test_slices_unavailable) > 0) {
      const unavailable = parseSliceNumbers(run.restore_test_unavailable_slice_numbers);
      coverage += unavailable.length > 0
        ? ` · unavailable: ${unavailable.join(', ')}`
        : ` · unavailable: ${numberValue(run.restore_test_slices_unavailable)}`;
    }
  }
  const counts = `${fileCounts}${coverage}`;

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
          <tbody>${buildSampleRows(samples)}</tbody>
        </table>
      </div>`;
  } else {
    sampleContent = `<div class="restore-empty">${escapeHtml(emptySampleMessage(run, samplesAvailable))}</div>`;
  }

  const limitNote = samples.length < samplesTotal
    ? `<div class="sample-limit-note">Showing ${samples.length} of ${samplesTotal} recorded samples. Increase Max samples / backup or select All to see more.</div>`
    : '';

  return `
    <div class="backup-restore-block">
      <div class="backup-restore-header">
        <div class="backup-restore-title">
          <span class="ts">${escapeHtml(fmtTs(run.run_started_at))}</span>
          ${typeBadge(run.backup_type)}
          ${restoreResultPill(run.restore_test_passed)}
          <span class="archive-name" title="${escapeHtml(archiveName)}">${escapeHtml(archiveName)}</span>
        </div>
        <span class="restore-counts">${escapeHtml(counts)}</span>
        ${backupOverviewLinkForRun(run)}
      </div>
      ${sampleContent}
      ${limitNote}
    </div>`;
}

function buildRestoreSections(runs, samples, samplesAvailable) {
  const samplesByBackup = groupRowsBy(samples, sample => sample.backup_id);
  const grouped = groupRowsBy(runs, run => run.backup_definition);

  return [...grouped.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([definition, definitionRuns]) => {
      const blocks = definitionRuns
        .map(run => buildBackupRestoreBlock(
          run,
          samplesByBackup.get(String(run.id)) || [],
          samplesAvailable,
        ))
        .join('');
      return `
        <div class="def-section">
          <div class="def-header">
            <span class="def-name">${escapeHtml(definition)}</span>
            ${definitionRuns[0] ? typeBadge(definitionRuns[0].backup_type) : ''}
            <span class="def-meta">${definitionRuns.length} selected backup${definitionRuns.length === 1 ? '' : 's'}</span>
          </div>
          ${blocks}
        </div>`;
    }).join('');
}

/* ── focused mode and page state ────────────────────────────────── */

function setFocusedLayout(focus) {
  document.querySelectorAll('.selection-only').forEach(element => {
    element.hidden = focus.present;
  });
  document.getElementById('focus-banner').style.display = focus.present ? 'flex' : 'none';
  if (!focus.present) return;

  const title = document.getElementById('focus-title');
  if (focus.invalid) {
    title.textContent = 'Invalid backup link';
  } else {
    title.textContent = `Backup #${focus.id}`;
  }
  document.getElementById('focus-meta').textContent = 'Focused restore-test view';
}

function showPageEmptyState(title, message) {
  document.getElementById('summary-cards').replaceChildren();
  document.getElementById('restore-results').replaceChildren();
  document.getElementById('restore-runs-label').style.display = 'none';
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

function refreshRestoreNavigation() {
  const focus = parseBackupFocus();
  const overview = document.getElementById('nav-overview');
  const restore = document.getElementById('nav-restore-tests');
  const verifyArchive = document.getElementById('nav-verify-archive');
  const focusBack = document.getElementById('focus-back');
  const focusAll = document.getElementById('focus-all');

  if (overview) overview.href = buildDashboardUrl(DASHBOARD_VIEW_PAGES.overview, { backupId: null });
  if (restore) restore.href = buildDashboardUrl(
    DASHBOARD_VIEW_PAGES['restore-tests'],
    { keepBackupId: focus.present },
  );
  if (verifyArchive) verifyArchive.href = buildDashboardUrl(
    DASHBOARD_VIEW_PAGES['verify-archive'],
    { backupId: null },
  );
  if (focusBack) focusBack.href = buildDashboardUrl(DASHBOARD_VIEW_PAGES.overview, { backupId: null });
  if (focusAll) focusAll.href = buildDashboardUrl(DASHBOARD_VIEW_PAGES['restore-tests'], { backupId: null });
}

function updateFocusHeading(run) {
  if (!run) return;
  document.getElementById('focus-title').textContent =
    `${run.backup_definition} · ${run.backup_type} · ${fmtTs(run.run_started_at)}`;
  document.getElementById('focus-meta').textContent =
    run.archive_name || 'no archive produced';
}

/* ── main load ──────────────────────────────────────────────────── */

async function loadRestoreTests() {
  const focus = parseBackupFocus();
  setFocusedLayout(focus);

  document.getElementById('loading').style.display = 'block';
  document.getElementById('content').style.display = 'none';
  document.getElementById('error-msg').style.display = 'none';

  try {
    if (focus.invalid) {
      showPageEmptyState(
        'Invalid backup link',
        'The backup_id value must be a positive integer.',
      );
      return;
    }

    const state = readDashboardFilterState();
    syncCurrentDashboardUrl(focus.present ? { keepBackupId: true } : { backupId: null });
    refreshRestoreNavigation();

    const tables = await detectMetricsTables();
    if (!tables.has('backup_runs')) {
      showPageEmptyState(
        'No backup metrics are available in this database',
        'Select a dar-backup metrics database or run at least one backup.',
      );
      return;
    }

    const samplesAvailable = tables.has('restore_test_samples');
    const backupColumns = await detectBackupRunColumns();
    const restoreMetricsAvailable = backupColumns.has('restore_test_files_selected');
    const selectionParams = buildSelectionSqlParams(state, focus.id);
    const runs = await query(
      buildRestoreRunsSql(
        state,
        focus.id,
        samplesAvailable,
        restoreMetricsAvailable,
      ),
      selectionParams,
    );

    if (runs.length === 0) {
      if (focus.present) {
        showPageEmptyState(
          'Backup not found or no longer active',
          `No active backup with ID ${focus.id} exists in this database.`,
        );
      } else {
        showPageEmptyState(
          'No backups match the current selection',
          'Adjust the definition, backup type, run limit, date range, or phase filters.',
        );
      }
      return;
    }

    let samples = [];
    if (samplesAvailable) {
      samples = await query(
        buildRestoreSamplesSql(
          state,
          focus.id,
          state.maxSamples,
          tables.has('restore_test_fail_reasons'),
        ),
        {
          ...selectionParams,
          ...buildSampleLimitSqlParams(state.maxSamples),
        },
      );
    }

    if (focus.present) updateFocusHeading(runs[0]);

    document.getElementById('restore-runs-label').style.display = 'flex';
    setTrustedHtml(
      document.getElementById('summary-cards'),
      buildRestoreSummaryCards(runs),
    );
    setTrustedHtml(
      document.getElementById('restore-results'),
      buildRestoreSections(runs, samples, samplesAvailable),
    );

    const anyRunResult = runs.some(run => run.restore_test_passed === 1 || run.restore_test_passed === 0);
    const anySamples = runs.some(run => numberValue(run.samples_total) > 0);
    if (!anyRunResult && !anySamples) {
      if (focus.present) {
        showOptionalEmptyState(
          'Restore testing was not run for this backup',
          'This is not a restore-test failure. Restore testing may be disabled or no eligible files may have been available.',
        );
      } else {
        showOptionalEmptyState(
          'No restore-test results are available for the selected backups',
          'This is not a failure by itself. Restore testing may not have been configured or no eligible files may have been available.',
        );
      }
    } else if (!samplesAvailable) {
      showOptionalEmptyState(
        'Per-file restore-test sample data is unavailable in this database',
        'Run-level restore-test outcomes are shown where recorded, but the sample table is absent.',
      );
    } else if (!anySamples) {
      showOptionalEmptyState(
        'Restore-test outcomes are available, but no per-file samples were recorded',
        'The selected backups have run-level outcomes, but no sample rows are available.',
      );
    } else {
      showOptionalEmptyState(null, '');
    }

    document.getElementById('restore-runs-label').textContent =
      focus.present ? 'Selected backup' : 'Restore tests by backup';
    document.getElementById('last-updated').textContent =
      'updated ' + new Date().toLocaleTimeString() + ' ' + localTzAbbr();
    document.getElementById('loading').style.display = 'none';
    document.getElementById('content').style.display = 'block';
  } catch (err) {
    console.error('Could not load restore-test data', err);
    document.getElementById('loading').style.display = 'none';
    document.getElementById('content').style.display = 'none';
    document.getElementById('error-msg').style.display = 'block';
    showDashboardError(
      'error-msg',
      'Could not load restore-test data',
      err,
      'Make sure the dashboard is served from the Datasette origin, or enter a reachable Datasette URL and refresh.',
    );
  }
}

document.getElementById('refresh-btn')?.addEventListener('click', refreshRestoreDashboard);

async function initializeRestoreDashboard() {
  applyDashboardConnectionParams();
  configureDashboardControls(refreshRestoreDashboard);
  document.getElementById('config-bar').addEventListener('input', refreshRestoreNavigation);
  document.getElementById('config-bar').addEventListener('change', refreshRestoreNavigation);
  setFocusedLayout(parseBackupFocus());

  await populateDefDropdown({ useUrlDefinition: true });
  applyDashboardFilterParams();
  refreshRestoreNavigation();
  await loadRestoreTests();
}

async function refreshRestoreDashboard() {
  await populateDefDropdown();
  await loadRestoreTests();
}

initializeRestoreDashboard();
