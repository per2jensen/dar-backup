/* SPDX-License-Identifier: GPL-3.0-or-later */

const DASHBOARD_DEFAULT_RUNS = 3;
const DASHBOARD_DEFAULT_MAX_SAMPLES = 5;
const DASHBOARD_VIEW_PAGES = Object.freeze({
  overview: 'dashboard.html',
  'restore-tests': 'restore-tests.html',
  'verify-archive': 'verify-archive.html',
});
const BACKUP_TYPES = Object.freeze(['FULL', 'DIFF', 'INCR']);

class DatasetteQueryError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'DatasetteQueryError';
    this.status = status;
  }
}

/* ── query and formatting helpers ───────────────────────────────── */

function dsUrl() {
  const base = document.getElementById('ds-url').value.trim().replace(/\/$/, '');
  const db = document.getElementById('ds-db').value.trim();
  return { base, db };
}

async function query(sql) {
  const { base, db } = dsUrl();
  if (!base || !db) {
    throw new Error('Datasette URL and database name are required');
  }
  const url = `${base}/${encodeURIComponent(db)}.json?sql=${encodeURIComponent(sql)}&_shape=objects`;
  const response = await fetch(url);
  if (!response.ok) {
    let detail = '';
    try {
      const text = await response.text();
      try {
        const parsed = JSON.parse(text);
        detail = parsed.error || parsed.errors?.join('; ') || text;
      } catch (_) {
        detail = text;
      }
    } catch (readError) {
      console.warn('Could not read Datasette error response', readError);
    }
    const suffix = detail ? `: ${String(detail).slice(0, 300)}` : '';
    throw new DatasetteQueryError(`HTTP ${response.status} from Datasette${suffix}`, response.status);
  }
  const payload = await response.json();
  return payload.rows || payload;
}

function fmtBytes(value) {
  if (value == null) return '—';
  if (value >= 1e9) return (value / 1e9).toFixed(1) + ' GB';
  if (value >= 1e6) return (value / 1e6).toFixed(1) + ' MB';
  if (value >= 1e3) return (value / 1e3).toFixed(0) + ' KB';
  return value + ' B';
}

function fmtDuration(secs) {
  if (secs == null) return '—';
  secs = Math.round(secs);
  if (secs < 60) return secs + 's';
  const minutes = Math.floor(secs / 60);
  const seconds = secs % 60;
  if (minutes < 60) return `${minutes}m ${seconds.toString().padStart(2, '0')}s`;
  const hours = Math.floor(minutes / 60);
  const remainingMinutes = minutes % 60;
  return `${hours}h ${remainingMinutes}m`;
}

function fmtTs(ts) {
  if (!ts) return '—';
  const d = new Date(ts);
  if (isNaN(d)) return String(ts).replace('T', ' ').substring(0, 16);
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function localTzAbbr() {
  return new Intl.DateTimeFormat('default', { timeZoneName: 'short' })
    .formatToParts(new Date())
    .find(part => part.type === 'timeZoneName')?.value || 'local';
}

function escapeHtml(value) {
  const chars = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  };
  return String(value ?? '').replace(/[&<>"']/g, char => chars[char]);
}

function chk(val, naVal) {
  if (val == null) return `<span class="chk skip" title="n/a">${naVal || '—'}</span>`;
  return val
    ? `<span class="chk pass" title="passed">✓</span>`
    : `<span class="chk fail" title="failed">✗</span>`;
}

function inodeCell(saved, failed) {
  const savedValue = saved ?? '—';
  const failedValue = failed ?? 0;
  const cls = failedValue === 0 ? 'none' : failedValue <= 5 ? 'some' : 'many';
  const failStr = failedValue === 0
    ? `<span class="inode-failed none">0 failed</span>`
    : `<span class="inode-failed ${cls}" title="${failedValue} inode(s) failed to be saved">${failedValue} failed</span>`;
  return `<div class="inode-cell">
    <span class="inode-saved">${savedValue.toLocaleString()} saved</span>
    <span class="inode-sep">/</span>
    ${failStr}
  </div>`;
}

function statusPill(status) {
  const normalized = ['SUCCESS', 'WARNING', 'SKIPPED', 'FAILURE'].includes(status)
    ? status
    : 'UNKNOWN';
  const safeStatus = escapeHtml(normalized);
  const dot = normalized === 'UNKNOWN' ? '' : `<span class="dot ${safeStatus}"></span>`;
  return `<span class="status-pill ${safeStatus}">${dot}${safeStatus}</span>`;
}

function typeBadge(type) {
  const safeType = escapeHtml(BACKUP_TYPES.includes(type) ? type : 'UNKNOWN');
  return `<span class="type-badge type-${safeType}">${safeType}</span>`;
}

function restoreResultPill(value) {
  if (value === 1) return '<span class="result-pill PASS">PASS</span>';
  if (value === 0) return '<span class="result-pill FAIL">FAIL</span>';
  return '<span class="result-pill NOT_RUN">NOT RUN</span>';
}

function sampleResultPill(result) {
  const normalized = ['PASS', 'FAIL', 'SKIP'].includes(result) ? result : 'UNKNOWN';
  return `<span class="result-pill ${escapeHtml(normalized)}">${escapeHtml(normalized)}</span>`;
}

/* ── filter controls ────────────────────────────────────────────── */

function normalizeBackupType(value) {
  const normalized = String(value ?? '').trim().toUpperCase();
  return BACKUP_TYPES.includes(normalized) ? normalized : '';
}

function parsePositiveInteger(value) {
  const raw = String(value ?? '').trim();
  if (!/^\d+$/.test(raw)) return null;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) return null;
  return parsed;
}

function requirePositiveInteger(value, label) {
  const parsed = parsePositiveInteger(value);
  if (parsed == null) {
    throw new Error(`${label} must be a positive integer`);
  }
  return parsed;
}

function filterDef() {
  const element = document.getElementById('filter-def');
  return element ? element.value.trim() : '';
}

function filterBackupType() {
  const element = document.getElementById('filter-type');
  return element ? normalizeBackupType(element.value) : '';
}

function filterRunLimit() {
  const all = document.getElementById('filter-all');
  if (all && all.checked) return null;
  const element = document.getElementById('filter-runs');
  return parsePositiveInteger(element?.value) ?? DASHBOARD_DEFAULT_RUNS;
}

function filterMaxSamples() {
  const all = document.getElementById('filter-max-samples-all');
  if (all && all.checked) return null;
  const element = document.getElementById('filter-max-samples');
  return parsePositiveInteger(element?.value) ?? DASHBOARD_DEFAULT_MAX_SAMPLES;
}

function filterPhaseExclusions() {
  const prereqElement = document.getElementById('filter-prereq');
  const postreqElement = document.getElementById('filter-postreq');
  const includePrereq = prereqElement ? prereqElement.checked : true;
  const includePostreq = postreqElement ? postreqElement.checked : true;
  return {
    includePrereq,
    includePostreq,
    withAlias: [
      !includePrereq ? `(b.prereq_status IS NULL OR b.prereq_status = 'SUCCESS')` : '',
      !includePostreq ? `(b.postreq_status IS NULL OR b.postreq_status = 'SUCCESS')` : '',
    ].filter(Boolean),
    noAlias: [
      !includePrereq ? `(prereq_status IS NULL OR prereq_status = 'SUCCESS')` : '',
      !includePostreq ? `(postreq_status IS NULL OR postreq_status = 'SUCCESS')` : '',
    ].filter(Boolean),
    limitAlias: [
      !includePrereq ? `(b2.prereq_status IS NULL OR b2.prereq_status = 'SUCCESS')` : '',
      !includePostreq ? `(b2.postreq_status IS NULL OR b2.postreq_status = 'SUCCESS')` : '',
    ].filter(Boolean),
  };
}

function parseLocalDate(value) {
  if (!value) return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(value).trim());
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const date = new Date(year, month - 1, day);
  if (
    date.getFullYear() !== year
    || date.getMonth() !== month - 1
    || date.getDate() !== day
  ) {
    return null;
  }
  return date;
}

function localDateBoundaryToUtcIso(value, endOfDay) {
  const date = parseLocalDate(value);
  if (!date) return null;
  if (endOfDay) {
    date.setHours(23, 59, 59, 999);
  } else {
    date.setHours(0, 0, 0, 0);
  }
  return date.toISOString();
}

function filterTimeRange() {
  const fromElement = document.getElementById('filter-from');
  const toElement = document.getElementById('filter-to');
  return {
    from: localDateBoundaryToUtcIso(fromElement?.value, false),
    to: localDateBoundaryToUtcIso(toElement?.value, true),
  };
}

function readDashboardFilterState() {
  return {
    definition: filterDef(),
    backupType: filterBackupType(),
    runs: filterRunLimit(),
    timeRange: filterTimeRange(),
    includePrereq: document.getElementById('filter-prereq')?.checked ?? true,
    includePostreq: document.getElementById('filter-postreq')?.checked ?? true,
    maxSamples: filterMaxSamples(),
  };
}

/* ── SQL filter builders ────────────────────────────────────────── */

function sqlString(value) {
  return `'${String(value).replace(/'/g, "''")}'`;
}

function _qualified(alias, column) {
  return alias ? `${alias}.${column}` : column;
}

function buildBackupFilterPredicates(state, alias = '') {
  const col = column => _qualified(alias, column);
  const clauses = [`${col('archive_deleted_at')} IS NULL`];
  if (state.definition) {
    clauses.push(`${col('backup_definition')} = ${sqlString(state.definition)}`);
  }
  if (state.backupType) {
    clauses.push(`${col('backup_type')} = ${sqlString(normalizeBackupType(state.backupType))}`);
  }
  if (state.timeRange.from) {
    clauses.push(`datetime(${col('run_started_at')}) >= datetime(${sqlString(state.timeRange.from)})`);
  }
  if (state.timeRange.to) {
    clauses.push(`datetime(${col('run_started_at')}) <= datetime(${sqlString(state.timeRange.to)})`);
  }
  if (!state.includePrereq) {
    clauses.push(`(${col('prereq_status')} IS NULL OR ${col('prereq_status')} = 'SUCCESS')`);
  }
  if (!state.includePostreq) {
    clauses.push(`(${col('postreq_status')} IS NULL OR ${col('postreq_status')} = 'SUCCESS')`);
  }
  return clauses;
}

function buildRunLimitClause(state, baseAlias = 'b', countAlias = 'b2') {
  if (state.runs == null) return '';
  const runLimit = requirePositiveInteger(state.runs, 'Run limit');
  const clauses = [
    `${countAlias}.backup_definition = ${baseAlias}.backup_definition`,
    `${countAlias}.archive_deleted_at IS NULL`,
  ];
  if (state.backupType) {
    clauses.push(`${countAlias}.backup_type = ${sqlString(normalizeBackupType(state.backupType))}`);
  }
  if (state.timeRange.from) {
    clauses.push(`datetime(${countAlias}.run_started_at) >= datetime(${sqlString(state.timeRange.from)})`);
  }
  if (state.timeRange.to) {
    clauses.push(`datetime(${countAlias}.run_started_at) <= datetime(${sqlString(state.timeRange.to)})`);
  }
  if (!state.includePrereq) {
    clauses.push(`(${countAlias}.prereq_status IS NULL OR ${countAlias}.prereq_status = 'SUCCESS')`);
  }
  if (!state.includePostreq) {
    clauses.push(`(${countAlias}.postreq_status IS NULL OR ${countAlias}.postreq_status = 'SUCCESS')`);
  }
  clauses.push(
    `(${countAlias}.run_started_at > ${baseAlias}.run_started_at OR ` +
    `(${countAlias}.run_started_at = ${baseAlias}.run_started_at AND ${countAlias}.id > ${baseAlias}.id))`
  );
  return `(SELECT COUNT(*) FROM backup_runs ${countAlias} WHERE ${clauses.join(' AND ')}) < ${runLimit}`;
}

function buildSelectedRunsCte(state, focusedBackupId = null) {
  const clauses = [];
  if (focusedBackupId != null) {
    const backupId = requirePositiveInteger(focusedBackupId, 'Backup ID');
    clauses.push('b.archive_deleted_at IS NULL');
    clauses.push(`b.id = ${backupId}`);
  } else {
    const limitClause = buildRunLimitClause(state, 'b', 'b2');
    if (limitClause) clauses.push(limitClause);
    clauses.push(...buildBackupFilterPredicates(state, 'b'));
  }
  return `SELECT b.*
          FROM backup_runs b
          WHERE ${clauses.join(' AND ')}
          ORDER BY b.backup_definition, b.run_started_at DESC, b.id DESC`;
}

function buildFocusedBackupSql(focusedBackupId) {
  const backupId = requirePositiveInteger(focusedBackupId, 'Backup ID');
  return `SELECT b.*
          FROM backup_runs b
          WHERE b.archive_deleted_at IS NULL
            AND b.id = ${backupId}`;
}

function buildRestoreRunsSql(state, focusedBackupId, hasSamples, hasRestoreMetrics = false) {
  const selectedRuns = buildSelectedRunsCte(state, focusedBackupId);
  const restoreMetricsColumns = hasRestoreMetrics
    ? `r.restore_test_files_selected, r.restore_test_files_passed,
       r.restore_test_files_failed, r.restore_test_files_skipped,
       r.restore_test_slices_total, r.restore_test_slices_verified,
       r.restore_test_slices_unavailable,
       r.restore_test_unavailable_slice_numbers,
       r.restore_test_reason_code`
    : `NULL AS restore_test_files_selected, NULL AS restore_test_files_passed,
       NULL AS restore_test_files_failed, NULL AS restore_test_files_skipped,
       NULL AS restore_test_slices_total, NULL AS restore_test_slices_verified,
       NULL AS restore_test_slices_unavailable,
       NULL AS restore_test_unavailable_slice_numbers,
       NULL AS restore_test_reason_code`;
  if (hasSamples) {
    return `WITH selected_runs AS (
      ${selectedRuns}
    )
    SELECT r.id, r.run_id, r.backup_definition, r.backup_type, r.archive_name,
           r.run_started_at, r.status, r.restore_test_passed, r.files_verified,
           ${restoreMetricsColumns},
           COUNT(s.id) AS samples_total,
           COALESCE(SUM(CASE WHEN s.result = 'PASS' THEN 1 ELSE 0 END), 0) AS samples_pass,
           COALESCE(SUM(CASE WHEN s.result = 'FAIL' THEN 1 ELSE 0 END), 0) AS samples_fail,
           COALESCE(SUM(CASE WHEN s.result = 'SKIP' THEN 1 ELSE 0 END), 0) AS samples_skip
    FROM selected_runs r
    LEFT JOIN restore_test_samples s
      ON s.run_id = r.run_id
     AND s.backup_definition = r.backup_definition
     AND s.archive_name = r.archive_name
    GROUP BY r.id
    ORDER BY r.backup_definition, r.run_started_at DESC, r.id DESC`;
  }
  return `WITH selected_runs AS (
    ${selectedRuns}
  )
  SELECT r.id, r.run_id, r.backup_definition, r.backup_type, r.archive_name,
         r.run_started_at, r.status, r.restore_test_passed, r.files_verified,
         ${restoreMetricsColumns},
         0 AS samples_total, 0 AS samples_pass, 0 AS samples_fail, 0 AS samples_skip
  FROM selected_runs r
  ORDER BY r.backup_definition, r.run_started_at DESC, r.id DESC`;
}

function buildRestoreSamplesSql(state, focusedBackupId, maxSamples, hasFailReasons) {
  const selectedRuns = buildSelectedRunsCte(state, focusedBackupId);
  const failReasonSelect = hasFailReasons ? 'f.code' : 'NULL';
  const failReasonJoin = hasFailReasons
    ? 'LEFT JOIN restore_test_fail_reasons f ON f.id = s.fail_reason_id'
    : '';
  const limitClause = maxSamples == null
    ? ''
    : `WHERE sample_rank <= ${requirePositiveInteger(maxSamples, 'Sample limit')}`;

  return `WITH selected_runs AS (
    ${selectedRuns}
  ),
  ranked_samples AS (
    SELECT r.id AS backup_id,
           s.id AS sample_id,
           s.file_path,
           s.file_size_bytes,
           s.result,
           ${failReasonSelect} AS fail_reason,
           s.fail_detail,
           s.tested_at,
           ROW_NUMBER() OVER (
             PARTITION BY r.id
             ORDER BY CASE s.result
                        WHEN 'FAIL' THEN 0
                        WHEN 'SKIP' THEN 1
                        ELSE 2
                      END,
                      s.file_path ASC,
                      s.id ASC
           ) AS sample_rank
    FROM selected_runs r
    JOIN restore_test_samples s
      ON s.run_id = r.run_id
     AND s.backup_definition = r.backup_definition
     AND s.archive_name = r.archive_name
    ${failReasonJoin}
  )
  SELECT *
  FROM ranked_samples
  ${limitClause}
  ORDER BY backup_id, sample_rank`;
}

function buildVerificationFilterPredicates(state, alias = '') {
  const col = column => _qualified(alias, column);
  const clauses = [];
  if (state.definition) {
    clauses.push(`${col('backup_definition')} = ${sqlString(state.definition)}`);
  }
  if (state.backupType) {
    clauses.push(`${col('archive_type')} = ${sqlString(normalizeBackupType(state.backupType))}`);
  }
  if (state.timeRange.from) {
    clauses.push(`datetime(${col('started_at')}) >= datetime(${sqlString(state.timeRange.from)})`);
  }
  if (state.timeRange.to) {
    clauses.push(`datetime(${col('started_at')}) <= datetime(${sqlString(state.timeRange.to)})`);
  }
  if (!state.includePrereq) {
    clauses.push(`(${col('prereq_status')} IS NULL OR ${col('prereq_status')} = 'SUCCESS')`);
  }
  if (!state.includePostreq) {
    clauses.push(`(${col('postreq_status')} IS NULL OR ${col('postreq_status')} = 'SUCCESS')`);
  }
  return clauses;
}

function buildVerificationRunLimitClause(state, baseAlias = 'v', countAlias = 'v2') {
  if (state.runs == null) return '';
  const runLimit = requirePositiveInteger(state.runs, 'Run limit');
  const clauses = [
    `${countAlias}.backup_definition = ${baseAlias}.backup_definition`,
  ];
  if (state.backupType) {
    clauses.push(`${countAlias}.archive_type = ${sqlString(normalizeBackupType(state.backupType))}`);
  }
  if (state.timeRange.from) {
    clauses.push(`datetime(${countAlias}.started_at) >= datetime(${sqlString(state.timeRange.from)})`);
  }
  if (state.timeRange.to) {
    clauses.push(`datetime(${countAlias}.started_at) <= datetime(${sqlString(state.timeRange.to)})`);
  }
  if (!state.includePrereq) {
    clauses.push(`(${countAlias}.prereq_status IS NULL OR ${countAlias}.prereq_status = 'SUCCESS')`);
  }
  if (!state.includePostreq) {
    clauses.push(`(${countAlias}.postreq_status IS NULL OR ${countAlias}.postreq_status = 'SUCCESS')`);
  }
  clauses.push(
    `(${countAlias}.started_at > ${baseAlias}.started_at OR ` +
    `(${countAlias}.started_at = ${baseAlias}.started_at AND ${countAlias}.id > ${baseAlias}.id))`
  );
  return `(SELECT COUNT(*) FROM verification_runs ${countAlias} WHERE ${clauses.join(' AND ')}) < ${runLimit}`;
}

function buildSelectedVerificationsCte(state) {
  const clauses = [];
  const limitClause = buildVerificationRunLimitClause(state, 'v', 'v2');
  if (limitClause) clauses.push(limitClause);
  clauses.push(...buildVerificationFilterPredicates(state, 'v'));
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  return `SELECT v.*
          FROM verification_runs v
          ${where}
          ORDER BY v.backup_definition, v.started_at DESC, v.id DESC`;
}

function buildVerificationRunsSql(state, hasSamples) {
  const selectedVerifications = buildSelectedVerificationsCte(state);
  const runColumns = `v.id, v.run_id, v.backup_definition, v.archive_name,
    v.archive_type, v.archive_path, v.started_at, v.finished_at,
    v.duration_secs, v.status, v.prereq_status, v.postreq_status,
    v.integrity_passed, v.restore_test_passed,
    v.restore_test_files_eligible, v.restore_test_files_selected,
    v.restore_test_files_passed, v.restore_test_files_failed,
    v.restore_test_files_skipped,
    v.restore_test_slices_total, v.restore_test_slices_predicted,
    v.restore_test_slices_extracted, v.restore_test_slices_verified,
    v.restore_test_slices_unavailable,
    v.restore_test_unavailable_slice_numbers,
    v.restore_test_reason_code, v.error_summary`;
  if (hasSamples) {
    return `WITH selected_verifications AS (
      ${selectedVerifications}
    )
    SELECT ${runColumns},
           COUNT(s.id) AS samples_total,
           COALESCE(SUM(CASE WHEN s.result = 'PASS' THEN 1 ELSE 0 END), 0) AS samples_pass,
           COALESCE(SUM(CASE WHEN s.result = 'FAIL' THEN 1 ELSE 0 END), 0) AS samples_fail,
           COALESCE(SUM(CASE WHEN s.result = 'SKIP' THEN 1 ELSE 0 END), 0) AS samples_skip
    FROM selected_verifications v
    LEFT JOIN restore_test_samples s
      ON s.run_id = v.run_id
     AND s.backup_definition = v.backup_definition
     AND s.archive_name = v.archive_name
    GROUP BY v.id
    ORDER BY v.backup_definition, v.started_at DESC, v.id DESC`;
  }
  return `WITH selected_verifications AS (
    ${selectedVerifications}
  )
  SELECT ${runColumns},
         0 AS samples_total, 0 AS samples_pass, 0 AS samples_fail, 0 AS samples_skip
  FROM selected_verifications v
  ORDER BY v.backup_definition, v.started_at DESC, v.id DESC`;
}

function buildVerificationSamplesSql(state, maxRestoredFiles, hasFailReasons) {
  const selectedVerifications = buildSelectedVerificationsCte(state);
  const failReasonSelect = hasFailReasons ? 'f.code' : 'NULL';
  const failReasonJoin = hasFailReasons
    ? 'LEFT JOIN restore_test_fail_reasons f ON f.id = s.fail_reason_id'
    : '';
  const limitClause = maxRestoredFiles == null
    ? ''
    : `WHERE restored_rank <= ${requirePositiveInteger(maxRestoredFiles, 'Restored-file limit')}`;
  return `WITH selected_verifications AS (
    ${selectedVerifications}
  ),
  ranked_restored_files AS (
    SELECT v.id AS verification_id,
           s.id AS sample_id,
           s.file_path,
           s.file_size_bytes,
           s.result,
           ${failReasonSelect} AS fail_reason,
           s.fail_detail,
           s.tested_at,
           ROW_NUMBER() OVER (
             PARTITION BY v.id
             ORDER BY CASE s.result
                        WHEN 'FAIL' THEN 0
                        WHEN 'SKIP' THEN 1
                        ELSE 2
                      END,
                      s.file_path ASC,
                      s.id ASC
           ) AS restored_rank
    FROM selected_verifications v
    JOIN restore_test_samples s
      ON s.run_id = v.run_id
     AND s.backup_definition = v.backup_definition
     AND s.archive_name = v.archive_name
    ${failReasonJoin}
  )
  SELECT *
  FROM ranked_restored_files
  ${limitClause}
  ORDER BY verification_id, restored_rank`;
}

/* ── URL state and navigation ───────────────────────────────────── */

function utcIsoToLocalDate(value) {
  if (!value) return '';
  if (/^\d{4}-\d{2}-\d{2}$/.test(String(value).trim())) {
    return String(value).trim();
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  const pad = number => String(number).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

function parseBackupFocus() {
  const params = new URLSearchParams(window.location.search);
  if (!params.has('backup_id')) {
    return { present: false, id: null, invalid: false, raw: null };
  }
  const raw = params.get('backup_id') || '';
  const parsed = parsePositiveInteger(raw);
  return {
    present: true,
    id: parsed,
    invalid: parsed == null,
    raw,
  };
}

function applyDashboardConnectionParams() {
  const params = new URLSearchParams(window.location.search);
  const datasetteUrl = params.get('datasette');
  if (datasetteUrl) document.getElementById('ds-url').value = datasetteUrl;
  const database = params.get('database');
  if (database) document.getElementById('ds-db').value = database;
}

function applyDashboardFilterParams() {
  const params = new URLSearchParams(window.location.search);

  const definitionElement = document.getElementById('filter-def');
  const requestedDefinition = params.get('definition') || '';
  if (definitionElement && requestedDefinition) {
    const match = [...definitionElement.options].find(option => option.value === requestedDefinition);
    if (match) definitionElement.value = requestedDefinition;
  }

  const typeElement = document.getElementById('filter-type');
  if (typeElement && params.has('type')) {
    typeElement.value = normalizeBackupType(params.get('type'));
  }

  const runsElement = document.getElementById('filter-runs');
  const runsAllElement = document.getElementById('filter-all');
  const runsRaw = params.get('runs');
  if (runsElement && runsAllElement) {
    if (runsRaw === 'all') {
      runsAllElement.checked = true;
      runsElement.disabled = true;
    } else {
      const requestedRuns = parsePositiveInteger(runsRaw);
      if (requestedRuns != null) runsElement.value = String(requestedRuns);
      runsAllElement.checked = false;
      runsElement.disabled = false;
    }
  }

  const fromElement = document.getElementById('filter-from');
  const toElement = document.getElementById('filter-to');
  if (fromElement && params.has('from')) fromElement.value = utcIsoToLocalDate(params.get('from'));
  if (toElement && params.has('to')) toElement.value = utcIsoToLocalDate(params.get('to'));

  const prereqElement = document.getElementById('filter-prereq');
  const postreqElement = document.getElementById('filter-postreq');
  if (prereqElement && params.has('prereq')) prereqElement.checked = params.get('prereq') !== '0';
  if (postreqElement && params.has('postreq')) postreqElement.checked = params.get('postreq') !== '0';

  const maxSamplesElement = document.getElementById('filter-max-samples');
  const maxSamplesAllElement = document.getElementById('filter-max-samples-all');
  if (maxSamplesElement && maxSamplesAllElement && params.has('samples')) {
    const samplesRaw = params.get('samples');
    if (samplesRaw === 'all') {
      maxSamplesAllElement.checked = true;
      maxSamplesElement.disabled = true;
    } else {
      const requestedSamples = parsePositiveInteger(samplesRaw);
      if (requestedSamples != null) maxSamplesElement.value = String(requestedSamples);
      maxSamplesAllElement.checked = false;
      maxSamplesElement.disabled = false;
    }
  }
}

function _buildDashboardUrlParams(options = {}) {
  const currentParams = new URLSearchParams(window.location.search);
  const params = new URLSearchParams();
  const { base, db } = dsUrl();
  if (base) params.set('datasette', base);
  if (db) params.set('database', db);

  const state = readDashboardFilterState();
  if (state.definition) params.set('definition', state.definition);
  if (state.backupType) params.set('type', state.backupType);
  if (document.getElementById('filter-runs')) {
    params.set('runs', state.runs == null ? 'all' : String(state.runs));
  } else if (currentParams.has('runs')) {
    params.set('runs', currentParams.get('runs'));
  }
  if (state.timeRange.from) params.set('from', state.timeRange.from);
  if (state.timeRange.to) params.set('to', state.timeRange.to);
  if (document.getElementById('filter-prereq')) {
    params.set('prereq', state.includePrereq ? '1' : '0');
  } else if (currentParams.has('prereq')) {
    params.set('prereq', currentParams.get('prereq'));
  }
  if (document.getElementById('filter-postreq')) {
    params.set('postreq', state.includePostreq ? '1' : '0');
  } else if (currentParams.has('postreq')) {
    params.set('postreq', currentParams.get('postreq'));
  }
  if (document.getElementById('filter-max-samples')) {
    params.set('samples', state.maxSamples == null ? 'all' : String(state.maxSamples));
  } else if (currentParams.has('samples')) {
    params.set('samples', currentParams.get('samples'));
  }

  if (Object.prototype.hasOwnProperty.call(options, 'backupId')) {
    if (options.backupId != null) params.set('backup_id', String(options.backupId));
  } else if (options.keepBackupId && currentParams.has('backup_id')) {
    params.set('backup_id', currentParams.get('backup_id'));
  }
  return params;
}

function buildDashboardUrl(page, options = {}) {
  const params = _buildDashboardUrlParams(options);
  const query = params.toString();
  return query ? `${page}?${query}` : page;
}

function syncCurrentDashboardUrl(options = {}) {
  const params = _buildDashboardUrlParams(options);
  const query = params.toString();
  const nextUrl = `${window.location.pathname}${query ? `?${query}` : ''}`;
  window.history.replaceState(null, '', nextUrl);
}

async function populateDefDropdown(options = {}) {
  const select = document.getElementById('filter-def');
  if (!select) return;
  const requested = options.useUrlDefinition === true
    ? (new URLSearchParams(window.location.search).get('definition') || '')
    : select.value.trim();
  try {
    const tableName = options.tableName === 'verification_runs'
      ? 'verification_runs'
      : 'backup_runs';
    const whereClause = tableName === 'backup_runs'
      ? 'WHERE archive_deleted_at IS NULL'
      : '';
    const rows = await query(
      `SELECT DISTINCT backup_definition FROM ${tableName}
       ${whereClause}
       ORDER BY backup_definition`
    );
    while (select.options.length > 1) select.remove(1);
    for (const row of rows) {
      const option = document.createElement('option');
      option.value = row.backup_definition;
      option.textContent = row.backup_definition;
      select.appendChild(option);
    }
    select.value = requested;
  } catch (error) {
    console.warn('Could not populate backup definition filter', error);
  }
}

function configureDashboardControls(onChange) {
  const runsAll = document.getElementById('filter-all');
  const runs = document.getElementById('filter-runs');
  if (runsAll && runs) {
    runsAll.addEventListener('change', function() {
      runs.disabled = this.checked;
    });
  }

  const samplesAll = document.getElementById('filter-max-samples-all');
  const samples = document.getElementById('filter-max-samples');
  if (samplesAll && samples) {
    samplesAll.addEventListener('change', function() {
      samples.disabled = this.checked;
    });
  }

  if (typeof onChange === 'function') {
    document.getElementById('filter-prereq')?.addEventListener('change', onChange);
    document.getElementById('filter-postreq')?.addEventListener('change', onChange);
  }
}
