/* SPDX-License-Identifier: GPL-3.0-or-later */

const DASHBOARD_DEFAULT_RUNS = 3;
const DASHBOARD_DEFAULT_MAX_SAMPLES = 5;
// Fallback used only when a page is opened without the launcher-provided
// query_timeout_ms parameter. Edit DASHBOARD_QUERY_TIMEOUT_MS in dashboard.py.
const DASHBOARD_DEFAULT_QUERY_TIMEOUT_MS = 15000;
const DASHBOARD_MAX_QUERY_TIMEOUT_MS = 2147483647;
const TRUSTED_HTML_POLICY_NAME = 'dar-backup-dashboard';
const DASHBOARD_VIEW_PAGES = Object.freeze({
  overview: 'dashboard.html',
  'restore-tests': 'restore-tests.html',
  'verify-archive': 'verify-archive.html',
});
const BACKUP_TYPES = Object.freeze(['FULL', 'DIFF', 'INCR']);
let _trustedHtmlPolicy = null;
let _dashboardQueryTimeoutMs = null;

class DatasetteQueryError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'DatasetteQueryError';
    this.status = status;
  }
}

/* ── query and formatting helpers ───────────────────────────────── */

function currentPageOrigin() {
  const location = globalThis.window?.location;
  if (location && typeof location.origin === 'string' && location.origin) {
    return location.origin;
  }
  if (location && location.protocol && location.host) {
    return `${location.protocol}//${location.host}`;
  }
  throw new Error('Cannot determine the dashboard origin');
}

function normalizeDatasetteBase(value) {
  const raw = String(value ?? '').trim();
  if (!raw) return currentPageOrigin();

  let parsed;
  try {
    parsed = new URL(raw);
  } catch (error) {
    try {
      parsed = new URL(raw, currentPageOrigin());
    } catch (fallbackError) {
      throw new Error(
        `Invalid Datasette URL: ${fallbackError instanceof Error ? fallbackError.message : String(fallbackError)}`,
        { cause: error },
      );
    }
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Datasette URL must use http or https');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Datasette URL must not contain credentials');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Datasette URL must not contain a query string or fragment');
  }
  const path = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${path}`;
}

function normalizeDatabaseName(value) {
  const name = String(value ?? '').trim();
  if (
    !name
    || name.length > 255
    || /[\u0000-\u001f\u007f/\\]/.test(name)
  ) {
    return '';
  }
  return name;
}

function dsUrl() {
  const base = normalizeDatasetteBase(document.getElementById('ds-url')?.value || '');
  const db = normalizeDatabaseName(document.getElementById('ds-db')?.value || '');
  if (!db) {
    throw new Error('A valid Datasette database name is required');
  }
  return { base, db };
}

function validateQueryParams(params) {
  if (params == null) return {};
  if (typeof params !== 'object' || Array.isArray(params)) {
    throw new Error('Datasette query parameters must be an object');
  }
  const normalized = {};
  for (const [name, rawValue] of Object.entries(params)) {
    if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(name) || name.startsWith('_') || name === 'sql') {
      throw new Error(`Invalid Datasette query parameter name: ${name}`);
    }
    if (
      rawValue != null
      && !['string', 'number', 'boolean'].includes(typeof rawValue)
    ) {
      throw new Error(`Invalid Datasette query parameter value for ${name}`);
    }
    if (rawValue != null) normalized[name] = String(rawValue);
  }
  return normalized;
}

async function query(sql, params = {}, options = {}) {
  if (typeof sql !== 'string' || !sql.trim()) {
    throw new Error('Datasette SQL query must be a non-empty string');
  }
  const normalizedParams = validateQueryParams(params);
  const { base, db } = dsUrl();
  const timeoutMs = options.timeoutMs ?? dashboardQueryTimeoutMs();
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error('Datasette query timeout must be a positive number');
  }

  const url = new URL(`${encodeURIComponent(db)}.json`, `${base}/`);
  url.searchParams.set('sql', sql);
  url.searchParams.set('_shape', 'objects');
  for (const [name, value] of Object.entries(normalizedParams)) {
    url.searchParams.set(name, value);
  }

  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const timer = controller && typeof setTimeout === 'function'
    ? setTimeout(() => controller.abort(), timeoutMs)
    : null;

  let response;
  try {
    const requestOptions = { credentials: 'omit' };
    if (controller) requestOptions.signal = controller.signal;
    response = await fetch(url.toString(), requestOptions);

    if (!response.ok) {
      let detail = '';
      try {
        const text = await response.text();
        try {
          const parsed = JSON.parse(text);
          detail = parsed.error || parsed.errors?.join('; ') || text;
        } catch (parseError) {
          console.warn('Could not parse Datasette error JSON', parseError);
          detail = text;
        }
      } catch (readError) {
        console.warn('Could not read Datasette error response', readError);
        if (controller?.signal.aborted) {
          throw new DatasetteQueryError(
            `Datasette request timed out after ${timeoutMs} ms`,
            0,
          );
        }
      }
      const suffix = detail ? `: ${String(detail).slice(0, 300)}` : '';
      throw new DatasetteQueryError(`HTTP ${response.status} from Datasette${suffix}`, response.status);
    }

    let payload;
    try {
      payload = await response.json();
    } catch (error) {
      if (controller?.signal.aborted) {
        throw new DatasetteQueryError(
          `Datasette request timed out after ${timeoutMs} ms`,
          0,
        );
      }
      throw new DatasetteQueryError(
        `Datasette returned invalid JSON: ${error instanceof Error ? error.message : String(error)}`,
        response.status,
      );
    }
    const rows = Array.isArray(payload) ? payload : payload?.rows;
    if (!Array.isArray(rows)) {
      throw new DatasetteQueryError('Datasette response does not contain a rows array', response.status);
    }
    if (rows.some((row) => row === null || typeof row !== 'object' || Array.isArray(row))) {
      throw new DatasetteQueryError('Datasette response rows must be objects', response.status);
    }
    return rows;
  } catch (error) {
    if (error instanceof DatasetteQueryError) throw error;
    if (controller?.signal.aborted) {
      throw new DatasetteQueryError(`Datasette request timed out after ${timeoutMs} ms`, 0);
    }
    throw error;
  } finally {
    if (timer != null) clearTimeout(timer);
  }
}

function finiteNonNegativeNumber(value) {
  if (value == null || value === '') return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

function numberValue(value) {
  return finiteNonNegativeNumber(value) ?? 0;
}

function fmtCount(value) {
  const count = finiteNonNegativeNumber(value);
  return count == null ? '—' : count.toLocaleString();
}

function fmtBytes(value) {
  const bytes = finiteNonNegativeNumber(value);
  if (bytes == null) return '—';
  if (bytes >= 1e9) return (bytes / 1e9).toFixed(1) + ' GB';
  if (bytes >= 1e6) return (bytes / 1e6).toFixed(1) + ' MB';
  if (bytes >= 1e3) return (bytes / 1e3).toFixed(0) + ' KB';
  return bytes + ' B';
}

function fmtDuration(secs) {
  const parsed = finiteNonNegativeNumber(secs);
  if (parsed == null) return '—';
  const rounded = Math.round(parsed);
  if (rounded < 60) return rounded + 's';
  const minutes = Math.floor(rounded / 60);
  const seconds = rounded % 60;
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

function toTrustedHtml(value) {
  const html = String(value ?? '');
  if (
    globalThis.trustedTypes
    && typeof globalThis.trustedTypes.createPolicy === 'function'
  ) {
    if (_trustedHtmlPolicy == null) {
      _trustedHtmlPolicy = globalThis.trustedTypes.createPolicy(
        TRUSTED_HTML_POLICY_NAME,
        { createHTML: input => String(input) },
      );
    }
    return _trustedHtmlPolicy.createHTML(html);
  }
  return html;
}

function setTrustedHtml(element, html) {
  if (!element || typeof element !== 'object') {
    throw new TypeError('A dashboard HTML destination element is required');
  }
  element.innerHTML = toTrustedHtml(html);
}

function showDashboardError(elementId, title, error, hint) {
  const element = document.getElementById(elementId);
  if (!element) return;

  const heading = document.createElement('strong');
  heading.textContent = title;
  const detail = document.createElement('div');
  detail.textContent = error instanceof Error ? error.message : String(error);
  const guidance = document.createElement('div');
  guidance.textContent = hint;

  element.replaceChildren(heading, detail, guidance);
}

function parseSliceNumbers(value) {
  if (typeof value !== 'string' || value.length > 10000) return [];
  try {
    const parsed = JSON.parse(value);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(item => Number.isSafeInteger(item) && item >= 0);
  } catch (error) {
    console.warn('Could not parse unavailable slice numbers', error);
    return [];
  }
}

function groupRowsBy(rows, keySelector) {
  if (!Array.isArray(rows) || typeof keySelector !== 'function') {
    throw new TypeError('groupRowsBy requires an array and a key selector');
  }
  const grouped = new Map();
  for (const row of rows) {
    const key = String(keySelector(row) ?? '');
    const bucket = grouped.get(key);
    if (bucket) {
      bucket.push(row);
    } else {
      grouped.set(key, [row]);
    }
  }
  return grouped;
}

function normalizeStatus(status) {
  return ['SUCCESS', 'WARNING', 'SKIPPED', 'FAILURE'].includes(status)
    ? status
    : 'UNKNOWN';
}

function chk(val, naVal) {
  if (val == null) {
    return `<span class="chk skip" title="n/a">${escapeHtml(naVal || '—')}</span>`;
  }
  return val
    ? `<span class="chk pass" title="passed">✓</span>`
    : `<span class="chk fail" title="failed">✗</span>`;
}

function inodeCell(saved, failed) {
  const savedNumber = finiteNonNegativeNumber(saved);
  const failedNumber = failed == null ? 0 : finiteNonNegativeNumber(failed);
  const savedText = savedNumber == null ? '— saved' : `${savedNumber.toLocaleString()} saved`;
  let failStr;
  if (failedNumber == null) {
    failStr = '<span class="inode-failed none">— failed</span>';
  } else if (failedNumber === 0) {
    failStr = '<span class="inode-failed none">0 failed</span>';
  } else {
    const cls = failedNumber <= 5 ? 'some' : 'many';
    const failedText = failedNumber.toLocaleString();
    failStr = `<span class="inode-failed ${cls}" title="${failedText} inode(s) failed to be saved">${failedText} failed</span>`;
  }
  return `<div class="inode-cell">
    <span class="inode-saved">${savedText}</span>
    <span class="inode-sep">/</span>
    ${failStr}
  </div>`;
}

function statusPill(status) {
  const normalized = normalizeStatus(status);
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

function parseQueryTimeoutMs(value) {
  const parsed = parsePositiveInteger(value);
  if (parsed == null || parsed > DASHBOARD_MAX_QUERY_TIMEOUT_MS) {
    return null;
  }
  return parsed;
}

function dashboardQueryTimeoutMs() {
  return _dashboardQueryTimeoutMs ?? DASHBOARD_DEFAULT_QUERY_TIMEOUT_MS;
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

function buildFilterSqlParams(state) {
  const params = {};
  if (state.definition) params.definition = String(state.definition);
  if (state.backupType) params.backup_type = normalizeBackupType(state.backupType);
  if (state.timeRange.from) params.from_ts = String(state.timeRange.from);
  if (state.timeRange.to) params.to_ts = String(state.timeRange.to);
  return params;
}

function buildRunLimitSqlParams(state) {
  if (state.runs == null) return {};
  return { run_limit: requirePositiveInteger(state.runs, 'Run limit') };
}

function buildFocusedSqlParams(focusedBackupId) {
  return { backup_id: requirePositiveInteger(focusedBackupId, 'Backup ID') };
}

function buildSelectionSqlParams(state, focusedBackupId = null) {
  if (focusedBackupId != null) {
    return buildFocusedSqlParams(focusedBackupId);
  }
  return {
    ...buildFilterSqlParams(state),
    ...buildRunLimitSqlParams(state),
  };
}

function buildSampleLimitSqlParams(maxSamples) {
  if (maxSamples == null) return {};
  return { sample_limit: requirePositiveInteger(maxSamples, 'Sample limit') };
}

function _qualified(alias, column) {
  return alias ? `${alias}.${column}` : column;
}

function buildBackupFilterPredicates(state, alias = '') {
  const col = column => _qualified(alias, column);
  const clauses = [`${col('archive_deleted_at')} IS NULL`];
  if (state.definition) {
    clauses.push(`${col('backup_definition')} = :definition`);
  }
  if (state.backupType) {
    clauses.push(`${col('backup_type')} = :backup_type`);
  }
  if (state.timeRange.from) {
    clauses.push(`datetime(${col('run_started_at')}) >= datetime(:from_ts)`);
  }
  if (state.timeRange.to) {
    clauses.push(`datetime(${col('run_started_at')}) <= datetime(:to_ts)`);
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
  requirePositiveInteger(state.runs, 'Run limit');
  const clauses = [
    `${countAlias}.backup_definition = ${baseAlias}.backup_definition`,
    `${countAlias}.archive_deleted_at IS NULL`,
  ];
  if (state.backupType) {
    clauses.push(`${countAlias}.backup_type = :backup_type`);
  }
  if (state.timeRange.from) {
    clauses.push(`datetime(${countAlias}.run_started_at) >= datetime(:from_ts)`);
  }
  if (state.timeRange.to) {
    clauses.push(`datetime(${countAlias}.run_started_at) <= datetime(:to_ts)`);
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
  return `(SELECT COUNT(*) FROM backup_runs ${countAlias} WHERE ${clauses.join(' AND ')}) < CAST(:run_limit AS INTEGER)`;
}

function buildSelectedRunsCte(state, focusedBackupId = null) {
  const clauses = [];
  if (focusedBackupId != null) {
    requirePositiveInteger(focusedBackupId, 'Backup ID');
    clauses.push('b.archive_deleted_at IS NULL');
    clauses.push('b.id = CAST(:backup_id AS INTEGER)');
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
  requirePositiveInteger(focusedBackupId, 'Backup ID');
  return `SELECT b.*
          FROM backup_runs b
          WHERE b.archive_deleted_at IS NULL
            AND b.id = CAST(:backup_id AS INTEGER)`;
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
    : `WHERE sample_rank <= CAST(:sample_limit AS INTEGER)`;
  if (maxSamples != null) {
    requirePositiveInteger(maxSamples, 'Sample limit');
  }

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
    clauses.push(`${col('backup_definition')} = :definition`);
  }
  if (state.backupType) {
    clauses.push(`${col('archive_type')} = :backup_type`);
  }
  if (state.timeRange.from) {
    clauses.push(`datetime(${col('started_at')}) >= datetime(:from_ts)`);
  }
  if (state.timeRange.to) {
    clauses.push(`datetime(${col('started_at')}) <= datetime(:to_ts)`);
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
  requirePositiveInteger(state.runs, 'Run limit');
  const clauses = [
    `${countAlias}.backup_definition = ${baseAlias}.backup_definition`,
  ];
  if (state.backupType) {
    clauses.push(`${countAlias}.archive_type = :backup_type`);
  }
  if (state.timeRange.from) {
    clauses.push(`datetime(${countAlias}.started_at) >= datetime(:from_ts)`);
  }
  if (state.timeRange.to) {
    clauses.push(`datetime(${countAlias}.started_at) <= datetime(:to_ts)`);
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
  return `(SELECT COUNT(*) FROM verification_runs ${countAlias} WHERE ${clauses.join(' AND ')}) < CAST(:run_limit AS INTEGER)`;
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
    : `WHERE restored_rank <= CAST(:sample_limit AS INTEGER)`;
  if (maxRestoredFiles != null) {
    requirePositiveInteger(maxRestoredFiles, 'Restored-file limit');
  }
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
  const database = normalizeDatabaseName(params.get('database'));
  if (database) document.getElementById('ds-db').value = database;
  _dashboardQueryTimeoutMs = parseQueryTimeoutMs(params.get('query_timeout_ms'));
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
  const db = normalizeDatabaseName(document.getElementById('ds-db')?.value || '');
  if (db) params.set('database', db);
  const queryTimeoutMs = _dashboardQueryTimeoutMs
    ?? parseQueryTimeoutMs(currentParams.get('query_timeout_ms'));
  if (queryTimeoutMs != null) {
    params.set('query_timeout_ms', String(queryTimeoutMs));
  }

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
