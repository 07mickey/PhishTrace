/**
 * PhishTrace Scan History & Comparison Manager (Vanilla ES Module)
 *
 * Capabilities:
 * - Stores scan results locally in browser localStorage (no remote syncing).
 * - Deletion of individual entries and clear history with confirmation.
 * - Selection of up to 2 scans with side-by-side comparison modal.
 * - Consistent Scan Details modal powered by shared scanReport.js renderer.
 */

import { showToast, bindAccordions } from './motion.js';
import {
  renderScanDetailsMarkup,
  formatVerdictLabel,
  formatRiskLabel,
  formatScanDateTime,
  escapeHtml,
} from './scanReport.js';

const STORAGE_KEY = 'phishtrace_history_v2';
const MAX_HISTORY = 50;

let compareSelection = [];

const ACTION_ICONS = {
  view: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`,
  rescan: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>`,
  delete: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>`,
};

export function getHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

export function addScanToHistory(scanData) {
  if (!scanData || !scanData.url) return;
  const history = getHistory();

  const entry = {
    id: 'scan_' + Date.now() + '_' + Math.random().toString(36).substr(2, 5),
    timestamp: new Date().toISOString(),
    url: scanData.url,
    label: scanData.assessment?.label || 'not_assessed',
    risk_level: scanData.assessment?.risk_level || 'unknown',
    features: scanData.features || {},
    evidence: scanData.evidence || {},
    decision_reasons: scanData.assessment?.reasons || scanData.assessment?.decision_reasons || [],
    observed_signals: scanData.assessment?.observed_signals || [],
    raw_data: scanData,
  };

  const filtered = history.filter((h) => h.url !== entry.url);
  const updated = [entry, ...filtered].slice(0, MAX_HISTORY);

  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch (err) {
    console.warn('Failed to save to localStorage:', err);
  }
}

export function clearHistory() {
  localStorage.removeItem(STORAGE_KEY);
  compareSelection = [];
}

export function deleteHistoryEntry(id) {
  const history = getHistory().filter((item) => item.id !== id);
  localStorage.setItem(STORAGE_KEY, JSON.stringify(history));
  compareSelection = compareSelection.filter((item) => item.id !== id);
}

export function renderHistoryView(container, onRescan) {
  if (!container) return;

  const history = getHistory();

  container.innerHTML = `
    <div class="view-content-wrapper history-view-wrapper">
      <div class="view-header">
        <div>
          <h2 class="view-heading">Your Previous Scans</h2>
          <p class="view-subheading">
            Review links you&rsquo;ve checked and revisit their results.
          </p>
        </div>
        <div class="history-header-actions">
          <button type="button" class="btn-outline-danger" id="btn-clear-all-history" ${history.length === 0 ? 'disabled' : ''}>
            Clear History
          </button>
        </div>
      </div>

      <!-- Local Browser Storage Notice -->
      <div class="history-privacy-banner">
        <span><strong>Saved on this device only:</strong> Your scan history stays in this browser and is never synced to an external server.</span>
      </div>

      <!-- Compare Selection Bar -->
      <div class="compare-action-bar ${compareSelection.length > 0 ? 'visible' : ''}" id="compare-bar" aria-live="polite">
        <div class="compare-bar-status">
          <span class="compare-count-pill">${compareSelection.length} of 2 selected</span>
          ${
            compareSelection.length === 2
              ? `<span class="compare-hint-text">Ready to compare both links side by side.</span>`
              : `<span class="compare-hint-text">Select one more scan to compare side by side.</span>`
          }
        </div>
        <div class="compare-bar-buttons">
          ${
            compareSelection.length === 2
              ? `<button type="button" class="btn-primary btn-sm" id="btn-open-compare">Compare Selected Scans</button>`
              : ''
          }
          <button type="button" class="btn-link btn-sm" id="btn-cancel-compare">Clear Selection</button>
        </div>
      </div>

      <!-- Compare Modal -->
      <div class="history-modal-backdrop" id="compare-modal" role="dialog" aria-modal="true" aria-label="Side-by-Side Comparison" style="display: none;">
        <div class="history-modal-card" id="compare-modal-content"></div>
      </div>

      <!-- Single Scan Detail Modal -->
      <div class="history-modal-backdrop" id="details-modal" role="dialog" aria-modal="true" aria-label="Scan Details" style="display: none;">
        <div class="history-modal-card history-details-modal-card" id="details-modal-content"></div>
      </div>

      <!-- History Table -->
      ${
        history.length === 0
          ? `<div class="empty-state-card">
               <h3>No previous scans yet</h3>
               <p>Links you check in PhishTrace will appear here so you can revisit their results or compare them side by side.</p>
             </div>`
          : `<div class="table-scroll-container">
               <table class="history-data-table">
                 <thead>
                   <tr>
                     <th class="col-compare text-center">Compare</th>
                     <th class="col-url">Checked Link</th>
                     <th class="col-result">Result</th>
                     <th class="col-risk">Risk</th>
                     <th class="col-date">Scanned At</th>
                     <th class="col-actions text-right">Actions</th>
                   </tr>
                 </thead>
                 <tbody>
                   ${history
                     .map((entry) => {
                       const checked = compareSelection.some((c) => c.id === entry.id);
                       const resultText = formatVerdictLabel(entry.label);
                       const riskInfo = formatRiskLabel(entry.risk_level, entry.label);
                       const dateStr = formatScanDateTime(entry.timestamp);
                       return `
                         <tr class="history-row ${checked ? 'row-active' : ''}" data-id="${escapeHtml(entry.id)}">
                           <td class="col-compare text-center" data-label="Compare">
                             <label class="compare-checkbox-wrap" title="Select to compare">
                               <input type="checkbox" class="cb-compare" data-id="${escapeHtml(entry.id)}" ${checked ? 'checked' : ''} aria-label="Select ${escapeHtml(entry.url)} to compare" />
                             </label>
                           </td>
                           <td class="col-url table-url-cell" data-label="Checked Link" title="${escapeHtml(entry.url)}">
                             <code class="url-text">${escapeHtml(entry.url)}</code>
                           </td>
                           <td class="col-result" data-label="Result">
                             <span class="history-status-pill status-${escapeHtml(entry.label)}">
                               <span class="status-dot" aria-hidden="true"></span>
                               <span>${escapeHtml(resultText)}</span>
                             </span>
                           </td>
                           <td class="col-risk" data-label="Risk">
                             <span class="risk-tag ${riskInfo.className}">${escapeHtml(riskInfo.text)}</span>
                           </td>
                           <td class="col-date table-time-cell" data-label="Scanned At">${escapeHtml(dateStr)}</td>
                           <td class="col-actions table-actions-cell text-right" data-label="Actions">
                             <div class="history-action-group">
                               <button type="button" class="btn-icon-action btn-view-details" data-id="${escapeHtml(entry.id)}" title="View details" aria-label="View details for ${escapeHtml(entry.url)}">
                                 ${ACTION_ICONS.view}
                               </button>
                               <button type="button" class="btn-icon-action btn-rescan-item" data-url="${escapeHtml(entry.url)}" title="Scan again" aria-label="Scan ${escapeHtml(entry.url)} again">
                                 ${ACTION_ICONS.rescan}
                               </button>
                               <button type="button" class="btn-icon-action btn-icon-danger btn-delete-item" data-id="${escapeHtml(entry.id)}" title="Delete scan" aria-label="Delete scan for ${escapeHtml(entry.url)}">
                                 ${ACTION_ICONS.delete}
                               </button>
                             </div>
                           </td>
                         </tr>
                       `;
                     })
                     .join('')}
                 </tbody>
               </table>
             </div>`
      }
    </div>
  `;

  attachHistoryListeners(container, onRescan);
}

function attachHistoryListeners(container, onRescan) {
  const btnClear = container.querySelector('#btn-clear-all-history');
  if (btnClear) {
    btnClear.addEventListener('click', () => {
      if (confirm('Delete all saved scan history? This cannot be undone.')) {
        clearHistory();
        renderHistoryView(container, onRescan);
        showToast('All local scan history cleared.', 'info');
      }
    });
  }

  const checkboxes = container.querySelectorAll('.cb-compare');
  checkboxes.forEach((cb) => {
    cb.addEventListener('change', (e) => {
      const id = e.target.getAttribute('data-id');
      const history = getHistory();
      const match = history.find((h) => h.id === id);

      if (e.target.checked) {
        if (compareSelection.length >= 2) {
          e.target.checked = false;
          showToast('You can compare up to 2 scans at a time.', 'warning');
          return;
        }
        if (match && !compareSelection.some((c) => c.id === id)) {
          compareSelection.push(match);
        }
      } else {
        compareSelection = compareSelection.filter((c) => c.id !== id);
      }
      renderHistoryView(container, onRescan);
    });
  });

  const btnCancel = container.querySelector('#btn-cancel-compare');
  if (btnCancel) {
    btnCancel.addEventListener('click', () => {
      compareSelection = [];
      renderHistoryView(container, onRescan);
    });
  }

  const btnOpen = container.querySelector('#btn-open-compare');
  if (btnOpen && compareSelection.length === 2) {
    btnOpen.addEventListener('click', () => {
      renderCompareModal(container);
    });
  }

  const detailBtns = container.querySelectorAll('.btn-view-details');
  detailBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-id');
      const history = getHistory();
      const entry = history.find((h) => h.id === id);
      if (entry) {
        renderDetailsModal(container, entry);
      }
    });
  });

  const rescanBtns = container.querySelectorAll('.btn-rescan-item');
  rescanBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const url = btn.getAttribute('data-url');
      if (url && typeof onRescan === 'function') {
        onRescan(url);
      }
    });
  });

  const deleteBtns = container.querySelectorAll('.btn-delete-item');
  deleteBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-id');
      if (id && confirm('Remove this scan from your history?')) {
        deleteHistoryEntry(id);
        renderHistoryView(container, onRescan);
        showToast('Removed scan from local history.', 'info');
      }
    });
  });
}

function normalizeEntryForReport(entry) {
  if (entry.raw_data && entry.raw_data.url) {
    return entry.raw_data;
  }
  return {
    url: entry.url,
    assessment: {
      label: entry.label,
      risk_level: entry.risk_level,
      reasons: entry.decision_reasons || [],
      observed_signals: entry.observed_signals || [],
    },
    features: entry.features || {},
    evidence: entry.evidence || {},
    detection_engine: { integrated: true },
  };
}

/**
 * Render modal showing full Scan Details consistent with live results.
 */
function renderDetailsModal(container, entry) {
  const modal = container.querySelector('#details-modal');
  const modalBody = container.querySelector('#details-modal-content');
  if (!modal || !modalBody || !entry) return;

  const normalizedData = normalizeEntryForReport(entry);

  modalBody.innerHTML = `
    <div class="modal-top-bar modal-top-sticky">
      <span class="modal-top-label">Saved Scan Report</span>
      <button type="button" class="btn-close-modal" id="btn-close-details" aria-label="Close scan details">&times;</button>
    </div>
    <div class="modal-body-scroll">
      ${renderScanDetailsMarkup(normalizedData, {
        mode: 'modal',
        timestamp: entry.timestamp,
        showActions: false,
      })}
    </div>
  `;

  bindAccordions(modalBody);
  modal.style.display = 'flex';

  const closeBtn = modalBody.querySelector('#btn-close-details');
  if (closeBtn) {
    closeBtn.addEventListener('click', () => {
      modal.style.display = 'none';
    });
  }

  modal.addEventListener('click', (e) => {
    if (e.target === modal) {
      modal.style.display = 'none';
    }
  });
}

const FEATURE_DISPLAY_LABELS = {
  url_length: 'Total link length',
  hostname_length: 'Website address length',
  dot_count: 'Dots in the address',
  hyphen_count: 'Hyphens in the address',
  digit_count: 'Numbers in the link',
  subdomain_count: 'Subdomains',
  path_segment_count: 'Number of path sections',
  query_parameter_count: 'Extra link parameters',
  uses_https: 'Uses HTTPS',
  hostname_is_ip_address: 'Uses an IP address',
  uses_nonstandard_port: 'Unusual port',
  has_punycode_label: 'Disguised characters (Punycode)',
  has_at_symbol: 'Contains @ symbol',
  has_percent_encoding: 'Encoded characters (%xx)',
  has_fragment: 'Page anchor (#)',
};

function formatFeatureValue(val) {
  if (val === undefined || val === null) return '—';
  if (typeof val === 'boolean') return val ? 'Yes' : 'No';
  return String(val);
}

/**
 * Render side-by-side comparison modal between two scans
 */
function renderCompareModal(container) {
  const modal = container.querySelector('#compare-modal');
  const modalBody = container.querySelector('#compare-modal-content');
  if (!modal || !modalBody || compareSelection.length !== 2) return;

  const [scanA, scanB] = compareSelection;
  const featA = scanA.features || {};
  const featB = scanB.features || {};
  const allKeys = Array.from(new Set([...Object.keys(featA), ...Object.keys(featB)])).sort();
  const riskA = formatRiskLabel(scanA.risk_level, scanA.label);
  const riskB = formatRiskLabel(scanB.risk_level, scanB.label);

  modalBody.innerHTML = `
    <div class="modal-top-bar">
      <h3>Side-by-Side Link Comparison</h3>
      <button type="button" class="btn-close-modal" id="btn-close-compare" aria-label="Close comparison">&times;</button>
    </div>

    <div class="compare-samples-header">
      <div class="sample-box">
        <span class="sample-badge">Link A</span>
        <code class="compare-url">${escapeHtml(scanA.url)}</code>
        <div class="sample-meta">
          <span class="history-status-pill status-${escapeHtml(scanA.label)}">
            <span class="status-dot" aria-hidden="true"></span>
            <span>${escapeHtml(formatVerdictLabel(scanA.label))}</span>
          </span>
          <span class="risk-tag ${riskA.className}">${escapeHtml(riskA.text)}</span>
        </div>
      </div>
      <div class="sample-box">
        <span class="sample-badge">Link B</span>
        <code class="compare-url">${escapeHtml(scanB.url)}</code>
        <div class="sample-meta">
          <span class="history-status-pill status-${escapeHtml(scanB.label)}">
            <span class="status-dot" aria-hidden="true"></span>
            <span>${escapeHtml(formatVerdictLabel(scanB.label))}</span>
          </span>
          <span class="risk-tag ${riskB.className}">${escapeHtml(riskB.text)}</span>
        </div>
      </div>
    </div>

    <div class="modal-table-scroll">
      <table class="modal-compare-table">
        <thead>
          <tr>
            <th>Link Feature</th>
            <th>Link A</th>
            <th>Link B</th>
            <th width="110">Comparison</th>
          </tr>
        </thead>
        <tbody>
          ${allKeys
            .map((k) => {
              const valA = formatFeatureValue(featA[k]);
              const valB = formatFeatureValue(featB[k]);
              const isDiff = valA !== valB;
              const label = FEATURE_DISPLAY_LABELS[k] || k.replace(/_/g, ' ');
              return `
                <tr class="${isDiff ? 'diff-row' : ''}">
                  <td><strong>${escapeHtml(label)}</strong></td>
                  <td>${escapeHtml(valA)}</td>
                  <td>${escapeHtml(valB)}</td>
                  <td>${isDiff ? '<span class="pill-diff">DIFFERENT</span>' : '<span class="pill-same">SAME</span>'}</td>
                </tr>
              `;
            })
            .join('')}
        </tbody>
      </table>
    </div>
  `;

  modal.style.display = 'flex';

  const closeBtn = modalBody.querySelector('#btn-close-compare');
  if (closeBtn) {
    closeBtn.addEventListener('click', () => {
      modal.style.display = 'none';
    });
  }

  modal.addEventListener('click', (e) => {
    if (e.target === modal) {
      modal.style.display = 'none';
    }
  });
}
