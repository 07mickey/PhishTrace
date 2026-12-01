/**
 * PhishTrace Shared Scan Details Renderer & Formatters
 *
 * Used by both live scan results (scanner.js) and the History Scan Details modal (history.js)
 * so every scan report shares one consistent visual hierarchy, wording, and date format.
 */

export const LABEL_META = {
  phishing: {
    title: 'Phishing',
    historyLabel: 'Phishing',
    badgeClass: 'badge-phishing',
    cardBorderClass: 'card-border-phishing',
    risk: 'HIGH',
    summary:
      'The URL matched a local phishing reference list. Treat this as a serious warning, but remember that local reference data can be incomplete or outdated.',
    defensive_action:
      'Do not enter passwords, payment details, or personal credentials on this site. If this link arrived in an unsolicited message, close it immediately.',
  },
  suspicious: {
    title: 'Suspicious',
    historyLabel: 'Suspicious',
    badgeClass: 'badge-suspicious',
    cardBorderClass: 'card-border-suspicious',
    risk: 'MEDIUM / HIGH',
    summary:
      'This URL has warning signs or resembles a known brand. This does not prove that the website is malicious.',
    defensive_action:
      'Character similarities or credential keywords appear in phishing lures, but legitimate domains can share them too. Verify the destination independently by typing the known official domain yourself.',
  },
  no_threat_indicators_found: {
    title: 'No Threat Indicators Found',
    historyLabel: 'No suspicious signs found',
    badgeClass: 'badge-neutral',
    cardBorderClass: 'card-border-neutral',
    risk: 'LOW / UNCHECKED',
    summary:
      'We did not find warning signs in the features checked. This does not guarantee that the website is harmless.',
    defensive_action:
      'PhishTrace performs passive lexical and local reference checks only. It cannot inspect live web pages, server behavior, or TLS certificates.',
  },
  not_assessed: {
    title: 'Not Assessed',
    historyLabel: 'Not assessed',
    badgeClass: 'badge-muted',
    cardBorderClass: 'card-border-muted',
    risk: 'UNKNOWN',
    summary:
      'We could not complete a reliable assessment. Do not interpret this result as proof that the URL is harmless.',
    defensive_action:
      'Automated engine inspection was unavailable or returned incomplete evidence. Avoid entering sensitive information until the site is independently verified.',
  },
};

const BRAND_DISPLAY_NAMES = {
  ebay: 'eBay',
  paypal: 'PayPal',
  microsoft: 'Microsoft',
  google: 'Google',
  amazon: 'Amazon',
  apple: 'Apple',
  netflix: 'Netflix',
  facebook: 'Facebook',
  instagram: 'Instagram',
  linkedin: 'LinkedIn',
  github: 'GitHub',
};

export function formatBrandDisplay(rawBrand) {
  const key = String(rawBrand || '').trim().toLowerCase();
  if (!key) return '';
  if (BRAND_DISPLAY_NAMES[key]) return BRAND_DISPLAY_NAMES[key];
  return key.charAt(0).toUpperCase() + key.slice(1);
}

export function formatVerdictLabel(label) {
  return LABEL_META[label]?.historyLabel || LABEL_META.not_assessed.historyLabel;
}

export function formatRiskLabel(riskLevel, label) {
  const norm = String(riskLevel || '').trim().toLowerCase();
  if (label === 'not_assessed' || norm === 'unknown' || !norm) {
    return { text: 'Not assessed', className: 'risk-unknown' };
  }
  if (norm === 'high') {
    return { text: 'HIGH', className: 'risk-high' };
  }
  if (norm === 'medium') {
    return { text: 'MEDIUM', className: 'risk-medium' };
  }
  if (label === 'no_threat_indicators_found' && (norm === 'low' || norm === 'none')) {
    return { text: 'NONE', className: 'risk-none' };
  }
  return { text: norm.toUpperCase(), className: `risk-${norm}` };
}

export function formatScanDateTime(timestamp) {
  const date = timestamp ? new Date(timestamp) : new Date();
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}

function getStatusIconSvg(label) {
  if (label === 'phishing') {
    return `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;
  }
  if (label === 'suspicious') {
    return `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;
  }
  if (label === 'no_threat_indicators_found') {
    return `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>`;
  }
  return `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;
}

const EVIDENCE_ICONS = {
  alert: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`,
  brand: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
  keyword: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
  structure: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>`,
  neutral: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`,
};

function buildExplanationHtml(assessment, evidence) {
  const hash = evidence?.hash_table_lookup;
  const lev = evidence?.levenshtein_analysis;
  const trie = evidence?.trie_matches || [];
  const label = assessment?.label || 'not_assessed';

  if (hash?.matched) {
    if (hash.dataset_category === 'known_benign') {
      return `
        <p>This link matched an entry marked as a <strong>known safe example</strong> in our local test list.</p>
        <p class="explanation-subnote">Static lists only cover previously recorded examples and can become outdated.</p>
      `;
    }
    return `
      <p>This link matched an entry on our <strong>local known-phishing list</strong> (<code>${escapeHtml(hash.matched_key || 'matched entry')}</code>).</p>
      <p class="explanation-subnote">Treat this as a serious warning and do not enter passwords or personal details.</p>
    `;
  }

  if (lev?.is_typosquat_candidate && lev?.closest_candidate) {
    const brandDisplay = escapeHtml(formatBrandDisplay(lev.closest_candidate));
    return `
      <p>The website name appears similar to the well-known brand <strong>${brandDisplay}</strong>. This could be an attempt to imitate another website.</p>
      <p class="explanation-subnote">Similarity alone does not prove that the link is malicious, but it is a reason to be cautious.</p>
    `;
  }

  if (label === 'suspicious') {
    if (trie.length > 0) {
      return `
        <p>This link contains <strong>${trie.length} suspicious keyword${trie.length === 1 ? '' : 's'}</strong> or unusual address patterns often seen in fake links.</p>
        <p class="explanation-subnote">Real websites can use these words too, so double-check the website address before trusting it.</p>
      `;
    }
    return `
      <p>This link has <strong>unusual address formatting</strong> that is frequently used to disguise fake websites.</p>
      <p class="explanation-subnote">Verify the destination independently before signing in or sharing information.</p>
    `;
  }

  if (label === 'no_threat_indicators_found') {
    return `
      <p>No known phishing match was found in the local reference list, and no suspicious words or lookalike brand names were detected.</p>
      <p class="explanation-subnote">PhishTrace checks links without visiting them, so this result does not guarantee the website is safe.</p>
    `;
  }

  return `
    <p>We <strong>could not finish checking</strong> this link because the detection engine did not return complete evidence.</p>
    <p class="explanation-subnote">Do not assume this link is safe until you verify it yourself.</p>
  `;
}

function buildStructuredEvidenceItems(features, evidence, assessment, engineIntegrated) {
  const items = [];
  const hash = evidence?.hash_table_lookup;
  const lev = evidence?.levenshtein_analysis;
  const trie = evidence?.trie_matches || [];

  if (hash?.matched && hash.dataset_category !== 'known_benign') {
    items.push({
      tone: 'danger',
      icon: EVIDENCE_ICONS.alert,
      title: 'Known phishing match',
      desc: `Matched "${hash.matched_key || 'entry'}" in our local known-phishing list.`,
    });
  }

  if (lev?.is_typosquat_candidate && lev?.closest_candidate) {
    items.push({
      tone: 'warn',
      icon: EVIDENCE_ICONS.brand,
      title: 'Possible brand imitation',
      desc: `Website name looks similar to ${formatBrandDisplay(lev.closest_candidate)}.`,
    });
  }

  if (trie.length > 0) {
    const words = Array.from(new Set(trie.map((m) => m.pattern).filter(Boolean))).slice(0, 5);
    items.push({
      tone: 'warn',
      icon: EVIDENCE_ICONS.keyword,
      title: words.length === 1 ? 'Suspicious word detected' : 'Suspicious words detected',
      desc: `Found ${words.map((w) => `"${w}"`).join(', ')} inside the link.`,
    });
  }

  if (features?.hostname_is_ip_address) {
    items.push({
      tone: 'warn',
      icon: EVIDENCE_ICONS.structure,
      title: 'Uses a raw IP address',
      desc: 'Uses numbers instead of a normal website name, which can hide who owns the site.',
    });
  }

  if (features?.uses_nonstandard_port) {
    items.push({
      tone: 'warn',
      icon: EVIDENCE_ICONS.structure,
      title: 'Unusual port number',
      desc: 'Connects to a port other than standard web ports (80 or 443).',
    });
  }

  if (features?.has_punycode_label) {
    items.push({
      tone: 'warn',
      icon: EVIDENCE_ICONS.structure,
      title: 'Disguised characters (Punycode)',
      desc: 'Contains xn-- encoding, which can make lookalike letters appear like a real brand.',
    });
  }

  if (features?.has_at_symbol) {
    items.push({
      tone: 'warn',
      icon: EVIDENCE_ICONS.structure,
      title: 'Contains an @ symbol',
      desc: 'An @ symbol in a web address can hide the real destination website.',
    });
  }

  if (features && features.uses_https === false) {
    items.push({
      tone: 'warn',
      icon: EVIDENCE_ICONS.structure,
      title: 'Unencrypted connection (HTTP)',
      desc: 'Does not use HTTPS encryption. Information sent to this site is not encrypted.',
    });
  }

  if ((features?.url_length || 0) > 100) {
    items.push({
      tone: 'warn',
      icon: EVIDENCE_ICONS.structure,
      title: 'Unusually long link',
      desc: `The link is ${features.url_length} characters long, which can hide the real domain on smaller screens.`,
    });
  }

  if ((features?.subdomain_count || 0) >= 2) {
    items.push({
      tone: 'warn',
      icon: EVIDENCE_ICONS.structure,
      title: 'Multiple subdomains',
      desc: `Includes ${features.subdomain_count} extra sections before the main website name.`,
    });
  }

  return items;
}

/**
 * Render the complete Scan Details markup for either live results or the History modal.
 * @param {object} data - Backend scan payload (or normalized history entry.raw_data)
 * @param {{ mode?: 'live'|'modal', timestamp?: string|null, showActions?: boolean }} [options]
 */
export function renderScanDetailsMarkup(data, options = {}) {
  const mode = options.mode || 'live';
  const showActions = options.showActions ?? (mode === 'live');
  const assessment = data.assessment || {};
  const label = assessment.label || 'not_assessed';
  const meta = LABEL_META[label] || LABEL_META.not_assessed;
  const riskInfo = formatRiskLabel(assessment.risk_level || meta.risk, label);
  const reasons = assessment.reasons || assessment.decision_reasons || [];
  const signals = assessment.observed_signals || [];
  const features = data.features || {};
  const evidence = data.evidence || null;
  const engineInfo = data.detection_engine || {};
  const engineIntegrated = Boolean(engineInfo.integrated && evidence);

  const trieMatches = evidence?.trie_matches || [];
  const hashLookup = evidence?.hash_table_lookup || {};
  const typoAnalysis = evidence?.levenshtein_analysis || {};
  const isFlagged = label === 'phishing' || label === 'suspicious';
  const scannedAtText = formatScanDateTime(options.timestamp || data.timestamp);

  const evidenceItems = buildStructuredEvidenceItems(features, evidence, assessment, engineIntegrated);

  const suspiciousWordsVal = !engineIntegrated
    ? 'Unavailable'
    : trieMatches.length > 0
      ? `${trieMatches.length} found (${Array.from(new Set(trieMatches.map((m) => m.pattern).filter(Boolean))).join(', ')})`
      : 'None detected';

  const knownLinkVal = !engineIntegrated
    ? 'Unavailable'
    : hashLookup.matched
      ? hashLookup.dataset_category === 'known_benign'
        ? 'Matched local test safe list'
        : 'Matched known phishing list'
      : 'None detected';

  const brandCompareVal = !engineIntegrated
    ? 'Unavailable'
    : typoAnalysis.is_typosquat_candidate && typoAnalysis.closest_candidate
      ? `Similar to ${formatBrandDisplay(typoAnalysis.closest_candidate)}`
      : 'None detected';

  const panelIdPrefix = mode === 'modal' ? 'modal' : 'live';

  return `
    <article class="${mode === 'live' ? `results-panel ${meta.cardBorderClass}` : 'modal-results-shell'}" aria-label="Scan Details">
      <!-- 1. Result Header -->
      <div class="scan-result-hero-header">
        <div class="scan-verdict-row">
          <div class="verdict-icon-badge ${meta.badgeClass}">
            ${getStatusIconSvg(label)}
          </div>
          <div class="verdict-title-stack">
            <span class="scan-eyebrow">Scan Details</span>
            <div class="verdict-pills-inline">
              <span class="verdict-pill ${meta.badgeClass}">${escapeHtml(meta.title)}</span>
              <span class="risk-badge ${riskInfo.className}">
                Risk level: <strong>${escapeHtml(riskInfo.text)}</strong>
              </span>
              <span class="scan-timestamp-chip">${escapeHtml(scannedAtText)}</span>
            </div>
          </div>
        </div>
        ${
          showActions
            ? `<div class="results-actions-group">
                 <button type="button" class="btn-result-action" id="btn-copy-json" title="Copy raw result data as JSON">
                   Copy JSON
                 </button>
                 <button type="button" class="btn-result-action" id="btn-print-dossier" title="Print or save this report as a PDF">
                   Print Report
                 </button>
               </div>`
            : ''
        }
      </div>

      <!-- Checked URL -->
      <div class="target-url-strip">
        <span class="strip-label">Checked link</span>
        <code class="strip-value">${escapeHtml(data.url || '')}</code>
      </div>

      <!-- 3. Why did it get this result? -->
      <section class="scan-explanation-callout verdict-tone-${escapeHtml(label)}" aria-label="Result explanation">
        <h4 class="section-label-heading">${isFlagged ? 'Why was this link flagged?' : 'Why did it get this result?'}</h4>
        <div class="explanation-copy">
          ${buildExplanationHtml(assessment, evidence)}
        </div>
      </section>

      <!-- 4. What you should do next -->
      <section class="scan-next-steps-box" aria-label="What you should do next">
        <h4 class="section-label-heading">What you should do next</h4>
        <p class="next-step-copy">${escapeHtml(meta.defensive_action)}</p>
      </section>

      <!-- 5. Warning signs -->
      <section class="scan-section-block" aria-label="Warning signs">
        <h4 class="section-label-heading">Warning signs</h4>
        ${
          evidenceItems.length > 0
            ? `<div class="evidence-cards-list">
                 ${evidenceItems
                   .map(
                     (item) => `
                     <div class="evidence-item-card tone-${item.tone}">
                       <div class="evidence-item-icon">${item.icon}</div>
                       <div class="evidence-item-body">
                         <div class="evidence-item-title">${escapeHtml(item.title)}</div>
                         <div class="evidence-item-desc">${escapeHtml(item.desc)}</div>
                       </div>
                     </div>
                   `
                   )
                   .join('')}
               </div>`
            : `<div class="warning-empty-state">
                 ${
                   label === 'not_assessed' || !engineIntegrated
                     ? 'The detection engine was unavailable, so warning signs could not be checked.'
                     : 'No warning signs detected.'
                 }
               </div>`
        }
      </section>

      <!-- 4. Link Information -->
      <section class="scan-section-block" aria-label="Link Information">
        <h4 class="section-label-heading">Link Information</h4>
        <div class="link-info-grid">
          ${renderInfoCell('Secure connection', features.uses_https ? 'HTTPS (encrypted)' : 'HTTP (not encrypted)', !features.uses_https, 'HTTPS encrypts traffic, though scam sites can use it too')}
          ${renderInfoCell('Suspicious Words', suspiciousWordsVal, trieMatches.length > 0)}
          ${renderInfoCell('Known Link Check', knownLinkVal, Boolean(hashLookup.matched && hashLookup.dataset_category !== 'known_benign'))}
          ${renderInfoCell('Website Name Comparison', brandCompareVal, Boolean(typoAnalysis.is_typosquat_candidate))}
          ${renderInfoCell('Website address length', `${features.hostname_length ?? 0} chars`, (features.hostname_length || 0) > 30)}
          ${renderInfoCell('Total link length', `${features.url_length ?? 0} chars`, (features.url_length || 0) > 100)}
          ${renderInfoCell('Dots in the address', String(features.dot_count ?? 0), (features.dot_count || 0) >= 3)}
          ${renderInfoCell('Hyphens in the address', String(features.hyphen_count ?? 0), (features.hyphen_count || 0) >= 2)}
          ${renderInfoCell('Numbers in the link', String(features.digit_count ?? 0), (features.digit_count || 0) >= 5)}
          ${renderInfoCell('Number of path sections', String(features.path_segment_count ?? 0), false)}
          ${renderInfoCell('Extra link parameters', String(features.query_parameter_count ?? 0), false)}
          ${renderInfoCell('Uses an IP address', features.hostname_is_ip_address ? 'Yes' : 'No', Boolean(features.hostname_is_ip_address))}
        </div>
      </section>

      <!-- 5. Advanced Technical Details (collapsed by default) -->
      <div class="pt-accordion-item">
        <button type="button" class="pt-accordion-trigger" aria-expanded="false" aria-controls="${panelIdPrefix}-acc-advanced">
          <span>Advanced Technical Details <span class="subtle-pill" style="margin-left:8px;">${
            engineIntegrated
              ? `${escapeHtml(engineInfo.name || 'PhishTrace-DSA-Core')} &bull; ${escapeHtml(String(engineInfo.execution_time_ms ?? '—'))} ms`
              : 'Engine Unavailable'
          }</span></span>
          <svg class="pt-accordion-chevron" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>
        </button>
        <div class="pt-accordion-panel" id="${panelIdPrefix}-acc-advanced" aria-hidden="true">
          <div class="pt-accordion-inner">
            <div class="dsa-three-cards-grid">
              <div class="dsa-card" data-layer="trie" tabindex="0">
                <div class="dsa-card-top">
                  <span class="algo-label">Trie Matches</span>
                  <span class="algo-badge">O(L * m)</span>
                </div>
                <div class="algo-output">
                  ${
                    !engineIntegrated
                      ? '<span>Engine unavailable.</span>'
                      : trieMatches.length > 0
                        ? `<div class="trie-match-list">
                             ${trieMatches
                               .map(
                                 (m) => `
                                 <div class="trie-match-item">
                                   <div><strong>${escapeHtml(m.pattern)}</strong> in <code>${escapeHtml(m.matched_in || 'url')}</code></div>
                                   <div class="trie-match-meta mono">
                                     category=${escapeHtml(m.category || 'generic')} • offset=${escapeHtml(String(m.start_index ?? '—'))} • len=${escapeHtml(String(m.length ?? '—'))}
                                   </div>
                                 </div>
                               `
                               )
                               .join('')}
                           </div>`
                        : '<span>No Trie dictionary keywords matched.</span>'
                  }
                </div>
              </div>

              <div class="dsa-card" data-layer="hash" tabindex="0">
                <div class="dsa-card-top">
                  <span class="algo-label">Hash Lookup Result</span>
                  <span class="algo-badge">O(1) avg</span>
                </div>
                <div class="algo-output">
                  ${
                    !engineIntegrated
                      ? '<span>Engine unavailable.</span>'
                      : hashLookup.matched
                        ? `<div class="hash-hit-box">
                             <div><strong>Matched Key:</strong> <code>${escapeHtml(hashLookup.matched_key || '')}</code></div>
                             <div><strong>Target Type:</strong> <code>${escapeHtml(hashLookup.target_type || 'domain_exact')}</code></div>
                             <div><strong>Dataset Category:</strong> <code>${escapeHtml(hashLookup.dataset_category || 'unknown')}</code></div>
                           </div>`
                        : '<span>No exact or normalized match in local hash table.</span>'
                  }
                </div>
              </div>

              <div class="dsa-card" data-layer="osa" tabindex="0">
                <div class="dsa-card-top">
                  <span class="algo-label">OSA Distance &amp; Similarity</span>
                  <span class="algo-badge">k &le; ${escapeHtml(String(typoAnalysis.threshold_used ?? 2))}</span>
                </div>
                <div class="algo-output">
                  ${
                    !engineIntegrated
                      ? '<span>Engine unavailable.</span>'
                      : `<div class="typo-hit-box">
                           <div><strong>Analyzed Domain:</strong> <code>${escapeHtml(typoAnalysis.analyzed_domain || '—')}</code></div>
                           <div><strong>Closest Candidate:</strong> <code>${escapeHtml(typoAnalysis.closest_candidate || 'None')}</code></div>
                           <div><strong>OSA Distance:</strong> <code>${escapeHtml(String(typoAnalysis.edit_distance ?? '—'))}</code></div>
                           <div><strong>Similarity Ratio:</strong> <code>${typoAnalysis.similarity_ratio != null ? Number(typoAnalysis.similarity_ratio).toFixed(2) : '—'}</code></div>
                         </div>`
                  }
                </div>
              </div>
            </div>

            <div class="evidence-split-grid" style="margin-top: 16px;">
              <div class="evidence-block">
                <h4 class="evidence-heading">Raw Signal Identifiers</h4>
                ${
                  signals.length > 0
                    ? `<div class="signals-badge-cloud">${signals.map((s) => `<span class="signal-tag mono">${escapeHtml(s)}</span>`).join('')}</div>`
                    : `<p class="text-subtle">None recorded.</p>`
                }
              </div>
              <div class="evidence-block">
                <h4 class="evidence-heading">Backend Assessment Reasons</h4>
                ${
                  reasons.length > 0
                    ? `<ul class="evidence-bullets">${reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}</ul>`
                    : `<p class="text-subtle">None recorded.</p>`
                }
              </div>
            </div>

            <div class="evidence-block" style="margin-top: 16px;">
              <h4 class="evidence-heading">Full Lexical Feature Measurements</h4>
              <div class="features-key-val-grid">
                ${Object.entries(features)
                  .map(
                    ([k, v]) => `
                    <div class="kv-pair">
                      <span class="k-label mono">${escapeHtml(k)}:</span>
                      <span class="v-val mono">${escapeHtml(String(v))}</span>
                    </div>
                  `
                  )
                  .join('')}
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Result Guide & Limitations -->
      <div class="results-disclaimer-box">
        <strong>What PhishTrace Cannot Check:</strong> ${escapeHtml(assessment.disclaimer || 'PhishTrace only inspects the link text and local lists. It never visits the website and cannot check live page content.')}
      </div>
    </article>
  `;
}

function renderInfoCell(label, value, isFlagged, hint = '') {
  return `
    <div class="link-info-cell ${isFlagged ? 'is-flagged' : ''}">
      <span class="link-info-label">${escapeHtml(label)}</span>
      <span class="link-info-value ${isFlagged ? 'val-flagged' : ''}">${escapeHtml(value)}</span>
      ${hint ? `<span class="link-info-hint">${escapeHtml(hint)}</span>` : ''}
    </div>
  `;
}

export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
