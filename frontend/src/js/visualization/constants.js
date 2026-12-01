/**
 * PhishTrace Visualization Constants & State Translation
 *
 * Maps backend assessment labels and subsystem layer identifiers
 * to visual states without coupling to DOM or Three.js internals.
 */

export const VALID_STATES = Object.freeze([
  'idle',
  'scanning',
  'no_threat_indicators_found',
  'suspicious',
  'phishing',
  'not_assessed',
]);

export const VALID_LAYERS = Object.freeze([
  'all',
  'trie',
  'hash',
  'osa',
  'lexical',
]);

export const STATE_COLORS = Object.freeze({
  idle: 0x0284c7,
  scanning: 0x0ea5e9,
  no_threat_indicators_found: 0x059669,
  suspicious: 0xd97706,
  phishing: 0xdc2626,
  not_assessed: 0x64748b,
});

export const STATE_LABELS = Object.freeze({
  idle: 'IDLE',
  scanning: 'SCANNING',
  no_threat_indicators_found: 'NO INDICATORS',
  suspicious: 'SUSPICIOUS',
  phishing: 'PHISHING MATCH',
  not_assessed: 'NOT ASSESSED',
});

export const LAYER_DESCRIPTIONS = Object.freeze({
  all: 'Drag to inspect geometry. Visual state updates from backend assessment verdicts.',
  trie: 'Trie Layer (Gyro Rings): Scans hostname, path, and query tokens against suspicious keyword dictionaries.',
  hash: 'Hash Layer (Inner Core): O(1) exact indicator lookup against local phishing and benign reference entries.',
  osa: 'OSA Layer (Outer Lattice): Computes Restricted Damerau-Levenshtein distance against reference brand domains.',
  lexical: 'Lexical Layer (Telemetry Nodes): Measures 15 structural URL features without network egress.',
});

/**
 * Translate a backend scan payload or assessment label into a valid visual state.
 * @param {string | object | null | undefined} input - Assessment label or scan response/assessment object
 * @returns {'idle' | 'scanning' | 'no_threat_indicators_found' | 'suspicious' | 'phishing' | 'not_assessed'}
 */
export function translateAssessmentToVisualState(input) {
  if (!input) return 'not_assessed';

  const rawLabel = typeof input === 'string'
    ? input
    : (input.assessment?.label || input.label || '');

  const normalized = String(rawLabel).trim().toLowerCase();
  if (VALID_STATES.includes(normalized)) {
    return normalized;
  }
  return 'not_assessed';
}
