/**
 * Unit & Integration Tests for PhishTrace Rebuilt Primary Frontend
 */

import assert from 'node:assert';
import { validateUrlClient, ApiError } from '../src/js/api.js';
import { LABEL_META, renderResultsDeck } from '../src/js/scanner.js';

console.log('--- Starting PhishTrace Primary Frontend Tests ---');

// 1. URL Validation Tests
console.log('Test 1: Testing validateUrlClient()...');
{
  // Empty
  assert.strictEqual(validateUrlClient('').valid, false);
  assert.strictEqual(validateUrlClient('   ').valid, false);

  // Scheme restrictions
  assert.strictEqual(validateUrlClient('javascript:alert(1)').valid, false);
  assert.strictEqual(validateUrlClient('ftp://files.example.com').valid, false);

  // Embedded credentials rejected
  assert.strictEqual(validateUrlClient('https://admin:secret@bank.com').valid, false);

  // Auto-prepend https://
  const auto = validateUrlClient('paypa1.com/login');
  assert.strictEqual(auto.valid, true);
  assert.strictEqual(auto.normalizedUrl, 'https://paypa1.com/login');

  // Standard valid URL
  const valid = validateUrlClient('https://example.com/about');
  assert.strictEqual(valid.valid, true);
  assert.strictEqual(valid.normalizedUrl, 'https://example.com/about');

  // Length boundary > 2048
  const longUrl = 'https://example.com/' + 'x'.repeat(2100);
  assert.strictEqual(validateUrlClient(longUrl).valid, false);
}
console.log('✅ URL validation tests passed.');

// 2. ApiError Object Tests
console.log('Test 2: Testing ApiError class...');
{
  const err = new ApiError('Test message', 400, { detail: 'bad' });
  assert.strictEqual(err.message, 'Test message');
  assert.strictEqual(err.status, 400);
  assert.deepStrictEqual(err.data, { detail: 'bad' });
  assert.strictEqual(err.name, 'ApiError');
}
console.log('✅ ApiError tests passed.');

// 3. Conservative Labels & Simple English Assessment Policy Tests
console.log('Test 3: Testing Conservative Labels & Phrasing...');
{
  const requiredLabels = ['phishing', 'suspicious', 'no_threat_indicators_found', 'not_assessed'];
  assert.deepStrictEqual(Object.keys(LABEL_META).sort(), requiredLabels.sort());

  // Verify 'safe' and 'clean' are never used
  for (const [key, meta] of Object.entries(LABEL_META)) {
    assert.strictEqual(key.includes('safe'), false, 'Label key must not contain safe');
    assert.strictEqual(key.includes('clean'), false, 'Label key must not contain clean');
    assert.strictEqual(meta.title.toLowerCase().includes('safe'), false, 'Label title must not claim safe');
    assert.strictEqual(meta.title.toLowerCase().includes('clean'), false, 'Label title must not claim clean');
  }

  // Verify exact simple English phrases specified in Phase 10
  assert.ok(
    LABEL_META.phishing.summary.includes('matched a local phishing reference list'),
    'Phishing summary must match simple English requirement'
  );
  assert.ok(
    LABEL_META.suspicious.summary.includes('resembles a known brand'),
    'Suspicious summary must match simple English requirement'
  );
  assert.ok(
    LABEL_META.no_threat_indicators_found.summary.includes('did not find warning signs'),
    'No threat indicators summary must match simple English requirement'
  );
  assert.ok(
    LABEL_META.not_assessed.summary.includes('could not complete a reliable assessment'),
    'Not assessed summary must match simple English requirement'
  );
}
console.log('✅ Conservative assessment policy & phrasing tests passed.');

// 4. Scan Details rendering for all 4 verdict types
console.log('Test 4: Testing renderResultsDeck() across all 4 verdict types...');
{
  globalThis.document = {
    getElementById: () => null,
    querySelectorAll: () => [],
  };
  const makeContainer = () => ({
    innerHTML: '',
    querySelectorAll: () => [],
  });

  const baseFeatures = {
    url_length: 28,
    hostname_length: 12,
    dot_count: 1,
    hyphen_count: 0,
    digit_count: 1,
    path_segment_count: 1,
    query_parameter_count: 0,
    uses_https: true,
    hostname_is_ip_address: false,
    uses_nonstandard_port: false,
    has_punycode_label: false,
    has_at_symbol: false,
  };

  // 4a. Phishing
  const cPhish = makeContainer();
  renderResultsDeck(cPhish, {
    url: 'https://bad-indicator.test/login',
    assessment: { label: 'phishing', risk_level: 'high', reasons: ['Matched'], observed_signals: ['hash_hit'] },
    features: baseFeatures,
    detection_engine: { integrated: true, name: 'PhishTrace-DSA-Core', execution_time_ms: 1.2 },
    evidence: {
      hash_table_lookup: { matched: true, matched_key: 'bad-indicator.test', dataset_category: 'known_phishing' },
      trie_matches: [{ pattern: 'login', matched_in: 'path', category: 'credential_action', start_index: 1, length: 5 }],
      levenshtein_analysis: { is_typosquat_candidate: false },
    },
  });
  assert.ok(cPhish.innerHTML.includes('Scan Details'));
  assert.ok(cPhish.innerHTML.includes('Why was this link flagged?'));
  assert.ok(cPhish.innerHTML.includes('aria-expanded="false"'));

  // 4b. Suspicious (eBay lookalike)
  const cSusp = makeContainer();
  renderResultsDeck(cSusp, {
    url: 'https://ebxy-login.test/auth',
    assessment: { label: 'suspicious', risk_level: 'high', reasons: [], observed_signals: ['brand_lookalike:ebay:dist=2'] },
    features: baseFeatures,
    detection_engine: { integrated: true, name: 'PhishTrace-DSA-Core', execution_time_ms: 1.4 },
    evidence: {
      hash_table_lookup: { matched: false },
      trie_matches: [],
      levenshtein_analysis: {
        is_typosquat_candidate: true,
        analyzed_domain: 'ebxy',
        closest_candidate: 'ebay',
        edit_distance: 2,
        similarity_ratio: 0.5,
      },
    },
  });
  assert.ok(cSusp.innerHTML.includes('appears similar to the well-known brand <strong>eBay</strong>'));
  assert.ok(cSusp.innerHTML.includes('Website Name Comparison'));
  assert.ok(cSusp.innerHTML.includes('Link Information'));

  // 4c. No Threat Indicators Found
  const cNone = makeContainer();
  renderResultsDeck(cNone, {
    url: 'https://example.com/about',
    assessment: { label: 'no_threat_indicators_found', risk_level: 'low', reasons: [], observed_signals: [] },
    features: baseFeatures,
    detection_engine: { integrated: true, name: 'PhishTrace-DSA-Core', execution_time_ms: 0.9 },
    evidence: { hash_table_lookup: { matched: false }, trie_matches: [], levenshtein_analysis: { is_typosquat_candidate: false } },
  });
  assert.ok(cNone.innerHTML.includes('No Threat Indicators Found'));
  assert.ok(cNone.innerHTML.includes('None detected'));
  assert.ok(cNone.innerHTML.includes('does not guarantee the website is safe'));

  // 4d. Not Assessed
  const cUnk = makeContainer();
  renderResultsDeck(cUnk, {
    url: 'https://example.com/',
    assessment: { label: 'not_assessed', risk_level: 'unknown', reasons: [], observed_signals: [] },
    features: baseFeatures,
    detection_engine: { integrated: false },
    evidence: null,
  });
  assert.ok(cUnk.innerHTML.includes('Not Assessed'));
  assert.ok(cUnk.innerHTML.includes('<strong>could not finish checking</strong>'));
}
console.log('✅ All 4 verdict Scan Details tests passed.');

console.log('--- All Frontend Tests Passed Successfully! ---');

