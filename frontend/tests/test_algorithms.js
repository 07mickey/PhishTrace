/**
 * Unit Tests for PhishTrace Algorithm Laboratory Simulators
 */

import assert from 'node:assert';
import {
  TRIE_SAMPLE_VOCABULARY,
  computeOsaWithSteps,
  buildSampleTrie,
  queryTrie,
  computeFnv1a64Steps,
} from '../src/js/algorithms/simulators.js';

console.log('--- Starting PhishTrace Algorithm Simulator Tests ---');

// 1. OSA String Similarity Tests
console.log('Test 1: Testing computeOsaWithSteps()...');
{
  const sub = computeOsaWithSteps('paypal', 'paypa1');
  assert.strictEqual(sub.dist, 1);
  assert.strictEqual(Number(sub.ratio.toFixed(4)), Number((5 / 6).toFixed(4)));

  // Adjacent transposition
  const trans = computeOsaWithSteps('paypal', 'payapl');
  assert.strictEqual(trans.dist, 1);
  assert.ok(trans.steps.some((s) => s.op === 'transpose'), 'Should record transpose operation');

  // OSA restriction: "ca" -> "abc" is 3 under OSA (2 under unrestricted Damerau-Levenshtein)
  const osaRestricted = computeOsaWithSteps('ca', 'abc');
  assert.strictEqual(osaRestricted.dist, 3, 'Must enforce Optimal String Alignment restriction');
}
console.log('✅ OSA tests passed.');

// 2. Trie Prefix Matcher Tests
console.log('Test 2: Testing buildSampleTrie() & queryTrie()...');
{
  const root = buildSampleTrie(TRIE_SAMPLE_VOCABULARY);

  const exact = queryTrie(root, 'login');
  assert.strictEqual(exact.prefixExists, true);
  assert.strictEqual(exact.exactMatch, true);
  assert.strictEqual(exact.matchingEntries.length, 1);
  assert.strictEqual(exact.matchingEntries[0].word, 'login');

  const prefix = queryTrie(root, 'sec');
  assert.strictEqual(prefix.prefixExists, true);
  assert.strictEqual(prefix.exactMatch, false);
  assert.deepStrictEqual(
    prefix.matchingEntries.map((e) => e.word).sort(),
    ['secure', 'security']
  );

  const miss = queryTrie(root, 'unknown');
  assert.strictEqual(miss.prefixExists, false);
  assert.strictEqual(miss.exactMatch, false);
  assert.strictEqual(miss.matchingEntries.length, 0);
}
console.log('✅ Trie tests passed.');

// 3. 64-bit FNV-1a Exact BigInt Tests (Standard Test Vectors)
console.log('Test 3: Testing computeFnv1a64Steps() against FNV-1a-64 test vectors...');
{
  const empty = computeFnv1a64Steps('', 1024n);
  assert.strictEqual(empty.finalHex, '0xcbf29ce484222325');

  const vecA = computeFnv1a64Steps('a', 1024n);
  assert.strictEqual(vecA.finalHex, '0xaf63dc4c8601ec8c');
  assert.strictEqual(vecA.bucket, Number(0xaf63dc4c8601ec8cn % 1024n));

  const vecFoobar = computeFnv1a64Steps('foobar', 2048n);
  assert.strictEqual(vecFoobar.finalHex, '0x85944171f73967e8');
  assert.strictEqual(vecFoobar.steps.length, 6);
  assert.strictEqual(vecFoobar.bucket, Number(0x85944171f73967e8n % 2048n));
}
console.log('✅ FNV-1a 64-bit BigInt tests passed.');

console.log('--- All Algorithm Simulator Tests Passed Successfully! ---');
