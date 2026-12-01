/**
 * PhishTrace Pure Algorithm Simulation Engine (In-Browser Educational Models)
 *
 * Strictly separated from DOM rendering so every algorithm can be unit-tested
 * independently. These tools run educational simulations in the browser;
 * actual URL investigations in the main workspace execute the compiled C++17 engine.
 */

export const FNV1A_64_OFFSET_BASIS = 0xcbf29ce484222325n;
export const FNV1A_64_PRIME = 0x100000001b3n;
export const UINT64_MASK = 0xffffffffffffffffn;

export const TRIE_SAMPLE_VOCABULARY = Object.freeze([
  { word: 'login', category: 'credential_action', meaning: 'A sign-in word often used on fake login pages to steal passwords.' },
  { word: 'signin', category: 'credential_action', meaning: 'A sign-in word used on both real websites and phishing pages.' },
  { word: 'verify', category: 'credential_action', meaning: 'A confirmation word often paired with fake urgent warnings.' },
  { word: 'account', category: 'security_token', meaning: 'An account word used to imitate billing or profile pages.' },
  { word: 'secure', category: 'security_token', meaning: 'A trust word often added to fake subdomains (like secure-brand.test).' },
  { word: 'security', category: 'security_token', meaning: 'A security-alert word used in fake breach or lock messages.' },
  { word: 'update', category: 'urgency_keyword', meaning: 'An action word used in fake payment or password-expiry warnings.' },
  { word: 'banking', category: 'financial', meaning: 'A finance word often targeted in fake bank links.' },
]);

/**
 * Compute Restricted Damerau-Levenshtein (Optimal String Alignment / OSA)
 * with step-by-step DP cell transitions and backtracking path.
 */
export function computeOsaWithSteps(rawS1, rawS2) {
  const s1 = String(rawS1 ?? '').trim().toLowerCase();
  const s2 = String(rawS2 ?? '').trim().toLowerCase();
  const m = s1.length;
  const n = s2.length;

  const d = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  const choice = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(null));
  const steps = [];

  for (let i = 0; i <= m; i++) {
    d[i][0] = i;
    choice[i][0] = i === 0 ? { op: 'init', from: [] } : { op: 'delete', from: [[i - 1, 0]] };
  }
  for (let j = 0; j <= n; j++) {
    d[0][j] = j;
    choice[0][j] = j === 0 ? { op: 'init', from: [] } : { op: 'insert', from: [[0, j - 1]] };
  }

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const ch1 = s1[i - 1];
      const ch2 = s2[j - 1];
      const isMatch = ch1 === ch2;
      const delCost = d[i - 1][j] + 1;
      const insCost = d[i][j - 1] + 1;
      const subCost = d[i - 1][j - 1] + (isMatch ? 0 : 1);

      let best = subCost;
      let op = isMatch ? 'match' : 'substitute';
      let from = [[i - 1, j - 1]];

      if (delCost < best) {
        best = delCost;
        op = 'delete';
        from = [[i - 1, j]];
      }
      if (insCost < best) {
        best = insCost;
        op = 'insert';
        from = [[i, j - 1]];
      }

      // Restricted transposition (OSA): adjacent characters swapped once
      if (i > 1 && j > 1 && s1[i - 1] === s2[j - 2] && s1[i - 2] === s2[j - 1]) {
        const transCost = d[i - 2][j - 2] + 1;
        if (transCost < best) {
          best = transCost;
          op = 'transpose';
          from = [[i - 2, j - 2]];
        }
      }

      d[i][j] = best;
      choice[i][j] = { op, from };

      const opText = {
        match: `Match '${ch1}' = '${ch2}' (+0 from D[${i - 1},${j - 1}])`,
        substitute: `Change '${ch1}' to '${ch2}' (+1 from D[${i - 1},${j - 1}])`,
        delete: `Remove '${ch1}' (+1 from D[${i - 1},${j}])`,
        insert: `Add '${ch2}' (+1 from D[${i},${j - 1}])`,
        transpose: `Swap neighbouring letters '${s1[i - 2]}${s1[i - 1]}' and '${s2[j - 2]}${s2[j - 1]}' (+1 from D[${i - 2},${j - 2}])`,
      }[op];

      steps.push({
        i,
        j,
        value: best,
        op,
        from,
        explanation: `D[${i},${j}] = ${best} — ${opText}`,
      });
    }
  }

  // Reconstruct optimal alignment path from (m, n) to (0, 0)
  const pathCells = new Set();
  let ci = m;
  let cj = n;
  while (ci >= 0 && cj >= 0) {
    pathCells.add(`${ci},${cj}`);
    const c = choice[ci][cj];
    if (!c || c.from.length === 0) break;
    [ci, cj] = c.from[0];
  }

  const dist = d[m][n];
  const maxLen = Math.max(m, n);
  const ratio = maxLen === 0 ? 1.0 : Math.max(0.0, Math.min(1.0, (maxLen - dist) / maxLen));

  return { s1, s2, dist, maxLen, ratio, matrix: d, steps, pathCells };
}

/**
 * Build an interactive Trie structure from vocabulary entries.
 */
export function buildSampleTrie(entries = TRIE_SAMPLE_VOCABULARY) {
  const root = {
    id: 'root',
    char: 'ROOT',
    prefix: '',
    isTerminal: false,
    meta: null,
    children: new Map(),
  };

  for (const item of entries) {
    const word = String(item.word || '').trim().toLowerCase();
    if (!word) continue;
    let node = root;
    let prefix = '';
    for (const ch of word) {
      prefix += ch;
      if (!node.children.has(ch)) {
        node.children.set(ch, {
          id: `node_${prefix}`,
          char: ch,
          prefix,
          isTerminal: false,
          meta: null,
          children: new Map(),
        });
      }
      node = node.children.get(ch);
    }
    node.isTerminal = true;
    node.meta = item;
  }

  return root;
}

function collectSubtreeWords(node, out = []) {
  if (node.isTerminal && node.meta) {
    out.push(node.meta);
  }
  for (const child of node.children.values()) {
    collectSubtreeWords(child, out);
  }
  return out;
}

/**
 * Traverse a Trie along query characters and return path nodes, exact match, and prefix matches.
 */
export function queryTrie(root, rawQuery) {
  const query = String(rawQuery ?? '').trim().toLowerCase();
  const traversedIds = ['root'];
  let current = root;
  let broken = false;

  for (const ch of query) {
    if (current.children.has(ch)) {
      current = current.children.get(ch);
      traversedIds.push(current.id);
    } else {
      broken = true;
      break;
    }
  }

  const prefixExists = !broken;
  const exactMatch = prefixExists && query.length > 0 && current.isTerminal;
  const matchingEntries = prefixExists ? collectSubtreeWords(current, []) : [];

  return {
    query,
    traversedIds,
    activeNode: prefixExists ? current : null,
    prefixExists,
    exactMatch,
    matchingEntries,
  };
}

/**
 * Compute exact 64-bit FNV-1a hash using BigInt with unsigned 64-bit masking,
 * returning every byte step and the bucket assignment.
 */
export function computeFnv1a64Steps(rawInput, capacity = 1024n) {
  const input = String(rawInput ?? '').trim().toLowerCase();
  const cap = typeof capacity === 'bigint' ? capacity : BigInt(capacity);
  const encoder = new TextEncoder();
  const bytes = encoder.encode(input);

  let hash = FNV1A_64_OFFSET_BASIS;
  const steps = [];

  for (let idx = 0; idx < bytes.length; idx++) {
    const byteVal = BigInt(bytes[idx]);
    const ch = input[idx] || String.fromCharCode(bytes[idx]);
    const beforeHex = `0x${hash.toString(16).padStart(16, '0')}`;
    const afterXor = hash ^ byteVal;
    const afterXorHex = `0x${afterXor.toString(16).padStart(16, '0')}`;
    const rawProduct = afterXor * FNV1A_64_PRIME;
    const overflowed = rawProduct > UINT64_MASK;
    hash = rawProduct & UINT64_MASK;
    const afterMulHex = `0x${hash.toString(16).padStart(16, '0')}`;

    steps.push({
      index: idx,
      char: ch,
      byteDec: bytes[idx],
      byteHex: `0x${bytes[idx].toString(16).padStart(2, '0')}`,
      beforeHex,
      afterXorHex,
      overflowed,
      afterMulHex,
    });
  }

  const finalHex = `0x${hash.toString(16).padStart(16, '0')}`;
  const bucket = cap > 0n ? Number(hash % cap) : 0;

  return {
    input,
    bytes: Array.from(bytes),
    offsetBasisHex: `0x${FNV1A_64_OFFSET_BASIS.toString(16).padStart(16, '0')}`,
    primeHex: `0x${FNV1A_64_PRIME.toString(16).padStart(16, '0')}`,
    capacity: Number(cap),
    steps,
    finalHash: hash,
    finalHex,
    bucket,
  };
}
