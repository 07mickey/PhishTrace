/**
 * PhishTrace Interactive Cybersecurity Algorithm Laboratory (View & Controllers)
 */

import { initSlidingTabIndicator, prefersReducedMotion } from '../motion.js';
import {
  TRIE_SAMPLE_VOCABULARY,
  computeOsaWithSteps,
  buildSampleTrie,
  queryTrie,
  computeFnv1a64Steps,
} from './simulators.js';

let activeLabTab = 'osa';
let updateLabTabIndicator = () => {};
let activePlayTimer = null;

function clearActiveTimer() {
  if (activePlayTimer) {
    clearInterval(activePlayTimer);
    activePlayTimer = null;
  }
}

export function renderAlgorithmsLabView(container) {
  if (!container) return;
  clearActiveTimer();

  container.innerHTML = `
    <div class="view-content-wrapper doc-editorial-wrapper">
      <div class="view-header doc-view-header">
        <div>
          <p class="hero-eyebrow-tag">HOW DETECTION WORKS</p>
          <h2 class="view-heading">See How PhishTrace Checks Links</h2>
          <p class="view-subheading">
            Try interactive demos of the three methods PhishTrace uses to spot lookalike names, suspicious words, and known bad links.
          </p>
        </div>
        <div class="sub-nav-pill-group lab-sub-nav" role="tablist" aria-label="Algorithm Demo Sections">
          <button type="button" class="sub-nav-pill ${activeLabTab === 'osa' ? 'active' : ''}" data-sub="osa" role="tab" aria-selected="${activeLabTab === 'osa'}">Lookalike Names (OSA)</button>
          <button type="button" class="sub-nav-pill ${activeLabTab === 'trie' ? 'active' : ''}" data-sub="trie" role="tab" aria-selected="${activeLabTab === 'trie'}">Word Finder (Trie)</button>
          <button type="button" class="sub-nav-pill ${activeLabTab === 'hash' ? 'active' : ''}" data-sub="hash" role="tab" aria-selected="${activeLabTab === 'hash'}">Fast Lookup (FNV-1a)</button>
          <button type="button" class="sub-nav-pill ${activeLabTab === 'quiz' ? 'active' : ''}" data-sub="quiz" role="tab" aria-selected="${activeLabTab === 'quiz'}">Safety Quiz</button>
        </div>
      </div>

      <div class="lab-disclosure-strip" role="note">
        <strong>Note:</strong> These interactive tools run educational simulations in the browser. Actual URL investigations in the main workspace execute the compiled C++17 engine.
      </div>

      <div id="learn-subview-container"></div>
    </div>
  `;

  const tabGroup = container.querySelector('.lab-sub-nav');
  updateLabTabIndicator = initSlidingTabIndicator(tabGroup, '.sub-nav-pill');

  const pills = container.querySelectorAll('.sub-nav-pill');
  pills.forEach((pill) => {
    pill.addEventListener('click', () => {
      pills.forEach((p) => {
        p.classList.remove('active');
        p.setAttribute('aria-selected', 'false');
      });
      pill.classList.add('active');
      pill.setAttribute('aria-selected', 'true');
      activeLabTab = pill.getAttribute('data-sub') || 'osa';
      updateLabTabIndicator();
      renderLabSubContent(container);
    });
  });

  renderLabSubContent(container);
}

function renderLabSubContent(container) {
  clearActiveTimer();
  const subContainer = container.querySelector('#learn-subview-container');
  if (!subContainer) return;

  if (activeLabTab === 'osa') {
    subContainer.innerHTML = getOsaLabHtml();
    attachOsaLabListeners(subContainer);
  } else if (activeLabTab === 'trie') {
    subContainer.innerHTML = getTrieLabHtml();
    attachTrieLabListeners(subContainer);
  } else if (activeLabTab === 'hash') {
    subContainer.innerHTML = getHashLabHtml();
    attachHashLabListeners(subContainer);
  } else if (activeLabTab === 'quiz') {
    subContainer.innerHTML = getQuizLabHtml();
    attachQuizLabListeners(subContainer);
  }
}

/* ==========================================================================
   SECTION 1: OSA STRING SIMILARITY VISUALIZER
   ========================================================================== */

function getOsaLabHtml() {
  return `
    <section class="lab-section" aria-label="OSA String Similarity Visualizer">
      <div class="lab-section-header">
        <div>
          <h3>Lookalike Name Check (Optimal String Alignment / OSA)</h3>
          <p class="text-subtle">
            Counts added, missing, changed, or swapped neighbouring letters between two website names. To stay fast, OSA never edits the same pair of letters twice.
          </p>
        </div>
        <span class="algo-badge">O(m &middot; n) Grid</span>
      </div>

      <div class="preset-buttons-bar" role="group" aria-label="Example name pairs">
        <span class="samples-label">Examples:</span>
        <button type="button" class="quick-sample-pill btn-preset-pill" data-s1="paypal" data-s2="paypa1">paypal vs paypa1 (1 change)</button>
        <button type="button" class="quick-sample-pill btn-preset-pill" data-s1="paypal" data-s2="payapl">paypal vs payapl (2 letters swapped)</button>
        <button type="button" class="quick-sample-pill btn-preset-pill" data-s1="google" data-s2="g00gle">google vs g00gle (2 changes)</button>
        <button type="button" class="quick-sample-pill btn-preset-pill" data-s1="amazon" data-s2="arnazon">amazon vs arnazon (2 changes)</button>
      </div>

      <div class="lab-form-grid">
        <div class="sim-input-group">
          <label for="osa-s1-input">Real Brand Name (S1)</label>
          <input type="text" id="osa-s1-input" value="paypal" maxlength="20" autocomplete="off" spellcheck="false" />
        </div>
        <div class="sim-input-group">
          <label for="osa-s2-input">Name to Check (S2)</label>
          <input type="text" id="osa-s2-input" value="payapl" maxlength="20" autocomplete="off" spellcheck="false" />
        </div>
        <div class="lab-form-action">
          <button type="button" class="btn-primary btn-sm" id="btn-run-osa">Compare Names</button>
        </div>
      </div>

      <div id="osa-result-callout" class="lab-metrics-strip"></div>

      <div class="lab-step-toolbar">
        <div class="step-btn-group" role="group" aria-label="Step-by-step playback controls">
          <button type="button" class="btn-auth-trigger" id="btn-osa-prev">Step Back</button>
          <button type="button" class="btn-primary btn-sm" id="btn-osa-next">Step Forward</button>
          <button type="button" class="btn-auth-trigger" id="btn-osa-play">Play</button>
          <button type="button" class="btn-auth-trigger" id="btn-osa-replay">Replay</button>
          <button type="button" class="btn-auth-trigger" id="btn-osa-final">Final</button>
        </div>
        <span class="mono step-counter" id="osa-step-counter">Step 0 / 0</span>
      </div>

      <div class="lab-step-explain" id="osa-step-explain" aria-live="polite"></div>

      <div class="matrix-scroll-wrapper" id="osa-matrix-container"></div>

      <p class="lab-footnote">
        <strong>How the score works:</strong> <code>similarity = 1 - (changes / longer_length)</code>. A name is flagged as a possible lookalike when it is <code>1</code> or <code>2</code> changes away and at least <code>75%</code> similar.
      </p>
    </section>
  `;
}

function attachOsaLabListeners(container) {
  const s1Input = container.querySelector('#osa-s1-input');
  const s2Input = container.querySelector('#osa-s2-input');
  const btnRun = container.querySelector('#btn-run-osa');
  const resultBox = container.querySelector('#osa-result-callout');
  const matrixBox = container.querySelector('#osa-matrix-container');
  const explainBox = container.querySelector('#osa-step-explain');
  const counterEl = container.querySelector('#osa-step-counter');
  const btnPrev = container.querySelector('#btn-osa-prev');
  const btnNext = container.querySelector('#btn-osa-next');
  const btnPlay = container.querySelector('#btn-osa-play');
  const btnReplay = container.querySelector('#btn-osa-replay');
  const btnFinal = container.querySelector('#btn-osa-final');

  let currentCalc = null;
  let stepIndex = 0;

  const stopPlay = () => {
    clearActiveTimer();
    if (btnPlay) btnPlay.textContent = 'Play';
  };

  const renderStepState = () => {
    if (!currentCalc) return;
    const total = currentCalc.steps.length;
    const clamped = Math.max(0, Math.min(total, stepIndex));
    stepIndex = clamped;

    const activeStep = clamped > 0 ? currentCalc.steps[clamped - 1] : null;
    const isComplete = clamped === total;

    if (counterEl) counterEl.textContent = `Step ${clamped} / ${total}`;
    if (btnPrev) btnPrev.disabled = clamped === 0;
    if (btnNext) btnNext.disabled = clamped >= total;

    if (explainBox) {
      if (isComplete) {
        explainBox.innerHTML = `<strong>Finished:</strong> It takes <code>${currentCalc.dist}</code> change${currentCalc.dist === 1 ? '' : 's'} (<code>D[${currentCalc.s1.length},${currentCalc.s2.length}] = ${currentCalc.dist}</code>) to turn one name into the other. Highlighted cells show the shortest path.`;
      } else if (activeStep) {
        explainBox.innerHTML = `<strong>Current Cell:</strong> ${escapeHtml(activeStep.explanation)}`;
      } else {
        explainBox.innerHTML = `<strong>Ready:</strong> The top row and left column show simple letter additions or removals. Press Step Forward to fill in the grid.`;
      }
    }

    if (matrixBox) {
      matrixBox.innerHTML = renderOsaMatrixHtml(currentCalc, clamped, activeStep, isComplete);
    }
  };

  const recompute = (startAtFinal = true) => {
    stopPlay();
    const s1 = (s1Input?.value || '').trim().toLowerCase();
    const s2 = (s2Input?.value || '').trim().toLowerCase();

    if (!s1 || !s2) {
      currentCalc = null;
      if (resultBox) resultBox.innerHTML = '<span class="text-subtle">Enter two names above to compare them.</span>';
      if (matrixBox) matrixBox.innerHTML = '';
      if (explainBox) explainBox.textContent = '';
      return;
    }

    currentCalc = computeOsaWithSteps(s1, s2);
    const { dist, maxLen, ratio, steps } = currentCalc;
    const isTyposquat = dist >= 1 && dist <= 2 && ratio >= 0.75;

    if (resultBox) {
      resultBox.innerHTML = `
        <div class="lab-metric-item">
          <span class="metric-k">Letter Changes (OSA)</span>
          <span class="metric-v ${isTyposquat ? 'val-alert' : ''}">${dist}</span>
        </div>
        <div class="lab-metric-item">
          <span class="metric-k">Match Score</span>
          <span class="metric-v">${(ratio * 100).toFixed(1)}% <small class="text-subtle">(1 - ${dist}/${maxLen})</small></span>
        </div>
        <div class="lab-metric-item">
          <span class="metric-k">Lookalike Check (&le; 2)</span>
          <span class="metric-v ${isTyposquat ? 'val-alert' : ''}">${isTyposquat ? 'POSSIBLE LOOKALIKE' : dist === 0 ? 'EXACT MATCH' : 'NOT A CLOSE MATCH'}</span>
        </div>
      `;
    }

    stepIndex = startAtFinal ? steps.length : 0;
    renderStepState();
  };

  btnRun?.addEventListener('click', () => recompute(true));
  s1Input?.addEventListener('input', () => recompute(true));
  s2Input?.addEventListener('input', () => recompute(true));

  container.querySelectorAll('.btn-preset-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (s1Input) s1Input.value = btn.getAttribute('data-s1') || '';
      if (s2Input) s2Input.value = btn.getAttribute('data-s2') || '';
      recompute(true);
    });
  });

  btnPrev?.addEventListener('click', () => { stopPlay(); stepIndex -= 1; renderStepState(); });
  btnNext?.addEventListener('click', () => { stopPlay(); stepIndex += 1; renderStepState(); });
  btnFinal?.addEventListener('click', () => {
    if (!currentCalc) return;
    stopPlay();
    stepIndex = currentCalc.steps.length;
    renderStepState();
  });
  btnReplay?.addEventListener('click', () => {
    if (!currentCalc) return;
    stopPlay();
    stepIndex = 0;
    renderStepState();
    if (!prefersReducedMotion()) {
      btnPlay?.click();
    }
  });

  btnPlay?.addEventListener('click', () => {
    if (!currentCalc) return;
    if (activePlayTimer) {
      stopPlay();
      return;
    }
    if (stepIndex >= currentCalc.steps.length) {
      stepIndex = 0;
    }
    if (prefersReducedMotion()) {
      stepIndex = currentCalc.steps.length;
      renderStepState();
      return;
    }
    btnPlay.textContent = 'Pause';
    activePlayTimer = setInterval(() => {
      if (!currentCalc || stepIndex >= currentCalc.steps.length) {
        stopPlay();
        return;
      }
      stepIndex += 1;
      renderStepState();
    }, 180);
  });

  recompute(true);
}

function renderOsaMatrixHtml(calc, stepCount, activeStep, isComplete) {
  const { s1, s2, matrix, steps, pathCells } = calc;
  const revealed = new Set();
  for (let k = 0; k < stepCount; k++) {
    revealed.add(`${steps[k].i},${steps[k].j}`);
  }
  const sourceSet = new Set((activeStep?.from || []).map(([fi, fj]) => `${fi},${fj}`));

  let html = `<table class="dp-matrix-table"><thead><tr><th>&Oslash;</th><th>&epsilon;</th>`;
  for (let j = 0; j < s2.length; j++) {
    html += `<th>${escapeHtml(s2[j])}</th>`;
  }
  html += `</tr></thead><tbody>`;

  for (let i = 0; i <= s1.length; i++) {
    const rowHeader = i === 0 ? '&epsilon;' : escapeHtml(s1[i - 1]);
    html += `<tr><th>${rowHeader}</th>`;
    for (let j = 0; j <= s2.length; j++) {
      const key = `${i},${j}`;
      const isBase = i === 0 || j === 0;
      const isRevealed = isBase || revealed.has(key);
      const isActive = activeStep && activeStep.i === i && activeStep.j === j;
      const isSource = !isComplete && sourceSet.has(key);
      const isPath = isComplete && pathCells.has(key);
      const isFinal = isComplete && i === s1.length && j === s2.length;

      const classes = [
        isActive ? 'dp-cell-active' : '',
        isSource ? 'dp-cell-source' : '',
        isPath ? 'dp-cell-path' : '',
        isFinal ? 'dp-final-cell' : '',
      ].filter(Boolean).join(' ');

      html += `<td class="${classes}">${isRevealed ? matrix[i][j] : '&middot;'}</td>`;
    }
    html += `</tr>`;
  }
  html += `</tbody></table>`;
  return html;
}

/* ==========================================================================
   SECTION 2: TRIE PREFIX MATCHER
   ========================================================================== */

function getTrieLabHtml() {
  return `
    <section class="lab-section" aria-label="Trie Prefix Matcher">
      <div class="lab-section-header">
        <div>
          <h3>Suspicious Word Finder (Trie / Prefix Tree)</h3>
          <p class="text-subtle">
            Follows one letter at a time from <code>ROOT</code> to spot suspicious words inside a link. Click any letter in the tree to see what it leads to.
          </p>
        </div>
        <span class="algo-badge">O(k) Lookup*</span>
      </div>

      <div class="lab-form-grid lab-form-single">
        <div class="sim-input-group">
          <label for="trie-query-input">Word or Starting Letters to Search</label>
          <input type="text" id="trie-query-input" value="sec" placeholder="Try: sec, login, ver, bank..." maxlength="24" autocomplete="off" spellcheck="false" />
        </div>
        <div class="preset-buttons-bar" role="group" aria-label="Trie example searches">
          <span class="samples-label">Try:</span>
          <button type="button" class="quick-sample-pill btn-trie-preset" data-q="sec">sec (starts a word)</button>
          <button type="button" class="quick-sample-pill btn-trie-preset" data-q="login">login (full word)</button>
          <button type="button" class="quick-sample-pill btn-trie-preset" data-q="ver">ver (starts a word)</button>
          <button type="button" class="quick-sample-pill btn-trie-preset" data-q="unknown">unknown (not in list)</button>
        </div>
      </div>

      <div id="trie-results-display" class="lab-metrics-strip"></div>

      <div class="trie-layout-grid">
        <div class="trie-tree-scroll" id="trie-tree-canvas" role="region" aria-label="Interactive Prefix Tree"></div>
        <aside class="trie-inspector-box" id="trie-node-inspector" aria-live="polite"></aside>
      </div>

      <p class="lab-footnote">
        <strong>*How speed scales:</strong> Checking a word takes <code>O(k)</code> steps based on the word&rsquo;s length <code>k</code>&mdash;not the size of the whole word list&mdash;because each node looks up its next letter in constant <code>O(1)</code> expected time using a hash map (<code>TrieNode::children</code> in C++).
      </p>
    </section>
  `;
}

function renderTrieSubtreeHtml(node, traversedSet, selectedId, depth = 0) {
  const isTraversed = traversedSet.has(node.id);
  const isSelected = node.id === selectedId;
  const children = Array.from(node.children.values());

  const nodeClass = [
    'trie-vis-node',
    isTraversed ? 'is-traversed' : '',
    node.isTerminal ? 'is-terminal' : '',
    isSelected ? 'is-selected' : '',
  ].filter(Boolean).join(' ');

  const childrenHtml = children.length > 0
    ? `<div class="trie-vis-children">${children.map((ch) => renderTrieSubtreeHtml(ch, traversedSet, selectedId, depth + 1)).join('')}</div>`
    : '';

  return `
    <div class="trie-vis-branch ${depth === 0 ? 'is-root-branch' : ''}">
      <button
        type="button"
        class="${nodeClass}"
        data-node-id="${escapeHtml(node.id)}"
        data-prefix="${escapeHtml(node.prefix)}"
        title="${node.isTerminal ? `Terminal: ${node.prefix}` : `Prefix: ${node.prefix || 'ROOT'}`}"
      >
        <span class="trie-node-char">${escapeHtml(node.char)}</span>
        ${node.isTerminal ? `<span class="trie-terminal-tag">${escapeHtml(node.prefix)}</span>` : ''}
      </button>
      ${childrenHtml}
    </div>
  `;
}

function findNodeById(node, id) {
  if (node.id === id) return node;
  for (const child of node.children.values()) {
    const found = findNodeById(child, id);
    if (found) return found;
  }
  return null;
}

function attachTrieLabListeners(container) {
  const trieRoot = buildSampleTrie(TRIE_SAMPLE_VOCABULARY);
  const input = container.querySelector('#trie-query-input');
  const resultsBox = container.querySelector('#trie-results-display');
  const canvasBox = container.querySelector('#trie-tree-canvas');
  const inspectorBox = container.querySelector('#trie-node-inspector');

  let selectedNodeId = 'root';

  const renderInspector = (node) => {
    if (!inspectorBox) return;
    if (!node || node.id === 'root') {
      inspectorBox.innerHTML = `
        <h4>Letter Inspector</h4>
        <p class="text-subtle">Click any letter in the tree to see its prefix, whether it finishes a word, and why it matters.</p>
        <div class="inspector-kv"><span>Example Word List:</span><strong>${TRIE_SAMPLE_VOCABULARY.length} words</strong></div>
      `;
      return;
    }

    const subtree = queryTrie(trieRoot, node.prefix).matchingEntries;
    inspectorBox.innerHTML = `
      <h4>Letters: <code>${escapeHtml(node.prefix)}</code></h4>
      <div class="inspector-kv"><span>Type:</span><strong>${node.isTerminal ? 'Complete Word' : 'Partial Prefix'}</strong></div>
      ${node.isTerminal && node.meta ? `
        <div class="inspector-kv"><span>Category:</span><code>${escapeHtml(node.meta.category)}</code></div>
        <p class="inspector-meaning">${escapeHtml(node.meta.meaning)}</p>
      ` : `
        <p class="inspector-meaning">This path leads to ${subtree.length} word${subtree.length === 1 ? '' : 's'}: ${subtree.map((e) => `<code>${escapeHtml(e.word)}</code>`).join(', ')}.</p>
      `}
    `;
  };

  const update = (preserveSelection = false) => {
    const q = (input?.value || '').trim().toLowerCase();
    const res = queryTrie(trieRoot, q);
    const traversedSet = new Set(res.traversedIds);

    if (!preserveSelection) {
      selectedNodeId = res.activeNode ? res.activeNode.id : 'root';
    }

    if (resultsBox) {
      resultsBox.innerHTML = `
        <div class="lab-metric-item">
          <span class="metric-k">Path Followed</span>
          <span class="metric-v mono">ROOT${res.query ? ' &rarr; ' + res.query.split('').map(escapeHtml).join(' &rarr; ') : ''}</span>
        </div>
        <div class="lab-metric-item">
          <span class="metric-k">Result</span>
          <span class="metric-v ${res.exactMatch ? 'val-alert' : ''}">
            ${res.exactMatch ? 'EXACT MATCH' : res.prefixExists && res.query ? 'PREFIX MATCH' : res.query ? 'NO MATCH' : 'IDLE'}
          </span>
        </div>
        <div class="lab-metric-item">
          <span class="metric-k">Matching Words (${res.matchingEntries.length})</span>
          <span class="metric-v">${res.matchingEntries.length > 0 ? res.matchingEntries.map((e) => escapeHtml(e.word)).join(', ') : 'None'}</span>
        </div>
      `;
    }

    if (canvasBox) {
      canvasBox.innerHTML = renderTrieSubtreeHtml(trieRoot, traversedSet, selectedNodeId);
      canvasBox.querySelectorAll('.trie-vis-node').forEach((btn) => {
        btn.addEventListener('click', () => {
          selectedNodeId = btn.getAttribute('data-node-id') || 'root';
          const node = findNodeById(trieRoot, selectedNodeId);
          canvasBox.querySelectorAll('.trie-vis-node').forEach((n) => n.classList.remove('is-selected'));
          btn.classList.add('is-selected');
          renderInspector(node);
        });
      });
    }

    renderInspector(findNodeById(trieRoot, selectedNodeId));
  };

  input?.addEventListener('input', () => update(false));
  container.querySelectorAll('.btn-trie-preset').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (input) input.value = btn.getAttribute('data-q') || '';
      update(false);
    });
  });

  update(false);
}

/* ==========================================================================
   SECTION 3: 64-BIT FNV-1a HASH VISUALIZER (BigInt Exact Arithmetic)
   ========================================================================== */

function getHashLabHtml() {
  return `
    <section class="lab-section" aria-label="64-Bit FNV-1a Hash Visualizer">
      <div class="lab-section-header">
        <div>
          <h3>Fast List Lookup (64-bit FNV-1a Hash)</h3>
          <p class="text-subtle">
            Turns a website name into a fixed 64-bit number using exact <code>BigInt</code> math (<code>&amp; 0xffffffffffffffffn</code>) so PhishTrace can jump straight to the right storage bucket in a hash table.
          </p>
        </div>
        <span class="algo-badge">O(1) Average*</span>
      </div>

      <div class="lab-form-grid">
        <div class="sim-input-group">
          <label for="hash-sim-input">Website Name or Link</label>
          <input type="text" id="hash-sim-input" value="paypal-security-update.com" maxlength="64" autocomplete="off" spellcheck="false" />
        </div>
        <div class="sim-input-group">
          <label for="hash-capacity-select">Table Size (Buckets)</label>
          <select id="hash-capacity-select" class="lab-select">
            <option value="1024" selected>1024 buckets</option>
            <option value="2048">2048 buckets</option>
            <option value="4096">4096 buckets</option>
          </select>
        </div>
      </div>

      <div id="hash-sim-output" class="lab-metrics-strip"></div>

      <div class="lab-step-toolbar">
        <div class="step-btn-group" role="group" aria-label="FNV-1a step controls">
          <button type="button" class="btn-auth-trigger" id="btn-hash-prev">Step Back</button>
          <button type="button" class="btn-primary btn-sm" id="btn-hash-next">Step Forward</button>
          <button type="button" class="btn-auth-trigger" id="btn-hash-play">Play</button>
          <button type="button" class="btn-auth-trigger" id="btn-hash-reset">Reset</button>
          <button type="button" class="btn-auth-trigger" id="btn-hash-final">Final</button>
        </div>
        <span class="mono step-counter" id="hash-step-counter">Byte 0 / 0</span>
      </div>

      <div class="hash-byte-strip" id="hash-byte-strip" aria-label="UTF-8 byte sequence"></div>
      <div class="hash-step-detail" id="hash-step-detail" aria-live="polite"></div>

      <p class="lab-footnote">
        <strong>*How speed scales:</strong> Looking up a link in a hash table takes <code>O(1)</code> average time when entries are spread evenly across buckets. If many links land in the same bucket (collisions), it can slow down to <code>O(n)</code>.
      </p>
    </section>
  `;
}

function attachHashLabListeners(container) {
  const input = container.querySelector('#hash-sim-input');
  const capSelect = container.querySelector('#hash-capacity-select');
  const outputBox = container.querySelector('#hash-sim-output');
  const byteStrip = container.querySelector('#hash-byte-strip');
  const detailBox = container.querySelector('#hash-step-detail');
  const counterEl = container.querySelector('#hash-step-counter');
  const btnPrev = container.querySelector('#btn-hash-prev');
  const btnNext = container.querySelector('#btn-hash-next');
  const btnPlay = container.querySelector('#btn-hash-play');
  const btnReset = container.querySelector('#btn-hash-reset');
  const btnFinal = container.querySelector('#btn-hash-final');

  let hashData = null;
  let stepIndex = 0;

  const stopPlay = () => {
    clearActiveTimer();
    if (btnPlay) btnPlay.textContent = 'Play';
  };

  const renderStep = () => {
    if (!hashData) return;
    const total = hashData.steps.length;
    stepIndex = Math.max(0, Math.min(total, stepIndex));

    if (counterEl) counterEl.textContent = `Byte ${stepIndex} / ${total}`;
    if (btnPrev) btnPrev.disabled = stepIndex === 0;
    if (btnNext) btnNext.disabled = stepIndex >= total;

    if (byteStrip) {
      byteStrip.innerHTML = hashData.steps.map((s, idx) => `
        <button
          type="button"
          class="byte-chip ${idx + 1 === stepIndex ? 'is-active' : idx < stepIndex ? 'is-done' : ''}"
          data-byte-step="${idx + 1}"
          title="Byte ${idx + 1}: '${escapeHtml(s.char)}' (${s.byteHex})"
        >
          <span class="byte-ch">${escapeHtml(s.char)}</span>
          <span class="byte-hx">${s.byteHex}</span>
        </button>
      `).join('');
      byteStrip.querySelectorAll('.byte-chip').forEach((btn) => {
        btn.addEventListener('click', () => {
          stopPlay();
          stepIndex = parseInt(btn.getAttribute('data-byte-step'), 10);
          renderStep();
        });
      });
    }

    if (detailBox) {
      if (stepIndex === 0) {
        detailBox.innerHTML = `
          <div class="hash-op-grid">
            <div><span>Initial Offset Basis:</span> <code>${hashData.offsetBasisHex}</code></div>
            <div><span>FNV Prime:</span> <code>${hashData.primeHex}</code></div>
            <div><span>Mask (2<sup>64</sup>):</span> <code>0xffffffffffffffff</code></div>
          </div>
        `;
      } else {
        const s = hashData.steps[stepIndex - 1];
        detailBox.innerHTML = `
          <div class="hash-op-grid">
            <div><span>Byte [${s.index}] '${escapeHtml(s.char)}':</span> <code>${s.byteHex}</code> (decimal ${s.byteDec})</div>
            <div><span>1. Previous Hash:</span> <code>${s.beforeHex}</code></div>
            <div><span>2. XOR (hash ^ byte):</span> <code>${s.afterXorHex}</code></div>
            <div><span>3. Multiply &times; Prime (&amp; 2<sup>64</sup>-1):</span> <code>${s.afterMulHex}</code> ${s.overflowed ? '<span class="overflow-tag">64-bit wrap</span>' : ''}</div>
          </div>
        `;
      }
    }
  };

  const recompute = (startAtFinal = true) => {
    stopPlay();
    const val = (input?.value || '').trim().toLowerCase();
    const cap = BigInt(capSelect?.value || '1024');
    if (!val) {
      hashData = null;
      if (outputBox) outputBox.innerHTML = '<span class="text-subtle">Enter a string to compute its 64-bit FNV-1a digest.</span>';
      if (byteStrip) byteStrip.innerHTML = '';
      if (detailBox) detailBox.innerHTML = '';
      return;
    }

    hashData = computeFnv1a64Steps(val, cap);
    if (outputBox) {
      outputBox.innerHTML = `
        <div class="lab-metric-item">
          <span class="metric-k">64-bit Hex Digest</span>
          <span class="metric-v mono">${hashData.finalHex}</span>
        </div>
        <div class="lab-metric-item">
          <span class="metric-k">Assigned Bucket</span>
          <span class="metric-v mono">#${hashData.bucket} <small class="text-subtle">(mod ${hashData.capacity})</small></span>
        </div>
        <div class="lab-metric-item">
          <span class="metric-k">UTF-8 Bytes</span>
          <span class="metric-v">${hashData.bytes.length} bytes</span>
        </div>
      `;
    }

    stepIndex = startAtFinal ? hashData.steps.length : 0;
    renderStep();
  };

  input?.addEventListener('input', () => recompute(true));
  capSelect?.addEventListener('change', () => recompute(true));
  btnPrev?.addEventListener('click', () => { stopPlay(); stepIndex -= 1; renderStep(); });
  btnNext?.addEventListener('click', () => { stopPlay(); stepIndex += 1; renderStep(); });
  btnReset?.addEventListener('click', () => { stopPlay(); stepIndex = 0; renderStep(); });
  btnFinal?.addEventListener('click', () => { if (hashData) { stopPlay(); stepIndex = hashData.steps.length; renderStep(); } });
  btnPlay?.addEventListener('click', () => {
    if (!hashData) return;
    if (activePlayTimer) { stopPlay(); return; }
    if (stepIndex >= hashData.steps.length) stepIndex = 0;
    if (prefersReducedMotion()) {
      stepIndex = hashData.steps.length;
      renderStep();
      return;
    }
    btnPlay.textContent = 'Pause';
    activePlayTimer = setInterval(() => {
      if (!hashData || stepIndex >= hashData.steps.length) {
        stopPlay();
        return;
      }
      stepIndex += 1;
      renderStep();
    }, 220);
  });

  recompute(true);
}

/* ==========================================================================
   SECTION 4: CYBERSECURITY AWARENESS QUIZ (5 Questions)
   ========================================================================== */

const QUIZ_QUESTIONS = [
  {
    q: 'Which website does this link actually take you to?',
    codeSnippet: 'https://login.microsoft.com.account-verify.xyz/auth',
    options: ['microsoft.com', 'account-verify.xyz', 'xyz/auth', 'login.microsoft.com'],
    correct: 1,
    expl: 'The real website name sits right before the first "/" slash ("account-verify.xyz"). Scammers put trusted brand names earlier in the link to trick people.',
  },
  {
    q: 'Why does PhishTrace label "https://paypa1.com" as "Suspicious" instead of "Phishing"?',
    options: [
      'Because paypa1.com is a verified real business.',
      'Because looking similar to a brand (1 letter changed) is a warning sign, not proof by itself.',
      'Because the link starts with HTTPS.',
      'Because the C++ engine failed to run.',
    ],
    correct: 1,
    expl: 'A 1-letter difference from "paypal" (measured by Optimal String Alignment / OSA) is a strong warning sign, but without a match on a known phishing list, PhishTrace labels it "Suspicious" rather than guessing.',
  },
  {
    q: 'If a website has the HTTPS padlock in your browser, does that mean it is safe?',
    options: [
      'Yes, only real, trustworthy companies can get HTTPS.',
      'No. HTTPS hides your traffic from eavesdroppers, but scam sites can get HTTPS padlocks too.',
      'Yes, browsers automatically block all scam HTTPS sites.',
      'No, unless the link uses numbers instead of a name.',
    ],
    correct: 1,
    expl: 'HTTPS encrypts the connection between your browser and the website, but it does not tell you whether the site owner is honest.',
  },
  {
    q: 'Why does PhishTrace use a Trie (prefix tree) to search for suspicious words?',
    options: [
      'It visits the website in the background.',
      'Its speed depends only on the word’s length (O(k)), not how many total words are in the list.',
      'It downloads and reads the webpage HTML.',
      'It saves your passwords in the browser.',
    ],
    correct: 1,
    expl: 'A Trie checks one letter at a time (O(k) steps when child lookups are O(1)), so it stays fast even as the word list grows.',
  },
  {
    q: 'Why does PhishTrace check links without ever visiting the website?',
    options: [
      'Because visiting websites is too fast.',
      'To avoid loading harmful code, triggering tracking links, or alerting scammers.',
      'Because Python cannot open web connections.',
      'To use less browser memory.',
    ],
    correct: 1,
    expl: 'Checking only the link text keeps your device safe from harmful downloads and prevents scammers from knowing you inspected their link.',
  },
];

function getQuizLabHtml() {
  return `
    <section class="lab-section" aria-label="Spot-the-Phishing Quiz">
      <div class="lab-section-header">
        <div>
          <h3>Spot-the-Phishing Quiz</h3>
          <p class="text-subtle">Pick one answer per question to see a quick explanation and your final score.</p>
        </div>
        <span class="algo-badge" id="quiz-progress-badge">0 / ${QUIZ_QUESTIONS.length} Answered</span>
      </div>

      <div class="quiz-questions-list">
        ${QUIZ_QUESTIONS.map((item, qIdx) => `
          <div class="quiz-item-card" data-question="${qIdx}">
            <h4 class="quiz-q-title">${qIdx + 1}. ${escapeHtml(item.q)}</h4>
            ${item.codeSnippet ? `<div class="quiz-url-snippet"><code>${escapeHtml(item.codeSnippet)}</code></div>` : ''}
            <div class="quiz-options-grid">
              ${item.options.map((opt, oIdx) => `
                <button type="button" class="quiz-option-btn" data-q="${qIdx}" data-opt="${oIdx}">
                  ${escapeHtml(opt)}
                </button>
              `).join('')}
            </div>
            <div class="quiz-feedback-banner" id="quiz-fb-${qIdx}" style="display: none;" aria-live="polite"></div>
          </div>
        `).join('')}
      </div>

      <div id="quiz-final-summary" class="quiz-summary-panel" style="display: none;" aria-live="polite"></div>

      <div class="quiz-footer-row">
        <button type="button" class="btn-primary btn-sm" id="btn-reset-quiz">Retry Quiz</button>
      </div>
    </section>
  `;
}

function attachQuizLabListeners(container) {
  const answers = new Map();
  const progressBadge = container.querySelector('#quiz-progress-badge');
  const summaryBox = container.querySelector('#quiz-final-summary');

  container.querySelectorAll('.quiz-option-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const qIdx = parseInt(btn.getAttribute('data-q'), 10);
      const oIdx = parseInt(btn.getAttribute('data-opt'), 10);
      if (answers.has(qIdx)) return;

      const qData = QUIZ_QUESTIONS[qIdx];
      const fbBox = container.querySelector(`#quiz-fb-${qIdx}`);
      const parentCard = container.querySelector(`.quiz-item-card[data-question="${qIdx}"]`);
      if (!qData || !fbBox || !parentCard) return;

      const isCorrect = oIdx === qData.correct;
      answers.set(qIdx, isCorrect);

      const siblingBtns = parentCard.querySelectorAll('.quiz-option-btn');
      siblingBtns.forEach((b) => (b.disabled = true));
      btn.classList.add(isCorrect ? 'opt-correct' : 'opt-wrong');
      if (!isCorrect) {
        siblingBtns[qData.correct].classList.add('opt-correct');
      }

      fbBox.className = `quiz-feedback-banner ${isCorrect ? 'fb-correct' : 'fb-wrong'}`;
      fbBox.innerHTML = `<strong>${isCorrect ? 'Correct.' : 'Incorrect.'}</strong> ${escapeHtml(qData.expl)}`;
      fbBox.style.display = 'block';

      if (progressBadge) {
        progressBadge.textContent = `${answers.size} / ${QUIZ_QUESTIONS.length} Answered`;
      }

      if (answers.size === QUIZ_QUESTIONS.length && summaryBox) {
        const score = Array.from(answers.values()).filter(Boolean).length;
        summaryBox.innerHTML = `
          <h4>Final Score: ${score} / ${QUIZ_QUESTIONS.length}</h4>
          <p class="text-subtle">Correct Answer Summary:</p>
          <ul class="evidence-bullets">
            ${QUIZ_QUESTIONS.map((item, idx) => `
              <li>
                <strong>Q${idx + 1}:</strong> ${escapeHtml(item.options[item.correct])}
                <span class="mono">(${answers.get(idx) ? 'Answered correctly' : 'Missed'})</span>
              </li>
            `).join('')}
          </ul>
        `;
        summaryBox.style.display = 'block';
      }
    });
  });

  container.querySelector('#btn-reset-quiz')?.addEventListener('click', () => {
    renderLabSubContent(container.closest('.app-view-panel'));
  });
}

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
