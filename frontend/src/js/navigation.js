/**
 * PhishTrace View Navigation & Sub-Pages Controller (Vanilla ES Module)
 *
 * Strictly 4 Primary Sections:
 * 1. Scanner (Default passive URL forensics interface)
 * 2. History (Local scan history, detail inspector, & side-by-side comparison)
 * 3. Learn (Split-pane interactive learning lab: OSA matrix, Trie tree, Hash simulator, Quiz)
 * 4. About (Methodology, 40% FPR benchmark disclosure, architecture, presentation mode)
 */

import { renderHistoryView, getHistory } from './history.js';
import { renderAlgorithmsLabView } from './algorithms/labView.js';
import { initSlidingTabIndicator } from './motion.js';

let activeTab = 'scanner';
let aboutSubTab = 'methodology';
let activeSlideIndex = 0;
let updateNavIndicator = () => {};
let updateAboutSubIndicator = () => {};
let slideKeyHandler = null;

export function openAboutSubTab(sub) {
  aboutSubTab = ['methodology', 'privacy', 'terms', 'presentation'].includes(sub) ? sub : 'methodology';
  const aboutSection = document.getElementById('view-about');
  if (aboutSection) {
    renderAboutView(aboutSection);
  }
}

export function initNavigation(onRescan) {
  const navList = document.querySelector('.nav-tabs-list');
  updateNavIndicator = initSlidingTabIndicator(navList, '.nav-link-btn');

  const tabButtons = document.querySelectorAll('.nav-link-btn');

  tabButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-view');
      if (target) {
        switchView(target, onRescan);
      }
    });
  });

  const logoLink = document.getElementById('logo-brand-link');
  if (logoLink) {
    logoLink.addEventListener('click', (e) => {
      e.preventDefault();
      switchView('scanner', onRescan);
    });
  }
}

export function switchView(viewName, onRescan) {
  activeTab = viewName;

  // 1. Update navigation buttons
  const tabButtons = document.querySelectorAll('.nav-link-btn');
  tabButtons.forEach((btn) => {
    const isCurrent = btn.getAttribute('data-view') === viewName;
    btn.classList.toggle('active', isCurrent);
    btn.setAttribute('aria-selected', isCurrent ? 'true' : 'false');
  });
  updateNavIndicator();

  // 2. Toggle view panels
  const viewSections = document.querySelectorAll('.app-view-panel');
  viewSections.forEach((section) => {
    const isMatch = section.id === `view-${viewName}`;
    section.classList.toggle('active', isMatch);
    if (isMatch) {
      mountViewContent(viewName, section, onRescan);
    }
  });

  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function mountViewContent(viewName, container, onRescan) {
  switch (viewName) {
    case 'history':
      renderHistoryView(container, (url) => {
        switchView('scanner', onRescan);
        if (typeof onRescan === 'function') {
          onRescan(url);
        }
      });
      break;
    case 'learn':
      renderAlgorithmsLabView(container);
      break;
    case 'about':
      renderAboutView(container);
      break;
    default:
      break;
  }
}

/* ==========================================================================
   VIEW 4: ABOUT (Methodology + 40% FPR Benchmark + Presentation Mode)
   ========================================================================== */

function renderAboutView(container) {
  container.innerHTML = `
    <div class="view-content-wrapper doc-editorial-wrapper">
      <div class="view-header doc-view-header">
        <div>
          <p class="hero-eyebrow-tag">HOW IT WORKS &amp; POLICIES</p>
          <h2 class="view-heading">Methodology &amp; Legal</h2>
          <p class="view-subheading">
            How PhishTrace checks links, our test accuracy, how your data is handled, important limits, and a 4-slide overview.
          </p>
        </div>
        <div class="sub-nav-pill-group about-sub-nav" role="tablist" aria-label="Methodology and Legal Sections">
          <button type="button" class="sub-nav-pill ${aboutSubTab === 'methodology' ? 'active' : ''}" data-sub="methodology" role="tab" aria-selected="${aboutSubTab === 'methodology'}">Methodology</button>
          <button type="button" class="sub-nav-pill ${aboutSubTab === 'privacy' ? 'active' : ''}" data-sub="privacy" role="tab" aria-selected="${aboutSubTab === 'privacy'}">Privacy Policy</button>
          <button type="button" class="sub-nav-pill ${aboutSubTab === 'terms' ? 'active' : ''}" data-sub="terms" role="tab" aria-selected="${aboutSubTab === 'terms'}">Terms &amp; Limitations</button>
          <button type="button" class="sub-nav-pill ${aboutSubTab === 'presentation' ? 'active' : ''}" data-sub="presentation" role="tab" aria-selected="${aboutSubTab === 'presentation'}">Presentation Deck</button>
        </div>
      </div>

      <div id="about-subview-container"></div>
    </div>
  `;

  const pillGroup = container.querySelector('.about-sub-nav');
  updateAboutSubIndicator = initSlidingTabIndicator(pillGroup, '.sub-nav-pill');

  const pills = container.querySelectorAll('.sub-nav-pill');
  pills.forEach((pill) => {
    pill.addEventListener('click', () => {
      pills.forEach((p) => {
        p.classList.remove('active');
        p.setAttribute('aria-selected', 'false');
      });
      pill.classList.add('active');
      pill.setAttribute('aria-selected', 'true');
      aboutSubTab = pill.getAttribute('data-sub');
      updateAboutSubIndicator();
      renderAboutSubContent(container);
    });
  });

  renderAboutSubContent(container);
}

function detachSlideKeyHandler() {
  if (slideKeyHandler && typeof document !== 'undefined') {
    document.removeEventListener('keydown', slideKeyHandler);
    slideKeyHandler = null;
  }
}

function renderAboutSubContent(container) {
  const subContainer = container.querySelector('#about-subview-container');
  if (!subContainer) return;

  detachSlideKeyHandler();

  if (aboutSubTab === 'methodology') {
    subContainer.innerHTML = getMethodologyHtml();
  } else if (aboutSubTab === 'privacy') {
    subContainer.innerHTML = getPrivacyPolicyHtml();
  } else if (aboutSubTab === 'terms') {
    subContainer.innerHTML = getTermsHtml();
  } else if (aboutSubTab === 'presentation') {
    subContainer.innerHTML = getPresentationModeHtml();
    attachPresentationListeners(subContainer);
  }
}

function getPrivacyPolicyHtml() {
  return `
    <article class="doc-editorial-article" aria-label="Privacy Policy">
      <header class="doc-article-header">
        <p class="hero-eyebrow-tag">YOUR PRIVACY</p>
        <h3>PhishTrace Privacy Policy</h3>
        <p class="doc-lead">
          Here is what happens to the links you check and the account details you share, based directly on our Flask server and browser storage code.
        </p>
      </header>

      <div class="doc-dataflow-strip" aria-label="Data Flow Summary">
        <span class="df-node">Your Browser</span>
        <span class="df-arrow" aria-hidden="true">&rarr;</span>
        <span class="df-node">Flask Link Reader</span>
        <span class="df-arrow" aria-hidden="true">&rarr;</span>
        <span class="df-node">C++17 Offline Engine</span>
        <span class="df-arrow" aria-hidden="true">&rarr;</span>
        <span class="df-node">History on Your Device</span>
      </div>

      <ol class="editorial-steps-list">
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">01</span>
          <div class="step-content">
            <h4>We check links without visiting them</h4>
            <p>
              PhishTrace reads the link text in Python and checks it locally using our C++17 engine. It never opens the website, connects to its server, or looks up its address online, and it never writes the raw link you entered into server logs.
            </p>
          </div>
        </li>
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">02</span>
          <div class="step-content">
            <h4>History stays in your browser</h4>
            <p>
              Your scan history (<code>phishtrace_history_v2</code>) and light/dark theme choice (<code>phishtrace_theme</code>) are saved only in your browser&rsquo;s <code>localStorage</code>. You can delete individual items or clear all history anytime in the History tab.
            </p>
          </div>
        </li>
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">03</span>
          <div class="step-content">
            <h4>What the server saves (and guest limits)</h4>
            <p>
              By default (<code>PHISHTRACE_STORE_SCAN_HISTORY=false</code>), the server does not save scan results to its SQLite database. If a site operator turns that setting on, only a one-way SHA-256 fingerprint of the link, its 15 structural counts, and its result label are saved&mdash;never the raw link. To track the two free guest checks, the <code>guest_sessions</code> table stores a random session ID, how many checks you used (0&ndash;2), and a 7-day expiry time.
            </p>
          </div>
        </li>
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">04</span>
          <div class="step-content">
            <h4>Accounts and login cookies</h4>
            <p>
              If you create an account, we store your username, optional email, and a securely hashed password (using salted PBKDF2/scrypt) in our SQLite <code>users</code> table. Sign-in and guest tracking use signed <code>HttpOnly</code>, <code>SameSite=Lax</code> cookies (<code>session</code> and <code>pt_guest</code>), with <code>Secure=True</code> turned on when running over HTTPS.
            </p>
          </div>
        </li>
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">05</span>
          <div class="step-content">
            <h4>Privacy limits to keep in mind</h4>
            <p>
              If optional server-side scan logging is turned on, a SHA-256 fingerprint of a very common website could be matched against precomputed hash lists. Also, anyone using the same browser profile on your device can view your local scan history until you clear it.
            </p>
          </div>
        </li>
      </ol>
    </article>
  `;
}

function getTermsHtml() {
  return `
    <article class="doc-editorial-article" aria-label="Terms of Use and Technical Limitations">
      <header class="doc-article-header">
        <p class="hero-eyebrow-tag">TERMS &amp; LIMITS</p>
        <h3>Terms of Use &amp; Important Limits</h3>
        <p class="doc-lead">
          PhishTrace is an educational and research tool for checking links. Please keep these four limits in mind before relying on any result.
        </p>
      </header>

      <ol class="editorial-steps-list">
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">01</span>
          <div class="step-content">
            <h4>No guarantee that a site is safe</h4>
            <p>
              A result of <code>No Threat Indicators Found</code> (<code>no_threat_indicators_found</code>) only means our local lists and rules did not spot warning signs in the link text. It does not prove a website is safe. Brand-new scam sites or hacked real websites cannot be detected without visiting the live page.
            </p>
          </div>
        </li>
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">02</span>
          <div class="step-content">
            <h4>Local test lists instead of live feeds</h4>
            <p>
              The C++17 engine checks links against local reference lists (including synthetic <code>.test</code> examples in <code>data/synthetic/</code>), not a live commercial threat feed. Results reflect that local data only.
            </p>
          </div>
        </li>
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">03</span>
          <div class="step-content">
            <h4>False alarms can happen</h4>
            <p>
              Real company login pages, university portals, and cloud links often have long addresses, hyphens, or words like &ldquo;login&rdquo; that trigger a <code>Suspicious</code> warning. Always double-check important links yourself.
            </p>
          </div>
        </li>
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">04</span>
          <div class="step-content">
            <h4>Provided &ldquo;as is&rdquo;</h4>
            <p>
              PhishTrace is provided &ldquo;as is&rdquo; for learning, research, and demonstration without any warranty. You are responsible for deciding whether to open or trust any external website.
            </p>
          </div>
        </li>
      </ol>
    </article>
  `;
}

function getMethodologyHtml() {
  return `
    <article class="doc-editorial-article" aria-label="Detection Methodology and Benchmarks">
      <header class="doc-article-header">
        <p class="hero-eyebrow-tag">ACCURACY &amp; METHODS</p>
        <h3>How PhishTrace Works &amp; Test Accuracy</h3>
        <p class="doc-lead">
          PhishTrace inspects link text using fast C++17 algorithms and shares its real test results openly&mdash;including where it makes false alarms.
        </p>
      </header>

      <!-- Benchmark Metrics Strip (Preserved & Unmanipulated) -->
      <section class="doc-benchmark-band" aria-labelledby="bench-heading">
        <div class="doc-bench-header">
          <span class="alert-label">TEST RESULTS</span>
          <h4 id="bench-heading">False Alarm Rate: ~40% on Unseen Test Links</h4>
        </div>
        <div class="benchmark-metrics-grid">
          <div class="metric-card">
            <span class="metric-num">92.4%</span>
            <span class="metric-label">Main Test Accuracy (100 links)</span>
          </div>
          <div class="metric-card">
            <span class="metric-num">12.0%</span>
            <span class="metric-label">Main Test False Alarms</span>
          </div>
          <div class="metric-card card-alert">
            <span class="metric-num">78.0%</span>
            <span class="metric-label">Unseen Test Accuracy</span>
          </div>
          <div class="metric-card card-alert">
            <span class="metric-num">40.1%</span>
            <span class="metric-label">Unseen Test False Alarms (FPR)</span>
          </div>
        </div>
        <p class="doc-bench-note">
          <strong>Why the unseen false alarm rate is 40.1%:</strong> About 4 in 10 harmless links in our unseen test set triggered warning signs because real company login pages, cloud links, and tracking URLs often look long or complex just like scam links. That is why PhishTrace labels rule-only matches as <code>Suspicious</code> instead of <code>Phishing</code>.
        </p>
      </section>

      <ol class="editorial-steps-list">
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">01</span>
          <div class="step-content">
            <h4>Checks links without visiting them</h4>
            <p>
              All 15 structural checks and C++17 rules inspect only the link text you provide. PhishTrace never opens a web connection or looks up the site online, protecting you from harmful downloads and tracking links.
            </p>
          </div>
        </li>
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">02</span>
          <div class="step-content">
            <h4>Three fast C++17 detection methods</h4>
            <p>
              The C++17 engine runs three checks: a <strong>Trie</strong> (<code>O(m)</code> exact / <code>O(L &middot; m<sub>max</sub>)</code> text scan) to find suspicious words; an <code>std::unordered_map</code> <strong>Hash Table</strong> (<code>O(1)</code> average lookup) to check known bad-link lists; and <strong>Optimal String Alignment (OSA)</strong> (<code>O(m &middot; n)</code> grid, up to <code>2</code> edits) to spot lookalike brand names.
            </p>
          </div>
        </li>
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">03</span>
          <div class="step-content">
            <h4>Honest, cautious results</h4>
            <p>
              Every check ends with one of four clear labels: <code>Phishing</code>, <code>Suspicious</code>, <code>No Threat Indicators Found</code>, or <code>Not Assessed</code>. PhishTrace never calls a site &ldquo;safe,&rdquo; and if the engine cannot run, it always reports <code>Not Assessed</code>.
            </p>
          </div>
        </li>
        <li class="editorial-step-row">
          <span class="step-index" aria-hidden="true">04</span>
          <div class="step-content">
            <h4>Local test list scope</h4>
            <p>
              The default lists in <code>data/synthetic/</code> use reserved <code>.test</code> example domains to verify that the algorithms work properly. They are not a live global threat feed.
            </p>
          </div>
        </li>
      </ol>
    </article>
  `;
}

const PRESENTATION_SLIDES = [
  {
    num: '01',
    tag: 'HOW IT CONNECTS',
    title: 'Checking Links Without Opening Them',
    summary: 'Visiting a suspicious link can download harmful files or alert a scammer. PhishTrace checks only the link text using a Flask API and an isolated C++17 engine.',
    visual: `
      <svg class="slide-arch-svg" viewBox="0 0 680 120" role="img" aria-label="PhishTrace Flow: Browser to Flask API to C++17 Engine to Result">
        <rect x="8" y="24" width="136" height="68" rx="6" class="arch-box" />
        <text x="76" y="54" text-anchor="middle" class="arch-title">Browser</text>
        <text x="76" y="74" text-anchor="middle" class="arch-sub">JavaScript + 3D View</text>
        <line x1="144" y1="58" x2="180" y2="58" class="arch-line" />
        <rect x="180" y="24" width="146" height="68" rx="6" class="arch-box" />
        <text x="253" y="54" text-anchor="middle" class="arch-title">Flask API</text>
        <text x="253" y="74" text-anchor="middle" class="arch-sub">Checks + 15 Counts</text>
        <line x1="326" y1="58" x2="362" y2="58" class="arch-line" />
        <rect x="362" y="24" width="148" height="68" rx="6" class="arch-box arch-box-accent" />
        <text x="436" y="54" text-anchor="middle" class="arch-title">C++17 Engine</text>
        <text x="436" y="74" text-anchor="middle" class="arch-sub">Trie &bull; Hash &bull; OSA</text>
        <line x1="510" y1="58" x2="546" y2="58" class="arch-line" />
        <rect x="546" y="24" width="126" height="68" rx="6" class="arch-box" />
        <text x="609" y="54" text-anchor="middle" class="arch-title">Result</text>
        <text x="609" y="74" text-anchor="middle" class="arch-sub">Clear JSON Report</text>
      </svg>
    `,
    bullets: [
      'Never opens a web connection or looks up the submitted site online.',
      'Runs the C++17 engine safely in an isolated process with a 1.5s timeout and 1 MB limit.',
    ],
  },
  {
    num: '02',
    tag: 'DETECTION METHODS',
    title: 'Three C++17 Checks Working Together',
    summary: 'Every link goes through three fast, predictable checks built natively in C++17 without external network or JSON libraries.',
    visual: `
      <div class="slide-dsa-trio">
        <div class="slide-dsa-node">
          <span class="dsa-node-badge">O(L &middot; m<sub>max</sub>)</span>
          <h5>Word Finder (Trie)</h5>
          <p><code>unordered_map</code> prefix tree that spots suspicious words in the site name, path, and query.</p>
        </div>
        <div class="slide-dsa-node">
          <span class="dsa-node-badge">O(1) avg</span>
          <h5>Known List (Hash Table)</h5>
          <p>Checks <code>exact_url &rarr; host &rarr; parent</code> against local phishing and trusted lists.</p>
        </div>
        <div class="slide-dsa-node">
          <span class="dsa-node-badge">O(m &middot; n)</span>
          <h5>Lookalike Check (OSA)</h5>
          <p><code>(m+1)&times;(n+1)</code> grid catching added, missing, changed, or swapped letters (k &le; 2).</p>
        </div>
      </div>
    `,
    bullets: [
      'Decodes percent-encoded symbols and normalizes disguised Unicode letters before matching.',
      'All three checks return clear, factual evidence without guessing.',
    ],
  },
  {
    num: '03',
    tag: 'HONEST RESULTS',
    title: 'Clear Outcomes Without Overpromising',
    summary: 'Checking link text alone cannot see what a live website does. PhishTrace separates facts from warning signs across four honest labels.',
    visual: `
      <div class="slide-verdict-matrix">
        <div class="vm-cell vm-phish"><strong>Phishing</strong><span>Matched a known phishing list entry</span></div>
        <div class="vm-cell vm-warn"><strong>Suspicious</strong><span>Lookalike name (k &le; 2) or unusual signs</span></div>
        <div class="vm-cell vm-safe"><strong>No Indicators</strong><span>No local warning signs (not a safety guarantee)</span></div>
        <div class="vm-cell vm-muted"><strong>Not Assessed</strong><span>Engine could not finish or timed out</span></div>
      </div>
    `,
    bullets: [
      'Never labels a link "safe" or "clean" and never invents fake confidence percentages.',
      'Lookalike matches (OSA distance) trigger a "Suspicious" warning rather than "Phishing".',
    ],
  },
  {
    num: '04',
    tag: 'TEST RESULTS',
    title: 'Measured Accuracy & False Alarms',
    summary: 'Tested on 100-link main and unseen test sets. Complex real-world links can still trigger false alarms.',
    visual: `
      <div class="slide-bench-bars">
        <div class="bench-bar-row">
          <span class="bench-bar-label">Main Accuracy</span>
          <div class="bench-bar-track"><div class="bench-bar-fill fill-primary" style="width: 92.4%;"></div></div>
          <span class="bench-bar-val">92.4%</span>
        </div>
        <div class="bench-bar-row">
          <span class="bench-bar-label">Unseen Accuracy</span>
          <div class="bench-bar-track"><div class="bench-bar-fill fill-primary" style="width: 78.0%;"></div></div>
          <span class="bench-bar-val">78.0%</span>
        </div>
        <div class="bench-bar-row">
          <span class="bench-bar-label">Main False Alarms</span>
          <div class="bench-bar-track"><div class="bench-bar-fill fill-warn" style="width: 12.0%;"></div></div>
          <span class="bench-bar-val">12.0%</span>
        </div>
        <div class="bench-bar-row">
          <span class="bench-bar-label">Unseen False Alarms</span>
          <div class="bench-bar-track"><div class="bench-bar-fill fill-alert" style="width: 40.1%;"></div></div>
          <span class="bench-bar-val">40.1%</span>
        </div>
      </div>
    `,
    bullets: [
      'The 40.1% unseen false alarm rate shows why link-text checks should assist humans, not auto-block sites.',
      'Default lists in data/synthetic/ are .test examples, not a live global threat feed.',
    ],
  },
];

function renderSlideBody(slide) {
  return `
    <div class="pres-slide-stage">
      <div class="pres-slide-meta">
        <span class="pres-slide-num">SLIDE ${slide.num}</span>
        <span class="pres-slide-tag">${slide.tag}</span>
      </div>
      <h3 class="pres-slide-title">${slide.title}</h3>
      <p class="pres-slide-summary">${slide.summary}</p>
      <div class="pres-slide-visual">${slide.visual}</div>
      <ul class="pres-slide-bullets">
        ${slide.bullets.map((b) => `<li>${b}</li>`).join('')}
      </ul>
    </div>
  `;
}

function getPresentationModeHtml() {
  const total = PRESENTATION_SLIDES.length;
  const active = PRESENTATION_SLIDES[activeSlideIndex] || PRESENTATION_SLIDES[0];
  const progressPct = ((activeSlideIndex + 1) / total) * 100;

  return `
    <div class="presentation-deck-shell" role="region" aria-label="Academic and Technical Presentation Deck">
      <div class="pres-toolbar">
        <div>
          <p class="hero-eyebrow-tag" style="margin-bottom:4px;">ACADEMIC &amp; TECHNICAL PRESENTATION</p>
          <h3 class="pres-deck-heading">PhishTrace: Passive URL Forensics in C++17</h3>
        </div>
        <div class="pres-toolbar-actions">
          <span class="pres-counter" id="pres-slide-counter">Slide ${activeSlideIndex + 1} of ${total}</span>
          <button type="button" class="btn-result-action" id="btn-print-deck">Print Deck</button>
        </div>
      </div>

      <div class="pres-progress-track" aria-hidden="true">
        <div class="pres-progress-fill" id="pres-progress-fill" style="width: ${progressPct}%;"></div>
      </div>

      <div id="pres-active-slide-mount">
        ${renderSlideBody(active)}
      </div>

      <div class="pres-controls-bar">
        <button type="button" class="btn-auth-trigger" id="btn-slide-prev" ${activeSlideIndex === 0 ? 'disabled' : ''}>
          &larr; Previous
        </button>
        <div class="pres-dots-group" role="tablist" aria-label="Slide selector">
          ${PRESENTATION_SLIDES.map((s, idx) => `
            <button
              type="button"
              class="pres-dot-btn ${idx === activeSlideIndex ? 'active' : ''}"
              data-slide-idx="${idx}"
              role="tab"
              aria-selected="${idx === activeSlideIndex}"
              aria-label="Slide ${s.num}: ${s.title}"
            >${s.num}</button>
          `).join('')}
        </div>
        <button type="button" class="btn-primary btn-sm" id="btn-slide-next" ${activeSlideIndex === total - 1 ? 'disabled' : ''}>
          Next &rarr;
        </button>
      </div>

      <!-- Print-only full 4-slide stack -->
      <div class="pres-print-all-slides" aria-hidden="true">
        ${PRESENTATION_SLIDES.map((s) => renderSlideBody(s)).join('')}
      </div>
    </div>
  `;
}

function attachPresentationListeners(subContainer) {
  const updateDeck = (nextIdx) => {
    const total = PRESENTATION_SLIDES.length;
    activeSlideIndex = Math.max(0, Math.min(total - 1, nextIdx));
    const mount = subContainer.querySelector('#pres-active-slide-mount');
    const counter = subContainer.querySelector('#pres-slide-counter');
    const fill = subContainer.querySelector('#pres-progress-fill');
    const prevBtn = subContainer.querySelector('#btn-slide-prev');
    const nextBtn = subContainer.querySelector('#btn-slide-next');
    const dots = subContainer.querySelectorAll('.pres-dot-btn');

    if (mount) mount.innerHTML = renderSlideBody(PRESENTATION_SLIDES[activeSlideIndex]);
    if (counter) counter.textContent = `Slide ${activeSlideIndex + 1} of ${total}`;
    if (fill) fill.style.width = `${((activeSlideIndex + 1) / total) * 100}%`;
    if (prevBtn) prevBtn.disabled = activeSlideIndex === 0;
    if (nextBtn) nextBtn.disabled = activeSlideIndex === total - 1;
    dots.forEach((d, idx) => {
      const isCur = idx === activeSlideIndex;
      d.classList.toggle('active', isCur);
      d.setAttribute('aria-selected', String(isCur));
    });
  };

  subContainer.querySelector('#btn-slide-prev')?.addEventListener('click', () => updateDeck(activeSlideIndex - 1));
  subContainer.querySelector('#btn-slide-next')?.addEventListener('click', () => updateDeck(activeSlideIndex + 1));
  subContainer.querySelector('#btn-print-deck')?.addEventListener('click', () => window.print());
  subContainer.querySelectorAll('.pres-dot-btn').forEach((dot) => {
    dot.addEventListener('click', () => {
      const idx = parseInt(dot.getAttribute('data-slide-idx'), 10);
      if (!Number.isNaN(idx)) updateDeck(idx);
    });
  });

  slideKeyHandler = (e) => {
    if (activeTab !== 'about' || aboutSubTab !== 'presentation') return;
    if (e.key === 'ArrowRight') {
      updateDeck(activeSlideIndex + 1);
    } else if (e.key === 'ArrowLeft') {
      updateDeck(activeSlideIndex - 1);
    }
  };
  document.addEventListener('keydown', slideKeyHandler);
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
