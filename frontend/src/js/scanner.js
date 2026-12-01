/**
 * PhishTrace URL Forensics Scanner & Evidence-First Results Controller
 *
 * Presents detection findings in a deliberate investigation hierarchy:
 * 1. Final Assessment & Risk Level
 * 2. Main Reason for Assessment (plain English + observed signals)
 * 3. Algorithm-Specific Evidence (Trie, Hash Lookup, Restricted OSA)
 * 4. URL Structure & 15 Lexical Features
 * 5. Technical Details, Limitations, & 4-State Interpretation Guide
 */

import { scanUrl, validateUrlClient } from './api.js';
import { setState as setVisualizationState, setActiveLayer as setVisualizationLayer } from './visualization/index.js';
import { addScanToHistory } from './history.js';
import { LABEL_META, renderScanDetailsMarkup } from './scanReport.js';
import {
  getCurrentUser,
  getGuestUsage,
  isGuestExhausted,
  updateGuestUsage,
  openAuthModal,
} from './auth.js';
import {
  showToast,
  triggerButtonFeedback,
  bindAccordions,
  animateStaggerReveal,
} from './motion.js';

export { LABEL_META };

let isScanInFlight = false;

export function syncGuestGateUI() {
  const user = getCurrentUser();
  const usage = getGuestUsage();
  const exhausted = isGuestExhausted();

  const urlInput = document.getElementById('scanner-url-input');
  const pasteBtn = document.getElementById('btn-paste-clipboard');
  const submitBtn = document.getElementById('scanner-submit-btn');
  const samplePills = document.querySelectorAll('.quick-sample-pill');
  const quotaLine = document.getElementById('guest-quota-line');
  const lockBanner = document.getElementById('guest-lock-banner');

  if (urlInput) urlInput.disabled = exhausted;
  if (pasteBtn) pasteBtn.disabled = exhausted;
  if (submitBtn && !isScanInFlight) submitBtn.disabled = exhausted;
  samplePills.forEach((pill) => {
    pill.disabled = exhausted;
  });

  if (lockBanner) {
    lockBanner.style.display = exhausted ? 'flex' : 'none';
  }

  if (quotaLine) {
    if (user) {
      quotaLine.textContent = `Signed in as @${user.username} — unlimited link checks.`;
      quotaLine.className = 'guest-quota-line is-authenticated';
    } else if (usage) {
      if (exhausted) {
        quotaLine.textContent = `Free guest checks used (${usage.used}/${usage.limit}). Sign in to continue.`;
        quotaLine.className = 'guest-quota-line is-exhausted';
      } else {
        quotaLine.textContent = `Guest mode: ${usage.remaining} of ${usage.limit} free checks left.`;
        quotaLine.className = 'guest-quota-line';
      }
    }
  }
}

export function setupScanner() {
  const form = document.getElementById('scan-form');
  const urlInput = document.getElementById('scanner-url-input');
  const pasteBtn = document.getElementById('btn-paste-clipboard');
  const samplePills = document.querySelectorAll('.quick-sample-pill');
  const lockSignInBtn = document.getElementById('btn-guest-lock-signin');
  const lockRegisterBtn = document.getElementById('btn-guest-lock-register');

  if (!form || !urlInput) return;

  if (lockSignInBtn) {
    lockSignInBtn.addEventListener('click', () => openAuthModal('login'));
  }
  if (lockRegisterBtn) {
    lockRegisterBtn.addEventListener('click', () => openAuthModal('register'));
  }

  window.addEventListener('phishtrace:auth-changed', syncGuestGateUI);
  syncGuestGateUI();

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    await handleScanSubmission(urlInput.value);
  });

  if (pasteBtn) {
    pasteBtn.addEventListener('click', async () => {
      try {
        const text = await navigator.clipboard.readText();
        if (text && text.trim()) {
          urlInput.value = text.trim();
          urlInput.focus();
          triggerButtonFeedback(pasteBtn, 'Pasted', 'Paste', 'success');
          showToast('Pasted link from clipboard.', 'info');
        } else {
          triggerButtonFeedback(pasteBtn, 'Empty', 'Paste', 'error');
          showError('Your clipboard is empty. Copy a link and try again.');
        }
      } catch {
        triggerButtonFeedback(pasteBtn, 'Blocked', 'Paste', 'error');
        showError('Your browser blocked clipboard access. Paste the link manually into the box.');
      }
    });
  }

  samplePills.forEach((pill) => {
    pill.addEventListener('click', () => {
      const sample = pill.getAttribute('data-url');
      if (sample) {
        urlInput.value = sample;
        handleScanSubmission(sample);
      }
    });
  });
}

export async function handleScanSubmission(rawInput) {
  if (isScanInFlight) return;

  if (isGuestExhausted()) {
    openAuthModal('login');
    return;
  }

  const resultsContainer = document.getElementById('scanner-results-container');
  hideError();

  const validation = validateUrlClient(rawInput);
  if (!validation.valid) {
    showError(validation.error || 'Please enter a valid HTTP or HTTPS URL.');
    return;
  }

  if (resultsContainer) resultsContainer.innerHTML = '';

  isScanInFlight = true;
  setLoading(true);
  setVisualizationState('scanning');

  try {
    const data = await scanUrl(validation.normalizedUrl);
    addScanToHistory(data);

    if (data.guest_usage) {
      updateGuestUsage(data.guest_usage);
    }

    setVisualizationState(data);
    renderResultsDeck(resultsContainer, data);
    setVisualizationLayer('all');

    const verdictTitle = LABEL_META[data.assessment?.label]?.title || 'Complete';
    const toastVariant = data.assessment?.label === 'phishing'
      ? 'error'
      : data.assessment?.label === 'suspicious'
        ? 'warning'
        : 'success';
    showToast(`Check complete: ${verdictTitle}`, toastVariant);

    if (resultsContainer) {
      resultsContainer.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  } catch (err) {
    console.error('Scan failed:', err);
    if (err.status === 403 && err.data?.code === 'GUEST_LIMIT_REACHED') {
      if (err.data.guest_usage) {
        updateGuestUsage(err.data.guest_usage);
      }
      openAuthModal('login');
      showToast('You have used your two free guest checks. Please sign in to continue.', 'warning');
    } else {
      showError(err.message || 'Something went wrong while checking this link. Please try again.');
      showToast(err.message || 'Link check failed.', 'error');
    }
    setVisualizationState('not_assessed');
  } finally {
    isScanInFlight = false;
    setLoading(false);
    syncGuestGateUI();
  }
}

function setLoading(isLoading) {
  const submitBtn = document.getElementById('scanner-submit-btn');
  const loadingIndicator = document.getElementById('scanner-loading-indicator');

  if (submitBtn) {
    submitBtn.disabled = isLoading;
    const btnText = submitBtn.querySelector('.btn-text');
    if (btnText) btnText.textContent = isLoading ? 'Checking...' : 'Check Link';
  }

  if (loadingIndicator) {
    loadingIndicator.style.display = isLoading ? 'flex' : 'none';
  }
}

function showError(msg) {
  const banner = document.getElementById('scanner-error-banner');
  const text = document.getElementById('scanner-error-text');
  if (banner && text) {
    text.textContent = msg;
    banner.style.display = 'flex';
  }
}

function hideError() {
  const banner = document.getElementById('scanner-error-banner');
  if (banner) banner.style.display = 'none';
}

function showNotification(msg) {
  showToast(msg, 'info');
}

export function renderResultsDeck(container, data) {
  if (!container || !data) return;

  container.innerHTML = renderScanDetailsMarkup(data, {
    mode: "live",
    timestamp: data.timestamp || new Date().toISOString(),
    showActions: true,
  });

  // Sync clicking evidence cards with visualization layer highlight
  container.querySelectorAll(".dsa-card[data-layer]").forEach((card) => {
    card.addEventListener("click", () => {
      const layer = card.getAttribute("data-layer");
      if (layer) setVisualizationLayer(layer);
    });
  });

  bindAccordions(container);
  animateStaggerReveal(container.querySelectorAll(".results-panel > *, .evidence-item-card"));

  const copyJsonBtn = document.getElementById("btn-copy-json");
  if (copyJsonBtn) {
    copyJsonBtn.addEventListener("click", () => {
      navigator.clipboard.writeText(JSON.stringify(data, null, 2)).then(() => {
        triggerButtonFeedback(copyJsonBtn, "Copied", "Copy JSON", "success");
        showToast("Result data copied to clipboard.", "success");
      });
    });
  }

  const printBtn = document.getElementById("btn-print-dossier");
  if (printBtn) {
    printBtn.addEventListener("click", () => window.print());
  }
}
