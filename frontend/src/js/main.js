/**
 * PhishTrace Primary Application Entry Point (Vanilla ES Module)
 */

import { checkHealth } from './api.js';
import { initTheme } from './theme.js';
import { init as initVisualization } from './visualization/index.js';
import { setupScanner, handleScanSubmission } from './scanner.js';
import { initNavigation, switchView, openAboutSubTab } from './navigation.js';
import { initAuth } from './auth.js';

const apiStatusPill = document.getElementById('api-status-indicator');
const apiStatusText = document.getElementById('api-status-text');
const sceneContainer = document.getElementById('three-scene-container');

export async function verifyApiConnection() {
  if (!apiStatusPill || !apiStatusText) return;

  try {
    const health = await checkHealth();
    if (health && health.status === 'ok') {
      apiStatusPill.className = 'api-status-badge status-online';
      apiStatusText.textContent = 'API: ONLINE';
      apiStatusPill.setAttribute('title', 'The PhishTrace server is running and ready.');
    } else {
      apiStatusPill.className = 'api-status-badge status-offline';
      apiStatusText.textContent = 'API: DEGRADED';
    }
  } catch (err) {
    apiStatusPill.className = 'api-status-badge status-offline';
    apiStatusText.textContent = 'API: OFFLINE';
    apiStatusPill.setAttribute('title', `Server unreachable: ${err.message}`);
  }
}

function syncEvidenceCardHighlight(activeLayer) {
  const algoCards = document.querySelectorAll('.dsa-card[data-layer]');
  algoCards.forEach((card) => {
    card.classList.toggle(
      'highlighted-layer',
      activeLayer !== 'all' && card.getAttribute('data-layer') === activeLayer
    );
  });
}

function initFooterLinks() {
  const footerBtns = document.querySelectorAll('.footer-link-btn[data-about-tab]');
  footerBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const sub = btn.getAttribute('data-about-tab');
      switchView('about');
      if (sub) openAboutSubTab(sub);
    });
  });
}

function initApp() {
  initTheme();

  if (sceneContainer) {
    initVisualization(sceneContainer, {
      onLayerChange: syncEvidenceCardHighlight,
    });
  }

  setupScanner();

  initNavigation((url) => {
    const input = document.getElementById('scanner-url-input');
    if (input) {
      input.value = url;
      handleScanSubmission(url);
    }
  });

  initFooterLinks();
  initAuth();

  verifyApiConnection();
  setInterval(verifyApiConnection, 25000);
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}
