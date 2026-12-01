/**
 * PhishTrace Theme Manager (Vanilla ES Module)
 *
 * Defaults to clean, airy Light Theme.
 * Supports persistent Dark Mode with seamless toggling.
 */

const STORAGE_KEY = 'phishtrace_theme';

export function getPreferredTheme() {
  const saved = localStorage.getItem(STORAGE_KEY);
  if (saved === 'dark' || saved === 'light') {
    return saved;
  }
  return 'light';
}

export function setTheme(theme) {
  const targetTheme = theme === 'dark' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', targetTheme);
  localStorage.setItem(STORAGE_KEY, targetTheme);

  const toggleBtn = document.getElementById('theme-toggle-btn');
  if (toggleBtn) {
    toggleBtn.innerHTML = targetTheme === 'dark'
      ? '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>'
      : '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
    toggleBtn.setAttribute(
      'title',
      targetTheme === 'dark' ? 'Switch to Light Theme' : 'Switch to Dark Theme'
    );
    toggleBtn.setAttribute('aria-label', `Current theme: ${targetTheme}. Click to toggle.`);
  }

  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('phishtrace:theme-changed', {
      detail: { theme: targetTheme },
    }));
  }
}

export function initTheme() {
  const current = getPreferredTheme();
  setTheme(current);

  const toggleBtn = document.getElementById('theme-toggle-btn');
  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      const active = document.documentElement.getAttribute('data-theme') || 'light';
      setTheme(active === 'dark' ? 'light' : 'dark');
    });
  }
}

