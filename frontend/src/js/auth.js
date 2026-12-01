/**
 * PhishTrace Authentication & Guest Access Controller (Vanilla ES Module)
 *
 * Privacy & Security Mandates:
 * - Passwords and session secrets are NEVER stored in localStorage or sessionStorage.
 * - Authentication relies entirely on server-managed HttpOnly signed session cookies.
 * - Clearly distinguishes Guest sessions from Authenticated accounts.
 * - Password visibility toggle provided with accessible form controls.
 */

import { getAuthStatus, loginUser, registerUser, logoutUser, ApiError } from './api.js';
import { initSlidingTabIndicator, showToast } from './motion.js';

let currentUser = null;
let isGuestActive = true;
let guestUsage = { used: 0, limit: 2, remaining: 2, exhausted: false };
let updateAuthTabIndicator = () => {};

function emitAuthChanged() {
  if (typeof window === 'undefined') return;
  window.dispatchEvent(new CustomEvent('phishtrace:auth-changed', {
    detail: {
      authenticated: Boolean(currentUser),
      user: currentUser,
      guestUsage,
    },
  }));
}

export function getGuestUsage() {
  return guestUsage;
}

export function isGuestExhausted() {
  return !currentUser && Boolean(guestUsage?.exhausted);
}

export function updateGuestUsage(nextUsage) {
  if (currentUser) {
    guestUsage = null;
  } else if (nextUsage && typeof nextUsage === 'object') {
    guestUsage = {
      used: Number(nextUsage.used ?? 0),
      limit: Number(nextUsage.limit ?? 2),
      remaining: Number(nextUsage.remaining ?? 0),
      exhausted: Boolean(nextUsage.exhausted),
    };
  }
  syncGuestModalButtons();
  emitAuthChanged();
}

function syncGuestModalButtons() {
  const modal = document.getElementById('auth-modal');
  if (!modal) return;
  const exhausted = isGuestExhausted();
  const guestBtns = modal.querySelectorAll('.btn-continue-guest');
  const dividers = modal.querySelectorAll('.auth-divider');
  const subtitle = modal.querySelector('.auth-subtitle');

  guestBtns.forEach((btn) => {
    btn.style.display = exhausted ? 'none' : 'flex';
  });
  dividers.forEach((div) => {
    div.style.display = exhausted ? 'none' : 'block';
  });
  if (subtitle) {
    subtitle.textContent = exhausted
      ? 'You’ve used your two free guest checks. Sign in or create a free account to keep checking links.'
      : 'Sign in to your account, create a new one, or continue as a guest (your history stays on this device).';
  }
}

/**
 * Initialize Authentication Controller and header UI.
 */
export async function initAuth() {
  bindAuthModalEvents();
  await refreshAuthState();
}

/**
 * Check server session and update UI accordingly.
 */
export async function refreshAuthState() {
  try {
    const status = await getAuthStatus();
    if (status && status.authenticated && status.user) {
      currentUser = status.user;
      isGuestActive = false;
      guestUsage = null;
    } else {
      currentUser = null;
      isGuestActive = true;
      if (status && status.guest_usage) {
        guestUsage = status.guest_usage;
      }
    }
  } catch {
    // If backend is unreachable or error occurs, fall back to guest mode safely
    currentUser = null;
    isGuestActive = true;
  }

  updateHeaderAuthUI();
  syncGuestModalButtons();
  emitAuthChanged();
}

/**
 * Get current user object or null if guest.
 */
export function getCurrentUser() {
  return currentUser;
}

/**
 * Check if current session is Guest.
 */
export function isGuest() {
  return isGuestActive;
}

/**
 * Update the header badge and sign-in/out button based on auth state.
 */
export function updateHeaderAuthUI() {
  const container = document.getElementById('header-auth-container');
  if (!container) return;

  if (currentUser) {
    container.innerHTML = `
      <div class="user-session-badge" title="Signed in as ${escapeHtml(currentUser.username)}">
        <span class="user-name-label">@${escapeHtml(currentUser.username)}</span>
      </div>
      <button type="button" class="btn-auth-trigger btn-sign-out" id="header-auth-btn" title="Sign out of your account">
        Sign Out
      </button>
    `;
    const btnSignOut = document.getElementById('header-auth-btn');
    if (btnSignOut) {
      btnSignOut.addEventListener('click', handleSignOut);
    }
  } else {
    container.innerHTML = `
      <div class="guest-session-badge" title="You are using Guest Mode. Your scan history stays on this device.">
        <span class="guest-pulse-dot"></span>
        <span class="guest-name-label">Guest Mode</span>
      </div>
      <button type="button" class="btn-auth-trigger btn-sign-in" id="header-auth-btn" title="Sign in or create an account">
        Sign In
      </button>
    `;
    const btnSignIn = document.getElementById('header-auth-btn');
    if (btnSignIn) {
      btnSignIn.addEventListener('click', () => openAuthModal('login'));
    }
  }
}

/**
 * Open the authentication modal with specified tab ('login' or 'register').
 * @param {'login'|'register'} tab
 */
export function openAuthModal(tab = 'login') {
  const modal = document.getElementById('auth-modal');
  if (!modal) return;

  switchAuthTab(tab);
  clearAuthErrors();
  syncGuestModalButtons();
  modal.classList.add('active');
  modal.setAttribute('aria-hidden', 'false');

  const firstInput = modal.querySelector(tab === 'login' ? '#auth-login-identifier' : '#auth-reg-username');
  if (firstInput) {
    firstInput.focus();
  }
}

/**
 * Close the authentication modal.
 */
export function closeAuthModal() {
  const modal = document.getElementById('auth-modal');
  if (!modal) return;
  modal.classList.remove('active');
  modal.setAttribute('aria-hidden', 'true');
  clearAuthErrors();
}

/**
 * Switch tabs inside the authentication modal.
 * @param {'login'|'register'} tab
 */
function switchAuthTab(tab) {
  const tabLoginBtn = document.getElementById('tab-btn-login');
  const tabRegBtn = document.getElementById('tab-btn-register');
  const loginForm = document.getElementById('form-auth-login');
  const regForm = document.getElementById('form-auth-register');

  clearAuthErrors();

  if (tab === 'register') {
    if (tabRegBtn) tabRegBtn.classList.add('active');
    if (tabLoginBtn) tabLoginBtn.classList.remove('active');
    if (regForm) regForm.style.display = 'block';
    if (loginForm) loginForm.style.display = 'none';
  } else {
    if (tabLoginBtn) tabLoginBtn.classList.add('active');
    if (tabRegBtn) tabRegBtn.classList.remove('active');
    if (loginForm) loginForm.style.display = 'block';
    if (regForm) regForm.style.display = 'none';
  }
  updateAuthTabIndicator();
}

/**
 * Setup event listeners for the authentication modal.
 */
function bindAuthModalEvents() {
  const modal = document.getElementById('auth-modal');
  if (!modal) return;

  const authTabsNav = modal.querySelector('.auth-tabs-nav');
  updateAuthTabIndicator = initSlidingTabIndicator(authTabsNav, '.auth-tab-btn');

  // Modal backdrop click & Escape key
  modal.addEventListener('click', (e) => {
    if (e.target === modal) {
      closeAuthModal();
    }
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && modal.classList.contains('active')) {
      closeAuthModal();
    }
  });

  // Close button
  const closeBtn = document.getElementById('auth-modal-close-btn');
  if (closeBtn) {
    closeBtn.addEventListener('click', closeAuthModal);
  }

  // Continue as Guest buttons
  const guestBtns = modal.querySelectorAll('.btn-continue-guest');
  guestBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      isGuestActive = true;
      closeAuthModal();
      showAuthNotification('Continuing as Guest. Your scan history is saved only in this browser.');
    });
  });

  // Tab switching buttons
  const tabLoginBtn = document.getElementById('tab-btn-login');
  const tabRegBtn = document.getElementById('tab-btn-register');
  if (tabLoginBtn) {
    tabLoginBtn.addEventListener('click', () => switchAuthTab('login'));
  }
  if (tabRegBtn) {
    tabRegBtn.addEventListener('click', () => switchAuthTab('register'));
  }

  // Password visibility toggles
  const toggleButtons = modal.querySelectorAll('.btn-toggle-password-visibility');
  toggleButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-target-input');
      const input = document.getElementById(targetId);
      if (input) {
        const isPassword = input.getAttribute('type') === 'password';
        input.setAttribute('type', isPassword ? 'text' : 'password');
        btn.textContent = isPassword ? 'Hide' : 'Show';
        btn.setAttribute('aria-label', isPassword ? 'Hide password' : 'Show password');
      }
    });
  });

  // Sign In Form Submission
  const loginForm = document.getElementById('form-auth-login');
  if (loginForm) {
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const identifierInput = document.getElementById('auth-login-identifier');
      const passwordInput = document.getElementById('auth-login-password');
      const submitBtn = document.getElementById('auth-login-submit-btn');

      const identifier = identifierInput ? identifierInput.value.trim() : '';
      const password = passwordInput ? passwordInput.value : '';

      if (!identifier || !password) {
        showAuthError('login', 'Please enter your username or email and password.');
        return;
      }

      setAuthLoading(submitBtn, true, 'Signing in...');
      clearAuthErrors();

      try {
        const res = await loginUser(identifier, password);
        currentUser = res.user;
        isGuestActive = false;
        guestUsage = null;
        closeAuthModal();
        updateHeaderAuthUI();
        syncGuestModalButtons();
        emitAuthChanged();
        if (passwordInput) passwordInput.value = '';
        showAuthNotification(`Welcome back, @${currentUser.username}!`);
      } catch (err) {
        showAuthError('login', err.message || 'Could not sign in. Double-check your username, email, and password.');
      } finally {
        setAuthLoading(submitBtn, false, 'Sign In');
      }
    });
  }

  // Register Form Submission
  const regForm = document.getElementById('form-auth-register');
  if (regForm) {
    regForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const usernameInput = document.getElementById('auth-reg-username');
      const emailInput = document.getElementById('auth-reg-email');
      const passwordInput = document.getElementById('auth-reg-password');
      const submitBtn = document.getElementById('auth-reg-submit-btn');

      const username = usernameInput ? usernameInput.value.trim() : '';
      const email = emailInput ? emailInput.value.trim() : '';
      const password = passwordInput ? passwordInput.value : '';

      if (!username || username.length < 3) {
        showAuthError('register', 'Username must be at least 3 characters long.');
        return;
      }
      if (!password || password.length < 8) {
        showAuthError('register', 'Password must be at least 8 characters long.');
        return;
      }

      setAuthLoading(submitBtn, true, 'Creating Account...');
      clearAuthErrors();

      try {
        const res = await registerUser(username, password, email || null);
        currentUser = res.user;
        isGuestActive = false;
        guestUsage = null;
        closeAuthModal();
        updateHeaderAuthUI();
        syncGuestModalButtons();
        emitAuthChanged();
        if (passwordInput) passwordInput.value = '';
        showAuthNotification(`Account created! Welcome to PhishTrace, @${currentUser.username}.`);
      } catch (err) {
        showAuthError('register', err.message || 'Registration failed. Please try again.');
      } finally {
        setAuthLoading(submitBtn, false, 'Create Account');
      }
    });
  }
}

/**
 * Handle user sign-out
 */
async function handleSignOut() {
  try {
    await logoutUser();
  } catch (err) {
    console.warn('Logout API error:', err);
  }

  await refreshAuthState();
  showAuthNotification('You have signed out. You are now in Guest Mode.');
}

/**
 * Toggle button loading state.
 */
function setAuthLoading(button, isLoading, text) {
  if (!button) return;
  button.disabled = isLoading;
  const textSpan = button.querySelector('.btn-text');
  if (textSpan) {
    textSpan.textContent = text;
  } else {
    button.textContent = text;
  }
}

/**
 * Display error banner in active auth tab.
 */
function showAuthError(tab, message) {
  const banner = document.getElementById(`auth-${tab}-error-banner`);
  const text = document.getElementById(`auth-${tab}-error-text`);
  if (banner && text) {
    text.textContent = message;
    banner.style.display = 'flex';
  }
}

/**
 * Clear all auth error banners.
 */
function clearAuthErrors() {
  const banners = document.querySelectorAll('.auth-error-banner');
  banners.forEach((banner) => {
    banner.style.display = 'none';
  });
}

/**
 * Display a non-intrusive toast notification.
 */
export function showAuthNotification(message, variant = 'info') {
  showToast(message, variant);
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

