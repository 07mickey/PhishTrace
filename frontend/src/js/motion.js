/**
 * PhishTrace Motion & Interactive Component Utilities (Vanilla JS)
 *
 * Adapts restrained, technical motion patterns into the Vanilla ES Module stack:
 * - Animated sliding tab indicator (21st.dev Animated Tabs pattern)
 * - Stateful button feedback (Watermelon UI Copy/Action Confirm pattern)
 * - Smooth CSS-grid height accordions (Watermelon UI Accordion pattern)
 * - Accessible stacked toast notifications (21st.dev Toast pattern)
 * - Subtle staggered evidence reveal via Web Animations API
 * - Strict prefers-reduced-motion support
 */

export function prefersReducedMotion() {
  return (
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
}

/**
 * Initialize a sliding active indicator inside a tablist container.
 * @param {HTMLElement} tabListEl
 * @param {string} buttonSelector
 * @returns {() => void} Update function to reposition indicator on tab/resize changes
 */
export function initSlidingTabIndicator(tabListEl, buttonSelector = '[role="tab"]') {
  if (!tabListEl) return () => {};

  let indicator = tabListEl.querySelector('.sliding-tab-indicator');
  if (!indicator) {
    indicator = document.createElement('span');
    indicator.className = 'sliding-tab-indicator';
    indicator.setAttribute('aria-hidden', 'true');
    tabListEl.appendChild(indicator);
  }

  const update = () => {
    const activeBtn = tabListEl.querySelector(`${buttonSelector}.active`);
    if (!activeBtn) {
      indicator.style.opacity = '0';
      return;
    }
    indicator.style.opacity = '1';
    indicator.style.width = `${activeBtn.offsetWidth}px`;
    indicator.style.transform = `translateX(${activeBtn.offsetLeft}px)`;
  };

  requestAnimationFrame(update);
  window.addEventListener('resize', update);
  return update;
}

/**
 * Display a lightweight stacked toast notification for completed actions.
 * @param {string} message
 * @param {'info' | 'success' | 'warning' | 'error'} [variant='info']
 * @param {number} [durationMs=3400]
 */
export function showToast(message, variant = 'info', durationMs = 3400) {
  if (typeof document === 'undefined' || !message) return;

  let stack = document.getElementById('pt-toast-stack');
  if (!stack) {
    stack = document.createElement('div');
    stack.id = 'pt-toast-stack';
    stack.className = 'pt-toast-stack';
    stack.setAttribute('aria-live', 'polite');
    stack.setAttribute('aria-atomic', 'false');
    document.body.appendChild(stack);
  }

  // Keep stack compact (max 3 visible toasts)
  while (stack.children.length >= 3) {
    stack.firstElementChild?.remove();
  }

  const toast = document.createElement('div');
  toast.className = `pt-toast pt-toast-${variant}`;
  toast.setAttribute('role', variant === 'error' ? 'alert' : 'status');

  const dot = document.createElement('span');
  dot.className = 'pt-toast-dot';
  dot.setAttribute('aria-hidden', 'true');

  const text = document.createElement('span');
  text.className = 'pt-toast-text';
  text.textContent = message;

  toast.appendChild(dot);
  toast.appendChild(text);
  stack.appendChild(toast);

  requestAnimationFrame(() => {
    toast.classList.add('is-visible');
  });

  setTimeout(() => {
    toast.classList.remove('is-visible');
    const removeDelay = prefersReducedMotion() ? 0 : 220;
    setTimeout(() => toast.remove(), removeDelay);
  }, durationMs);
}

/**
 * Temporarily show a confirmation state on a button (e.g. Paste -> Pasted, Copy -> Copied).
 * @param {HTMLButtonElement | null} button
 * @param {string} tempLabel
 * @param {string} restoreLabel
 * @param {'success' | 'error'} [state='success']
 * @param {number} [durationMs=1800]
 */
export function triggerButtonFeedback(
  button,
  tempLabel,
  restoreLabel,
  state = 'success',
  durationMs = 1800
) {
  if (!button) return;
  const labelEl = button.querySelector('.btn-text') || button;
  labelEl.textContent = tempLabel;
  button.classList.remove('is-feedback-success', 'is-feedback-error');
  button.classList.add(state === 'error' ? 'is-feedback-error' : 'is-feedback-success');

  if (button._feedbackTimer) {
    clearTimeout(button._feedbackTimer);
  }
  button._feedbackTimer = setTimeout(() => {
    labelEl.textContent = restoreLabel;
    button.classList.remove('is-feedback-success', 'is-feedback-error');
    button._feedbackTimer = null;
  }, durationMs);
}

/**
 * Bind accessible smooth-height accordions within a container.
 * @param {HTMLElement} container
 */
export function bindAccordions(container) {
  if (!container) return;
  const triggers = container.querySelectorAll('.pt-accordion-trigger');
  triggers.forEach((btn) => {
    btn.addEventListener('click', () => {
      const panelId = btn.getAttribute('aria-controls');
      const panel = panelId ? container.querySelector(`#${panelId}`) : btn.nextElementSibling;
      const item = btn.closest('.pt-accordion-item');
      if (!panel || !item) return;

      const isExpanded = btn.getAttribute('aria-expanded') === 'true';
      const nextExpanded = !isExpanded;
      btn.setAttribute('aria-expanded', String(nextExpanded));
      item.classList.toggle('is-open', nextExpanded);
      panel.setAttribute('aria-hidden', String(!nextExpanded));
    });
  });
}

/**
 * Subtle staggered reveal using the Web Animations API, honoring prefers-reduced-motion.
 * @param {NodeListOf<Element> | Element[]} elements
 * @param {number} [staggerMs=45]
 */
export function animateStaggerReveal(elements, staggerMs = 45) {
  if (prefersReducedMotion() || !elements) return;
  const list = Array.from(elements);
  list.forEach((el, idx) => {
    if (typeof el.animate !== 'function') return;
    el.animate(
      [
        { opacity: 0, transform: 'translateY(8px)' },
        { opacity: 1, transform: 'translateY(0)' },
      ],
      {
        duration: 240,
        delay: Math.min(idx * staggerMs, 220),
        easing: 'cubic-bezier(0.22, 1, 0.36, 1)',
        fill: 'both',
      }
    );
  });
}
