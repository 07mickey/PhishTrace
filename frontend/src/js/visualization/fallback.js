/**
 * 2D SVG Fallback Renderer for Environments Without WebGL
 */

/**
 * Render the 2D SVG forensics fallback inside a container element.
 * @param {HTMLElement} container
 * @param {string} [initialState='idle']
 */
export function render2DFallback(container, initialState = 'idle') {
  if (!container) return;
  container.innerHTML = `
    <div class="defense-radar-fallback" role="img" aria-label="Passive URL Forensics Core">
      <svg class="svg-defense-radar" viewBox="0 0 160 160" data-state="${initialState}">
        <circle cx="80" cy="80" r="70" class="radar-circle" />
        <circle cx="80" cy="80" r="48" class="radar-circle" />
        <circle cx="80" cy="80" r="26" class="radar-circle" />
        <polygon points="80,30 124,80 80,130 36,80" class="radar-diamond" />
        <line x1="80" y1="8" x2="80" y2="152" class="radar-axis" />
        <line x1="8" y1="80" x2="152" y2="80" class="radar-axis" />
        <circle cx="80" cy="80" r="4" class="radar-center-core" />
      </svg>
      <span class="radar-subtext">2D Forensics Fallback (WebGL Unavailable)</span>
    </div>
  `;
}

/**
 * Sync the 2D SVG fallback state attribute if present inside container.
 * @param {HTMLElement | null} container
 * @param {string} state
 */
export function updateFallbackState(container, state) {
  const root = container || (typeof document !== 'undefined' ? document : null);
  if (!root || !root.querySelector) return;
  const svgFallback = root.querySelector('.svg-defense-radar');
  if (svgFallback) {
    svgFallback.setAttribute('data-state', state);
  }
}
