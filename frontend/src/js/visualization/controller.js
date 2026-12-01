/**
 * PhishTrace Visualization Controller
 *
 * Bridges application assessment states and UI layer controls to the
 * encapsulated Three.js renderer via a small, framework-agnostic public API:
 * - init(container, options)
 * - setState(stateOrAssessment)
 * - setActiveLayer(layer)
 * - resetView()
 * - destroy()
 */

import {
  VALID_STATES,
  VALID_LAYERS,
  STATE_LABELS,
  LAYER_DESCRIPTIONS,
  translateAssessmentToVisualState,
} from './constants.js';
import { createThreeSceneRenderer } from './scene.js';

/**
 * Create a self-contained visualization controller instance.
 * Exported as a factory so multiple independent pages or tests can instantiate it,
 * alongside a default singleton for standard app usage.
 */
export function createVisualizationController() {
  const renderer = createThreeSceneRenderer();

  let currentState = 'idle';
  let activeLayer = 'all';
  let callbacks = {
    onStateChange: null,
    onLayerChange: null,
  };
  let uiBindings = {
    stateBadgeEl: null,
    layerCaptionEl: null,
    layerButtons: [],
    resetButton: null,
  };
  let boundControlListeners = [];

  function detachUiBindings() {
    boundControlListeners.forEach(({ el, type, fn }) => {
      el?.removeEventListener?.(type, fn);
    });
    boundControlListeners = [];
    uiBindings = {
      stateBadgeEl: null,
      layerCaptionEl: null,
      layerButtons: [],
      resetButton: null,
    };
  }

  function syncUiState(state) {
    if (uiBindings.stateBadgeEl) {
      uiBindings.stateBadgeEl.setAttribute('data-state', state);
      uiBindings.stateBadgeEl.textContent = STATE_LABELS[state] || STATE_LABELS.idle;
    }
  }

  function syncUiLayer(layer) {
    uiBindings.layerButtons.forEach((btn) => {
      const btnLayer = btn.getAttribute('data-layer');
      btn.classList.toggle('active', btnLayer === layer);
    });
    if (uiBindings.layerCaptionEl) {
      uiBindings.layerCaptionEl.textContent = LAYER_DESCRIPTIONS[layer] || LAYER_DESCRIPTIONS.all;
    }
  }

  /**
   * Initialize the visualization inside a DOM container.
   * Safe to call repeatedly; cleans up any prior instance first.
   * @param {HTMLElement} container
   * @param {object} [options]
   */
  function init(container, options = {}) {
    if (!container) return false;

    detachUiBindings();
    callbacks = {
      onStateChange: typeof options.onStateChange === 'function' ? options.onStateChange : null,
      onLayerChange: typeof options.onLayerChange === 'function' ? options.onLayerChange : null,
    };

    const ok = renderer.init(container);

    uiBindings = {
      stateBadgeEl: options.stateBadgeEl || null,
      layerCaptionEl: options.layerCaptionEl || null,
      layerButtons: Array.from(options.layerButtons || []),
      resetButton: options.resetButton || null,
    };

    uiBindings.layerButtons.forEach((btn) => {
      const fn = () => {
        const layer = btn.getAttribute('data-layer') || 'all';
        setActiveLayer(layer);
      };
      btn.addEventListener('click', fn);
      boundControlListeners.push({ el: btn, type: 'click', fn });
    });

    if (uiBindings.resetButton) {
      const resetFn = () => resetView();
      uiBindings.resetButton.addEventListener('click', resetFn);
      boundControlListeners.push({ el: uiBindings.resetButton, type: 'click', fn: resetFn });
    }

    setState(options.initialState || 'idle');
    setActiveLayer(options.initialLayer || 'all');
    return ok;
  }

  /**
   * Update visual state from a state string or backend assessment/scan object.
   * @param {string | object} stateOrAssessment
   */
  function setState(stateOrAssessment) {
    const nextState = (typeof stateOrAssessment === 'string' && VALID_STATES.includes(stateOrAssessment))
      ? stateOrAssessment
      : translateAssessmentToVisualState(stateOrAssessment);

    currentState = nextState;
    renderer.setVisualState(nextState);
    syncUiState(nextState);

    if (callbacks.onStateChange) {
      callbacks.onStateChange(nextState, STATE_LABELS[nextState] || STATE_LABELS.idle);
    }
    return nextState;
  }

  /**
   * Highlight a specific forensic subsystem layer.
   * @param {'all' | 'trie' | 'hash' | 'osa' | 'lexical'} layer
   */
  function setActiveLayer(layer = 'all') {
    const nextLayer = VALID_LAYERS.includes(layer) ? layer : 'all';
    activeLayer = nextLayer;
    renderer.setLayer(nextLayer);
    syncUiLayer(nextLayer);

    if (callbacks.onLayerChange) {
      callbacks.onLayerChange(nextLayer, LAYER_DESCRIPTIONS[nextLayer]);
    }
    return nextLayer;
  }

  /**
   * Reset camera/model orientation and clear layer isolation.
   */
  function resetView() {
    renderer.resetRotation();
    setActiveLayer('all');
  }

  /**
   * Completely dispose Three.js resources, animation loops, and listeners.
   */
  function destroy() {
    detachUiBindings();
    renderer.destroy();
    callbacks = { onStateChange: null, onLayerChange: null };
  }

  function getState() {
    return currentState;
  }

  function getActiveLayer() {
    return activeLayer;
  }

  function getDiagnostics() {
    return {
      ...renderer.getDiagnostics(),
      boundControlCount: boundControlListeners.length,
    };
  }

  return {
    init,
    setState,
    setActiveLayer,
    resetView,
    destroy,
    getState,
    getActiveLayer,
    getDiagnostics,
  };
}

const defaultController = createVisualizationController();

export const init = (container, options) => defaultController.init(container, options);
export const setState = (stateOrAssessment) => defaultController.setState(stateOrAssessment);
export const setActiveLayer = (layer) => defaultController.setActiveLayer(layer);
export const resetView = () => defaultController.resetView();
export const destroy = () => defaultController.destroy();
export const getState = () => defaultController.getState();
export const getActiveLayer = () => defaultController.getActiveLayer();
export const getDiagnostics = () => defaultController.getDiagnostics();
