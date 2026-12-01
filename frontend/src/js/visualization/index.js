/**
 * PhishTrace Visualization Module Public API
 *
 * Exposes a clean, framework-agnostic interface for mounting, controlling,
 * and disposing the interactive Three.js URL Forensics Core.
 */

export {
  init,
  setState,
  setActiveLayer,
  resetView,
  destroy,
  getState,
  getActiveLayer,
  getDiagnostics,
  createVisualizationController,
} from './controller.js';

export {
  VALID_STATES,
  VALID_LAYERS,
  STATE_COLORS,
  STATE_LABELS,
  LAYER_DESCRIPTIONS,
  translateAssessmentToVisualState,
} from './constants.js';

export { isWebGLSupported } from './scene.js';
