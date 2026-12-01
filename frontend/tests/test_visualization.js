/**
 * Unit & Lifecycle Tests for PhishTrace Visualization Module
 */

import assert from 'node:assert';
import {
  init,
  setState,
  setActiveLayer,
  resetView,
  destroy,
  getState,
  getActiveLayer,
  getDiagnostics,
  translateAssessmentToVisualState,
  createVisualizationController,
  VALID_STATES,
  VALID_LAYERS,
} from '../src/js/visualization/index.js';
import { createInteractionManager } from '../src/js/visualization/interactions.js';

function createMockElement(tag = 'div', attrs = {}) {
  const listeners = {};
  const classSet = new Set();
  return {
    tagName: tag.toUpperCase(),
    innerHTML: '',
    textContent: '',
    clientWidth: 360,
    clientHeight: 240,
    attributes: { ...attrs },
    classList: {
      toggle(cls, force) {
        if (force === undefined) {
          if (classSet.has(cls)) classSet.delete(cls);
          else classSet.add(cls);
        } else if (force) {
          classSet.add(cls);
        } else {
          classSet.delete(cls);
        }
      },
      contains(cls) {
        return classSet.has(cls);
      },
    },
    setAttribute(k, v) {
      this.attributes[k] = String(v);
    },
    getAttribute(k) {
      return this.attributes[k] ?? null;
    },
    addEventListener(type, fn) {
      if (!listeners[type]) listeners[type] = new Set();
      listeners[type].add(fn);
    },
    removeEventListener(type, fn) {
      listeners[type]?.delete(fn);
    },
    dispatch(type, eventObj = {}) {
      listeners[type]?.forEach((fn) => fn(eventObj));
    },
    listenerCount(type) {
      return listeners[type]?.size || 0;
    },
    querySelector() {
      return null;
    },
    getBoundingClientRect() {
      return { left: 0, top: 0, width: 360, height: 240 };
    },
  };
}

console.log('--- Starting PhishTrace Visualization Module Tests ---');

// 1. State Translation Tests
console.log('Test 1: Testing translateAssessmentToVisualState()...');
{
  assert.strictEqual(translateAssessmentToVisualState('no_threat_indicators_found'), 'no_threat_indicators_found');
  assert.strictEqual(translateAssessmentToVisualState('suspicious'), 'suspicious');
  assert.strictEqual(translateAssessmentToVisualState('phishing'), 'phishing');
  assert.strictEqual(translateAssessmentToVisualState('not_assessed'), 'not_assessed');
  assert.strictEqual(translateAssessmentToVisualState({ assessment: { label: 'phishing' } }), 'phishing');
  assert.strictEqual(translateAssessmentToVisualState({ assessment: { label: 'suspicious' } }), 'suspicious');
  assert.strictEqual(translateAssessmentToVisualState(null), 'not_assessed');
  assert.strictEqual(translateAssessmentToVisualState('unknown_label'), 'not_assessed');
}
console.log('✅ State translation tests passed.');

// 2. Controller Lifecycle, Repeated Mounting & Cleanup
console.log('Test 2: Testing init(), repeated mounting, and destroy()...');
{
  const container = createMockElement('div');
  const badge = createMockElement('span');
  const caption = createMockElement('p');
  const btnAll = createMockElement('button', { 'data-layer': 'all' });
  const btnTrie = createMockElement('button', { 'data-layer': 'trie' });
  const btnReset = createMockElement('button');

  const ok1 = init(container, {
    stateBadgeEl: badge,
    layerCaptionEl: caption,
    layerButtons: [btnAll, btnTrie],
    resetButton: btnReset,
  });
  assert.strictEqual(ok1, true);
  assert.ok(container.innerHTML.includes('svg-defense-radar'), 'Node env without WebGL should mount 2D SVG fallback');
  assert.strictEqual(getState(), 'idle');
  assert.strictEqual(getActiveLayer(), 'all');
  assert.strictEqual(btnTrie.listenerCount('click'), 1);

  // Re-initialize on the same container: must not duplicate listeners
  const ok2 = init(container, {
    stateBadgeEl: badge,
    layerCaptionEl: caption,
    layerButtons: [btnAll, btnTrie],
    resetButton: btnReset,
  });
  assert.strictEqual(ok2, true);
  assert.strictEqual(btnTrie.listenerCount('click'), 1, 'Repeated init must not duplicate click listeners');

  // Destroy cleans up container and listeners
  destroy();
  const diag = getDiagnostics();
  assert.strictEqual(diag.initialized, false);
  assert.strictEqual(diag.hasActiveAnimationLoop, false);
  assert.strictEqual(diag.boundControlCount, 0);
  assert.strictEqual(btnTrie.listenerCount('click'), 0, 'destroy() must remove bound control listeners');
  assert.strictEqual(btnReset.listenerCount('click'), 0);
}
console.log('✅ Lifecycle & cleanup tests passed.');

// 3. All Assessment States & Layer Controls
console.log('Test 3: Testing all assessment states & interactive layers...');
{
  const ctrl = createVisualizationController();
  const container = createMockElement('div');
  const badge = createMockElement('span');
  const layerEvents = [];

  ctrl.init(container, {
    stateBadgeEl: badge,
    onLayerChange: (layer) => layerEvents.push(layer),
  });

  for (const state of VALID_STATES) {
    const applied = ctrl.setState(state);
    assert.strictEqual(applied, state);
    assert.strictEqual(ctrl.getState(), state);
    assert.strictEqual(badge.getAttribute('data-state'), state);
  }

  for (const layer of VALID_LAYERS) {
    const applied = ctrl.setActiveLayer(layer);
    assert.strictEqual(applied, layer);
    assert.strictEqual(ctrl.getActiveLayer(), layer);
  }

  // Invalid layer falls back safely to 'all'
  assert.strictEqual(ctrl.setActiveLayer('invalid_layer'), 'all');
  assert.ok(layerEvents.includes('trie'));
  assert.ok(layerEvents.includes('osa'));

  ctrl.setActiveLayer('hash');
  ctrl.resetView();
  assert.strictEqual(ctrl.getActiveLayer(), 'all');

  ctrl.destroy();
}
console.log('✅ Assessment state & layer tests passed.');

// 4. Interaction Manager (Pointer, Touch, Keyboard & Idempotent Detach)
console.log('Test 4: Testing interaction manager...');
{
  const im = createInteractionManager();
  const el = createMockElement('div');

  im.attach(el);
  assert.strictEqual(im.isAttached(), true);
  assert.strictEqual(el.listenerCount('pointerdown'), 1);
  assert.strictEqual(el.listenerCount('keydown'), 1);

  // Re-attaching must not duplicate listeners
  im.attach(el);
  assert.strictEqual(el.listenerCount('pointerdown'), 1);

  // Keyboard arrow rotation
  const before = im.getTargetRotation();
  el.dispatch('keydown', { key: 'ArrowRight', preventDefault() {} });
  const afterKey = im.getTargetRotation();
  assert.ok(afterKey.y > before.y, 'ArrowRight should increment Y rotation');

  // Pointer drag rotation
  el.dispatch('pointerdown', { clientX: 100, clientY: 100 });
  el.dispatch('pointermove', { clientX: 150, clientY: 120 });
  el.dispatch('pointerup', {});
  const afterDrag = im.getTargetRotation();
  assert.ok(afterDrag.y > afterKey.y, 'Pointer drag right should increment Y rotation');

  im.reset();
  const resetRot = im.getTargetRotation();
  assert.strictEqual(resetRot.x, 0.15);
  assert.strictEqual(resetRot.y, 0.0);

  // Double-click resets orientation
  el.dispatch('keydown', { key: 'ArrowRight', preventDefault() {} });
  assert.ok(im.getTargetRotation().y > 0);
  el.dispatch('dblclick', {});
  assert.strictEqual(im.getTargetRotation().y, 0.0);

  im.detach();
  assert.strictEqual(im.isAttached(), false);
  assert.strictEqual(el.listenerCount('pointerdown'), 0);
  assert.strictEqual(el.listenerCount('dblclick'), 0);
  assert.strictEqual(el.listenerCount('keydown'), 0);
}
console.log('✅ Interaction manager tests passed.');

console.log('--- All Visualization Module Tests Passed Successfully! ---');
