/**
 * Pointer, Touch, and Keyboard Interaction Controller for the 3D Viewport
 *
 * Guarantees idempotent attachment and complete listener cleanup
 * so repeated initialization never creates duplicate event handlers.
 */

const DEFAULT_ROT_X = 0.15;
const DEFAULT_ROT_Y = 0.0;

/**
 * Create an isolated interaction state & listener manager for a viewport element.
 */
export function createInteractionManager() {
  let targetEl = null;
  let isDragging = false;
  let prevPointerX = 0;
  let prevPointerY = 0;
  let dragRotX = DEFAULT_ROT_X;
  let dragRotY = DEFAULT_ROT_Y;
  let parallaxX = 0;
  let parallaxY = 0;

  let onPointerDown = null;
  let onPointerMove = null;
  let onPointerUp = null;
  let onDblClick = null;
  let onKeyDown = null;

  function detach() {
    if (!targetEl) return;
    if (onPointerDown) targetEl.removeEventListener('pointerdown', onPointerDown);
    if (onPointerMove) targetEl.removeEventListener('pointermove', onPointerMove);
    if (onPointerUp) {
      targetEl.removeEventListener('pointerup', onPointerUp);
      targetEl.removeEventListener('pointercancel', onPointerUp);
    }
    if (onDblClick) targetEl.removeEventListener('dblclick', onDblClick);
    if (onKeyDown) targetEl.removeEventListener('keydown', onKeyDown);

    onPointerDown = null;
    onPointerMove = null;
    onPointerUp = null;
    onDblClick = null;
    onKeyDown = null;
    targetEl = null;
    isDragging = false;
  }

  function attach(container) {
    detach();
    if (!container) return;
    targetEl = container;

    onPointerDown = (e) => {
      isDragging = true;
      prevPointerX = e.clientX;
      prevPointerY = e.clientY;
      if (container.setPointerCapture && e.pointerId !== undefined) {
        try {
          container.setPointerCapture(e.pointerId);
        } catch {
          // Ignore synthetic pointer events without active pointerId
        }
      }
    };

    onPointerMove = (e) => {
      if (isDragging) {
        const dx = e.clientX - prevPointerX;
        const dy = e.clientY - prevPointerY;
        dragRotY += dx * 0.008;
        dragRotX = Math.max(-1.2, Math.min(1.2, dragRotX + dy * 0.008));
        prevPointerX = e.clientX;
        prevPointerY = e.clientY;
      } else if (container.getBoundingClientRect) {
        const rect = container.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) {
          const nx = ((e.clientX - rect.left) / rect.width) * 2 - 1;
          const ny = -((e.clientY - rect.top) / rect.height) * 2 + 1;
          parallaxY = nx * 0.18;
          parallaxX = -ny * 0.12;
        }
      }
    };

    onPointerUp = () => {
      isDragging = false;
    };

    onDblClick = () => {
      reset();
    };

    onKeyDown = (e) => {
      const step = 0.14;
      if (e.key === 'ArrowLeft') {
        dragRotY -= step;
        e.preventDefault?.();
      } else if (e.key === 'ArrowRight') {
        dragRotY += step;
        e.preventDefault?.();
      } else if (e.key === 'ArrowUp') {
        dragRotX = Math.max(-1.2, dragRotX - step);
        e.preventDefault?.();
      } else if (e.key === 'ArrowDown') {
        dragRotX = Math.min(1.2, dragRotX + step);
        e.preventDefault?.();
      }
    };

    container.addEventListener('pointerdown', onPointerDown);
    container.addEventListener('pointermove', onPointerMove);
    container.addEventListener('pointerup', onPointerUp);
    container.addEventListener('pointercancel', onPointerUp);
    container.addEventListener('dblclick', onDblClick);
    container.addEventListener('keydown', onKeyDown);
  }

  function reset() {
    dragRotX = DEFAULT_ROT_X;
    dragRotY = DEFAULT_ROT_Y;
    parallaxX = 0;
    parallaxY = 0;
    isDragging = false;
  }

  function getTargetRotation() {
    return {
      x: dragRotX + parallaxX,
      y: dragRotY + parallaxY,
    };
  }

  function isAttached() {
    return targetEl !== null;
  }

  return {
    attach,
    detach,
    reset,
    getTargetRotation,
    isAttached,
  };
}
