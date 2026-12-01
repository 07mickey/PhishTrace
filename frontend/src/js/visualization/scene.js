/**
 * PhishTrace Three.js Scene Renderer
 *
 * Encapsulates all Three.js WebGL objects (meshes, materials, geometries,
 * camera, renderer, animation frame loop, and resize observer).
 * Never exposed outside the visualization module.
 */

import * as THREE from 'three';
import { STATE_COLORS } from './constants.js';
import { createInteractionManager } from './interactions.js';
import { render2DFallback, updateFallbackState } from './fallback.js';

export function isWebGLSupported() {
  try {
    if (typeof document === 'undefined') return false;
    const canvas = document.createElement('canvas');
    return !!(
      typeof window !== 'undefined' &&
      window.WebGLRenderingContext &&
      (canvas.getContext('webgl') || canvas.getContext('experimental-webgl'))
    );
  } catch {
    return false;
  }
}

/**
 * Create an encapsulated Three.js scene instance.
 */
export function createThreeSceneRenderer() {
  let scene = null;
  let camera = null;
  let renderer = null;
  let animId = null;
  let resizeObserver = null;
  let viewportEl = null;
  let onWindowResize = null;
  let onThemeChange = null;

  // Meshes
  let coreGroup = null;
  let innerCore = null;
  let outerLattice = null;
  let latticeNodes = null;
  let orbitParticles = null;
  let scanPulseRing = null;
  let gyroRing1 = null;
  let gyroRing2 = null;

  // Visual state
  let currentState = 'idle';
  let isScanning = false;
  let activeLayer = 'all';
  let pulseScale = 1.0;
  let usingFallback = false;

  function getThemeAwareColor(state) {
    if (state === 'idle' && typeof document !== 'undefined') {
      const theme = document.documentElement?.getAttribute('data-theme');
      if (theme === 'dark') return 0x38bdf8;
    }
    return STATE_COLORS[state] || STATE_COLORS.idle;
  }

  const targetColor = new THREE.Color(getThemeAwareColor('idle'));
  const displayColor = new THREE.Color(getThemeAwareColor('idle'));
  const interactions = createInteractionManager();

  function getTargetOpacity(layerName, base, activeBoost) {
    if (activeLayer === 'all') {
      return isScanning ? Math.min(0.85, base + 0.2) : base;
    }
    return activeLayer === layerName ? activeBoost : 0.08;
  }

  function prefersReducedMotion() {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return false;
    }
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }

  function renderLoop() {
    // Guard against orphaned loop ticks after destroy()
    if (!renderer || !scene || !camera) {
      animId = null;
      return;
    }

    animId = requestAnimationFrame(renderLoop);

    const reducedMotion = prefersReducedMotion();
    const spinRate = reducedMotion ? 0 : (isScanning ? 2.6 : 0.45);

    displayColor.lerp(targetColor, reducedMotion ? 1.0 : 0.08);

    if (coreGroup) {
      const rot = interactions.getTargetRotation();
      coreGroup.rotation.y += (rot.y - coreGroup.rotation.y) * 0.1;
      coreGroup.rotation.x += (rot.x - coreGroup.rotation.x) * 0.1;
    }

    if (innerCore) {
      innerCore.material.color.copy(displayColor);
      innerCore.material.opacity += (getTargetOpacity('hash', 0.58, 0.88) - innerCore.material.opacity) * 0.1;
      innerCore.rotation.y += 0.004 * spinRate;
      innerCore.rotation.z += 0.002 * spinRate;
    }

    if (outerLattice) {
      outerLattice.material.color.copy(displayColor);
      outerLattice.material.opacity += (getTargetOpacity('osa', 0.38, 0.78) - outerLattice.material.opacity) * 0.1;
      outerLattice.rotation.y -= 0.0025 * spinRate;
      outerLattice.rotation.x += 0.003 * spinRate;
    }

    if (latticeNodes) {
      latticeNodes.material.color.copy(displayColor);
      latticeNodes.material.opacity += (getTargetOpacity('osa', 0.75, 0.95) - latticeNodes.material.opacity) * 0.1;
      latticeNodes.rotation.copy(outerLattice.rotation);
    }

    if (orbitParticles) {
      orbitParticles.material.color.copy(displayColor);
      orbitParticles.material.opacity += (getTargetOpacity('lexical', 0.85, 0.98) - orbitParticles.material.opacity) * 0.1;
      orbitParticles.material.size = activeLayer === 'lexical' || isScanning ? 0.075 : 0.06;
      orbitParticles.rotation.y += 0.0018 * spinRate;
    }

    if (gyroRing1) {
      gyroRing1.material.color.copy(displayColor);
      gyroRing1.material.opacity += (getTargetOpacity('trie', 0.48, 0.88) - gyroRing1.material.opacity) * 0.1;
      gyroRing1.rotation.z += 0.005 * spinRate;
    }

    if (gyroRing2) {
      gyroRing2.material.color.copy(displayColor);
      gyroRing2.material.opacity += (getTargetOpacity('trie', 0.34, 0.74) - gyroRing2.material.opacity) * 0.1;
      gyroRing2.rotation.z -= 0.0035 * spinRate;
    }

    if (scanPulseRing) {
      if (isScanning && !reducedMotion) {
        pulseScale += 0.024;
        if (pulseScale > 1.85) pulseScale = 1.0;
        scanPulseRing.scale.set(pulseScale, pulseScale, 1);
        scanPulseRing.material.opacity = Math.max(0, 0.72 * (1.85 - pulseScale));
      } else {
        scanPulseRing.material.opacity = 0.0;
        pulseScale = 1.0;
      }
    }

    renderer.render(scene, camera);
  }

  function updateCameraFraming() {
    if (!viewportEl || !camera) return;
    const w = viewportEl.clientWidth || 640;
    const h = viewportEl.clientHeight || 460;
    if (w === 0 || h === 0) return;
    const aspect = w / h;
    camera.aspect = aspect;
    // Ensure full outer ring (r=1.9) fits both vertically and horizontally without clipping
    const baseZ = 5.85;
    camera.position.z = aspect < 1.0 ? baseZ / Math.max(0.68, aspect) : baseZ;
    camera.updateProjectionMatrix();
  }

  function handleResize() {
    if (!viewportEl || !renderer || !camera) return;
    const w = viewportEl.clientWidth;
    const h = viewportEl.clientHeight;
    if (w === 0 || h === 0) return;
    updateCameraFraming();
    renderer.setSize(w, h);
  }

  function disposeMesh(mesh) {
    if (!mesh) return;
    if (mesh.geometry) mesh.geometry.dispose();
    if (mesh.material) {
      if (Array.isArray(mesh.material)) {
        mesh.material.forEach((m) => m.dispose());
      } else {
        mesh.material.dispose();
      }
    }
  }

  function destroy() {
    if (animId !== null) {
      cancelAnimationFrame(animId);
      animId = null;
    }
    if (resizeObserver) {
      resizeObserver.disconnect();
      resizeObserver = null;
    }
    if (onWindowResize && typeof window !== 'undefined') {
      window.removeEventListener('resize', onWindowResize);
      onWindowResize = null;
    }
    if (onThemeChange && typeof window !== 'undefined') {
      window.removeEventListener('phishtrace:theme-changed', onThemeChange);
      onThemeChange = null;
    }

    interactions.detach();

    disposeMesh(innerCore);
    disposeMesh(outerLattice);
    disposeMesh(latticeNodes);
    disposeMesh(orbitParticles);
    disposeMesh(scanPulseRing);
    disposeMesh(gyroRing1);
    disposeMesh(gyroRing2);

    innerCore = null;
    outerLattice = null;
    latticeNodes = null;
    orbitParticles = null;
    scanPulseRing = null;
    gyroRing1 = null;
    gyroRing2 = null;
    coreGroup = null;

    if (renderer) {
      renderer.dispose();
      renderer = null;
    }
    if (viewportEl) {
      viewportEl.innerHTML = '';
    }
    scene = null;
    camera = null;
    viewportEl = null;
    usingFallback = false;
  }

  function init(container) {
    if (!container) return false;

    // Always clean up any previous scene, loop, or listeners before mounting
    destroy();

    viewportEl = container;
    container.innerHTML = '';

    if (!isWebGLSupported()) {
      usingFallback = true;
      render2DFallback(container, currentState);
      return true;
    }

    try {
      const width = container.clientWidth || 640;
      const height = container.clientHeight || 460;

      scene = new THREE.Scene();
      camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
      updateCameraFraming();

      // Subtle scene lighting for depth perception
      const ambientLight = new THREE.AmbientLight(0xffffff, 0.7);
      scene.add(ambientLight);
      const keyLight = new THREE.DirectionalLight(0xffffff, 0.8);
      keyLight.position.set(3, 4, 5);
      scene.add(keyLight);

      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
      renderer.setSize(width, height);
      renderer.setPixelRatio(Math.min((typeof window !== 'undefined' && window.devicePixelRatio) || 1, 2.0));
      renderer.domElement.className = 'three-defense-core-canvas';
      renderer.domElement.setAttribute('aria-hidden', 'true');
      container.appendChild(renderer.domElement);

      coreGroup = new THREE.Group();
      scene.add(coreGroup);

      // 1. Inner Core (Hash Indicator Layer)
      const coreGeo = new THREE.IcosahedronGeometry(0.98, 1);
      const coreMat = new THREE.MeshBasicMaterial({
        color: displayColor,
        wireframe: true,
        transparent: true,
        opacity: 0.58,
      });
      innerCore = new THREE.Mesh(coreGeo, coreMat);
      coreGroup.add(innerCore);

      // 2. Outer Node Lattice + Vertex Nodes (OSA Lookalike Layer)
      const latticeGeo = new THREE.DodecahedronGeometry(1.44, 0);
      const latticeMat = new THREE.MeshBasicMaterial({
        color: displayColor,
        wireframe: true,
        transparent: true,
        opacity: 0.38,
      });
      outerLattice = new THREE.Mesh(latticeGeo, latticeMat);
      coreGroup.add(outerLattice);

      const latticeNodeMat = new THREE.PointsMaterial({
        color: displayColor,
        size: 0.068,
        transparent: true,
        opacity: 0.75,
      });
      latticeNodes = new THREE.Points(latticeGeo, latticeNodeMat);
      coreGroup.add(latticeNodes);

      // 3. Orbiting Telemetry Particles (Lexical Layer - 180 nodes)
      const particleCount = 180;
      const particleGeo = new THREE.BufferGeometry();
      const pos = new Float32Array(particleCount * 3);
      for (let i = 0; i < particleCount; i++) {
        const radius = 1.64 + (Math.random() - 0.5) * 0.36;
        const theta = Math.random() * Math.PI * 2;
        const phi = Math.acos(2 * Math.random() - 1);
        pos[i * 3] = radius * Math.sin(phi) * Math.cos(theta);
        pos[i * 3 + 1] = radius * Math.sin(phi) * Math.sin(theta);
        pos[i * 3 + 2] = radius * Math.cos(phi);
      }
      particleGeo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
      const particleMat = new THREE.PointsMaterial({
        color: displayColor,
        size: 0.06,
        transparent: true,
        opacity: 0.85,
      });
      orbitParticles = new THREE.Points(particleGeo, particleMat);
      coreGroup.add(orbitParticles);

      // 4. Dual Gyro Rings (Trie Keyword Layer)
      const ringGeo1 = new THREE.TorusGeometry(1.7, 0.02, 16, 80);
      const ringMat1 = new THREE.MeshBasicMaterial({
        color: displayColor,
        transparent: true,
        opacity: 0.48,
      });
      gyroRing1 = new THREE.Mesh(ringGeo1, ringMat1);
      gyroRing1.rotation.x = Math.PI / 3;
      coreGroup.add(gyroRing1);

      const ringGeo2 = new THREE.TorusGeometry(1.9, 0.015, 16, 80);
      const ringMat2 = new THREE.MeshBasicMaterial({
        color: displayColor,
        transparent: true,
        opacity: 0.34,
      });
      gyroRing2 = new THREE.Mesh(ringGeo2, ringMat2);
      gyroRing2.rotation.y = Math.PI / 4;
      coreGroup.add(gyroRing2);

      // 5. Scan Pulse Ring (Visible ONLY during active scan)
      const pulseGeo = new THREE.RingGeometry(1.08, 1.13, 48);
      const pulseMat = new THREE.MeshBasicMaterial({
        color: STATE_COLORS.scanning,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.0,
      });
      scanPulseRing = new THREE.Mesh(pulseGeo, pulseMat);
      coreGroup.add(scanPulseRing);

      interactions.attach(container);

      onWindowResize = handleResize;
      onThemeChange = () => {
        targetColor.setHex(getThemeAwareColor(currentState));
      };
      if (typeof window !== 'undefined') {
        window.addEventListener('resize', onWindowResize);
        window.addEventListener('phishtrace:theme-changed', onThemeChange);
      }
      if (typeof ResizeObserver !== 'undefined') {
        resizeObserver = new ResizeObserver(handleResize);
        resizeObserver.observe(container);
      }

      if (animId === null) {
        renderLoop();
      }
      return true;
    } catch (err) {
      console.warn('Three.js initialization failed; activating 2D fallback:', err);
      destroy();
      viewportEl = container;
      usingFallback = true;
      render2DFallback(container, currentState);
      return true;
    }
  }

  function setVisualState(state) {
    currentState = state;
    isScanning = state === 'scanning';
    targetColor.setHex(getThemeAwareColor(state));
    if (usingFallback) {
      updateFallbackState(viewportEl, state);
    }
  }

  function setLayer(layer) {
    activeLayer = layer;
  }

  function resetRotation() {
    interactions.reset();
  }

  function getDiagnostics() {
    return {
      initialized: viewportEl !== null,
      usingFallback,
      hasActiveAnimationLoop: animId !== null,
      interactionsAttached: interactions.isAttached(),
      currentState,
      activeLayer,
    };
  }

  return {
    init,
    destroy,
    setVisualState,
    setLayer,
    resetRotation,
    getDiagnostics,
  };
}
