// theme.js - visual engine shared by popup.html and options.html.
// window.ASGField: a real 3D particle tunnel rendered on #asgField.
// window.ASGRing : the protection orb — three orbiting rings in CSS 3D.
// Both are decoration only; popup.js and options.js decide the state.
// Public API (boot/setState/pulse/destroy + ASGRing.build/setState) is a
// contract and is unchanged.

"use strict";

// ---------------------------------------------------------------
// Backdrop field — perspective-projected particle tunnel
// ---------------------------------------------------------------
const ASGField = (function () {
  const MAX_PARTICLES = 110;
  const PIXELS_PER_PARTICLE = 20000;
  // Linear RGB 0..1, one calm hue per tunnel state.
  const STATE_COLORS = {
    up:      [0.243, 0.910, 0.824],
    down:    [1.000, 0.353, 0.416],
    warmup:  [0.941, 0.706, 0.286],
    cfg:     [0.40, 0.50, 0.55],
    off:     [0.28, 0.36, 0.42],
    unknown: [0.28, 0.36, 0.42]
  };

  // Particles live in a cylinder: x/y on a disc, z travelling toward the
  // camera. The vertex shader rotates the disc and applies a perspective
  // scale from z, so the field has genuine depth rather than a 2D drift.
  const VS = `
    attribute vec3 aPos;
    attribute float aSize;
    attribute float aAlpha;
    uniform float uTime;
    varying float vAlpha;
    void main() {
      float z = fract(aPos.z + uTime * 0.055);
      float ang = uTime * 0.10;
      float ca = cos(ang), sa = sin(ang);
      vec2 p = vec2(aPos.x * ca - aPos.y * sa, aPos.x * sa + aPos.y * ca);
      float depth = 0.16 + z * 0.84;
      gl_Position = vec4(p * depth, 0.0, 1.0);
      gl_PointSize = aSize * (0.35 + z * 1.55);
      vAlpha = aAlpha * (0.16 + z * 0.84);
    }
  `;

  const FS = `
    precision mediump float;
    uniform vec3 uColor;
    varying float vAlpha;
    void main() {
      vec2 c = gl_PointCoord - vec2(0.5);
      float d = length(c);
      // small bright core + soft halo: a point of light, not a flat dot
      float core = smoothstep(0.30, 0.02, d);
      float halo = smoothstep(0.50, 0.16, d) * 0.35;
      gl_FragColor = vec4(uColor, (core + halo) * vAlpha);
    }
  `;

  let canvas = null;
  let gl = null;
  let program = null;
  let buffer = null;
  let particleCount = 0;
  let width = 0;
  let height = 0;
  let dpr = 1;
  let frameId = null;
  let startedAt = 0;
  let currentState = "unknown";
  let pulseTimer = null;
  let motionQuery = null;

  const reduced = () =>
    !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

  function compile(type, source) {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      gl.deleteShader(shader);
      return null;
    }
    return shader;
  }

  function buildProgram() {
    const vs = compile(gl.VERTEX_SHADER, VS);
    const fs = compile(gl.FRAGMENT_SHADER, FS);
    if (!vs || !fs) return null;
    const p = gl.createProgram();
    gl.attachShader(p, vs);
    gl.attachShader(p, fs);
    gl.linkProgram(p);
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    if (!gl.getProgramParameter(p, gl.LINK_STATUS)) {
      gl.deleteProgram(p);
      return null;
    }
    return p;
  }

  function resize() {
    if (!canvas) return;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    const rect = canvas.getBoundingClientRect();
    width = Math.max(1, Math.round(rect.width * dpr));
    height = Math.max(1, Math.round(rect.height * dpr));
    canvas.width = width;
    canvas.height = height;
    if (gl) gl.viewport(0, 0, width, height);
    particleCount = Math.min(
      MAX_PARTICLES,
      Math.max(28, Math.round((rect.width * rect.height) / PIXELS_PER_PARTICLE))
    );
    buildParticles();
  }

  function buildParticles() {
    if (!gl || !program || !buffer) return;
    // 6 floats per particle: x, y, z, size, alpha, padding
    const data = new Float32Array(particleCount * 6);
    for (let i = 0; i < particleCount; i++) {
      const at = i * 6;
      // uniform-on-disc distribution keeps the tunnel even, no center clump
      const r = Math.sqrt(Math.random());
      const a = Math.random() * Math.PI * 2;
      data[at]     = Math.cos(a) * r * 0.95;
      data[at + 1] = Math.sin(a) * r * 0.95;
      data[at + 2] = Math.random();
      data[at + 3] = (1.6 + Math.random() * 2.6) * dpr;
      data[at + 4] = 0.28 + Math.random() * 0.5;
    }
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW);
  }

  function bindAttributes() {
    const stride = 6 * 4;
    const aPos = gl.getAttribLocation(program, "aPos");
    const aSize = gl.getAttribLocation(program, "aSize");
    const aAlpha = gl.getAttribLocation(program, "aAlpha");
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 3, gl.FLOAT, false, stride, 0);
    gl.enableVertexAttribArray(aSize);
    gl.vertexAttribPointer(aSize, 1, gl.FLOAT, false, stride, 3 * 4);
    gl.enableVertexAttribArray(aAlpha);
    gl.vertexAttribPointer(aAlpha, 1, gl.FLOAT, false, stride, 4 * 4);
  }

  let uTimeLoc = null;
  let uColorLoc = null;

  function draw(time) {
    if (!gl || !program) return;
    const color = STATE_COLORS[currentState] || STATE_COLORS.unknown;
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.useProgram(program);
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    bindAttributes();
    gl.uniform1f(uTimeLoc, (time - startedAt) / 1000);
    gl.uniform3f(uColorLoc, color[0], color[1], color[2]);
    gl.drawArrays(gl.POINTS, 0, particleCount);

    frameId = null;
    if (!reduced() && !document.hidden) {
      frameId = requestAnimationFrame(draw);
    }
  }

  function start() {
    if (frameId === null && !reduced() && !document.hidden && gl) {
      frameId = requestAnimationFrame(draw);
    }
  }

  function onMotionChange() {
    if (reduced()) {
      if (frameId) cancelAnimationFrame(frameId);
      frameId = null;
      draw(performance.now()); // one representative static frame
    } else {
      start();
    }
  }

  function onVisibility() {
    if (document.hidden) {
      if (frameId) cancelAnimationFrame(frameId);
      frameId = null;
    } else {
      start();
    }
  }

  return {
    boot(element, options) {
      canvas = element;
      currentState = (options && options.state) || "unknown";
      gl = canvas.getContext("webgl", { alpha: true, antialias: true, depth: false });
      if (!gl) return null;
      program = buildProgram();
      if (!program) return null;
      buffer = gl.createBuffer();
      gl.useProgram(program);
      uTimeLoc = gl.getUniformLocation(program, "uTime");
      uColorLoc = gl.getUniformLocation(program, "uColor");
      gl.enable(gl.BLEND);
      gl.blendFunc(gl.SRC_ALPHA, gl.ONE);
      gl.disable(gl.DEPTH_TEST);
      resize();
      window.addEventListener("resize", resize);
      document.addEventListener("visibilitychange", onVisibility);
      if (window.matchMedia) {
        motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
        if (motionQuery.addEventListener) motionQuery.addEventListener("change", onMotionChange);
        else if (motionQuery.addListener) motionQuery.addListener(onMotionChange);
      }
      startedAt = performance.now();
      draw(startedAt);
      window.__asgFieldBooted = true;
      return this;
    },

    setState(state) {
      currentState = state;
      if (reduced()) draw(performance.now());
    },

    // Brief flash of another state, then back to the last real one.
    pulse(state, duration) {
      const previous = currentState;
      this.setState(state);
      if (pulseTimer) clearTimeout(pulseTimer);
      pulseTimer = setTimeout(() => this.setState(previous), duration || 600);
    },

    destroy() {
      if (frameId) cancelAnimationFrame(frameId);
      if (pulseTimer) clearTimeout(pulseTimer);
      window.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", onVisibility);
      if (motionQuery) {
        if (motionQuery.removeEventListener) motionQuery.removeEventListener("change", onMotionChange);
        else if (motionQuery.removeListener) motionQuery.removeListener(onMotionChange);
      }
      if (gl) {
        if (buffer) gl.deleteBuffer(buffer);
        if (program) gl.deleteProgram(program);
      }
      if (canvas) canvas.width = canvas.height = 0;
      canvas = null;
      gl = null;
      program = null;
      buffer = null;
      frameId = null;
    }
  };
})();

// ---------------------------------------------------------------
// Protection orb
// ---------------------------------------------------------------
const ASGRing = (function () {
  const SHIELD = "M8 2.5 L12.7 4.2 V8 C12.7 11.1 10.8 13.1 8 14.1 C5.2 13.1 3.3 11.1 3.3 8 V4.2 Z";
  const KNOWN_STATES = ["up", "down", "warmup", "cfg", "off", "unknown"];

  function build(element) {
    if (!element || element.dataset.asgBuilt === "true") return;
    element.dataset.asgBuilt = "true";
    // Same glyph as icons/icon*.svg, drawn as an outline so the state
    // colour can drive it without swapping assets. The surrounding
    // geometry (grid + three tilted rings + core) supplies real 3D depth.
    element.innerHTML =
      '<div class="ring-scene">' +
        '<div class="ring-grid"></div>' +
        '<div class="ring-o1"></div>' +
        '<div class="ring-o2"></div>' +
        '<div class="ring-o3"></div>' +
        '<div class="ring-sweep"></div>' +
        '<div class="ring-halo"></div>' +
        '<div class="ring-core"></div>' +
        '<svg class="ring-glyph" viewBox="0 0 16 16" aria-hidden="true" focusable="false">' +
          '<path class="rg-shield" d="' + SHIELD + '"/>' +
          '<circle class="rg-key" cx="8" cy="7.9" r="2"/>' +
        '</svg>' +
      '</div>';
  }

  function setState(element, state) {
    if (!element) return;
    element.dataset.state = KNOWN_STATES.indexOf(state) === -1 ? "unknown" : state;
  }

  return { build, setState };
})();

window.ASGField = ASGField;
window.ASGRing = ASGRing;
