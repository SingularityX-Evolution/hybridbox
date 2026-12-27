// Pictures: parts, stages, labels with leader lines, and the loop that draws them.
import { openContext, buildProgram, programsReady, setUniforms, buildMesh, buildPoints, buildTarget, dropTarget, buildCopy, buildTexture, aimCamera, placeMatrix } from './gl.js';
import { rimmed, small } from './shapes.js';
import { MAXB, vert, resinFrag, metalFrag, shadowFrag, blurFrag, quadVert, floorFrag, vapourVert, vapourFrag, sumFrag } from './shaders.js';

const shapes = {};
export const once = (name, make) => shapes[name] || (shapes[name] = make());

const query = new URLSearchParams(location.search);
const fixed = query.has('still') || query.has('dpr'); // for screenshots: always drawn, at one resolution
export const reduced = query.has('still') || matchMedia('(prefers-reduced-motion: reduce)').matches;

// 'wait' until the first drawing, then 'live', or 'still' on machines that cannot draw the pictures fast enough:
// they show pictures made in advance, one for each state, with the same names and cards.
let mode = 'wait';
export const live = () => mode === 'live';
let jump = reduced;
export const jumps = () => jump; // go from state to state at once

export const clamp = (x, a, b) => Math.min(b, Math.max(a, x));
export const mix = (a, b, t) => a + (b - a) * t;
export const damp = (a, b, speed, dt) => mix(a, b, 1 - Math.exp(-speed * dt));
export const ease = (a, b, x) => { x = clamp((x - a) / (b - a), 0, 1); return x * x * x * (x * (6 * x - 15) + 10); };
const linear = (c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
const channels = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
export const colour = (hex) => channels(hex).map(linear);

// resin: s absorbs, c is the colour of its body, d how dense the body is
export const resin = {
  green: { s: [4.6, 0.72, 1.35], c: [0, 0.3, 0.19], d: 0.5 },
  aqua: { s: [1.9, 0.08, 0.17], c: [0.05, 0.86, 0.8], d: 0.5 },
  amber: { s: [0.01, 0.8, 5.2], c: [1.55, 0.46, 0], d: 0.42 },
  cherry: { s: [0.1, 6.4, 2.6], c: [1.15, 0.008, 0.13], d: 0.9 },
  clear: { s: [0.13, 0.06, 0.05], c: [0.9, 0.95, 1], d: 0.02 },
  citron: { s: [0.12, 0.1, 5.4], c: [1.15, 0.98, 0], d: 1.6 },
  cobalt: { s: [5.2, 2.6, 0.06], c: [0.04, 0.14, 1.25], d: 0.9 },
};
export const metal = { alu: [0.7, 0.715, 0.735], pale: [0.8, 0.81, 0.82], graphite: [0.085, 0.095, 0.105], steel: [0.62, 0.64, 0.66], gold: [0.86, 0.62, 0.26] };

let gl = null, programs = null, marks = null, quad = null, floorMesh = null, drops = null, marksTexture = null;
let poolW = 0, poolH = 0;
const phone = matchMedia('(max-width: 700px)').matches;
// scale: device pixels per CSS pixel while something moves, never under 1. A picture at rest is always drawn at full.
const full = query.has('dpr') ? Number(query.get('dpr')) || 1 : query.has('still') ? 1 : Math.min(devicePixelRatio || 1, phone ? 2.5 : 2);
const least = Math.min(1, full);
let scale = full;
const SAMPLES = Number(query.get('aa')) || 16; // pictures added up for one at rest

// ── names printed on the parts ──
const SHEET = phone ? 2048 : 4096, ROW = SHEET / 16;
const MARKS = ['root image', 'writable layer', '/workspace', 'secrets', 'studio', 'mac-mini', 'system disk', 'hbx daemon', 'encrypted', 'blank', 'snapshot store', 'clients', 'transport', 'control plane', 'compute nodes', 'snapshots', '#terminal', '#console', '#key', '#lines'];
const markWidth = {};
const cell = (i) => [i > 14 ? SHEET * 0.54 : ROW * 0.1, (i % 15) * ROW];
// small drawings: what a screen shows, a key, the lines of a ledger
const DRAWN = {
  '#terminal': [1.78, (ctx, u) => { ctx.font = u * 0.108 + 'px "Cast Mono"'; ['$ hbx create research \\', '    --egress offline', '$ hbx exec research --', '  python3 -m unittest', '  OK', '$'].forEach((text, i) => ctx.fillText(text, u * 0.02, u * (0.16 + i * 0.15))); ctx.fillRect(u * 0.18, u * 0.84, u * 0.06, u * 0.1); }],
  '#console': [2.76, (ctx, u) => { for (let i = 0; i < 5; i++) ctx.fillRect(u * 0.04, u * (0.1 + i * 0.17), u * (i ? 0.4 : 0.5), u * 0.05); ctx.fillRect(u * 0.62, 0, u * 0.012, u); for (let r = 0; r < 4; r++) { ctx.fillRect(u * 0.74, u * (0.12 + r * 0.22), u * 0.07, u * 0.07); for (let c = 0; c < 3; c++) ctx.fillRect(u * (0.9 + c * 0.6), u * (0.13 + r * 0.22), u * (0.44 - ((r + c) % 3) * 0.1), u * 0.045); if (r) ctx.fillRect(u * 0.74, u * (0.05 + r * 0.22), u * 1.94, u * 0.008); } }],
  '#key': [1, (ctx, u) => { ctx.lineWidth = u * 0.085; ctx.strokeStyle = '#fff'; ctx.beginPath(); ctx.arc(u * 0.33, u * 0.5, u * 0.16, 0, 7); ctx.stroke(); ctx.fillRect(u * 0.48, u * 0.458, u * 0.36, u * 0.085); ctx.fillRect(u * 0.66, u * 0.5, u * 0.07, u * 0.16); ctx.fillRect(u * 0.77, u * 0.5, u * 0.07, u * 0.13); }],
  '#lines': [1.35, (ctx, u) => { for (let r = 0; r < 7; r++) { ctx.fillRect(u * 0.06, u * (0.08 + r * 0.13), u * (r ? 0.62 - (r % 3) * 0.09 : 0.4), u * 0.035); ctx.fillRect(u * 1.02, u * (0.08 + r * 0.13), u * (0.2 + (r % 2) * 0.05), u * 0.035); } }],
};
function printMarks() {
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = SHEET;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#000';
  ctx.fillRect(0, 0, SHEET, SHEET);
  ctx.fillStyle = '#fff';
  MARKS.forEach((text, i) => {
    const [x, y] = cell(i);
    if (DRAWN[text]) { const [wide, draw] = DRAWN[text]; ctx.save(); ctx.translate(x, y); draw(ctx, ROW * 0.96); ctx.restore(); markWidth[text] = wide * ROW * 0.96; return; }
    ctx.font = ROW * 0.6875 + 'px "Cast Wide"';
    ctx.fillText(text, x + ROW * 0.08, y + ROW * 0.75);
    markWidth[text] = ctx.measureText(text).width + ROW * 0.16;
  });
  return canvas;
}
const markArea = (text) => { const [x, y] = cell(MARKS.indexOf(text)); return [x / SHEET, 1 - (y + ROW) / SHEET, markWidth[text] / SHEET, ROW / SHEET]; };

// ── one solid ──
const meshes = new Map();
const meshFor = (shape) => { if (!meshes.has(shape)) meshes.set(shape, buildMesh(gl, shape)); return meshes.get(shape); };

export class Part {
  constructor(stage, shape, half, options = {}) {
    Object.assign(this, { half, r: 0.3, x: 0, y: 0, z: 0, yaw: 0, tilt: 0, sx: 1, sy: 1, solid: true, ghost: false, visible: true, thin: 1, seal: 0, fade: 1, resin: null, metal: null }, options);
    this.shape = shape;
    this.u = {
      uId: 0, uRough: options.rough ?? (options.metal ? 0.34 : 0.03), uFade: 1, uDecal: [0, 0, 0, 0], uDecalPos: [0, 0, 0, 0], uDecalCol: [1, 1, 1, 0.92],
      uDissolve: 0, uHot: 0, uGlow: 0, uSteps: options.steps ?? 3, uSeal: 0, uMode: options.mode || 0, uCut: 0, uFill: 0, uCh: [-9, -9, -9, 0], uChA: 0, uChCol: resin.cobalt.s,
      uYaw: [1, 0], uCyl: [0, 0, 0, 0], uTick: options.tick || 0, uKeys: [0, 0, 0, 0], uAlb: options.metal || [1, 1, 1],
    };
    if (options.mark) {
      const [text, x, y, height, onTop, ink] = options.mark;
      this.u.uDecal = markArea(text);
      this.u.uDecalPos = [x, y, (height * markWidth[text]) / ROW, onTop]; // 1: on top, 0: front and sides, -1: front only
      if (ink) this.u.uDecalCol = [...ink, 0.95];
    }
    stage.parts.push(this);
  }
  set(values) { Object.assign(this, values); return this; }
  matrix() { return placeMatrix(this.x, this.y, this.z, this.yaw, this.tilt, this.sx, this.sy); }
  // distance along a ray to this part's box, or null
  hit({ from, way }, grow = 0) {
    const m = this.matrix();
    let near = 0, far = Infinity;
    for (let i = 0; i < 3; i++) {
      const [a, b, c] = [m[i * 4], m[i * 4 + 1], m[i * 4 + 2]], size = a * a + b * b + c * c, half = this.half[i] + grow / Math.sqrt(size);
      const o = (a * (from[0] - m[12]) + b * (from[1] - m[13]) + c * (from[2] - m[14])) / size, d = (a * way[0] + b * way[1] + c * way[2]) / size;
      if (Math.abs(d) < 1e-9) { if (Math.abs(o) > half) return null; continue; }
      const t0 = (-half - o) / d, t1 = (half - o) / d;
      near = Math.max(near, Math.min(t0, t1)); far = Math.min(far, Math.max(t0, t1));
      if (near > far) return null;
    }
    return near;
  }
  corners() {
    const m = this.matrix(), out = [];
    for (const i of [-1, 1]) for (const j of [-1, 1]) for (const k of [-1, 1]) { const [x, y, z] = [i * this.half[0], j * this.half[1], k * this.half[2]]; out.push([m[0] * x + m[4] * y + m[8] * z + m[12], m[1] * x + m[5] * y + m[9] * z + m[13], m[2] * x + m[6] * y + m[10] * z + m[14]]); }
    return out;
  }
}

// ── small fittings that go with a larger part: screws, ports, lamps ──
const LAMP = { metal: [0.25, 0.95, 0.55], rough: 0.8 };
export class Details {
  // items: [shape, half, look, x, y, z], measured from the middle of the larger part
  constructor(stage, items) { this.items = items.map(([shape, half, look, x, y, z, more = {}]) => ({ part: new Part(stage, shape, half, { solid: false, r: 0.004, ...look }), x, y, z, more })); }
  place({ x, y, z, yaw = 0, size = 1, visible = true, fade = 1 }) {
    const c = Math.cos(yaw), s = Math.sin(yaw);
    for (const { part, more, ...at } of this.items) part.set({ visible, fade, yaw, sx: size, sy: size, x: x + (c * at.x + s * at.z) * size, y: y + at.y * size, z: z + (c * at.z - s * at.x) * size, ...more });
  }
}
export const screw = (x, y, z, r = 0.05) => [[once('screw' + r, () => rimmed(r, 0.012, 0.16, 0.45)), [r, 0.012, r], { metal: metal.steel, rough: 0.25 }, x, y, z], [once('socket' + r, () => small(r * 0.5, 0.003, r * 0.5, r * 0.22, 0.001)), [r * 0.5, 0.003, r * 0.5], { metal: [0.02, 0.022, 0.025], rough: 0.6 }, x, y + 0.0045, z]];
// a network socket or a USB socket, in a wall that faces z
export const port = (x, y, z, kind = 'net') => {
  const wide = kind === 'net' ? 0.095 : 0.07, high = kind === 'net' ? 0.072 : 0.026, round = kind === 'net' ? 0.004 : 0.004;
  const list = [[once('frame' + kind, () => small(wide, high, 0.006, round)), [wide, high, 0.006], { metal: metal.steel, rough: 0.25 }, x, y, z], [once('hole' + kind, () => small(wide - 0.016, high - 0.012, 0.007, round)), [wide, high, 0.007], { metal: [0.012, 0.013, 0.015], rough: 0.7 }, x, y, z]];
  if (kind === 'net') for (let i = 0; i < 5; i++) list.push([once('pin', () => small(0.0055, 0.018, 0.0076, 0.002, 0.001)), [0.0055, 0.018, 0.0076], { metal: metal.gold, rough: 0.3 }, x + (i - 2) * 0.022, y + high - 0.03, z]);
  else list.push([once('tongue', () => small(0.038, 0.005, 0.0078, 0.002, 0.001)), [0.038, 0.005, 0.0078], { metal: metal.steel, rough: 0.4 }, x, y, z]);
  return list;
};
export const lamp = (x, y, z, r = 0.016) => [once('lamp' + r, () => small(r, r, 0.005, 0.004)), [r, r, 0.005], LAMP, x, y, z];

// ── one picture, drawn into its own canvas in the page ──
export class Stage {
  constructor(canvas, options = {}) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.options = options;
    this.figure = canvas.closest('.picture');
    this.figure.classList.add('undrawn'); // its names wait for the first drawing
    this.parts = [];
    this.w = this.h = 0;
    this.scale = 1;
    this.visible = false;
    this.dirty = true;
    this.seen = 0;
    this.view = { az: 0, el: 0.38, px: 100, ox: 0, oy: 0, tx: 0, ty: 0.8, tz: 0 };
    this.boxes = { bp: new Float32Array(MAXB * 4), bh: new Float32Array(MAXB * 4), bc: new Float32Array(MAXB * 4), bs: new Float32Array(MAXB * 4), br: new Float32Array(MAXB) };
    this.shadow = this.shadowRaw = null; // light on the floor, finer when the picture is at rest
    this.fine = false;
    this.floorAt = [0, 0, 0, options.floor || 4];
    const bg = options.bg || '#e9edf0';
    this.common = { ...this.boxes, uN: 0, uBg: colour(bg), uBgS: channels(bg), uTurnL: 0, uLight: [0, 0], uTime: 0, uExpo: 1, uGain: options.gain || 1.1, tShadow: 0, tDecal: 1, tSrc: 0, uSamples: 56, uSeed: [0, 0], uBlur: 0.014, uShadowPx: 192, uWeight: 1, uFloor: this.floorAt, uRes: [1, 1, options.fade ?? 1, options.fadeX ?? 1] };
    this.vapour = null;
    new IntersectionObserver((entries) => { this.visible = entries[entries.length - 1].isIntersecting; if (this.visible) this.seen = 0; }, { rootMargin: '80px' }).observe(canvas);
    new IntersectionObserver((entries) => { this.near = entries[entries.length - 1].isIntersecting; }, { rootMargin: '700px' }).observe(canvas);
    new ResizeObserver(() => requestAnimationFrame(() => this.resize())).observe(canvas); // outside the observer, so that it cannot loop
  }
  resize() {
    const w = this.canvas.clientWidth, h = this.canvas.clientHeight;
    if (!w || !h) return;
    this.w = w; this.h = h;
    this.scale = Math.min(scale, 2600 / Math.max(w, h));
    if (this.layout) this.layout(w, h);
    this.dirty = true;
  }
  aim(jx = 0, jy = 0) {
    // a picture made in advance fixes the distance of the camera; then only the angle of view can fit it to the page
    const v = this.view, given = this.options.fov || 20, distance = this.at ? this.at.distance : this.h / 2 / Math.tan((given * Math.PI) / 360) / v.px;
    const fov = (Math.atan(this.h / 2 / v.px / distance) * 360) / Math.PI;
    this.camera = aimCamera({ az: v.az, el: v.el, distance, target: [v.tx, v.ty, v.tz], fov, aspect: this.w / this.h, shiftX: v.ox / this.w + jx, shiftY: v.oy / this.h + jy });
  }
  project(x, y, z) { const [a, b] = this.camera.project([x, y, z]); return [(a * 0.5 + 0.5) * this.w, (0.5 - b * 0.5) * this.h]; }
  // the line of sight through a point of the picture
  ray(px, py) {
    const { view: v, projection: p, eye } = this.camera, x = ((px / this.w) * 2 - 1 + p[8]) / p[0], y = (1 - (py / this.h) * 2 + p[9]) / p[5];
    const way = [0, 1, 2].map((i) => v[i * 4] * x + v[i * 4 + 1] * y - v[i * 4 + 2]), size = Math.hypot(...way);
    return { from: eye, way: way.map((k) => k / size) };
  }
  // list every solid part for the shader that traces light between them
  collect() {
    const { bp, bh, bc, bs, br } = this.boxes;
    let n = 0;
    for (const p of this.parts) {
      p.shown = p.visible && p.sy > 0.012 && p.fade > 0.004;
      if (!p.shown) continue;
      p.u.uFade = p.fade;
      p.u.uGlow = p.glow || 0;
      p.u.uYaw = [Math.cos(p.yaw), Math.sin(p.yaw)];
      if (!p.solid || n >= MAXB - 1) { p.u.uId = MAXB - 1; bh.set([0.01, 0.01, 0.01, 0], (MAXB - 1) * 4); bp.set([0, -50, 0, 1], (MAXB - 1) * 4); continue; }
      const i = n++;
      p.u.uId = i;
      bp.set([p.x, p.y, p.z, Math.cos(p.yaw)], i * 4);
      bh.set([p.half[0] * p.sx, p.half[1] * p.sy, p.half[2] * p.sx, Math.sin(p.yaw)], i * 4);
      br[i] = p.r * p.sx;
      if (p.metal) { bc.set([...p.metal, 2], i * 4); bs.set([0.5, 0.5, 0.5, 1], i * 4); } else {
        const m = p.resin, k = p.thin;
        bc.set([m.s[0] * k, m.s[1] * k, m.s[2] * k, 1], i * 4);
        bs.set([...m.c, p.seal ? mix(m.d, 9, p.seal) : m.d * k], i * 4);
      }
    }
    this.common.uN = n;
  }
  drawShadow(sample, samples) {
    let key = sample < 0 ? this.common.uN : NaN;
    for (let i = 0; i < this.common.uN * 4; i++) key += this.boxes.bp[i] * (i * 1.37 + 1) + this.boxes.bh[i] * (i * 2.11 + 3) + this.boxes.bs[i] * (i * 0.31 + 2);
    if (key === this.shadowKey) return;
    this.shadowKey = key;
    const target = sample < 0 ? this.shadow : fineShadow, raw = sample < 0 ? this.shadowRaw : fineShadowRaw, size = target.width;
    this.common.uSeed = sample < 0 ? [0, 0] : [spread(sample, 2), spread(sample, 5)];
    this.common.uBlur = sample < 0 ? 0.014 : 0.003 + 0.011 / Math.sqrt(samples);
    gl.disable(gl.DEPTH_TEST);
    gl.disable(gl.BLEND);
    gl.viewport(0, 0, size, size);
    gl.bindVertexArray(quad.array);
    gl.activeTexture(gl.TEXTURE0);
    gl.bindFramebuffer(gl.FRAMEBUFFER, raw.frame);
    gl.bindTexture(gl.TEXTURE_2D, null);
    gl.useProgram(programs.shadow.program);
    setUniforms(gl, programs.shadow, this.common);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    gl.bindFramebuffer(gl.FRAMEBUFFER, target.frame);
    gl.bindTexture(gl.TEXTURE_2D, raw.texture);
    gl.useProgram(programs.blur.program);
    setUniforms(gl, programs.blur, this.common);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    gl.bindFramebuffer(gl.FRAMEBUFFER, null);
  }
  // Draws the picture into the shared context.
  // sample >= 0 moves the picture by a part of a pixel and the lamps by a little: many of these add up to a clean one.
  draw(time, W, H, sample = -1, samples = 1) {
    if (!this.shadow) { this.shadow = buildTarget(gl, 192); this.shadowRaw = buildTarget(gl, 192); }
    const fine = sample >= 0;
    this.aim(fine ? (spread(sample, 2) - 0.5) / W : 0, fine ? (spread(sample, 3) - 0.5) / H : 0);
    this.collect();
    this.common.uTime = time;
    this.common.uLight = fine ? [(spread(sample, 5) - 0.5) * 0.05, (spread(sample, 7) - 0.5) * 0.05] : [0, 0];
    this.drawShadow(sample, samples);
    this.common.uShadowPx = fine ? fineShadow.width : this.shadow.width;
    roomFor(W, H);
    this.common.uRes[0] = W; this.common.uRes[1] = H;
    const camera = { viewMatrix: this.camera.view, projectionMatrix: this.camera.projection, cameraPosition: this.camera.eye, uWallN: this.camera.forward };
    gl.viewport(0, 0, W, H);
    gl.clearColor(0, 0, 0, 0);
    gl.depthMask(true);
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.enable(gl.DEPTH_TEST);
    gl.activeTexture(gl.TEXTURE1);
    gl.bindTexture(gl.TEXTURE_2D, marksTexture);
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, fine ? fineShadow.texture : this.shadow.texture);
    gl.depthMask(false);
    gl.useProgram(programs.floor.program);
    const f = this.floorAt;
    setUniforms(gl, programs.floor, this.common, camera, { modelMatrix: placeMatrix(f[1], f[0], f[2], 0, 0, f[3], 1), uFade: 1 });
    gl.bindVertexArray(floorMesh.array);
    gl.drawElements(gl.TRIANGLES, floorMesh.count, gl.UNSIGNED_SHORT, 0);
    gl.depthMask(true);
    for (const program of [programs.metal, programs.resin]) {
      let first = true;
      for (const p of this.parts) {
        if (!p.shown || p.ghost || !p.shape || (p.metal ? programs.metal : programs.resin) !== program) continue;
        gl.useProgram(program.program);
        const own = { modelMatrix: placeMatrix(p.x, p.y, p.z, p.yaw, p.tilt, p.sx, p.sy) };
        if (first) setUniforms(gl, program, this.common, camera, p.u, own); else setUniforms(gl, program, p.u, own); // the scene itself only once
        first = false;
        const mesh = meshFor(p.shape);
        gl.bindVertexArray(mesh.array);
        gl.drawElements(gl.TRIANGLES, mesh.count, gl.UNSIGNED_SHORT, 0);
      }
    }
    if (this.vapour && this.vapour.gone > 0.01 && this.vapour.gone < 0.995) {
      gl.depthMask(false);
      gl.useProgram(programs.vapour.program);
      setUniforms(gl, programs.vapour, camera, { uGone: this.vapour.gone, uAt: this.vapour.at, uPx: (this.view.px * W) / this.w });
      gl.bindVertexArray(drops.array);
      gl.drawArrays(gl.POINTS, 0, drops.count);
      gl.depthMask(true);
    }
  }
  // copies what the context holds into the canvas in the page
  show(W, H) {
    if (this.canvas.width !== W || this.canvas.height !== H) { this.canvas.width = W; this.canvas.height = H; } else this.ctx.clearRect(0, 0, W, H);
    this.ctx.drawImage(gl.canvas, 0, poolH - H, W, H, 0, 0, W, H);
  }
  // ── pictures made in advance: <img data-still="state" data-src data-at="distance scale x y width height"> ──
  // x and y are measured from the point the camera looks at, for a view of the given scale
  standIn(dt, time) {
    if (!this.dirty) return;
    const image = this.figure.querySelector('[data-still="' + this.state() + '"]');
    if (!image.ready) {
      if (image.src) return;
      image.src = image.dataset.src;
      image.decode().catch(() => {}).then(() => { image.ready = true; });
      return;
    }
    const [distance, px, x, y, w, h] = image.dataset.at.split(' ').map(Number);
    this.at = { distance };
    this.dirty = this.tick(dt, time);
    const v = this.view, k = v.px / px;
    Object.assign(image.style, { left: this.w / 2 + v.ox + x * k + 'px', top: this.h / 2 + v.oy + y * k + 'px', width: w * k + 'px', height: h * k + 'px' });
    if (this.image !== image) {
      if (this.image) this.image.classList.remove('on');
      image.classList.add('on');
      this.image = image;
      this.canvas.style.opacity = 0;
      this.reveal();
    }
  }
  reveal() { this.shown = true; this.figure.classList.remove('undrawn'); }
  render(time) {
    if (!this.w) return;
    const W = Math.round(this.w * this.scale), H = Math.round(this.h * this.scale);
    this.draw(time, W, H);
    this.show(W, H);
    this.dirty = this.fine = false;
    if (this.image) { this.image.classList.remove('on'); this.image = null; this.canvas.style.opacity = ''; }
    this.drawn = true;
    this.reveal();
  }
}

// ── a picture at rest ──
const spread = (i, base) => { let f = 1, r = 0; for (i += 1; i > 0; i = Math.floor(i / base)) { f /= base; r += f * (i % base); } return r; };
let fineShadow = null, fineShadowRaw = null, sum = null, copy = null, work = null;
function roomFor(W, H) {
  if (W <= poolW && H <= poolH) return;
  poolW = Math.max(W, poolW); poolH = Math.max(H, poolH);
  gl.canvas.width = poolW; gl.canvas.height = poolH;
  work = null;
}
// One step of adding up `SAMPLES` pictures, each a part of a pixel apart. Only the finished sum is shown.
function refine(stage, time) {
  if (!work || work.stage !== stage) {
    const k = Math.min(full, 2600 / Math.max(stage.w, stage.h)), W = Math.round(stage.w * k), H = Math.round(stage.h * k);
    roomFor(W, H);
    if (!sum || sum.width < poolW || sum.height < poolH) {
      if (sum) { dropTarget(gl, sum); gl.deleteTexture(copy); }
      sum = buildTarget(gl, poolW, poolH); copy = buildCopy(gl, poolW, poolH);
    }
    work = { stage, W, H, time, sample: 0, samples: sum.float ? SAMPLES : 1 };
  }
  const { W, H, samples, sample } = work;
  stage.draw(work.time, W, H, samples > 1 ? sample : -1, samples);
  gl.activeTexture(gl.TEXTURE0);
  gl.bindTexture(gl.TEXTURE_2D, copy);
  gl.copyTexSubImage2D(gl.TEXTURE_2D, 0, 0, 0, 0, 0, W, H);
  gl.bindFramebuffer(gl.FRAMEBUFFER, sum.frame);
  if (sample === 0) gl.clear(gl.COLOR_BUFFER_BIT);
  addUp(copy, 1 / samples, true);
  gl.bindFramebuffer(gl.FRAMEBUFFER, null);
  work.sample += 1;
  if (work.sample < samples) return;
  gl.clear(gl.COLOR_BUFFER_BIT);
  addUp(sum.texture, 1, false);
  stage.show(W, H);
  stage.fine = true;
  stage.canvas.dataset.samples = samples;
  work = null;
}
function addUp(texture, uWeight, onTop) {
  gl.disable(gl.DEPTH_TEST);
  if (onTop) { gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE); } else gl.disable(gl.BLEND);
  gl.bindTexture(gl.TEXTURE_2D, texture);
  gl.useProgram(programs.sum.program);
  setUniforms(gl, programs.sum, { uWeight, tSrc: 0 });
  gl.bindVertexArray(quad.array);
  gl.drawArrays(gl.TRIANGLES, 0, 3);
}

// ── labels tied to points of the object ──
export class Labels {
  // items: { el, at() -> [x, y, z], show() -> boolean }
  constructor(stage, svg, items) {
    this.stage = stage;
    this.items = items.map((item) => {
      const group = document.createElementNS('http://www.w3.org/2000/svg', 'g');
      const line = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      dot.setAttribute('r', '2.6');
      group.append(line, dot);
      svg.append(group);
      return { ...item, group, line, dot, alpha: 0 };
    });
  }
  settled() { return this.items.every((i) => Math.abs(i.alpha - (i.show() ? 1 : 0)) < 0.01); }
  // plain names in a row, without lines
  row() { for (const { el, show } of this.items) { el.style.transform = el.style.opacity = el.style.visibility = ''; el.hidden = !show(); } }
  update(dt, column, { gap = 8, top = 0, bottom = 1e4, head = 0 } = {}) {
    const shown = [];
    for (const item of this.items) {
      const target = item.show() ? 1 : 0;
      item.el.hidden = false;
      item.alpha = reduced ? target : damp(item.alpha, target, 9, dt);
      item.el.style.opacity = item.group.style.opacity = item.alpha.toFixed(3);
      item.el.style.visibility = item.alpha < 0.04 ? 'hidden' : '';
      if (item.gone && item.gone()) item.group.style.opacity = 0; // the part is not there: no line
      if (item.alpha < 0.02 && !target) continue;
      item.p = this.stage.project(...item.at());
      item.height = item.el.offsetHeight;
      item.y = item.p[1] + (head ? item.height / 2 - head : 0);
      shown.push(item);
    }
    shown.sort((a, b) => a.p[1] - b.p[1]);
    for (let pass = 0; pass < 6; pass++) for (let i = 1; i < shown.length; i++) {
      const need = (shown[i - 1].height + shown[i].height) / 2 + gap, have = shown[i].y - shown[i - 1].y;
      if (have < need) { shown[i - 1].y -= (need - have) / 2; shown[i].y += (need - have) / 2; }
    }
    if (shown.length) {
      const first = shown[0], last = shown[shown.length - 1];
      const down = Math.max(0, top - (first.y - first.height / 2));
      shown.forEach((i) => { i.y += down; });
      const up = Math.max(0, last.y + last.height / 2 - bottom);
      shown.forEach((i) => { i.y -= up; });
    }
    for (const item of shown) {
      const [x, y] = item.p, to = head ? item.y - item.height / 2 + head : item.y, bend = column - 12 - Math.min(22, Math.abs(to - y) * 0.6);
      item.el.style.transform = 'translate(' + column.toFixed(1) + 'px,' + (item.y - item.height / 2).toFixed(1) + 'px)';
      item.line.setAttribute('d', 'M' + x.toFixed(1) + ' ' + y.toFixed(1) + 'L' + Math.max(bend, x).toFixed(1) + ' ' + y.toFixed(1) + 'L' + (column - 7).toFixed(1) + ' ' + to.toFixed(1));
      item.dot.setAttribute('cx', x.toFixed(1));
      item.dot.setAttribute('cy', y.toFixed(1));
    }
  }
}

// ── short labels that stand above or below a point ──
export class Tags {
  // items: { el, at() -> [x, y, z], show() -> boolean, dy }
  constructor(stage, items) { this.stage = stage; this.items = items.map((item) => ({ show: () => true, dy: 0, alpha: 0, ...item })); }
  settled() { return this.items.every((i) => Math.abs(i.alpha - (i.show() ? 1 : 0)) < 0.01); }
  update(dt) {
    for (const item of this.items) {
      const target = item.show() ? 1 : 0;
      item.alpha = reduced ? target : damp(item.alpha, target, 9, dt);
      item.el.style.opacity = item.alpha.toFixed(3);
      item.el.style.visibility = item.alpha < 0.04 ? 'hidden' : '';
      const [x, y] = this.stage.project(...item.at()), half = item.el.offsetWidth / 2;
      item.el.style.transform = 'translate(' + (clamp(x, half + 6, Math.max(half, this.stage.w - half - 6)) - half).toFixed(1) + 'px,' + (y + item.dy).toFixed(1) + 'px)';
    }
  }
}

// ── drawing ──
const stages = [];
export const addStage = (stage) => { stages.push(stage); stage.resize(); return stage; };

let looping = false;
const loop = () => { if (!looping) { looping = true; requestAnimationFrame(frame); } };
let last = 0, pace = 0.016, frames = 0, heavy = 0, drewLast = false, climbed = 0, topScale = full;
function frame(now) {
  requestAnimationFrame(frame);
  if (document.hidden) { last = 0; return; }
  const time = now / 1000, raw = last ? time - last : 0;
  last = time;
  if (mode !== 'live') { for (const s of stages) if (s.w && s.near) s.standIn(Math.min(0.05, raw), time); return; }
  let drew = 0, resting = null;
  for (const s of stages) {
    if (!s.w || !(s.visible || (s.busy && s.busy()))) continue;
    s.at = null;
    const moving = s.tick(Math.min(0.05, raw), time);
    if (!s.visible) continue;
    if (moving || s.dirty) {
      if (s.scaleNext || s.fine) { s.scaleNext = false; s.resize(); }
      if (work && work.stage === s) work = null;
      s.render(time);
      drew++;
    } else if (!s.fine && !resting) resting = s;
  }
  if (!drew) { const ahead = stages.find((s) => s.w && !s.drawn); if (ahead) { ahead.at = null; ahead.tick(0, time); ahead.render(time); } else if (resting) refine(resting, time); }
  if (drew && drewLast && !fixed) adapt(raw, time);
  drewLast = drew > 0;
}
// Pictures start at full resolution. A machine that cannot follow gets fewer pixels while things move, but never
// less than one for each CSS pixel. If that is still too much, it gets the pictures made in advance.
function adapt(raw, time) {
  const setScale = (next) => { scale = next; stages.forEach((s) => { s.scaleNext = true; }); };
  heavy = raw > 0.12 ? heavy + 1 : 0;
  pace = pace * 0.92 + Math.min(raw, 0.2) * 0.08;
  frames++;
  if ((frames > 30 && pace > 0.03) || heavy > 4) {
    if (time - climbed < 4) topScale = Math.max(least, scale * 0.8); // it had only just climbed: stay below
    if (scale > least) setScale(Math.max(least, scale * 0.8)); else if (pace > 0.055 || heavy > 4) goStill();
    frames = heavy = 0; pace = 0.016;
  } else if (frames > 60 && pace < 0.019 && scale < topScale - 0.01) {
    setScale(Math.min(topScale, scale * 1.25));
    climbed = time; frames = 0;
  }
}
function goStill() {
  if (mode === 'still') return;
  mode = 'still';
  jump = true;
  work = null;
  document.documentElement.dataset.render = 'still';
  stages.forEach((s) => { s.dirty = true; });
  const end = gl && gl.getExtension('WEBGL_lose_context');
  if (end) end.loseContext(); // nothing will be drawn any more
}
// Is this machine fast enough? Timed with one picture that nobody sees, a small one first.
function fastEnough() {
  const s = stages[0], timed = (k) => { const start = performance.now(); s.draw(k, Math.round(s.w * k), Math.round(s.h * k)); gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(4)); return performance.now() - start; };
  s.tick(0, 0);
  timed(0.2);
  if (timed(0.25) * 16 > 1000) return false;
  timed(1);
  return timed(0.99) < 60;
}

// Prepares the drawing. The pictures can be set up after this, with or without a graphics chip.
export async function openStudio() {
  gl = query.has('nogl') ? null : openContext(fixed);
  if (!gl) return;
  programs = {
    resin: buildProgram(gl, vert, resinFrag), metal: buildProgram(gl, vert, metalFrag), floor: buildProgram(gl, vert, floorFrag),
    shadow: buildProgram(gl, quadVert, shadowFrag), blur: buildProgram(gl, quadVert, blurFrag), sum: buildProgram(gl, quadVert, sumFrag), vapour: buildProgram(gl, vapourVert, vapourFrag),
  };
  await Promise.all(['44px "Cast Wide"', '44px "Cast Mono"'].map((font) => document.fonts.load(font).catch(() => {})));
  marks = printMarks();
}
// The driver is busy with the programs until here, and any call would have to wait for it.
function prepare() {
  marksTexture = buildTexture(gl, marks);
  fineShadow = buildTarget(gl, 384);
  fineShadowRaw = buildTarget(gl, 384);
  quad = buildPoints(gl, new Float32Array([-1, -1, 3, -1, -1, 3]), 2);
  floorMesh = buildMesh(gl, { position: new Float32Array([-1, 0, -1, -1, 0, 1, 1, 0, 1, 1, 0, -1]), normal: new Float32Array([0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0]), index: new Uint16Array([0, 1, 2, 0, 2, 3]) });
  const seeds = new Float32Array(70 * 4);
  const noise = (i, k) => { const v = Math.sin(i * 12.9898 + k * 78.233) * 43758.5453; return v - Math.floor(v); };
  for (let i = 0; i < 70; i++) seeds.set([noise(i, 1) * 1.8 - 0.9, noise(i, 2) * 1.8 - 0.9, noise(i, 3), noise(i, 4)], i * 4);
  drops = buildPoints(gl, seeds, 4);
  gl.canvas.addEventListener('webglcontextlost', (event) => { event.preventDefault(); goStill(); });
}
export async function startStudio() {
  document.documentElement.dataset.render = gl ? 'webgl' : 'still';
  if (!gl) { goStill(); loop(); return; }
  // some drivers need seconds to get ready: show the pictures made in advance until then
  const late = setTimeout(() => { jump = true; loop(); }, fixed ? 1e6 : 600);
  try { await programsReady(gl, Object.values(programs)); prepare(); } catch (error) { console.warn('The 3D pictures are off:', error.message); goStill(); }
  if (mode !== 'still' && !fixed && !fastEnough()) goStill();
  clearTimeout(late);
  if (mode === 'wait') { mode = 'live'; jump = reduced; stages.forEach((s) => { s.dirty = true; }); }
  loop();
}
