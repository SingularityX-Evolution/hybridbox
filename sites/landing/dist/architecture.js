// "The whole system in five layers": the parts of Hybridbox as a stack that can be pulled apart.
import { put } from './language.js';
import { Part, Stage, Labels, once, port, lamp, screw, metal, resin, colour, reduced, jumps, live, ease, mix, damp, clamp } from './scene.js';
import { Explainer } from './explain.js';
import { plain, small, rimmed, housing } from './shapes.js';

const NAMES = ['clients', 'transport', 'control', 'compute', 'snapshots']; // top to bottom
const X = 2.62, Z = 1.04, T = 0.15; // half size of a slab
const PIGMENT = [
  { s: [5, 0.25, 0.5], c: [0.02, 0.72, 0.66], d: 2.2 }, { s: [1.7, 1.35, 1.0], c: [0.42, 0.5, 0.56], d: 2 }, { s: [9, 5, 0.3], c: [0.02, 0.08, 0.95], d: 4 }, { s: [12, 1.7, 3.4], c: [0, 0.3, 0.19], d: 2.6 }, { s: [0.05, 2.2, 12], c: [1.4, 0.42, 0], d: 2.4 },
];
export class ArchitecturePicture {
  constructor(root) {
    const stage = new Stage(root.querySelector('canvas'), { floor: 6, gain: 1.15, fov: 18 });
    this.stage = stage;
    this.groups = NAMES.map(() => []);
    const slab = plain(X, T, Z, 0.26, 0.024);
    this.found = {}; // the parts of every thing that can be pointed at
    this.slabs = NAMES.map((name, i) => { this.as = name; return this.add(i, new Part(stage, slab, [X, T, Z], { resin: PIGMENT[i], r: 0.26, rough: 0.04, steps: 0 }), 0, -T, 0); });
    this.clients(); this.transport(); this.control(); this.compute(); this.snapshots();
    this.goal = { open: 1, pick: -1, turn: 0.3, step: 0, hot: [] };
    this.now = { open: reduced ? 1 : 0, pick: NAMES.map(() => 0), hot: NAMES.map(() => 0), dim: NAMES.map(() => 0), turn: 0.3, run: 1, research: 1 };
    this.y = NAMES.map(() => 0);
    const items = [...root.querySelectorAll('[data-layer]')];
    this.items = items;
    this.lines = root.querySelector('.lines');
    this.labels = new Labels(stage, this.lines, items.map((el, i) => ({ el, at: () => this.edge(i), show: () => true })));
    this.path = root.querySelector('.path');
    this.route = { past: [], line: [] };
    stage.layout = (w, h) => { this.narrow = matchMedia('(max-width: 700px)').matches; };
    stage.tick = (dt) => this.tick(dt);
    stage.state = () => { this.goal.turn = 0.3; this.goal.pick = -1; return this.goal.open < 0.5 ? 'closed' : 'open'; };
    const things = {};
    for (const id of ['laptop', 'browser', 'daemon', 'grant', 'relay', 'tunnel', 'server', 'db', 'ledger', 'linux', 'sandbox', 'pool', 'mac', 'chunks', 'store']) things[id] = { name: 'n_' + id, text: 'x_' + id, parts: this.found[id] };
    NAMES.forEach((id, i) => { things[id] = { name: 'arch_' + id, text: 'x_' + id, parts: [this.slabs[i]], el: items[i].querySelector('button'), beside: true }; });
    this.explain = new Explainer(root.querySelector('.scene'), stage, things, {
      turn: (dx) => { this.goal.turn = clamp(this.goal.turn - dx * 0.005, -0.75, 0.85); stage.dirty = true; },
      onChange: (id, by) => { this.goal.pick = by === 'label' && live() ? NAMES.indexOf(id) : -1; }, // a layer comes forward when its name is chosen
    });
  }
  add(layer, part, x, y, z, more = {}) { part.home = [x, y, z]; part.set(more); this.groups[layer].push(part); (this.found[this.as] ||= []).push(part); return part; }
  box(layer, half, look, x, z, more = {}) { return this.add(layer, new Part(this.stage, look.shape || plain(...half, look.r ?? 0.06, look.b ?? 0.014), half, { rough: 0.3, r: 0.06, ...look }), x, more.y ?? half[1], z, more); }
  // fittings on an object of a layer: the same screws, sockets and lamps as on the machines
  fit(layer, x, z, items, size = 1) { for (const [shape, half, look, dx, dy, dz, more = {}] of items) this.add(layer, new Part(this.stage, shape, half, { solid: false, r: 0.004, ...look, sx: size, sy: size }), x + dx * size, dy * size, z + dz * size, more); }
  clients() {
    const tilt = Math.PI / 2 - 0.26, dark = { metal: [0.05, 0.055, 0.06], rough: 0.5 };
    this.as = 'laptop';
    this.box(0, [0.46, 0.026, 0.32], { metal: metal.pale, r: 0.06, b: 0.008 }, -1.75, 0.1).u.uKeys = [0, -0.06, 0.38, 0.17];
    this.box(0, [0.46, 0.012, 0.3], { metal: metal.pale, solid: false, r: 0.05, b: 0.006 }, -1.75, -0.29, { y: 0.32, tilt });
    this.box(0, [0.44, 0.004, 0.28], { metal: metal.graphite, solid: false, r: 0.035, b: 0.002, rough: 0.12, mark: ['#terminal', -0.4, -0.235, 0.46, 1, colour('#ffc79a')] }, -1.75, -0.277, { y: 0.322, tilt });
    this.fit(0, -1.75, 0.1, [[small(0.36, 0.013, 0.013, 0.012, 0.004), [0.36, 0.013, 0.013], dark, 0, 0.04, -0.315], [small(0.07, 0.003, 0.008, 0.007, 0.001), [0.07, 0.003, 0.008], { metal: [0.4, 0.41, 0.42], rough: 0.3 }, 0, 0.0505, 0.314]]);
    this.as = 'browser';
    // a browser window on a screen
    this.box(0, [0.17, 0.012, 0.13], { metal: metal.pale, solid: false, r: 0.03, b: 0.006 }, 0.05, -0.12);
    this.box(0, [0.035, 0.1, 0.02], { metal: metal.pale, solid: false, r: 0.012, b: 0.004 }, 0.05, -0.18);
    this.box(0, [0.5, 0.235, 0.022], { metal: metal.pale, r: 0.02, b: 0.01 }, 0.05, -0.12, { y: 0.36 });
    this.box(0, [0.478, 0.213, 0.003], { metal: [0.045, 0.05, 0.055], solid: false, r: 0.003, b: 0.001, rough: 0.15 }, 0.05, -0.0975, { y: 0.36 });
    this.box(0, [0.468, 0.176, 0.003], { metal: [0.92, 0.93, 0.93], solid: false, r: 0.003, b: 0.001, rough: 0.6, mark: ['#console', -0.455, -0.16, 0.33, 0, colour('#101415')] }, 0.05, -0.0945, { y: 0.333 });
    this.box(0, [0.18, 0.008, 0.003], { metal: [0.5, 0.52, 0.53], solid: false, r: 0.003, b: 0.001, rough: 0.6 }, -0.1, -0.0935, { y: 0.54 });
    this.as = 'daemon';
    // the daemon: a small box with sockets and a lamp
    this.box(0, [0.36, 0.13, 0.28], { metal: metal.graphite, r: 0.08, shape: housing(0.36, 0.13, 0.28, 0.08, 0.014, 0.08) }, 1.75, 0);
    this.fit(0, 1.75, 0, [...port(-0.16, 0.115, 0.281), ...port(0.04, 0.115, 0.281), lamp(0.2, 0.115, 0.281, 0.014), [rimmed(0.1, 0.014, 0.12, 0.4), [0.1, 0.014, 0.1], { metal: metal.gold, rough: 0.2 }, 0, 0.274, 0]]);
  }
  transport() {
    const tilt = Math.PI / 2 - 0.3, face = 0.034 * 0.72 + 0.002;
    this.as = 'grant';
    this.add(1, new Part(this.stage, rimmed(0.25, 0.034, 0.1, 0.28), [0.25, 0.034, 0.25], { metal: metal.gold, solid: false, r: 0.249, rough: 0.2 }), -1.75, 0.27, 0, { tilt });
    this.box(1, [0.2, 0.002, 0.2], { metal: metal.gold, solid: false, r: 0.199, b: 0.0005, rough: 0.26, mark: ['#key', -0.17, -0.17, 0.34, 1, colour('#4a3208')] }, -1.75, Math.sin(tilt) * face, { y: 0.27 + Math.cos(tilt) * face, tilt });
    this.box(1, [0.21, 0.03, 0.13], { metal: metal.steel, solid: false, r: 0.04, b: 0.01 }, -1.75, 0);
    this.as = 'relay';
    this.box(1, [0.42, 0.24, 0.28], { metal: metal.graphite, r: 0.06, shape: housing(0.42, 0.24, 0.28, 0.06, 0.014, 0.16) }, 0.05, -0.05).u.uKeys = [0.3, 0, 0, -1];
    this.fit(1, 0.05, -0.05, [...port(-0.24, 0.1, 0.281), ...port(-0.04, 0.1, 0.281), ...port(0.16, 0.1, 0.281), lamp(0.32, 0.1, 0.281, 0.014), ...[[0.35, 0.21], [-0.35, 0.21], [0.35, -0.21], [-0.35, -0.21]].flatMap(([x, z]) => screw(x, 0.482, z, 0.026))]);
    this.as = 'tunnel';
    this.tube = this.box(1, [0.62, 0.085, 0.085], { resin: { s: [0.3, 0.3, 0.3], c: [0.9, 0.94, 0.97], d: 1.2 }, r: 0.08, mode: 4, rough: 0.02 }, 1.62, 0, { y: 0.17 });
    for (const [x, way] of [[1.0, 1], [2.24, -1]]) {
      this.box(1, [0.05, 0.15, 0.14], { metal: metal.steel, solid: false, r: 0.04 }, x, 0, { y: 0.15 });
      this.box(1, [0.02, 0.115, 0.115], { metal: metal.pale, solid: false, r: 0.015, b: 0.008 }, x + way * 0.068, 0, { y: 0.17 });
      this.box(1, [0.009, 0.1, 0.1], { metal: [0.05, 0.055, 0.06], solid: false, r: 0.007, b: 0.003 }, x + way * 0.096, 0, { y: 0.17 });
    }
  }
  control() {
    this.as = 'server';
    // two servers, each with four drives and a lamp for each
    for (const [i, y] of [[0, 0.118], [1, 0.362]]) {
      this.box(2, [0.5, 0.115, 0.34], { metal: metal.pale, solid: !i, r: 0.035, b: 0.01 }, -1.7, -0.05, { y });
      this.fit(2, -1.7, -0.05, [
        [once('panel', () => small(0.47, 0.09, 0.004, 0.003)), [0.47, 0.09, 0.004], { metal: [0.07, 0.075, 0.08], rough: 0.4 }, 0, y, 0.34],
        ...[0, 1, 2, 3].flatMap((k) => [
          [once('drive', () => small(0.094, 0.066, 0.008, 0.006, 0.003)), [0.094, 0.066, 0.008], { metal: metal.steel, rough: 0.3 }, -0.345 + k * 0.205, y, 0.346],
          [once('grip', () => small(0.07, 0.007, 0.01, 0.006, 0.002)), [0.07, 0.007, 0.01], { metal: [0.05, 0.055, 0.06], rough: 0.5 }, -0.345 + k * 0.205, y - 0.038, 0.348],
          lamp(-0.415 + k * 0.205, y + 0.042, 0.352, 0.007),
        ]),
        [once('power', () => small(0.016, 0.016, 0.008, 0.007, 0.002)), [0.016, 0.016, 0.008], { metal: metal.steel, rough: 0.2 }, 0.44, y + 0.03, 0.342], lamp(0.44, y - 0.03, 0.343, 0.008),
      ]);
    }
    this.fit(2, -1.7, -0.05, [[0.43, 0.27], [-0.43, 0.27], [0.43, -0.27], [-0.43, -0.27]].flatMap(([x, z]) => screw(x, 0.478, z, 0.026)));
    this.as = 'db';
    // the database: three platters
    this.box(2, [0.32, 0.25, 0.32], { metal: metal.steel, ghost: true, r: 0.319 }, 0.05, -0.05);
    for (const i of [0, 1, 2]) {
      this.add(2, new Part(this.stage, once('platter', () => rimmed(0.32, 0.068, 0.07, 0.22)), [0.32, 0.068, 0.32], { metal: metal.steel, solid: false, r: 0.319, rough: 0.22 }), 0.05, 0.072 + i * 0.166, -0.05);
      this.box(2, [0.285, 0.014, 0.285], { metal: [0.1, 0.11, 0.12], solid: false, r: 0.284, b: 0.003 }, 0.05, -0.05, { y: 0.155 + i * 0.166, visible: i < 2 });
      this.fit(2, 0.05, -0.05, [lamp(0, 0.072 + i * 0.166, 0.32, 0.01)]);
    }
    this.box(2, [0.09, 0.012, 0.09], { metal: metal.gold, solid: false, r: 0.089, b: 0.004 }, 0.05, -0.05, { y: 0.462 });
    this.as = 'ledger';
    // the ledger: sheets, the last one written on
    this.box(2, [0.36, 0.11, 0.26], { metal: metal.pale, ghost: true, r: 0.02 }, 1.75, -0.05);
    for (const i of [0, 1, 2, 3, 4, 5, 6]) this.box(2, [0.36, 0.011, 0.26], { metal: i === 6 ? [0.93, 0.68, 0.1] : [0.9, 0.9, 0.88], solid: false, r: 0.012, b: 0.003, rough: 0.6, mark: i === 6 ? ['#lines', -0.3, -0.22, 0.44, 1, colour('#2b1c00')] : undefined }, 1.75 + (i % 2) * 0.022, -0.05, { y: 0.014 + i * 0.033, yaw: (i - 3) * 0.035 });
  }
  // the same five-part sandbox as in the rest of the page, small
  sandbox(x, z, base) {
    const size = 0.3, sizes = [[0.075, resin.green], [0.034, resin.aqua], [0.085, resin.amber], [0.03, resin.cherry]];
    let y = base;
    return sizes.map(([half, look]) => { const part = this.box(3, [size, half, size], { resin: { ...look, d: look.d * 2 }, r: 0.09, b: 0.012, rough: 0.03 }, x, z, { y: y + half }); y += half * 2 + 0.008; return part; });
  }
  compute() {
    this.as = 'linux';
    this.box(3, [1.14, 0.085, 0.66], { metal: metal.graphite, r: 0.08, rough: 0.38 }, -1.28, 0.02).u.uKeys = [0.62, 0, 0, -1];
    this.fit(3, -1.28, 0.02, [...port(0.78, 0.085, 0.661), ...port(0.96, 0.085, 0.661), ...[[1.04, 0.56], [-1.04, 0.56], [1.04, -0.56], [-1.04, -0.56]].flatMap(([x, z]) => screw(x, 0.172, z, 0.03))]);
    this.as = 'mac';
    this.fit(3, 1.72, 0.02, [...port(0.2, 0.085, 0.621, 'usb'), ...port(0.38, 0.085, 0.621, 'usb')]);
    this.box(3, [0.62, 0.085, 0.62], { metal: metal.pale, r: 0.2, b: 0.03, rough: 0.42 }, 1.72, 0.02);
    this.as = 'sandbox';
    this.research = this.sandbox(-1.98, 0.02, 0.175);
    this.sandbox(1.72, 0.02, 0.175);
    this.as = 'pool';
    for (const x of [-1.16, -0.5]) this.box(3, [0.26, 0.2, 0.26], { resin: { s: [0.3, 0.2, 0.16], c: [0.85, 0.93, 0.96], d: 0.5 }, r: 0.08, b: 0.02 }, x, 0.02, { y: 0.375 });
  }
  snapshots() {
    this.as = 'chunks';
    for (const [x, z, w] of [[-2.05, -0.2, 0.16], [-1.62, 0.12, 0.22], [-1.3, -0.3, 0.13]]) this.box(4, [w, 0.15, 0.17], { resin: { ...resin.amber, d: 1.2 }, r: 0.03 }, x, z);
    this.as = 'store';
    this.box(4, [1.25, 0.05, 0.55], { metal: metal.alu, r: 0.1 }, 1.05, -0.12);
    for (const x of [0.25, 1.05, 1.85]) {
      this.box(4, [0.3, 0.14, 0.3], { resin: resin.amber, seal: 1, r: 0.09 }, x, -0.12, { y: 0.27 }).u.uSeal = 1;
      for (const y of [0.115, 0.425]) this.box(4, [0.32, 0.014, 0.32], { metal: metal.pale, solid: false, r: 0.1, b: 0.004 }, x, -0.12, { y });
      this.fit(4, x, -0.12, [[0.25, 0.25], [0.25, -0.25], [-0.25, 0.25], [-0.25, -0.25]].flatMap(([dx, dz]) => screw(dx, 0.44, dz, 0.022)));
    }
  }
  set(values) { Object.assign(this.goal, values); this.stage.dirty = true; }
  // draw a line through named places; the lines before it stay, thinner
  follow(points, start = false) { this.route.past = start ? [] : [...this.route.past, this.route.line]; this.route.line = points; this.now.run = points.length && !reduced ? 0 : 1; this.stage.dirty = true; }
  place(name) {
    const at = { laptop: [0, -1.75, 0.4, -0.2], browser: [0, 0.05, 0.4, 0], daemon: [0, 1.75, 0.3, 0], out: [0, 2.9, 1.05, 0], grant: [1, -1.75, 0.3, 0], relay: [1, 0.05, 0.4, 0.2], tunnel: [1, 1.62, 0.18, 0.05], server: [2, -1.7, 0.38, 0.2], db: [2, 0.05, 0.42, 0.1], ledger: [2, 1.75, 0.25, 0], research: [3, -1.98, 0.5, 0.1], mac: [3, 1.72, 0.5, 0], chunks: [4, -1.65, 0.3, 0], store: [4, 1.05, 0.42, 0.1] }[name];
    return this.point(...at);
  }
  point(layer, x, y, z) { const pick = this.now.pick[layer]; return [x, this.y[layer] + y, z + pick * 0.4]; }
  edge(i) {
    let best = null, side = -1e9;
    for (const [x, z] of [[X - 0.07, Z - 0.07], [X - 0.07, -Z + 0.07], [-X + 0.07, Z - 0.07], [-X + 0.07, -Z + 0.07]]) { const p = this.point(i, x, -T, z), at = this.stage.project(...p)[0]; if (at > side) { side = at; best = p; } }
    return best;
  }
  tick(dt) {
    const { goal, now, stage } = this, quick = jumps() ? 1e3 : 1;
    let moving = false;
    const follow = (list, key, to, speed) => { list[key] = damp(list[key], to, speed * quick, dt); if (Math.abs(list[key] - to) > 1.5e-3) moving = true; };
    follow(now, 'open', live() ? goal.open : Math.round(goal.open), 4); follow(now, 'turn', goal.turn, 9);
    const active = goal.hot; // the other layers step back
    NAMES.forEach((_, i) => { follow(now.pick, i, goal.pick === i ? 1 : 0, 7); follow(now.hot, i, goal.hot.includes(i) ? 1 : 0, 7); follow(now.dim, i, active.length && !active.includes(i) ? 1 : 0, 6); });
    const made = goal.missing ? 0 : 1;
    now.research = jumps() ? made : now.research + clamp(made - now.research, -4 * dt, 0.8 * dt);
    if (Math.abs(now.research - made) > 1e-3) moving = true;
    if (now.run < 1) { now.run = Math.min(1, now.run + dt / 1.1); moving = true; }
    const pitch = mix(0.86, 1.66, now.open) + 0.1, w = stage.w, h = stage.h, side = this.narrow ? 0 : 200;
    this.groups.forEach((parts, i) => {
      this.y[i] = 0.24 + (4 - i) * pitch;
      for (const part of parts) part.set({ x: part.home[0], y: this.y[i] + part.home[1] + (part === this.slabs[i] ? 0 : (part.glow || 0) * 0.07), z: part.home[2] + now.pick[i] * 0.4, fade: 1 - now.dim[i] * 0.66 });
      this.slabs[i].u.uHot = Math.max(now.hot[i] * 0.55, now.pick[i] * 0.35);
    });
    // the sandbox "research" is built from the bottom up when the node starts it
    this.research.forEach((part, i) => { const k = ease(i * 0.22, i * 0.22 + 0.34, now.research); part.sy = k; part.y -= part.half[1] * (1 - k); });
    this.tube.u.uFill = goal.flow ? 1 : 0.35;
    const az = now.turn, wide = 2 * (X * Math.cos(az) + Z * Math.abs(Math.sin(az))) + 0.35, tall = 4 * pitch * 0.88 + 2 * (Z * Math.cos(az) + X * Math.abs(Math.sin(az))) * 0.479 + 0.7 + T * 1.8;
    const px = Math.min((w - side) / wide, h / tall);
    Object.assign(stage.view, { px, az, el: 0.5, tx: 0, ty: 0.24 + 2 * pitch + 0.2 - T, tz: 0, ox: -side / 2, oy: 0 });
    stage.aim();
    if (this.narrow) for (const el of this.items) { el.style.transform = el.style.opacity = ''; } else this.labels.update(dt, w - side + 8, { gap: 4, top: 0, bottom: h, head: 22 });
    this.drawPath();
    if (this.explain.update(dt)) moving = true;
    if (goal.flow && !jumps()) moving = true;
    return moving || (!this.narrow && !this.labels.settled());
  }
  drawPath() {
    const [past, casing, line, dot] = this.path.children, { route, now } = this;
    this.path.style.display = route.line.length ? '' : 'none';
    const trace = (names) => names.map((name, i) => (i ? 'L' : 'M') + this.stage.project(...this.place(name)).map((v) => v.toFixed(1)).join(' ')).join('');
    if (!route.line.length) return;
    past.setAttribute('d', route.past.map(trace).join(''));
    const d = trace(route.line), run = ease(0, 1, now.run);
    for (const path of [casing, line]) { path.setAttribute('d', d); path.style.strokeDasharray = run + ' 2'; }
    const tip = line.getPointAtLength(line.getTotalLength() * run);
    dot.setAttribute('cx', tip.x); dot.setAttribute('cy', tip.y);
  }
}

// each step: the places the line passes, the layers it touches, and the word for the new state
const ROUTES = {
  request: [
    { line: ['laptop', 'server'], touch: [0, 2], thing: 'server', state: 'asked', missing: true },
    { line: ['server', 'db'], touch: [2], thing: 'db', state: 'checked', missing: true },
    { line: ['server', 'research'], touch: [3], thing: 'sandbox', state: 'started' },
    { line: ['server', 'grant', 'laptop'], touch: [1], thing: 'grant', state: 'granted' },
    { line: ['laptop', 'relay', 'research'], touch: [0, 1, 3], thing: 'sandbox', state: 'connected' },
  ],
  network: [
    { line: ['mac', 'tunnel'], touch: [3, 1], thing: 'tunnel', state: 'leaving', flow: true },
    { line: ['tunnel', 'daemon'], touch: [0], thing: 'daemon', state: 'home', flow: true },
    { line: ['daemon', 'out'], touch: [0], thing: 'daemon', state: 'online', flow: true },
  ],
  snapshot: [
    { line: ['research', 'chunks'], touch: [3, 4], thing: 'chunks', state: 'sealed' },
    { line: ['chunks', 'store'], touch: [4], thing: 'store', state: 'stored' },
    { line: ['store', 'mac'], touch: [3], thing: 'mac', state: 'restored' },
  ],
};

export function startArchitecture(root, picture) {
  const next = root.querySelector('[data-act="next"]'), result = root.querySelector('[data-result]'), apart = root.querySelector('[data-act="open"]');
  const layers = [...root.querySelectorAll('[data-layer]')];
  let route = 'request', step = 0, timer = 0;
  const touch = (list) => layers.forEach((el, i) => el.classList.toggle('changed', list.includes(i)));
  function show() {
    const steps = ROUTES[route], now = steps[step - 1];
    touch(now ? now.touch : []);
    picture.set({ hot: now ? now.touch : [], missing: Boolean(now && now.missing), flow: Boolean(now && now.flow) });
    picture.follow(now ? now.line : [], step < 2);
    picture.explain.show(now ? now.thing : null, 'auto');
    put(result, 'archR_' + route + step);
    put(next, !step ? 'archGo_' + route : step < steps.length ? 'archNext' : 'archAgain');
    root.dataset.state = 'working';
    clearTimeout(timer);
    timer = setTimeout(() => { root.dataset.state = now ? now.state : 'ready'; }, reduced || !step ? 0 : 1200);
  }
  next.addEventListener('click', () => {
    step = (step + 1) % (ROUTES[route].length + 1);
    if (step === 1) { picture.set({ open: 1 }); apart.value = 100; }
    show();
  });
  for (const input of root.querySelectorAll('[name="route"]')) input.addEventListener('change', () => { route = input.value; step = 0; show(); });
  apart.addEventListener('input', () => picture.set({ open: apart.value / 100 }));
}
