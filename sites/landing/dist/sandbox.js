// The sandbox as an object: real parts with real names, standing on a node.
import { Part, Stage, Labels, Details, once, screw, port, lamp, resin, metal, colour, ease, mix, damp, clamp, reduced, jumps } from './scene.js';
import { Explainer } from './explain.js';
import { rootGeo, writableGeo, workGeo, trayGeo, lidGeo, plain, housing, chunkRects } from './shapes.js';

// half heights of the parts
export const H = { foot: 0.035, root: 0.27, writable: 0.13, workspace: 0.32, secrets: 0.115 };
const GAP = 0.014, SYSTEM = H.root + H.writable + GAP / 2, INK = colour('#101415');
export const CHUNKS = chunkRects();

export class Sandbox {
  constructor(stage) {
    this.stage = stage;
    this.p = {
      foot: new Part(stage, once('foot', () => plain(0.9, H.foot, 0.9, 0.24, 0.012)), [0.9, H.foot, 0.9], { metal: metal.alu, r: 0.24, rough: 0.28 }),
      root: new Part(stage, once('root', () => rootGeo(H.root)), [1, H.root, 1], { resin: resin.green, mode: 2, mark: ['root image', -0.72, 0.13, 0.11, 0, [0.85, 0.95, 0.9]] }),
      system: new Part(stage, once('system', () => rootGeo(SYSTEM, 7)), [1, SYSTEM, 1], { resin: resin.green, mode: 2, mark: ['system disk', -0.72, 0.25, 0.12, 0, [0.85, 0.95, 0.9]] }),
      writable: new Part(stage, once('writable', () => writableGeo(H.writable)), [1, H.writable, 1], { resin: resin.aqua, rough: 0.05, tick: 20, mark: ['writable layer', -0.72, -0.112, 0.09, 0, INK] }),
      seed: new Part(stage, once('seed', () => plain(0.15, 0.045, 0.15, 0.149, 0.012)), [0.15, 0.045, 0.15], { metal: metal.gold, r: 0.149, rough: 0.2 }),
      workspace: new Part(stage, once('workspace', () => workGeo(H.workspace)), [1, H.workspace, 1], { resin: resin.amber, mode: 1, rough: 0.02, mark: ['/workspace', -0.72, -0.2, 0.17, 0, INK] }),
      secrets: new Part(stage, once('secrets', () => trayGeo(H.secrets)), [1, H.secrets, 1], { resin: resin.cherry, rough: 0.04, mark: ['secrets', -0.72, -0.06, 0.1, 0, [1, 0.9, 0.92]] }),
    };
    this.p.secrets.u.uKeys = [0, 0, 0, 2];
    this.height = {};
  }
  // open: 0 closed, 1 apart. pour: how much of the system disks exist. keep: how much of /workspace. gone: evaporated secrets.
  set({ x = 0, y = 0, z = 0, yaw = 0, open = 0, pour = 1, keep = 1, tray = 1, gone = 0, hot = {}, slide = {}, gap = 0.6, mac = false }) {
    const { p, height } = this, c = Math.cos(yaw), s = Math.sin(yaw);
    let at = y;
    const put = (part, name, half, base, amount) => { const out = slide[name] || 0; part.set({ x: x - c * out, z: z + s * out, yaw, sy: amount, y: base + half * amount, visible: amount > 0.012 }); part.u.uHot = hot[name] || 0; };
    const lower = ease(0, 0.6, pour), upper = ease(0.45, 1, pour);
    put(p.foot, '', H.foot, at, pour > 0.01 ? 1 : 0);
    at += H.foot * 2 * ease(0, 0.1, pour);
    if (mac) {
      put(p.system, 'system', SYSTEM, at, lower);
      p.root.visible = p.writable.visible = p.seed.visible = false;
      height.root = height.system = [at + SYSTEM, p.system];
      at += SYSTEM * 2 * lower + GAP + gap * open * 1.5;
    } else {
      p.system.visible = false;
      put(p.root, 'root', H.root, at, lower);
      height.root = [at + H.root, p.root];
      at += H.root * 2 * lower + GAP + gap * open * 0.9 * lower;
      put(p.writable, 'writable', H.writable, at, upper);
      height.writable = [at + H.writable, p.writable];
      at += H.writable * 2 * upper + GAP;
      // the seed disk sits in the writable layer when closed and stands clear on the label side when open
      const out = ease(0.08, 0.5, open), here = upper > 0.98;
      p.seed.set({ x: mix(x + c * 0.62 + s * 0.6, x + 1.52, out), z: mix(z - s * 0.62 + c * 0.6, z + 0.55, out), yaw, sy: here ? 1 : 0, y: mix(at - 0.05, at + 0.1, out), solid: out > 0.02, visible: here && out > 0 });
      p.writable.u.uCyl = [0.62, H.writable - 0.05, 0.6, out > 0.001 || !here ? 0 : 0.15];
      height.seed = [p.seed.y, p.seed];
      at += gap * open * 0.95 * upper;
    }
    this.slot = at;
    put(p.workspace, 'workspace', H.workspace, at, keep);
    height.workspace = [at + H.workspace, p.workspace];
    at += (H.workspace * 2 + GAP + gap * open * 0.75) * keep;
    put(p.secrets, 'secrets', H.secrets, at, tray);
    height.secrets = [at + H.secrets, p.secrets];
    this.secretsTop = at + H.secrets * 2;
    p.secrets.u.uDissolve = gone;
    if (gone > 0.985) p.secrets.visible = false;
    p.secrets.thin = 1 - gone * 0.85;
  }
  // the corner of a part that is furthest to the right on screen
  corner(name) {
    const [y, part] = this.height[name];
    if (part === this.p.seed) return [part.x + 0.13, y, part.z];
    const c = Math.cos(part.yaw), s = Math.sin(part.yaw);
    let best = null;
    for (const [a, b] of [[0.91, 0.91], [0.91, -0.91], [-0.91, 0.91], [-0.91, -0.91]]) {
      const x = c * a + s * b, z = -s * a + c * b;
      if (!best || x > best[0]) best = [x, z];
    }
    return [part.x + best[0], y, part.z + best[1]];
  }
}

export class Machine {
  constructor(stage) {
    this.linux = new Part(stage, once('linux', () => housing(1.38, 0.19, 1.38, 0.16, 0.018, 0.128)), [1.38, 0.19, 1.38], { metal: metal.graphite, r: 0.16, rough: 0.38, mark: ['studio', -1.16, -0.085, 0.18, 0, [0.8, 0.84, 0.86]] });
    this.linux.u.uKeys = [0.6, 0, 0, -1];
    this.mac = new Part(stage, once('mac', () => plain(1.38, 0.19, 1.38, 0.42, 0.045)), [1.38, 0.19, 1.38], { metal: metal.pale, r: 0.42, rough: 0.42, mark: ['mac-mini', -0.88, -0.085, 0.17, 0, [0.12, 0.13, 0.14]] });
    const corners = [[1.2, 1.2], [1.2, -1.2], [-1.2, 1.2], [-1.2, -1.2]];
    this.onLinux = new Details(stage, [...corners.flatMap(([x, z]) => screw(x, 0.193, z)), ...port(0.78, -0.03, 1.381), ...port(1.0, -0.03, 1.381), lamp(1.17, -0.03, 1.381)]);
    this.onMac = new Details(stage, [...port(0.5, 0, 1.381, 'usb'), ...port(0.7, 0, 1.381, 'usb'), lamp(0.88, 0, 1.381, 0.012)]);
  }
  set({ x = 0, z = 0, yaw = 0, mac = false, visible = true }) {
    this.linux.set({ x, z, yaw, y: 0.2, visible: visible && !mac });
    this.mac.set({ x, z, yaw, y: 0.2, visible: visible && mac });
    this.onLinux.place({ x, y: 0.2, z, yaw, visible: visible && !mac });
    this.onMac.place({ x, y: 0.2, z, yaw, visible: visible && mac });
  }
}
export const TOP = 0.4; // where a sandbox stands on a machine

// one content-defined piece of /workspace
export class Chunk {
  constructor(stage, i, look = resin.amber) {
    const r = CHUNKS[i];
    this.rect = r;
    const shape = once('chunk' + i, () => {
      const right = r.x + r.hx > 0.99, left = r.x - r.hx < -0.99, front = r.z + r.hz > 0.99, back = r.z - r.hz < -0.99;
      const corners = [right && front, left && front, left && back, right && back].map((outer) => (outer ? 0.29 : 0.035));
      return plain(r.hx - 0.004, H.workspace, r.hz - 0.004, corners, 0.018);
    });
    this.part = new Part(stage, shape, [r.hx - 0.004, H.workspace, r.hz - 0.004], { resin: look, r: 0.035, rough: 0.03 });
  }
}

// a sealed copy of /workspace: sixteen pieces between two metal lids
class Parcel {
  constructor(stage) {
    this.pieces = CHUNKS.map((_, i) => new Chunk(stage, i));
    this.screws = new Details(stage, [[0.88, 0.88], [0.88, -0.88], [-0.88, 0.88], [-0.88, -0.88]].flatMap(([x, z]) => screw(x, 0.037, z, 0.045)));
    this.lids = [0, 1].map(() => new Part(stage, once('lid', () => lidGeo(0.035, 1.03)), [1.03, 0.035, 1.03], { metal: metal.alu, rough: 0.26, mark: ['encrypted', -0.78, -0.72, 0.17, 1, [0.12, 0.13, 0.14]] }));
  }
  // apart: gap between pieces. seal: 0 clear, 1 sealed. lid: 0 no lids, 1 lids closed.
  set({ x = 0, y = 0, z = 0, yaw = 0, size = 1, apart = 0, seal = 0, lid = 0, visible = true }) {
    const c = Math.cos(yaw), s = Math.sin(yaw), spread = size * (1 + apart);
    for (const { rect, part } of this.pieces) {
      const a = rect.x * spread, b = rect.z * spread;
      part.set({ visible, x: x + c * a + s * b, z: z - s * a + c * b, y, yaw, sx: size, sy: size, seal });
      part.u.uSeal = seal;
    }
    this.lids.forEach((part, i) => part.set({ visible: visible && lid > 0.01, fade: Math.min(1, lid * 4), x, z, yaw, sx: size, sy: size, y: y + (i ? 1 : -1) * size * (H.workspace + 0.045 + (1 - lid) * 0.6) }));
    this.screws.place({ x, z, yaw, size, visible: this.lids[1].visible, fade: this.lids[1].fade, y: this.lids[1].y });
  }
}

// The picture beside the words in the hero and in "Use a sandbox".
export class SandboxPicture {
  constructor(root, start = {}) {
    const stage = new Stage(root.querySelector('canvas'), { floor: 5.2 });
    this.stage = stage;
    this.box = new Sandbox(stage);
    this.node = new Machine(stage);
    this.parcel = new Parcel(stage);
    this.goal = { mac: false, exists: true, running: true, open: 0.5, parcel: false, turn: 0.62, files: 1, changes: 1, ...start };
    const g = this.goal;
    this.now = { pour: g.exists ? 1 : 0, keep: g.exists ? 1 : 0, open: g.appear && !reduced ? 0 : g.open, gone: g.running ? 0 : 1, tray: g.exists ? 1 : 0, parcel: 0, turn: g.turn, writable: 0, workspace: 0, chunk: 0, files: g.files, changes: g.changes };
    this.pulse = { writable: 0, workspace: 0, chunk: 0 };
    this.labelEls = Object.fromEntries([...root.querySelectorAll('[data-part]')].map((el) => [el.dataset.part, el]));
    const shown = {
      secrets: () => this.now.tray > 0.5 || !this.goal.running, workspace: () => this.now.keep > 0.5,
      seed: () => !this.goal.mac && this.now.pour > 0.9 && this.now.open > 0.2, writable: () => !this.goal.mac && this.now.pour > 0.9, root: () => this.now.pour > 0.5, node: () => true,
    };
    this.labels = new Labels(stage, root.querySelector('svg'), Object.entries(this.labelEls).map(([name, el]) => ({ el, gone: () => name === 'secrets' && this.now.gone > 0.9, at: () => (name === 'node' ? this.nodeCorner() : this.box.corner(name)), show: () => (this.goal.exists || name === 'workspace' || name === 'node') && shown[name]() })));
    stage.layout = () => { this.narrow = matchMedia('(max-width: 700px)').matches; }; // on phones the names stand in a row below
    stage.tick = (dt) => this.tick(dt);
    const TURN = this.goal.turn;
    stage.state = () => { // the picture made in advance that fits, and what it shows
      const { goal: g } = this;
      g.turn = TURN;
      if (!g.running) g.parcel = false;
      return (g.mac ? 'mac-' : 'linux-') + (g.exists ? (!g.running ? 'stopped' : g.parcel ? 'copied' : g.files ? 'project' : 'created') : g.kept ? 'deleted' : 'none');
    };
    const p = this.box.p, mac = () => this.goal.mac, el = this.labelEls;
    this.explain = new Explainer(root, stage, {
      secrets: { name: 'partSecrets', text: 'xSecrets', parts: [p.secrets], el: el.secrets, corner: true },
      workspace: { name: 'partWorkspace', text: 'xWorkspace', parts: [p.workspace], el: el.workspace, corner: true },
      seed: { name: 'partSeed', text: 'xSeed', parts: [p.seed], el: el.seed, corner: true },
      writable: { name: 'partWritable', text: 'xWritable', parts: [p.writable], el: el.writable, corner: true },
      root: { name: () => (mac() ? 'partSystem' : 'partRoot'), text: () => (mac() ? 'xSystem' : 'xRoot'), parts: [p.root, p.system], el: el.root, corner: true },
      node: { name: 'partNode', text: () => (mac() ? 'xNodeMac' : 'xNode'), parts: [this.node.linux, this.node.mac], el: el.node, corner: true },
      copy: { name: 'xCopyName', text: 'xCopy', parts: [...this.parcel.pieces.map((piece) => piece.part), ...this.parcel.lids] },
    }, { turn: (dx) => { this.goal.turn += dx * 0.009; stage.dirty = true; } });
  }
  set(values) { Object.assign(this.goal, values); this.stage.dirty = true; }
  touch(part, also = '') { this.pulse[part] = 1; if (also in this.pulse) this.pulse[also] = 1; this.stage.dirty = true; }
  nodeCorner() { const c = Math.cos(this.now.turn), s = Math.sin(this.now.turn), k = 1.3; const [x, z] = [[c + s, c - s], [c - s, -c - s], [s - c, c + s], [-c - s, s - c]].reduce((a, b) => (b[0] > a[0] ? b : a)); return [x * k, 0.2, z * k]; }
  tick(dt) {
    const { goal, now, pulse, stage } = this, quick = jumps() ? 1e3 : 1, narrow = this.narrow;
    const step = (name, to, speed) => { const d = to - now[name]; now[name] += clamp(d, -speed * dt * quick, speed * dt * quick); return Math.abs(d) > 1e-3; };
    const follow = (name, to, speed) => { const before = now[name]; now[name] = damp(before, to, speed * quick, dt); return Math.abs(before - to) > 1e-3; };
    let moving = false;
    const go = (changed) => { moving = changed || moving; };
    go(step('pour', goal.exists ? 1 : 0, 0.8));
    go(step('keep', goal.exists || goal.kept ? 1 : 0, goal.exists ? 1.1 : 2));
    go(step('gone', goal.running ? 0 : 1, goal.running ? 3 : 0.55));
    go(step('tray', goal.exists && (goal.running || now.gone < 0.98) ? 1 : 0, 1.4));
    go(step('parcel', goal.parcel ? 1 : 0, goal.parcel ? 0.38 : 2));
    go(follow('open', goal.open, 6));
    go(follow('turn', goal.turn, 9));
    go(step('files', goal.exists || goal.kept ? goal.files : 0, 1.3));
    go(step('changes', goal.changes, 1.3));
    for (const name of ['writable', 'workspace', 'chunk']) {
      go(follow(name, pulse[name], 7));
      if (pulse[name]) { pulse[name] = Math.max(0, pulse[name] - dt * 0.55 * quick); moving = true; }
    }
    // fit the object between the left edge and the labels, whatever is standing on the node
    const w = stage.w, h = stage.h, labelWidth = narrow ? 0 : 142;
    const beside = ease(0, 0.5, now.parcel), top = mix(1.47, (2.18 + 1.56 * now.open) * 0.928 + 0.5, now.pour), low = 0.98;
    const across = 2 * (1.38 * (Math.abs(Math.cos(now.turn)) + Math.abs(Math.sin(now.turn))) * 1.03 - 0.06); // width of the node as it is turned
    const px = Math.min(h / (Math.max(3.4, top + low) + 0.1), (w - labelWidth) / (across + mix(0.04, 1.1, beside)), 260);
    Object.assign(stage.view, { px, el: 0.38, ty: (top - low) / 2 / 0.928, tx: mix(0, -0.6, beside), ox: -labelWidth / 2, oy: 0 });
    const yaw = now.turn, slide = { writable: now.writable * 0.3, system: now.writable * 0.12, workspace: now.workspace * 0.3 };
    this.node.set({ yaw, mac: goal.mac });
    this.box.p.workspace.resin = { s: resin.amber.s.map((v, i) => mix(resin.clear.s[i], v, 0.1 + 0.9 * now.files)), c: resin.amber.c.map((v, i) => mix([1.05, 0.95, 0.84][i], v, 0.12 + 0.88 * now.files)), d: mix(0.5, resin.amber.d, now.files) };
    this.box.p.writable.thin = mix(0.55, 1.2, now.changes);
    this.box.set({ y: TOP, yaw, slide, open: now.open * now.pour, pour: now.pour, keep: now.keep, tray: now.tray, gone: now.gone, mac: goal.mac, hot: { writable: now.writable, system: now.writable * 0.8, workspace: now.workspace * 0.7 } });
    const tint = now.chunk;
    const files = this.box.p.workspace.u;
    files.uCh = [6, 9, 2, 0];
    files.uChA = tint;
    files.uCut = Math.max(tint, ease(0.02, 0.2, now.parcel) * (1 - ease(0.5, 0.8, now.parcel)));
    stage.vapour = { gone: goal.running ? 0 : now.gone, at: [0, this.box.secretsTop - 0.1, 0, yaw] };
    // a snapshot: the copy slides out of /workspace, is cut and sealed, and comes to rest beside the node
    const t = now.parcel, out = ease(0.05, 0.42, t), down = ease(0.5, 0.95, t), size = mix(1, 0.52, ease(0.1, 0.5, t));
    const start = this.box.slot + H.workspace;
    this.parcel.set({ visible: t > 0.04, yaw, size, x: mix(0, -2.1, out), z: mix(0, 1.35, out), y: mix(start + Math.sin(out * Math.PI) * 0.35, 0.08 + H.workspace * size + 0.05, down), apart: ease(0.2, 0.4, t) * (1 - ease(0.45, 0.6, t)) * 0.16, seal: ease(0.4, 0.6, t), lid: ease(0.55, 0.78, t) });
    stage.aim();
    if (narrow) this.labels.row(); else this.labels.update(dt, w - labelWidth + 14, { gap: 12, top: 4, bottom: h - 4 });
    return this.explain.update(dt) || moving || (!narrow && !this.labels.settled());
  }
}
