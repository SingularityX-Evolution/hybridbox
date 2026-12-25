// "Let a sandbox use your own network": the way out through hbx daemon.
import { put } from './language.js';
import { Part, Stage, Tags, Details, metal, colour, reduced, jumps, damp } from './scene.js';
import { Sandbox } from './sandbox.js';
import { Explainer } from './explain.js';
import { plain, small } from './shapes.js';
import { print } from './use.js';

const BOX = -3.55; // where the sandbox stands

export class NetworkPicture {
  constructor(root) {
    const stage = new Stage(root.querySelector('canvas'), { floor: 7.5, gain: 1.15, fov: 30, bg: '#ffd02e' });
    this.stage = stage;
    this.box = new Sandbox(stage);
    const base = new Part(stage, plain(1.75, 0.075, 1.2, 0.17, 0.02), [1.75, 0.075, 1.2], { metal: metal.alu, r: 0.17, rough: 0.3 });
    base.set({ x: 1.35, y: 0.09 });
    base.u.uKeys = [0, -0.28, 1.5, 0.56];
    const tilt = Math.PI / 2 - 0.3;
    const lid = new Part(stage, plain(1.75, 0.035, 1.14, 0.17, 0.014), [1.75, 0.035, 1.14], { metal: metal.alu, solid: false, rough: 0.26, tilt });
    lid.set({ x: 1.35, y: 1.26, z: -1.56 });
    const glass = new Part(stage, plain(1.68, 0.006, 1.07, 0.12, 0.004), [1.68, 0.006, 1.07], { metal: metal.graphite, solid: false, rough: 0.1, tilt, mark: ['hbx daemon', -1.2, -0.16, 0.36, 1, [0.92, 0.96, 0.97]] });
    glass.set({ x: 1.35, y: 1.272, z: -1.52 });
    this.glass = glass;
    const dark = { metal: [0.05, 0.055, 0.06], rough: 0.5 };
    new Details(stage, [
      [small(1.3, 0.032, 0.032, 0.031, 0.01), [1.3, 0.032, 0.032], dark, 0, 0.09, -1.2],
      [small(0.012, 0.004, 0.012, 0.011, 0.001), [0.012, 0.004, 0.012], { metal: [0.02, 0.03, 0.05], rough: 0.1 }, 0, 2.19, -1.81, { tilt }],
      [small(0.24, 0.006, 0.02, 0.018, 0.002), [0.24, 0.006, 0.02], { metal: [0.35, 0.36, 0.37], rough: 0.3 }, 0, 0.073, 1.19],
    ]).place({ x: 1.35, y: 0.09, z: 0 });
    new Part(stage, null, [1.7, 1.05, 0.08], { metal: metal.pale, ghost: true, r: 0.02 }).set({ x: 1.35, y: 1.25, z: -1.62 });
    const rod = (length) => new Part(stage, plain(length, 0.085, 0.085, 0.08, 0.02), [length, 0.085, 0.085], { resin: { s: [0.3, 0.3, 0.3], c: [0.92, 0.95, 0.98], d: 3 }, r: 0.08, mode: 4, rough: 0.02 });
    this.near = rod(0.98);
    this.far = rod(3.2);
    // plugs: a body, a collar and a dark seal
    for (const [x, way] of [[BOX + 1.07, 1], [-0.47, -1], [3.17, 1]]) {
      new Part(stage, plain(0.07, 0.15, 0.15, 0.05, 0.016), [0.07, 0.15, 0.15], { metal: metal.steel, r: 0.05, rough: 0.22 }).set({ x, y: 0.2, z: 0.35 });
      new Part(stage, plain(0.03, 0.12, 0.12, 0.02, 0.01), [0.03, 0.12, 0.12], { metal: metal.pale, solid: false, r: 0.02, rough: 0.3 }).set({ x: x + way * 0.1, y: 0.2, z: 0.35 });
      new Part(stage, small(0.014, 0.104, 0.104, 0.01), [0.014, 0.104, 0.104], { ...dark, solid: false }).set({ x: x + way * 0.142, y: 0.2, z: 0.35 });
    }
    const tag = (name) => root.querySelector('[data-tag="' + name + '"]');
    this.tags = new Tags(stage, [
      { el: tag('box'), at: () => [BOX, 0, 1.45], dy: 8 }, { el: tag('laptop'), at: () => [1.35, 0, 1.5], dy: 8 }, { el: tag('web'), at: () => (stage.w < 700 ? [4.1, -1.35, 0.9] : [5.0, 0, 0.9]), dy: 8 }, // on phones a step lower, clear of the laptop's label
    ]);
    this.explain = new Explainer(root, stage, {
      box: { name: 'netBox', text: 'xNetBox', parts: Object.values(this.box.p), el: tag('box') },
      tunnel: { name: 'n_tunnel', text: 'x_tunnel', parts: [this.near] },
      laptop: { name: 'netLaptop', text: 'xNetLaptop', parts: [base, lid, glass], el: tag('laptop') },
      web: { name: 'netWeb', text: 'xNetWeb', parts: [this.far], el: tag('web') },
    });
    this.goal = { on: true };
    this.now = { flow: 1, pull: 0 };
    stage.layout = (w, h) => Object.assign(stage.view, { az: 0.3, el: 0.27, tx: 0.45, ty: 0.9, tz: 0 }, w < 700 ? { px: w * 0.108, ox: w * 0.036, oy: -h * 0.04 } : { px: Math.min(w * 0.095, h * 0.192), ox: 0, oy: -h * 0.035 });
    stage.state = () => (this.goal.on ? 'on' : 'off');
    stage.tick = (dt) => this.tick(dt);
  }
  set(values) { Object.assign(this.goal, values); this.stage.dirty = true; this.stage.seen = 0; }
  tick(dt) {
    const { goal, now, stage } = this, flow = goal.on ? 1 : 0;
    now.flow = jumps() ? flow : damp(now.flow, flow, 6, dt);
    now.pull = jumps() ? 1 - flow : damp(now.pull, 1 - flow, 6, dt);
    this.box.set({ x: BOX, z: 0.1, mac: true });
    this.near.set({ x: -1.5 - now.pull * 0.34, y: 0.2, z: 0.35 });
    this.far.set({ x: 6.4, y: 0.2, z: 0.35 });
    this.near.u.uFill = this.far.u.uFill = now.flow;
    this.glass.u.uDecalCol = [...colour(goal.running === false ? '#5b666a' : '#e8f6f5'), 0.95];
    stage.aim();
    this.tags.update(dt);
    stage.seen += dt;
    return this.explain.update(dt) || !this.tags.settled() || (!jumps() && ((goal.on && stage.seen < 12) || Math.abs(now.flow - flow) > 0.004 || Math.abs(now.pull - 1 + flow) > 0.004));
  }
}

const REQUEST = "hbx exec research-mac -- \\\n    curl -sS -o /dev/null -w '%{http_code}\\n' https://example.com/";
const CLOSED = '000\ncurl: (56) Proxy CONNECT aborted';

export function startNetwork(root, picture) {
  const button = root.querySelector('.do button'), result = root.querySelector('[data-result]'), screen = root.querySelector('[data-console]');
  const ruler = root.querySelector('.ruler'), line = ruler.querySelector('.ruler-line i');
  const marks = [...ruler.querySelectorAll('li')], times = [200, 650, 1000];
  let begun = 0, timers = [];
  function show(at) {
    line.style.transform = 'scaleX(' + Math.max(0, at) / 1000 + ')';
    marks.forEach((mark, i) => mark.classList.toggle('passed', at >= times[i]));
  }
  // one third of real speed; the clock decides, however slowly the screen is drawn
  function run() {
    if (!begun) return;
    const at = Math.min(1000, (performance.now() - begun) / 3);
    show(at);
    if (at < 1000) requestAnimationFrame(run);
  }
  function closed() {
    begun = 0;
    show(1000);
    put(result, 'netR2');
    print(screen, REQUEST, CLOSED, true);
    root.dataset.state = 'closed';
  }
  button.addEventListener('click', () => {
    const stopping = button.dataset.act === 'stop';
    button.dataset.act = stopping ? 'start' : 'stop';
    put(button, stopping ? 'netStart' : 'netStop');
    if (stopping) {
      root.dataset.state = 'closing';
      put(result, 'netR1');
      picture.set({ running: false });
      begun = performance.now();
      timers = [setTimeout(() => picture.set({ on: false }), reduced ? 0 : 1950), setTimeout(closed, reduced ? 0 : 3000)];
      requestAnimationFrame(run);
    } else {
      timers.forEach(clearTimeout);
      begun = 0;
      show(-1);
      picture.set({ on: true, running: true });
      put(result, 'netR0');
      print(screen, REQUEST, '200');
      root.dataset.state = 'open';
    }
  });
}
