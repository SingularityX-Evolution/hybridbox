// "Move your work between a Linux box and a Mac": snapshot, restore, change, snapshot again.
import { put } from './language.js';
import { Part, Stage, Tags, Details, screw, lamp, metal, resin, reduced, jumps, ease, mix, clamp } from './scene.js';
import { Sandbox, Machine, Chunk, CHUNKS, H, TOP } from './sandbox.js';
import { Explainer } from './explain.js';
import { plain, workGeo, lidGeo } from './shapes.js';
import { print, table, hex } from './use.js';

const CHANGED = [6, 9, 2]; // the pieces of /workspace that the edit touches

// a copy of /workspace on its way: one block between two lids
class Copy {
  constructor(stage, body, lid) {
    this.body = new Part(stage, body, [1, H.workspace, 1], { resin: resin.amber, mode: 1, rough: 0.02 });
    this.body.u.uCut = 1;
    this.screws = new Details(stage, [[0.88, 0.88], [0.88, -0.88], [-0.88, 0.88], [-0.88, -0.88]].flatMap(([x, z]) => screw(x, 0.037, z, 0.045)));
    this.lids = [0, 1].map(() => new Part(stage, lid, [1.03, 0.035, 1.03], { metal: metal.alu, rough: 0.26, mark: ['encrypted', -0.78, -0.72, 0.17, 1, [0.12, 0.13, 0.14]] }));
  }
  set({ x, y, z, yaw, size, seal, lid, visible }) {
    this.body.set({ x, y, z, yaw, sx: size, sy: size, seal, visible });
    this.body.u.uSeal = seal;
    this.lids.forEach((part, i) => part.set({ visible: visible && lid > 0.01, fade: Math.min(1, lid * 4), x, z, yaw, sx: size, sy: size, y: y + (i ? 1 : -1) * size * (H.workspace + 0.045 + (1 - lid) * 0.5) }));
    this.screws.place({ x, z, yaw, size, visible: this.lids[1].visible, fade: this.lids[1].fade, y: this.lids[1].y });
  }
}

export class SnapshotsPicture {
  constructor(root) {
    const stage = new Stage(root.querySelector('canvas'), { floor: 8, gain: 1.1, bg: '#00513f' });
    this.stage = stage;
    this.from = new Sandbox(stage); this.to = new Sandbox(stage);
    this.linux = new Machine(stage); this.mac = new Machine(stage);
    this.shelf = new Part(stage, plain(1.25, 0.09, 1.25, 0.2, 0.018), [1.25, 0.09, 1.25], { metal: metal.pale, r: 0.2, rough: 0.34, mark: ['snapshot store', -1.05, -0.052, 0.11, 0, [0.1, 0.12, 0.13]] });
    this.onShelf = new Details(stage, [...[[1.09, 1.09], [1.09, -1.09], [-1.09, 1.09], [-1.09, -1.09]].flatMap(([x, z]) => screw(x, 0.092, z, 0.045)), lamp(1.0, 0, 1.251, 0.014)]);
    const body = workGeo(H.workspace), lid = lidGeo(0.035, 1.03);
    this.first = new Copy(stage, body, lid); this.second = new Copy(stage, body, lid);
    this.pieces = CHANGED.map((i) => new Chunk(stage, i, resin.cobalt));
    this.goal = { phase: 0 };
    this.now = { phase: 0, turn: 0.5 };
    const tag = (name) => root.querySelector('[data-tag="' + name + '"]');
    const below = (at, reach) => () => [at[0], 0, at[1] + reach];
    this.a = [-3.7, 0]; this.s = [0, 0.7]; this.b = [3.7, 0];
    this.tags = new Tags(stage, [{ el: tag('a'), at: () => below(this.a, 2)(), dy: 6 }, { el: tag('store'), at: () => below(this.s, 1.7)(), dy: 6 }, { el: tag('b'), at: () => below(this.b, 2)(), dy: 6 }]);
    const both = (box, machine) => [...Object.values(box.p), machine.linux, machine.mac];
    this.explain = new Explainer(root, stage, {
      linux: { name: 'snapA', text: 'xSnapA', parts: both(this.from, this.linux), el: tag('a') },
      copy: { name: 'xCopyName', text: 'xCopy', parts: [this.first, this.second].flatMap((copy) => [copy.body, ...copy.lids]) },
      store: { name: 'n_store', text: 'x_store', parts: [this.shelf], el: tag('store') },
      mac: { name: 'snapB', text: 'xSnapB', parts: both(this.to, this.mac), el: tag('b') },
    });
    stage.layout = (w, h) => {
      const narrow = w < 700;
      this.narrow = narrow;
      this.a = narrow ? [-1.75, 4.1] : [-3.7, 0]; this.s = narrow ? [1.75, 0] : [0, 0.7]; this.b = narrow ? [-1.75, -4.1] : [3.7, 0];
      Object.assign(stage.view, narrow ? { px: Math.min(w / 8.1, h / 9.9), el: 0.62, ty: 0.75, tz: 0, oy: 0 } : { px: Math.min(w / 11.4, h / 5), el: 0.34, ty: 1.3, tz: 0, oy: -h * 0.075 });
    };
    stage.tick = (dt) => this.tick(dt);
    stage.state = () => (this.narrow ? 'tall-' : 'wide-') + this.goal.phase;
  }
  set(values) { Object.assign(this.goal, values); this.stage.dirty = true; }
  tick(dt) {
    const { goal, now, stage, a, s, b } = this;
    if (goal.phase === 0) now.phase = 0;
    const left = goal.phase - now.phase;
    now.phase += jumps() ? left : clamp(left, -4 * dt, 0.38 * dt);
    const p = now.phase, yaw = now.turn, cos = Math.cos(yaw), sin = Math.sin(yaw);
    const lift = Math.max(ease(0, 0.2, p) * (1 - ease(0.75, 1, p)), ease(2, 2.3, p) * (1 - ease(3.75, 4, p))) * (this.narrow ? 0.2 : 0.55);
    this.linux.set({ x: a[0], z: a[1], yaw }); this.mac.set({ x: b[0], z: b[1], yaw, mac: true });
    this.shelf.set({ x: s[0], z: s[1], yaw, y: 0.1 });
    this.onShelf.place({ x: s[0], z: s[1], yaw, y: 0.1 });
    this.from.set({ x: a[0], z: a[1], y: TOP, yaw, open: lift });
    const files = this.from.p.workspace.u;
    files.uCh = [...CHANGED, 0];
    files.uChA = ease(2.15, 2.6, p);
    files.uCut = Math.max(ease(0.02, 0.25, p) * (1 - ease(0.9, 1, p)), ease(2, 2.3, p));
    // the first snapshot goes to the store and stays there
    const size = 0.78, rest = 0.19 + H.workspace * size + 0.07 * size, start = this.from.slot + H.workspace;
    const go = ease(0.18, 0.72, p);
    this.first.set({ visible: p > 0.12, yaw, size: mix(1, size, go), x: mix(a[0], s[0], go), z: mix(a[1], s[1], go) + Math.sin(go * Math.PI) * 0.8, y: mix(start, rest, ease(0.5, 0.92, p)) + ease(0.15, 0.4, p) * (1 - ease(0.5, 0.92, p)) * 0.8, seal: ease(0.35, 0.6, p), lid: ease(0.55, 0.8, p) });
    // the restore: a second sealed copy opens on the Mac, and a new sandbox is built around it
    const pour = ease(1.4, 1.75, p), over = ease(1.05, 1.5, p), down = ease(1.55, 1.85, p);
    this.to.set({ x: b[0], z: b[1], y: TOP, yaw, mac: true, pour, open: 0.55 * (1 - ease(1.8, 2, p)), keep: p >= 1.88 ? 1 : 0, tray: ease(1.75, 1.95, p) });
    this.second.set({ visible: p > 1.03 && p < 1.88, yaw, size: mix(size, 1, over), x: mix(s[0], b[0], over), z: mix(s[1], b[1], over) + Math.sin(over * Math.PI) * 0.5, y: mix(mix(rest, 3.1, ease(1.03, 1.35, p)), this.to.slot + H.workspace, down), seal: 1 - ease(1.5, 1.7, p), lid: 1 - ease(1.45, 1.62, p) });
    // the next snapshot: only the changed pieces travel, and lie on top of the first
    this.pieces.forEach(({ rect, part }, i) => {
      const k = ease(3.08 + i * 0.09, 3.62 + i * 0.09, p), z = mix(1, size, k), x = rect.x * z, y = rect.z * z;
      part.set({ visible: p > 3.02, yaw, sx: z, sy: mix(1, 0.5, ease(3.4, 3.9, p)), x: mix(a[0], s[0], k) + cos * x + sin * y, z: mix(a[1], s[1], k) - sin * x + cos * y + Math.sin(k * Math.PI) * 1.1, y: mix(start, rest * 2 - 0.14 + H.workspace * 0.5, k) + Math.sin(k * Math.PI) * (0.9 + i * 0.25) });
    });
    stage.aim();
    this.tags.update(dt);
    return this.explain.update(dt) || Math.abs(goal.phase - now.phase) > 1e-4 || !this.tags.settled();
  }
}

export function startSnapshots(root, picture) {
  const button = root.querySelector('[data-act="next"]'), result = root.querySelector('[data-result]'), screen = root.querySelector('[data-console]');
  let step = 0, timer = 0, ids = [];
  const made = (id, name) => table([['FIELD', 'VALUE'], ['SNAPSHOT ID', id], ['OPERATION ID', 'op-' + hex()], ['OPERATION STATE', 'succeeded'], ['SNAPSHOT STATE', 'ready'], ['NAME', name]]);
  const steps = [
    () => { ids = []; print(screen, 'hbx snapshot create research --name before-refactor --wait'); return 'ready'; },
    () => { ids = ['snap-' + hex()]; print(screen, 'hbx snapshot create research --name before-refactor --wait', made(ids[0], 'before-refactor')); return 'stored'; },
    () => { print(screen, 'hbx create research-mac --egress offline --node mac-mini --runtime mac-vz \\\n    --environment env-mac.json --from-snapshot ' + ids[0] + ' --wait\n$ hbx exec research-mac -- ls /workspace/shop', 'cart.py\ntest_cart.py'); return 'restored'; },
    () => { print(screen, 'hbx exec research --stdin --cwd /workspace/shop -- git apply < refactor.patch'); return 'changed'; },
    () => {
      const next = 'snap-' + hex(), box = 'sbx-' + hex();
      print(screen, 'hbx snapshot create research --name after-refactor \\\n    --parent ' + ids[0] + ' --wait\n$ hbx snapshot get ' + next, table([
        ['FIELD', 'VALUE'], ['SNAPSHOT ID', next], ['NAME', 'after-refactor'], ['PROJECT', 'demo'], ['OWNER', 'alice'], ['SANDBOX', box], ['PARENT', ids[0]], ['STATE', 'ready'], ['ARCH', 'amd64'],
        ['LOGICAL BYTES', 16803840], ['STORED BYTES', 6297204], ['CHUNKS', 16], ['CREATED AT', '2026-12-24T09:41:07Z'],
      ]));
      return 'updated';
    },
  ];
  function next() {
    clearTimeout(timer);
    button.removeAttribute('aria-disabled');
    step = (step + 1) % steps.length;
    const state = steps[step]();
    root.dataset.state = 'working';
    picture.set({ phase: step });
    put(result, step ? 'rWorking' : 'snapR0');
    const done = () => {
      root.dataset.state = state;
      put(result, 'snapR' + step);
      put(button, 'snapB' + step);
    };
    if (!step || reduced) done(); else timer = setTimeout(done, step === 3 ? 1500 : 2500);
  }
  button.setAttribute('aria-disabled', 'true'); // until the first step has played by itself
  button.addEventListener('click', next);
  return () => { if (!step) next(); };
}
