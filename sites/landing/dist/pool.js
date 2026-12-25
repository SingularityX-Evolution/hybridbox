// "Keep a few blank machines ready": the warm pool of one node.
import { put } from './language.js';
import { Part, Stage, Tags, metal, resin, colour, reduced, jumps, ease, mix } from './scene.js';
import { Explainer } from './explain.js';
import { plain, frameGeo } from './shapes.js';
import { print, table } from './use.js';

const SIZE = [0.62, 0.46, 0.62];

export class PoolPicture {
  constructor(root) {
    const stage = new Stage(root.querySelector('canvas'), { floor: 6.5, gain: 1.2 });
    this.stage = stage;
    new Part(stage, frameGeo(3.1, 0.98, 0.3, 0.09, 0.1, 0.02), [3.1, 0.1, 0.98], { metal: metal.graphite, r: 0.3, rough: 0.3, solid: false }).set({ y: 0.12 });
    new Part(stage, plain(3.08, 0.045, 0.96, 0.28, 0.01), [3.08, 0.045, 0.96], { metal: metal.graphite, r: 0.28, rough: 0.36 }).set({ y: 0.05 });
    const shape = plain(...SIZE, 0.17, 0.034);
    // four in the tray, and one spare that is poured when one of them leaves
    this.items = [0, 1, 2, 3, 4].map((i) => ({ part: new Part(stage, shape, SIZE, { resin: resin.clear, r: 0.17, rough: 0.02, mark: ['blank', -0.46, -0.3, 0.19, -1, colour('#3a4448')] }), slot: i, state: i < 4 ? 'idle' : 'none', t: 0 }));
    this.mine = null;
    const tag = (name) => root.querySelector('[data-tag="' + name + '"]');
    this.tags = new Tags(stage, [
      { el: tag('blanks'), at: () => [stage.w < 700 ? -0.4 : 0.2, 1.35, -1.6], dy: -52 },
      { el: tag('yours'), at: () => [2.75, 0.5, 2.7], dy: 0, show: () => Boolean(this.mine && this.mine.state === 'mine') },
    ]);
    this.explain = new Explainer(root, stage, {
      blanks: { name: 'poolBlanks', text: 'xBlank', parts: () => this.items.filter((i) => i !== this.mine && i.state !== 'none').map((i) => i.part), el: tag('blanks') },
      yours: { name: 'poolYours', text: 'xYours', parts: () => (this.mine ? [this.mine.part] : []), el: tag('yours') },
    });
    stage.layout = (w, h) => Object.assign(stage.view, { az: 0.6, el: 0.5, ty: 0.5, tz: 1.0, tx: 0.85, px: Math.min(w / (w < 700 ? 7 : 5.9), h / 3.9), ox: w < 700 ? w * 0.065 : 0, oy: h * 0.03 });
    stage.tick = (dt) => this.tick(dt);
    stage.state = () => (this.mine && this.mine.state === 'mine' ? 'taken' : 'waiting');
  }
  claim() {
    // whatever is still moving from an earlier press ends here
    for (const item of this.items) { if (item.state === 'pour') item.state = 'idle'; else if (item.state !== 'idle') item.state = 'none'; }
    const item = this.items.filter((i) => i.state === 'idle').sort((a, b) => a.slot - b.slot)[1];
    const spare = this.items.find((i) => i.state === 'none');
    Object.assign(spare, { state: 'pour', t: 0, slot: item.slot, wait: 1.5 });
    Object.assign(item, { state: 'mine', t: 0 });
    this.mine = item;
    this.stage.dirty = true;
  }
  destroy() { if (this.mine) Object.assign(this.mine, { state: 'gone', t: 0 }); this.stage.dirty = true; }
  tick(dt) {
    let moving = false;
    const quick = jumps() ? 1e3 : 1;
    for (const item of this.items) {
      const { part, state } = item;
      part.visible = state !== 'none';
      if (state === 'none') continue;
      if (state !== 'idle' && item.t < 1) {
        if (state === 'pour' && item.wait > 0) { item.wait -= dt * quick; part.visible = false; moving = true; if (!jumps()) continue; part.visible = true; }
        item.t = Math.min(1, item.t + dt * quick * (state === 'mine' ? 0.6 : state === 'gone' ? 0.9 : 0.8)); moving = true;
      }
      const x = (item.slot - 1.5) * 1.46;
      const claimed = state === 'mine' || state === 'gone', a = state === 'mine' ? item.t : claimed ? 1 : 0;
      const up = ease(0, 0.32, a), go = ease(0.25, 0.75, a), down = ease(0.68, 1, a), dye = ease(0.45, 0.9, a), fill = state === 'pour' ? ease(0, 1, item.t) : 1, gone = state === 'gone' ? item.t : 0;
      const from = resin.clear, to = resin.amber;
      part.resin = { s: from.s.map((v, i) => mix(v, to.s[i] * 1.2, dye)), c: from.c.map((v, i) => mix(v, to.c[i], dye)), d: mix(from.d, to.d, dye) };
      part.set({ x: mix(x, 0.9, go), z: mix(0, 2.6, go), y: mix(0.1 + SIZE[1] * fill, SIZE[1] + 0.01, down) + (up - down) * 1.05, sy: fill, yaw: go * 0.3, thin: 1 - gone * 0.8 });
      part.u.uDissolve = gone;
      part.u.uDecalCol = [...part.u.uDecalCol.slice(0, 3), 0.9 * (1 - dye) * (fill > 0.95 ? 1 : 0)];
      if (item.t >= 1 && state === 'pour') item.state = 'idle';
      if (item.t >= 1 && state === 'gone') { item.state = 'none'; part.visible = false; }
    }
    this.stage.aim();
    this.tags.update(dt);
    return this.explain.update(dt) || moving || !this.tags.settled();
  }
}

export function startPool(root, picture) {
  const button = root.querySelector('.do button'), result = root.querySelector('[data-result]'), screen = root.querySelector('[data-console]');
  let timer = 0;
  const show = (ready, warming) => print(screen, 'hbx node warm-pool status --node node-3c9a51f07be2d4886a10c7de', table([['ENVIRONMENT', 'VCPU', 'MEMORY-MIB', 'DISK-GIB', 'TARGET', 'READY', 'WARMING'], ['dev-toolchain-ubuntu2404', 2, 2048, 8, 4, ready, warming]]));
  button.addEventListener('click', () => {
    clearTimeout(timer);
    const claiming = button.dataset.act === 'claim';
    button.dataset.act = claiming ? 'delete' : 'claim';
    put(button, claiming ? 'poolDelete' : 'poolClaim');
    root.dataset.state = 'working';
    if (claiming) {
      picture.claim();
      show(3, 1);
      put(result, 'poolR1');
      timer = setTimeout(() => { show(4, 0); put(result, 'poolR2'); root.dataset.state = 'claimed'; }, reduced ? 30 : 3000);
    } else {
      picture.destroy();
      show(4, 0);
      put(result, 'poolR3');
      timer = setTimeout(() => { root.dataset.state = 'destroyed'; }, reduced ? 30 : 1100);
    }
  });
}
