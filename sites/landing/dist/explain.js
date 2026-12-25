// One way to explain every picture: point at a thing, touch it or focus it, and one card says what it is.
import { say, onLanguage } from './language.js';
import { damp, reduced, live, clamp } from './scene.js';

const EDGE = 8, HEADER = 64;

export class Explainer {
  // things: { id: { name, text, parts, el } }. name and text are keys of words.js, or functions that give one.
  // parts are the drawn parts, or a function that lists them. el is a label that already stands in the page.
  constructor(area, stage, things, { turn, onChange } = {}) {
    Object.assign(this, { area, stage, onChange, id: null, auto: false, drag: null });
    this.things = Object.entries(things).map(([id, thing]) => ({ id, glow: 0, ...thing }));
    this.card = document.createElement('div');
    this.card.className = 'card';
    this.card.setAttribute('aria-hidden', 'true'); // the same words are the label of the button in focus
    this.card.append(document.createElement('b'), document.createElement('p'));
    area.append(this.card);
    this.buttons();
    this.pointer(turn);
    onLanguage(() => this.words());
    this.words();
  }
  thing(id) { return this.things.find((t) => t.id === id); }
  key(value) { return typeof value === 'function' ? value() : value; }
  words() {
    for (const t of this.things) if (t.button) {
      const name = say(this.key(t.name));
      if (t.spot) t.button.textContent = name;
      t.button.setAttribute('aria-label', name + '. ' + say(this.key(t.text)));
    }
    if (this.id) this.fill();
  }
  fill() {
    const t = this.thing(this.id);
    this.card.firstChild.textContent = say(this.key(t.name));
    this.card.lastChild.textContent = say(this.key(t.text));
  }
  // Things with a label use it. The others get a button of their own, so that the keyboard reaches them too.
  buttons() {
    const spots = document.createElement('div');
    spots.className = 'spots';
    for (const t of this.things) {
      t.button = t.el || document.createElement('button');
      if (!t.el) { t.spot = true; t.button.type = 'button'; t.button.className = 'spot'; spots.append(t.button); }
      t.button.addEventListener('pointerenter', (e) => { if (e.pointerType !== 'touch') this.show(t.id, 'label'); });
      t.button.addEventListener('pointerleave', (e) => { if (e.pointerType !== 'touch') this.show(null); });
      t.button.addEventListener('focus', () => { if (t.button.matches(':focus-visible')) this.show(t.id, 'label'); });
      t.button.addEventListener('blur', () => this.show(null));
      t.button.addEventListener('click', (e) => { e.stopPropagation(); this.show(t.id, 'label'); });
    }
    const own = [...spots.children];
    own.forEach((button, i) => { button.tabIndex = i ? -1 : 0; });
    spots.addEventListener('keydown', (e) => {
      const way = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key], at = own.indexOf(document.activeElement);
      if (!way || at < 0) return;
      e.preventDefault();
      const next = own[(at + way + own.length) % own.length];
      own.forEach((button) => { button.tabIndex = button === next ? 0 : -1; });
      next.focus();
    });
    if (own.length) this.area.append(spots);
    addEventListener('keydown', (e) => { if (e.key === 'Escape') this.show(null); });
    addEventListener('pointerdown', (e) => { if (!this.area.contains(e.target)) this.show(null); });
  }
  pointer(turn) {
    const { area } = this, canvas = this.stage.canvas;
    const at = (e) => { const box = canvas.getBoundingClientRect(); return [e.clientX - box.left, e.clientY - box.top]; };
    area.addEventListener('pointerdown', (e) => { if (!e.button && !e.target.closest('button')) this.drag = { x: e.clientX, y: e.clientY, last: e.clientX, moved: false, id: e.pointerId }; });
    area.addEventListener('pointermove', (e) => {
      const { drag } = this;
      if (drag && drag.id === e.pointerId) {
        if (!drag.moved && Math.hypot(e.clientX - drag.x, e.clientY - drag.y) > 5) { drag.moved = true; this.show(null); area.setPointerCapture(e.pointerId); area.style.cursor = 'grabbing'; }
        if (drag.moved && turn && live()) turn(e.clientX - drag.last);
        drag.last = e.clientX;
        return;
      }
      if (e.pointerType === 'touch' || e.target.closest('button')) return;
      if (this.stage.shown) this.show(this.find(...at(e))); else this.early = at(e);
    });
    const end = (e) => {
      const { drag } = this;
      if (!drag || drag.id !== e.pointerId) return;
      this.drag = null;
      area.style.cursor = '';
      if (e.type === 'pointerup' && !drag.moved) this.show(this.find(...at(e)));
    };
    area.addEventListener('pointerup', end);
    area.addEventListener('pointercancel', end);
    area.addEventListener('pointerleave', (e) => { this.early = null; if (e.pointerType !== 'touch' && !this.drag) this.show(null); });
  }
  parts(t) { return (typeof t.parts === 'function' ? t.parts() : t.parts || []).filter((p) => p.visible && p.fade > 0.1 && p.sy > 0.1); }
  // the thing under a point of the picture; the one that is already lit keeps a small lead, so that nothing flickers
  find(x, y) {
    if (!this.stage.camera) return null;
    const ray = this.stage.ray(x, y);
    let best = null, near = Infinity;
    for (const t of this.things) for (const part of this.parts(t)) {
      const lit = t.id === this.id, hit = part.hit(ray, lit ? 0.05 : 0);
      if (hit !== null && hit - (lit ? 0.12 : 0) < near) { near = hit - (lit ? 0.12 : 0); best = t.id; }
    }
    return best;
  }
  // by: '' the pointer in the picture, 'label' a label or the keyboard, 'auto' the page itself
  show(id, by = '') {
    if (by === 'auto' && id && this.thing(id).corner && matchMedia('(max-width: 700px)').matches) id = null; // no room: there the marked name says it
    if (id === this.id && by !== 'label') return;
    this.id = id;
    for (const t of this.things) t.button.classList.toggle('lit', t.id === id);
    this.area.classList.toggle('explaining', Boolean(id));
    if (!this.drag) this.area.style.cursor = id && !by ? 'pointer' : '';
    if (this.onChange) this.onChange(id, by);
    if (id) { this.fill(); this.place(); }
    this.stage.dirty = true;
  }
  // called for every picture that is drawn: light, and the place of the card
  update(dt) {
    let moving = false;
    if (this.early && this.stage.shown) { this.show(this.find(...this.early)); this.early = null; } // pointed at before it was drawn
    for (const t of this.things) {
      const to = t.id === this.id ? 1 : 0, before = t.glow;
      t.glow = reduced ? to : damp(before, to, 12, dt);
      if (Math.abs(t.glow - to) < 0.01) t.glow = to;
      if (t.glow !== before) moving = true;
      for (const p of typeof t.parts === 'function' ? t.parts() : t.parts || []) p.glow = t.glow;
    }
    if (this.id) this.place();
    return moving;
  }
  box(t) {
    let x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9;
    for (const part of this.parts(t)) for (const corner of part.corners()) { const [x, y] = this.stage.project(...corner); x0 = Math.min(x0, x); x1 = Math.max(x1, x); y0 = Math.min(y0, y); y1 = Math.max(y1, y); }
    return x1 < x0 ? null : { x0, y0, x1, y1 };
  }
  place() {
    const t = this.thing(this.id), { card, area } = this;
    card.classList.toggle('beside', Boolean(t.beside || t.corner));
    const frame = area.getBoundingClientRect(), w = card.offsetWidth, h = card.offsetHeight, gap = 14;
    let spots;
    let from = t.el && (t.beside || t.corner) && !t.el.hidden ? t.el.getBoundingClientRect() : null;
    if (from && !from.width) from = null;
    const box = this.stage.camera && this.box(t);
    const low = EDGE - frame.left, high = Math.max(low, document.documentElement.clientWidth - EDGE - w - frame.left); // where its left edge may be
    const narrow = matchMedia('(max-width: 700px)').matches;
    if (narrow && t.corner && box) {
      // in the half of the picture where the thing is not
      const height = this.stage.canvas.clientHeight;
      spots = [[(frame.width - w) / 2, (box.y0 + box.y1) / 2 < height * 0.45 ? height - h - 4 : 4]];
    } else if ((t.corner || (narrow && t.beside)) && from) {
      // over or under all the names, whichever is nearer, so that no name and no line is hidden
      const names = this.things.filter((n) => n.el && n.el.style.visibility !== 'hidden').map((n) => n.el.getBoundingClientRect()).filter((n) => n.width);
      const top = Math.min(...names.map((n) => n.top)) - frame.top, bottom = Math.max(...names.map((n) => n.bottom)) - frame.top, x = t.corner ? frame.width - w : 0, away = narrow ? 6 : 40;
      spots = [[x, top - h - away], [x, bottom + away]];
      if (narrow || from.top - frame.top - top > bottom - (from.bottom - frame.top)) spots.reverse();
    } else if (from) {
      const x = from.left - frame.left, y0 = from.top - frame.top, y1 = from.bottom - frame.top;
      spots = [[x, y1 + 4], [x, y0 - h - 4]];
    } else if (box) {
      const mx = (box.x0 + box.x1) / 2, my = (box.y0 + box.y1) / 2;
      spots = [[box.x1 + gap, my - h / 2], [box.x0 - gap - w, my - h / 2], [clamp(mx - w / 2, low, high), box.y1 + gap], [clamp(mx - w / 2, low, high), box.y0 - gap - h]];
      if (t.spot) Object.assign(t.button.style, { left: box.x0 - 4 + 'px', top: box.y0 - 4 + 'px', width: box.x1 - box.x0 + 8 + 'px', height: box.y1 - box.y0 + 8 + 'px' });
    } else {
      const b = t.button.getBoundingClientRect();
      spots = [[b.left - frame.left, b.bottom - frame.top + 6]];
    }
    const fits = ([x, y]) => x + frame.left >= EDGE && x + frame.left + w <= document.documentElement.clientWidth - EDGE && y + frame.top >= HEADER && y + frame.top + h <= innerHeight - EDGE;
    const within = ([x, y]) => t.beside || t.corner || (x >= -8 && y >= -8 && x + w <= frame.width + 8 && y + h <= frame.height + 8); // better not over the words beside the picture
    const clear = ([x, y]) => this.things.every((n) => { // not over another name
      if (!n.el || n === t) return true;
      const b = n.el.getBoundingClientRect(), left = b.left - frame.left, top = b.top - frame.top;
      return !b.width || left > x + w || left + b.width < x || top + b.height * 0.75 < y || top + b.height * 0.25 > y + h;
    });
    const [x, y] = spots.find((s) => fits(s) && within(s) && clear(s)) || spots.find((s) => fits(s) && within(s)) || spots.find(fits) || spots.find(([a]) => a + frame.left >= EDGE && a + frame.left + w <= document.documentElement.clientWidth - EDGE) || spots[0];
    card.style.transform = 'translate(' + clamp(x, low, high).toFixed(0) + 'px,' + y.toFixed(0) + 'px)';
  }
}
