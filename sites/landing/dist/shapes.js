// Solid shapes as plain arrays: { position, normal, index }.

// A solid lofted from a rounded-rectangle outline and a side profile.
// profile: corner points [inset, y, filletRadius], bottom centre side first, top last.
function loft(hx, hz, R, profile, { seg = 20, arc = 8, closed = false } = {}) {
  const P = profile.map(([d, y, r = 0]) => ({ o: -d, y, r }));
  const run = []; // {o,y,no,ny, brk}
  const n = P.length;
  const norm = (a, b) => { const x = b.o - a.o, y = b.y - a.y, l = Math.hypot(x, y) || 1; return [x / l, y / l]; };
  const segs = [];
  for (let i = 0; i < (closed ? n : n - 1); i++) segs.push([P[i], P[(i + 1) % n]]);
  const cut = (a, b, p) => { // tangent length at corner p between incoming a->p and outgoing p->b
    if (!p.r) return 0; const [ax, ay] = norm(a, p), [bx, by] = norm(p, b);
    const ang = Math.acos(Math.max(-1, Math.min(1, ax * bx + ay * by))); return p.r * Math.tan(ang / 2);
  };
  const N = (t) => [t[1], -t[0]];
  segs.forEach(([a, b], i) => {
    const prev = closed ? P[(i - 1 + n) % n] : P[i - 1], next = closed ? P[(i + 2) % n] : P[i + 2];
    const t = norm(a, b), m = N(t);
    const ca = prev ? cut(prev, b, a) : 0, cb = next ? cut(a, next, b) : 0;
    run.push([{ o: a.o + t[0] * ca, y: a.y + t[1] * ca, n: m }, { o: b.o - t[0] * cb, y: b.y - t[1] * cb, n: m }]);
    if (next && b.r) {
      const t2 = norm(b, next), m2 = N(t2), s = { o: b.o - t[0] * cb, y: b.y - t[1] * cb };
      const cross = t[0] * t2[1] - t[1] * t2[0], sg = cross > 0 ? 1 : -1; // convex or concave
      const cx = s.o - m[0] * b.r * sg, cy = s.y - m[1] * b.r * sg;
      const strip = [], a0 = Math.atan2(m[1], m[0]); let a1 = Math.atan2(m2[1], m2[0]);
      while (a1 - a0 > Math.PI) a1 -= 2 * Math.PI; while (a1 - a0 < -Math.PI) a1 += 2 * Math.PI;
      for (let k = 0; k <= arc; k++) { const a = a0 + (a1 - a0) * k / arc, nx = Math.cos(a), ny = Math.sin(a); strip.push({ o: cx + nx * b.r * sg, y: cy + ny * b.r * sg, n: [nx, ny] }); }
      run.push(strip);
    }
  });
  const pos = [], nor = [], idx = [];
  const ring = (inset) => {
    const d = -inset, x = hx - d, z = hz - d, pts = [];
    for (let q = 0; q < 4; q++) {
      const r = Math.max((Array.isArray(R) ? R[q] : R) - d, 0.012);
      const cx = (q === 0 || q === 3 ? 1 : -1) * (x - r), cz = (q < 2 ? 1 : -1) * (z - r);
      for (let k = 0; k <= seg; k++) { const a = q * Math.PI / 2 + k / seg * Math.PI / 2, c = Math.cos(a), s = Math.sin(a); pts.push([cx + c * r, cz + s * r, c, s]); }
    }
    return pts;
  };
  const C = 4 * (seg + 1);
  const addRing = (v) => { const base = pos.length / 3; for (const [x, z, c, s] of ring(v.o)) { pos.push(x, v.y, z); nor.push(c * v.n[0], v.n[1], s * v.n[0]); } return base; };
  for (const strip of run) {
    let last = -1;
    for (const v of strip) {
      const b = addRing(v);
      if (last >= 0) for (let i = 0; i < C; i++) { const j = (i + 1) % C; idx.push(last + i, b + i, last + j, last + j, b + i, b + j); }
      last = b;
    }
  }
  if (!closed) for (const [v, up] of [[P[0], -1], [P[n - 1], 1]]) {
    const b = addRing({ o: v.o, y: v.y, n: [0, up] }), c = pos.length / 3; pos.push(0, v.y, 0); nor.push(0, up, 0);
    for (let i = 0; i < C; i++) { const j = (i + 1) % C; up > 0 ? idx.push(c, b + j, b + i) : idx.push(c, b + i, b + j); }
  }
  return { position: new Float32Array(pos), normal: new Float32Array(nor), index: new Uint16Array(idx) };
}

export const plain = (hx, h, hz, R, b = 0.02) => loft(hx, hz, R, [[b * 1.6, -h], [0, -h, b], [0, h, b], [b * 1.6, h]], {});

// a small detail: few segments are enough
export const small = (hx, h, hz, R, b = 0.004) => loft(hx, hz, R, [[b * 1.6, -h], [0, -h, b], [0, h, b], [b * 1.6, h]], { seg: 8, arc: 3 });
// a round disc with a raised rim
export const rimmed = (r, h, rim = 0.12, deep = 0.3) => loft(r, r, r - 0.001, [[0.03, -h], [0, -h, 0.012], [0, h, 0.012], [r * rim * 0.4, h, 0.006], [r * rim, h * (1 - deep), 0.008], [r * rim * 2, h * (1 - deep)]], { seg: 24, arc: 5 });
// a housing with a seam between its lid and its body
export const housing = (hx, h, hz, R, b, seam) => loft(hx, hz, R, [[b * 1.6, -h], [0, -h, b], [0, seam - 0.011, 0.005], [0.012, seam - 0.006], [0.012, seam + 0.006], [0, seam + 0.011, 0.005], [0, h, b], [b * 1.6, h]]);

// root image: heavy, with milled grooves round its waist
export function rootGeo(h, grooves = 5, H = 1) {
  const p = [[0.08, -h], [0, -h, 0.03]]; const g = 0.022, w = 0.03, pitch = 0.072, y0 = -(grooves - 1) / 2 * pitch - h * 0.12;
  for (let i = 0; i < grooves; i++) { const y = y0 + i * pitch; p.push([0, y - w / 2, 0.012], [g, y - w / 2, 0.009], [g, y + w / 2, 0.009], [0, y + w / 2, 0.012]); }
  p.push([0, h, 0.03], [0.08, h]);
  return loft(H, H, 0.3, p);
}
// writable layer: chamfered top edge
export const writableGeo = (h, H = 1) => loft(H, H, 0.3, [[0.08, -h], [0, -h, 0.02], [0, h - 0.075, 0.034], [0.075, h, 0.034], [0.18, h]]);
export const workGeo = (h, H = 1) => loft(H, H, 0.3, [[0.1, -h], [0, -h, 0.05], [0, h, 0.05], [0.1, h]], { arc: 12 });
// secrets: an open tray with a pocket
export const trayGeo = (h, H = 1) => loft(H, H, 0.3, [[0.08, -h], [0, -h, 0.02], [0, h, 0.032], [0.13, h, 0.034], [0.155, -h * 0.35, 0.04], [0.25, -h * 0.35]]);
export const lidGeo = (h, H = 1) => loft(H, H, 0.3, [[0.08, -h], [0, -h, 0.014], [0, h, 0.02], [0.1, h, 0.008], [0.115, h - 0.018, 0.008], [0.2, h - 0.018]]);
export const frameGeo = (hx, hz, R, wall, depth, b = 0.02) => loft(hx, hz, R, [[0, -depth, b], [0, depth, b], [wall, depth, b], [wall, -depth, b]], { closed: true });

const CUTX = [-1, -0.52, 0.08, 0.5, 1];
const CUTZ = [[-0.55, 0.02, 0.62], [-0.18, 0.34, 0.7], [-0.66, -0.22, 0.4], [-0.4, 0.12, 0.55]];
export function chunkRects() {
  const out = [];
  for (let c = 0; c < 4; c++) { const z = [-1, ...CUTZ[c], 1]; for (let r = 0; r < 4; r++) out.push({ x0: CUTX[c], x1: CUTX[c + 1], z0: z[r], z1: z[r + 1] }); }
  return out.map((q) => ({ x: (q.x0 + q.x1) / 2, z: (q.z0 + q.z1) / 2, hx: (q.x1 - q.x0) / 2, hz: (q.z1 - q.z0) / 2 }));
}
