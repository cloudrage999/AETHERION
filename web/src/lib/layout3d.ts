// Deterministic 3D force layout for the optional digital-twin view (CAP-UXW-006). The same
// graph always lands in the same place (seeded start, fixed iteration count), so people can
// learn where things are.

export interface Pos3 { x: number; y: number; z: number }

function seed(id: string): number {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) h = Math.imul(h ^ id.charCodeAt(i), 16777619);
  return (h >>> 0) / 4294967296;
}

export function layout3d(nodes: { id: string }[], edges: { src: string; dst: string }[], iterations = 220): Map<string, Pos3> {
  const n = nodes.length;
  const pos = new Map<string, Pos3>();
  const r0 = 40 * Math.cbrt(Math.max(n, 1));
  nodes.forEach((node, i) => {
    // Spread start points on a sphere (golden spiral) with a seeded radius.
    const t = Math.acos(1 - (2 * (i + 0.5)) / Math.max(n, 1));
    const p = Math.PI * (1 + Math.sqrt(5)) * i;
    const r = r0 * (0.6 + 0.4 * seed(node.id));
    pos.set(node.id, { x: r * Math.sin(t) * Math.cos(p), y: r * Math.sin(t) * Math.sin(p), z: r * Math.cos(t) });
  });
  const links = edges.filter((e) => pos.has(e.src) && pos.has(e.dst) && e.src !== e.dst);
  const ids = nodes.map((x) => x.id);
  const k = 28; // ideal edge length
  for (let it = 0; it < iterations; it++) {
    const cool = 1 - it / iterations;
    const disp = new Map<string, Pos3>(ids.map((id) => [id, { x: 0, y: 0, z: 0 }]));
    // Repulsion (all pairs up to 600 nodes, then a sampled neighbourhood).
    const stride = n > 600 ? Math.ceil(n / 600) : 1;
    for (let i = 0; i < n; i++) {
      const a = pos.get(ids[i])!;
      for (let j = i + 1; j < n; j += stride) {
        const b = pos.get(ids[j])!;
        let dx = a.x - b.x, dy = a.y - b.y, dz = a.z - b.z;
        let d2 = dx * dx + dy * dy + dz * dz;
        if (d2 < 0.01) { dx = 0.1; dy = 0.1; dz = 0.1; d2 = 0.03; }
        const f = (k * k) / d2;
        const da = disp.get(ids[i])!, db = disp.get(ids[j])!;
        da.x += dx * f; da.y += dy * f; da.z += dz * f;
        db.x -= dx * f; db.y -= dy * f; db.z -= dz * f;
      }
    }
    for (const e of links) {
      const a = pos.get(e.src)!, b = pos.get(e.dst)!;
      const dx = a.x - b.x, dy = a.y - b.y, dz = a.z - b.z;
      const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.01;
      const f = d / k;
      const da = disp.get(e.src)!, db = disp.get(e.dst)!;
      da.x -= dx * f; da.y -= dy * f; da.z -= dz * f;
      db.x += dx * f; db.y += dy * f; db.z += dz * f;
    }
    const maxStep = 6 * cool + 0.2;
    for (const id of ids) {
      const p = pos.get(id)!, d = disp.get(id)!;
      // Gentle pull to the centre keeps disconnected parts in view.
      d.x -= p.x * 0.02; d.y -= p.y * 0.02; d.z -= p.z * 0.02;
      const len = Math.sqrt(d.x * d.x + d.y * d.y + d.z * d.z) || 1;
      const s = Math.min(len, maxStep) / len;
      p.x += d.x * s; p.y += d.y * s; p.z += d.z * s;
    }
  }
  return pos;
}
