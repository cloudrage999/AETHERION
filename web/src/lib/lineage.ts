export type ColumnEdge = { input: string; output: string; transform?: string };
export type Movement = { source: string; job: string; job_ref?: string; from: string; to: string; state: string; at?: string; columns?: ColumnEdge[] | null; transport?: Record<string, unknown> };
export type DataGraph = { root: string; direction: string; depth: number; nodes: string[]; edges: Movement[]; truncated: boolean };

/** A dataset key is "namespace|name"; neither part may hold a "|". */
export function splitKey(key: string): { ns: string; name: string } {
  const i = key.indexOf("|");
  return { ns: key.slice(0, i), name: key.slice(i + 1) };
}

/** Datasets by distance from the chosen one: sources at negative steps, what is made from it at positive ones. */
export function steps(g: Pick<DataGraph, "root" | "edges">): { step: number; nodes: string[] }[] {
  const at = new Map<string, number>([[g.root, 0]]);
  const walk = (sign: 1 | -1) => {
    let front = [g.root];
    for (let d = 1; front.length; d++) {
      const next: string[] = [];
      for (const e of g.edges) {
        const [here, there] = sign === 1 ? [e.from, e.to] : [e.to, e.from];
        if (front.includes(here) && !at.has(there)) { at.set(there, sign * d); next.push(there); }
      }
      front = next;
    }
  };
  walk(1);
  walk(-1);
  const by = new Map<number, string[]>();
  for (const [n, s] of at) by.set(s, [...(by.get(s) ?? []), n]);
  return [...by].sort((a, b) => a[0] - b[0]).map(([step, nodes]) => ({ step, nodes: nodes.sort() }));
}
