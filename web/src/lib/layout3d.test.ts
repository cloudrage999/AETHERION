import { describe, expect, it } from "vitest";
import { layout3d } from "./layout3d";

describe("layout3d", () => {
  const nodes = ["a", "b", "c", "d", "e"].map((id) => ({ id }));
  const edges = [{ src: "a", dst: "b" }, { src: "b", dst: "c" }, { src: "d", dst: "e" }];
  it("is deterministic and finite", () => {
    const p1 = layout3d(nodes, edges), p2 = layout3d(nodes, edges);
    for (const n of nodes) {
      const a = p1.get(n.id)!, b = p2.get(n.id)!;
      expect(a).toEqual(b);
      expect(Number.isFinite(a.x + a.y + a.z)).toBe(true);
    }
  });
  it("keeps linked nodes closer than unlinked ones", () => {
    const p = layout3d(nodes, edges);
    const d = (x: string, y: string) => { const a = p.get(x)!, b = p.get(y)!; return Math.hypot(a.x - b.x, a.y - b.y, a.z - b.z); };
    expect(d("a", "b")).toBeLessThan(d("a", "e"));
  });
});
