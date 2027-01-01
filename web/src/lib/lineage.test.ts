import { describe, expect, it } from "vitest";
import { splitKey, steps } from "./lineage";

const e = (from: string, to: string) => ({ source: "openlineage", job: "j", from, to, state: "COMPLETE" });

describe("lineage steps", () => {
  it("puts sources before and results after the chosen dataset", () => {
    expect(steps({ root: "b", edges: [e("a", "b"), e("b", "c"), e("c", "d")] })).toEqual([
      { step: -1, nodes: ["a"] }, { step: 0, nodes: ["b"] }, { step: 1, nodes: ["c"] }, { step: 2, nodes: ["d"] }]);
  });
  it("ends on a loop", () => {
    expect(steps({ root: "a", edges: [e("a", "b"), e("b", "a"), e("a", "a")] })).toEqual([{ step: 0, nodes: ["a"] }, { step: 1, nodes: ["b"] }]);
  });
  it("splits keys at the first bar", () => {
    expect(splitKey("postgres://db:5432|sales.app.customers")).toEqual({ ns: "postgres://db:5432", name: "sales.app.customers" });
  });
});
