import { describe, expect, it } from "vitest";
import { visibleNav } from "./navFilter";

const nav = [
  { section: "Operate", items: [{ to: "", perm: "org:read" }, { to: "changes", perm: "change:read" }, { to: "remote", perm: "remote:read" }] },
  { section: "Trust", items: [{ to: "audit", perm: "audit:read" }] },
  { section: "Platform", items: [{ to: "catalog" }] },
];

describe("role-aware navigation", () => {
  it("hides items and empty sections the role cannot open", () => {
    const viewer = new Set(["org:read", "change:read"]);
    const out = visibleNav(nav, (p) => viewer.has(p));
    expect(out.map((s) => s.section)).toEqual(["Operate", "Platform"]);
    expect(out[0].items.map((i) => i.to)).toEqual(["", "changes"]);
  });
  it("shows everything to a role holding every permission", () => {
    const out = visibleNav(nav, () => true);
    expect(out.flatMap((s) => s.items).length).toBe(5);
  });
  it("shows only unguarded items while permissions are unknown", () => {
    const out = visibleNav(nav, () => false);
    expect(out.flatMap((s) => s.items.map((i) => i.to))).toEqual(["catalog"]);
  });
});
