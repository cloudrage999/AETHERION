import { describe, expect, it } from "vitest";
import { roleLines, roleMap } from "./groupRoles";

describe("group roles", () => {
  it("keeps directory names that hold an equals sign", () => {
    const m = { "cn=ops,ou=groups,dc=example": "operator", "/platform/devs": "developer" };
    expect(roleMap(roleLines(m))).toEqual(m);
  });
  it("refuses lines without a role and repeated groups", () => {
    expect(() => roleMap("ops")).toThrow("group = role");
    expect(() => roleMap("ops =")).toThrow("group = role");
    expect(() => roleMap("ops = viewer\nops = admin")).toThrow("twice");
  });
});
