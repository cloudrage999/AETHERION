import { describe, expect, it } from "vitest";
import { compactJSON, rawItemBodies } from "./integrity";

describe("integrity", () => {
  it("compacts JSON while preserving string whitespace", () => {
    expect(compactJSON('{ "a": "x y",\n  "b": [1, 2] }')).toBe('{"a":"x y","b":[1,2]}');
  });
  it("keeps escaped quotes inside strings", () => {
    expect(compactJSON('{"a": "say \\"hi\\" "}')).toBe('{"a":"say \\"hi\\" "}');
  });
  it("extracts raw item bodies without reparsing numbers", () => {
    const doc = `{"items": [ {"name":"a","sha256":"x","body": {"n": 0.8999999761581421, "s":"}"} }, {"name":"b","sha256":"y","body": [1,2]} ]}`;
    expect(rawItemBodies(doc)).toEqual(['{"n":0.8999999761581421,"s":"}"}', "[1,2]"]);
  });
});
