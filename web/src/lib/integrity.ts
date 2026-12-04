// Browser-side evidence integrity check. Mirrors internal/evidence.VerifyBundle:
// each item's sha256 is computed over the compact JSON of its body.
import type { EvidenceBundle } from "./types";

export async function sha256Hex(s: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Extracts each item's raw body text from the downloaded bundle so hashing
 * uses the exact bytes the server stored, not a re-serialisation.
 */
export function compactJSON(text: string): string {
  let out = "";
  let inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      out += c;
      if (c === "\\") {
        out += text[++i];
      } else if (c === '"') inStr = false;
    } else if (c === '"') {
      inStr = true;
      out += c;
    } else if (c !== " " && c !== "\n" && c !== "\r" && c !== "\t") out += c;
  }
  return out;
}

/** Finds the raw text of items[i].body in a JSON document without reparsing numbers. */
export function rawItemBodies(text: string): string[] {
  const compact = compactJSON(text);
  const bodies: string[] = [];
  const itemsAt = compact.indexOf('"items":[');
  if (itemsAt < 0) return bodies;
  let i = itemsAt + 9;
  while (i < compact.length && compact[i] !== "]") {
    const bodyKey = compact.indexOf('"body":', i);
    if (bodyKey < 0) break;
    const start = bodyKey + 7;
    const end = scanValue(compact, start);
    bodies.push(compact.slice(start, end));
    // advance to end of this item object
    let depth = 0;
    let j = end;
    for (; j < compact.length; j++) {
      const ch = compact[j];
      if (ch === '"') j = skipString(compact, j);
      else if (ch === "{" || ch === "[") depth++;
      else if (ch === "}" || ch === "]") {
        if (depth === 0) break;
        depth--;
      }
    }
    i = j + 1;
    if (compact[i] === ",") i++;
  }
  return bodies;
}

function skipString(s: string, i: number): number {
  for (let j = i + 1; j < s.length; j++) {
    if (s[j] === "\\") j++;
    else if (s[j] === '"') return j;
  }
  return s.length;
}

function scanValue(s: string, i: number): number {
  const c = s[i];
  if (c === '"') return skipString(s, i) + 1;
  if (c === "{" || c === "[") {
    let depth = 0;
    for (let j = i; j < s.length; j++) {
      const ch = s[j];
      if (ch === '"') j = skipString(s, j);
      else if (ch === "{" || ch === "[") depth++;
      else if (ch === "}" || ch === "]") {
        depth--;
        if (depth === 0) return j + 1;
      }
    }
    return s.length;
  }
  let j = i;
  while (j < s.length && s[j] !== "," && s[j] !== "}" && s[j] !== "]") j++;
  return j;
}

export interface ItemCheck { name: string; expected: string; actual: string; ok: boolean }

export async function verifyBundleText(text: string): Promise<{ ok: boolean; items: ItemCheck[]; bundleSha256: string }> {
  const bundle = JSON.parse(text) as EvidenceBundle;
  const raws = rawItemBodies(text);
  const items: ItemCheck[] = [];
  for (let i = 0; i < bundle.items.length; i++) {
    const it = bundle.items[i];
    const actual = await sha256Hex(raws[i] ?? "");
    items.push({ name: it.name, expected: it.sha256, actual, ok: actual === it.sha256 });
  }
  return { ok: items.length > 0 && items.every((x) => x.ok), items, bundleSha256: await sha256Hex(text) };
}
