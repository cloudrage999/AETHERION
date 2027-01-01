/** "group = role" lines for the form. Group names may hold "=" themselves (directory DNs), so the last one separates. */
export const roleLines = (m?: Record<string, string>) => Object.entries(m ?? {}).map(([g, r]) => `${g} = ${r}`).join("\n");

export function roleMap(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n").map((l) => l.trim()).filter(Boolean)) {
    const at = line.lastIndexOf("=");
    const group = line.slice(0, at).trim();
    const role = line.slice(at + 1).trim();
    if (at < 1 || !group || !role) throw new Error(`Write "${line}" as: group = role`);
    if (group in out) throw new Error(`The group "${group}" is there twice`);
    out[group] = role;
  }
  return out;
}
