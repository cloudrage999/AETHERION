import type { ParamSpec } from "@/lib/types";

/** Renders inputs from a provider parameter schema. */
export function ParamForm({ params, values, onChange }: { params: ParamSpec[]; values: Record<string, unknown>; onChange: (v: Record<string, unknown>) => void }) {
  if (!params.length) return <p className="text-[13px] text-ink-400">No parameters.</p>;
  const set = (k: string, v: unknown) => onChange({ ...values, [k]: v });
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      {params.map((p) => {
        const v = values[p.name] ?? p.default ?? "";
        return (
          <label key={p.name} className={p.type === "bool" ? "flex items-center gap-2 sm:col-span-2" : ""}>
            {p.type === "bool" ? (
              <>
                <input type="checkbox" className="size-4 accent-aether-400" checked={!!v} onChange={(e) => set(p.name, e.target.checked)} />
                <span className="text-[13px] text-ink-200">{p.name}</span>
                {p.description && <span className="text-xs text-ink-500">{p.description}</span>}
              </>
            ) : (
              <>
                <span className="label">
                  {p.name} {p.required && <span className="text-aether-400">*</span>}
                </span>
                {p.enum?.length ? (
                  <select className="input" value={String(v)} onChange={(e) => set(p.name, e.target.value)}>
                    <option value="">Select…</option>
                    {p.enum.map((o) => (
                      <option key={o}>{o}</option>
                    ))}
                  </select>
                ) : (
                  <input
                    className="input"
                    type={p.type === "int" || p.type === "number" ? "number" : "text"}
                    value={String(v)}
                    placeholder={p.description}
                    onChange={(e) => set(p.name, p.type === "int" ? (e.target.value === "" ? "" : parseInt(e.target.value, 10)) : p.type === "number" ? parseFloat(e.target.value) : e.target.value)}
                  />
                )}
                {p.description && <span className="mt-1 block text-[11px] text-ink-500">{p.description}</span>}
              </>
            )}
          </label>
        );
      })}
    </div>
  );
}

export function cleanParams(params: ParamSpec[], values: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const p of params) {
    const v = values[p.name] ?? p.default;
    if (v === "" || v === undefined || (typeof v === "number" && Number.isNaN(v))) continue;
    out[p.name] = v;
  }
  return out;
}
