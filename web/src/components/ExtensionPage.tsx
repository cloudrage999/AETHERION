import { useMutation, useQuery } from "@tanstack/react-query";
import { ExternalLink, Play } from "lucide-react";
import { useState, type FormEvent } from "react";
import { api } from "@/lib/api";
import { useOrg } from "@/lib/org";
import { Badge, Button, Card, ErrorBox, JsonView, KV, Spinner } from "./ui";

// Declarative extension pages (CAP-EXT-009). An extension's manifest declares blocks; this
// renderer draws them with the console's own components only. Text is shown as text, links
// are https only (checked by the platform at publish), and results are read from the
// invocation's JSON output. No markup, script or style from an extension reaches the page.

export type UIField = { name: string; label: string; type: "string" | "number" | "boolean" | "select"; required?: boolean; options?: string[]; max_length?: number };
export type UIBlock = {
  type: "text" | "form" | "result" | "link";
  text?: string; fields?: UIField[]; submit?: string;
  view?: "table" | "keyvalue" | "list" | "json"; path?: string; columns?: { key: string; label: string }[];
  url?: string; label?: string;
};
export type UIPage = { id: string; title: string; placement: "navigation" | "entity"; entity_kinds?: string[]; blocks: UIBlock[] };
export type Contribution = { install_id: string; package: string; version: string; pages: UIPage[] };
type Invocation = { id: string; status: string; output?: unknown; error?: string };

export function useContributions() {
  const { slug, base } = useOrg();
  return useQuery({ queryKey: [slug, "ext-ui"], queryFn: () => api.get<{ items: Contribution[] }>(`${base}/extensions/ui`) });
}

function pick(v: unknown, path?: string): unknown {
  if (!path) return v;
  let cur = v;
  for (const k of path.split(".")) {
    if (cur === null || typeof cur !== "object" || Array.isArray(cur)) return undefined;
    cur = (cur as Record<string, unknown>)[k];
  }
  return cur;
}

const show = (v: unknown) => (v === null || v === undefined ? "—" : typeof v === "object" ? JSON.stringify(v) : String(v));

function Result({ block, output }: { block: UIBlock; output: unknown }) {
  const v = pick(output, block.path);
  if (v === undefined) return <p className="text-[13px] text-ink-400">The extension returned nothing at {block.path || "the top level"}.</p>;
  switch (block.view) {
    case "list":
      return Array.isArray(v) ? <ul className="list-disc space-y-1 pl-5 text-[13px] text-ink-200">{v.map((x, i) => <li key={i}>{show(x)}</li>)}</ul> : <p className="text-[13px]">{show(v)}</p>;
    case "keyvalue":
      return v && typeof v === "object" && !Array.isArray(v)
        ? <KV items={Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, show(x)])} />
        : <p className="text-[13px]">{show(v)}</p>;
    case "table": {
      const rows = Array.isArray(v) ? v : [];
      return (
        <table className="table-base"><thead><tr>{block.columns?.map((c) => <th key={c.key}>{c.label}</th>)}</tr></thead>
          <tbody>{rows.map((r, i) => <tr key={i}>{block.columns?.map((c) => <td key={c.key}>{show(pick(r, c.key))}</td>)}</tr>)}</tbody></table>
      );
    }
    default:
      return <JsonView value={v} />;
  }
}

function Field({ f, value, onChange }: { f: UIField; value: unknown; onChange: (v: unknown) => void }) {
  const id = `f-${f.name}`;
  const label = <label htmlFor={id} className="text-[12px] text-ink-300">{f.label}{f.required ? " *" : ""}</label>;
  if (f.type === "boolean") {
    return <div className="flex items-center gap-2"><input id={id} type="checkbox" checked={value === true} onChange={(e) => onChange(e.target.checked)} />{label}</div>;
  }
  return (
    <div className="space-y-1">{label}
      {f.type === "select" ? (
        <select id={id} className="input" value={(value as string) ?? ""} onChange={(e) => onChange(e.target.value || undefined)}>
          <option value="">Choose…</option>{f.options?.map((o) => <option key={o} value={o}>{o}</option>)}
        </select>
      ) : (
        <input id={id} className="input" type={f.type === "number" ? "number" : "text"} maxLength={f.max_length || undefined} value={(value as string | number | undefined) ?? ""}
          onChange={(e) => onChange(f.type === "number" ? (e.target.value === "" ? undefined : Number(e.target.value)) : e.target.value)} />
      )}
    </div>
  );
}

export function ExtensionPage({ c, page, entityId }: { c: Contribution; page: UIPage; entityId?: string }) {
  const { base } = useOrg();
  const [form, setForm] = useState<Record<string, unknown>>({});
  const [invId, setInvId] = useState<string>();
  const submit = useMutation({
    mutationFn: () => api.post<Invocation>(`${base}/extensions/installs/${c.install_id}/ui/${page.id}/submit`, { form, entity_id: entityId }),
    onSuccess: (inv) => setInvId(inv.id),
  });
  const inv = useQuery({
    queryKey: ["ext-inv", invId], enabled: !!invId,
    queryFn: () => api.get<Invocation>(`${base}/extensions/invocations/${invId}`),
    refetchInterval: (q) => (q.state.data && !["queued", "running"].includes(q.state.data.status) ? false : 1000),
  });
  const done = inv.data && !["queued", "running"].includes(inv.data.status);
  const onSubmit = (e: FormEvent) => { e.preventDefault(); submit.mutate(); };
  return (
    <Card title={page.title} subtitle={<span>From <Badge tone="violet">{c.package}@{c.version}</Badge>, rendered by the console</span>}>
      <div className="space-y-4">
        {page.blocks.map((b, i) => {
          switch (b.type) {
            case "text":
              return <div key={i} className="space-y-2 text-[13px] text-ink-200">{b.text?.split(/\n{2,}/).map((p, j) => <p key={j} className="whitespace-pre-line">{p}</p>)}</div>;
            case "link":
              return <a key={i} className="inline-flex items-center gap-1 text-[13px] text-aether-300 hover:underline" href={b.url} target="_blank" rel="noopener noreferrer nofollow">{b.label}<ExternalLink className="size-3" /></a>;
            case "form":
              return (
                <form key={i} onSubmit={onSubmit} className="space-y-3">
                  <div className="grid gap-3 sm:grid-cols-2">{b.fields?.map((f) => <Field key={f.name} f={f} value={form[f.name]} onChange={(v) => setForm((s) => ({ ...s, [f.name]: v }))} />)}</div>
                  <Button type="submit" variant="primary" icon={<Play className="size-3.5" />} loading={submit.isPending || (!!invId && !done)}>{b.submit || "Run"}</Button>
                  {submit.error && <ErrorBox error={submit.error} />}
                </form>
              );
            case "result":
              if (!invId) return null;
              if (!done) return <Spinner key={i} label="Running in the extension sandbox…" />;
              if (inv.data?.status !== "succeeded") return <ErrorBox key={i} error={new Error(inv.data?.error || `invocation ${inv.data?.status}`)} />;
              return <Result key={i} block={b} output={inv.data.output} />;
          }
          return null;
        })}
      </div>
    </Card>
  );
}

/** Entity panels contributed by extensions for one entity type. */
export function ExtensionPanels({ entityId, entityType }: { entityId: string; entityType: string }) {
  const q = useContributions();
  const panels = (q.data?.items ?? []).flatMap((c) => c.pages.filter((p) => p.placement === "entity" && p.entity_kinds?.includes(entityType)).map((p) => ({ c, p })));
  if (panels.length === 0) return null;
  return <div className="space-y-4">{panels.map(({ c, p }) => <ExtensionPage key={c.install_id + p.id} c={c} page={p} entityId={entityId} />)}</div>;
}
