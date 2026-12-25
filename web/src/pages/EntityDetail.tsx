import { ExtensionPanels } from "@/components/ExtensionPage";
import { useQuery } from "@tanstack/react-query";
import { ArrowDownLeft, ArrowLeft, ArrowUpRight, GitPullRequestArrow } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { api } from "@/lib/api";
import { entityStyle } from "@/lib/entityStyle";
import { dateTime, humanize, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { EntityDetail as ED, HistoryEntry, Impact, Page } from "@/lib/types";
import { GovernancePanel } from "@/components/GovernancePanel";
import { ImpactView } from "@/components/ImpactView";
import { Badge, Button, Card, ConfidenceBar, cx, ErrorBox, JsonView, KV, Mono, SimulatedBadge, Spinner, StatusBadge, Tabs } from "@/components/ui";
import { NewChangeModal } from "./Changes";

export default function EntityDetail() {
  const { id = "" } = useParams();
  const { slug, base, can } = useOrg();
  const navigate = useNavigate();
  const [tab, setTab] = useState<"overview" | "impact" | "history">("overview");
  const [changeOpen, setChangeOpen] = useState(false);
  const q = useQuery({ queryKey: [slug, "entities", "detail", id], queryFn: () => api.get<ED>(`/orgs/${slug}/entities/${id}`) });
  const hist = useQuery({ queryKey: [slug, "entities", "history", id], queryFn: () => api.get<Page<HistoryEntry>>(`/orgs/${slug}/entities/${id}/history`), enabled: tab === "history" });
  const impact = useQuery({ queryKey: [slug, "impact", id], queryFn: () => api.get<Impact>(`/orgs/${slug}/entities/${id}/impact`), enabled: tab === "impact" });

  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const { entity: e, edges } = q.data;
  const st = entityStyle(e.type);
  const out = edges.filter((x) => x.direction === "out");
  const inc = edges.filter((x) => x.direction === "in");

  return (
    <div className="space-y-6">
      <div>
        <Link to={`${base}/inventory`} className="mb-3 inline-flex items-center gap-1.5 text-xs text-ink-400 hover:text-ink-200"><ArrowLeft className="size-3.5" /> Inventory</Link>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-center gap-4">
            <span className="grid size-12 place-items-center rounded-xl" style={{ background: `${st.color}1f`, boxShadow: `inset 0 0 0 1px ${st.color}55` }}><st.icon className="size-6" style={{ color: st.color }} /></span>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-semibold text-white">{e.name}</h1>
                <StatusBadge status={e.lifecycle_state} />
                {e.simulated && <SimulatedBadge />}
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-3 text-[12.5px] text-ink-400">
                <Mono>{e.type}</Mono><span>v{e.version}</span><span>last seen {timeAgo(e.last_seen)}</span><Badge>{e.management_mode}</Badge><Badge>{e.classification}</Badge>
              </div>
            </div>
          </div>
          {can("change:create") && e.connection_id && (
            <Button variant="primary" icon={<GitPullRequestArrow className="size-4" />} onClick={() => setChangeOpen(true)}>Request change</Button>
          )}
        </div>
      </div>

      <Tabs value={tab} onChange={setTab} tabs={[{ id: "overview", label: "Overview" }, { id: "impact", label: "Blast radius" }, { id: "history", label: "History" }]} />

      {tab === "overview" && (
        <div className="grid gap-6 xl:grid-cols-3">
          <div className="space-y-6 xl:col-span-2">
            <div className="grid gap-6 md:grid-cols-2">
              <Card title="Observed state"><JsonView value={e.observed_state} /></Card>
              <Card title="Attributes"><JsonView value={e.attrs} /></Card>
            </div>
            <ExtensionPanels entityId={e.id} entityType={e.type} />
            <Card title="Relationships" subtitle="Each edge records how it was learned and with what confidence" bodyClass="p-0">
              <table className="table-base">
                <thead><tr><th>Direction</th><th>Relationship</th><th>Entity</th><th>Method</th><th>Confidence</th></tr></thead>
                <tbody>
                  {[...out, ...inc].map((x) => {
                    const os = entityStyle(x.other_type);
                    return (
                      <tr key={x.id} className="cursor-pointer" onClick={() => navigate(`${base}/inventory/${x.other_id}`)}>
                        <td>{x.direction === "out" ? <span className="inline-flex items-center gap-1 text-xs text-aether-300"><ArrowUpRight className="size-3.5" />outgoing</span> : <span className="inline-flex items-center gap-1 text-xs text-nebula-300"><ArrowDownLeft className="size-3.5" />incoming</span>}</td>
                        <td><Mono>{x.type}</Mono></td>
                        <td><span className="inline-flex items-center gap-2"><os.icon className="size-3.5" style={{ color: os.color }} /><span className="text-ink-100">{x.other_name}</span><Mono className="text-[11px] text-ink-500">{x.other_type}</Mono></span></td>
                        <td><Badge tone={x.discovery_method === "inferred" ? "warning" : "neutral"}>{humanize(x.discovery_method)}</Badge></td>
                        <td><ConfidenceBar value={x.confidence} /></td>
                      </tr>
                    );
                  })}
                  {edges.length === 0 && <tr><td colSpan={5} className="py-8 text-center text-ink-500">No relationships</td></tr>}
                </tbody>
              </table>
            </Card>
          </div>
          <div className="space-y-6">
          <Card title="Provenance">
            <KV items={[
              ["Entity ID", <Mono>{e.id}</Mono>],
              ["Provider", e.provider],
              ["Reference", <Mono className="break-all">{e.provider_ref}</Mono>],
              ["Owner", e.owner_ref || <span className="text-ink-500">unassigned</span>],
              ["First seen", dateTime(e.first_seen)],
              ["Last seen", dateTime(e.last_seen)],
              ...(e.missing_since ? [["Missing since", dateTime(e.missing_since)] as [string, string]] : []),
            ]} />
          </Card>
          <GovernancePanel id={e.id} desired={e.desired_state} />
          </div>
        </div>
      )}

      {tab === "impact" && (
        <Card title="Blast radius" subtitle="What depends on this entity, directly or transitively">
          {impact.isPending ? <Spinner /> : impact.error ? <ErrorBox error={impact.error} /> : <ImpactView impact={impact.data} base={base} />}
        </Card>
      )}

      {tab === "history" && (
        <Card title="Version history" subtitle="Bitemporal snapshots: each observed change creates a new version">
          {hist.isPending ? <Spinner /> : hist.error ? <ErrorBox error={hist.error} /> : (
            <ol className="space-y-4">
              {hist.data.items.map((h, i) => {
                const prev = hist.data.items[i + 1];
                return (
                  <li key={h.version} className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-4">
                    <div className="mb-3 flex flex-wrap items-center gap-2 text-[12.5px]">
                      <Badge tone={i === 0 ? "success" : "neutral"}>v{h.version}{i === 0 ? " · current" : ""}</Badge>
                      <span className="text-ink-400">{dateTime(h.valid_from)} → {h.valid_to ? dateTime(h.valid_to) : "now"}</span>
                      <Mono className="ms-auto text-[11px] text-ink-500">{h.source}</Mono>
                    </div>
                    {prev ? <Diff a={prev.snapshot} b={h.snapshot} /> : <JsonView value={h.snapshot} />}
                  </li>
                );
              })}
            </ol>
          )}
        </Card>
      )}

      {changeOpen && <NewChangeModal open onClose={() => setChangeOpen(false)} onCreated={(cid) => navigate(`${base}/changes/${cid}`)} preset={{ connection_id: e.connection_id }} />}
    </div>
  );
}

function flatten(o: unknown, p = "", out: Record<string, string> = {}): Record<string, string> {
  if (o && typeof o === "object" && !Array.isArray(o)) {
    for (const [k, v] of Object.entries(o)) flatten(v, p ? `${p}.${k}` : k, out);
  } else out[p] = JSON.stringify(o);
  return out;
}

function Diff({ a, b }: { a: unknown; b: unknown }) {
  const fa = flatten(a);
  const fb = flatten(b);
  const keys = [...new Set([...Object.keys(fa), ...Object.keys(fb)])].sort();
  const changed = keys.filter((k) => fa[k] !== fb[k]);
  if (!changed.length) return <p className="text-[12.5px] text-ink-400">No field changes (re-observed).</p>;
  return (
    <div className="overflow-hidden rounded-lg border border-white/[0.06] font-mono text-[12px]">
      {changed.map((k) => (
        <div key={k} className="grid grid-cols-[minmax(140px,max-content)_1fr] border-b border-white/[0.04] last:border-0">
          <div className="bg-white/[0.02] px-3 py-1.5 text-ink-400">{k}</div>
          <div className="px-3 py-1.5">
            {fa[k] !== undefined && <span className={cx("me-2 rounded bg-rose-400/10 px-1 text-rose-300 line-through decoration-rose-400/50")}>{fa[k]}</span>}
            {fb[k] !== undefined && <span className="rounded bg-emerald-400/10 px-1 text-emerald-300">{fb[k]}</span>}
          </div>
        </div>
      ))}
    </div>
  );
}
