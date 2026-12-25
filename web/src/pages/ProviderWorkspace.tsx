import { useQuery } from "@tanstack/react-query";
import { Building2, Gauge, Handshake, Layers } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import { Badge, Card, Empty, ErrorBox, KV, PageHeader, Spinner, Stat, Tabs } from "@/components/ui";

type Commitment = { id: string; resource_name: string; party: string; kind: "capacity" | "spend"; quantity?: number; amount?: number; currency?: string;
  starts_on: string; ends_on: string; reference?: string; state: string; actual: number; progress?: number; basis: string };
type Ownership = { at: string; actor: string; action: string; detail?: string };
type Res = { id: string; name: string; kind: string; provider: string; status: string; availability: string; owner_contact: string;
  rights: { ip: string; data: string; infrastructure: string; notes?: string }; capacity?: number; active_allocations: number; pending_allocations: number;
  utilization?: number; actual_cost_30d: Record<string, number>; commitments: Commitment[]; ownership_record: Ownership[];
  allocations?: { id: string; project_slug: string; purpose: string; status: string; expires_at?: string }[] };
type Party = { party: string; resources: Res[]; active_allocations: number; pending_allocations: number; capacity: number; unbounded_resources: number; commitments: number; commitments_at_risk: number };
type Workspace = { parties: Party[]; generated_at: string; notes: string[] };

const pct = (v?: number) => (v === undefined || v === null ? "—" : `${Math.round(v * 100)}%`);

/** A thin meter with its value as text, so the number never depends on colour alone. */
function Meter({ value, label }: { value?: number; label: string }) {
  if (value === undefined || value === null) return <span className="text-[12px] text-ink-500">no maximum</span>;
  const w = Math.min(100, Math.max(2, value * 100));
  return (
    <span className="inline-flex items-center gap-2" aria-label={`${label} ${pct(value)}`}>
      <span className="h-1.5 w-24 overflow-hidden rounded-full bg-white/10"><span className="block h-full rounded-full bg-aether-400" style={{ width: `${w}%` }} /></span>
      <span className="font-mono text-[11px] tabular-nums text-ink-300">{pct(value)}</span>
    </span>
  );
}

const stateTone = (c: Commitment) => (c.state !== "active" ? "neutral" : c.progress !== undefined && c.progress >= 1 ? "success" : "warning") as "neutral" | "success" | "warning";

export default function ProviderWorkspacePage() {
  const { slug, base } = useOrg();
  const q = useQuery({ queryKey: [slug, "provider-ws"], queryFn: () => api.get<Workspace>(`${base}/provider-workspace`) });
  const [sel, setSel] = useState<string>();
  const parties = q.data?.parties ?? [];
  const cur = parties.find((p) => p.party === sel) ?? parties[0];
  return (
    <div className="space-y-6">
      <PageHeader icon={<Building2 className="size-5" />} title="Provider & investor workspace"
        subtitle="What each owning party contributes: the catalog, capacity and who is using it, commitments and how far they are met, costs, and the ownership record." />
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : parties.length === 0 ? (
        <Empty icon={<Building2 className="size-5" />} title="No resources yet">Onboard a connection as a resource to see it here.</Empty>
      ) : cur && (
        <>
          <Tabs value={cur.party} onChange={setSel} tabs={parties.map((p) => ({ id: p.party, label: p.party, count: p.resources.length }))} />
          <div className="grid gap-4 sm:grid-cols-4">
            <Stat label="Resources" value={cur.resources.length} hint={`${cur.unbounded_resources} without a maximum`} icon={<Layers className="size-4" />} />
            <Stat label="Allocated" value={`${cur.active_allocations} of ${cur.capacity || "—"}`} hint={`${cur.pending_allocations} requested`} tone="violet" icon={<Gauge className="size-4" />} />
            <Stat label="Commitments" value={cur.commitments} hint="recorded, measured, not enforced" tone="info" icon={<Handshake className="size-4" />} />
            <Stat label="Commitments at risk" value={cur.commitments_at_risk} hint="active capacity below committed" tone={cur.commitments_at_risk > 0 ? "warning" : "success"} />
          </div>
          {cur.resources.map((r) => (
            <Card key={r.id} title={<span className="flex items-center gap-2">{r.name}<Badge>{r.kind}</Badge><Badge tone={r.availability === "available" ? "success" : "warning"}>{r.availability.replace("_", " ")}</Badge></span>}
              subtitle={`${r.provider} · contact ${r.owner_contact}`}>
              <div className="grid gap-6 lg:grid-cols-3">
                <div className="space-y-3">
                  <h3 className="text-[12px] font-medium uppercase tracking-wide text-ink-400">Capacity and use</h3>
                  <KV items={[
                    ["Utilization", <Meter key="u" value={r.utilization} label="utilization" />],
                    ["Allocations", `${r.active_allocations} active, ${r.pending_allocations} requested${r.capacity ? ` (maximum ${r.capacity})` : ""}`],
                    ["Actual cost, 30 days", Object.keys(r.actual_cost_30d).length ? Object.entries(r.actual_cost_30d).map(([c, a]) => `${a.toFixed(2)} ${c}`).join(", ") : "no cost records"],
                  ]} />
                  {(r.allocations ?? []).filter((a) => a.status === "active").length > 0 && (
                    <ul className="space-y-1 text-[12px] text-ink-300">{(r.allocations ?? []).filter((a) => a.status === "active").map((a) => <li key={a.id}><Badge tone="info">{a.project_slug}</Badge> {a.purpose}</li>)}</ul>
                  )}
                </div>
                <div className="space-y-3">
                  <h3 className="text-[12px] font-medium uppercase tracking-wide text-ink-400">Commitments</h3>
                  {r.commitments.length === 0 ? <p className="text-[12px] text-ink-500">None recorded.</p> : (
                    <ul className="space-y-3">{r.commitments.map((c) => (
                      <li key={c.id} className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2 text-[13px] text-ink-100">
                          <Badge tone={stateTone(c)}>{c.state}</Badge>
                          {c.kind === "capacity" ? `${c.quantity} allocations` : `${c.amount?.toFixed(2)} ${c.currency}`} by {c.party}
                        </div>
                        <div className="text-[12px] text-ink-400">{c.starts_on} to {c.ends_on}{c.reference ? ` · ${c.reference}` : ""}</div>
                        <div className="flex items-center gap-2 text-[12px] text-ink-300"><Meter value={c.progress} label="met" /> {c.kind === "spend" ? `${c.actual.toFixed(2)} ${c.currency} so far` : `${c.actual} now`}</div>
                      </li>
                    ))}</ul>
                  )}
                </div>
                <div className="space-y-3">
                  <h3 className="text-[12px] font-medium uppercase tracking-wide text-ink-400">Ownership record</h3>
                  <KV items={[["IP", r.rights.ip], ["Data", r.rights.data], ["Infrastructure", r.rights.infrastructure]]} />
                  <ol className="space-y-1 border-l border-white/10 pl-3 text-[12px] text-ink-300">{r.ownership_record.slice(-8).map((ev, i) => (
                    <li key={i}><span className="text-ink-100">{ev.action.replace("resource.", "").replaceAll("_", " ")}</span>{ev.detail ? ` · ${ev.detail}` : ""} <span className="text-ink-500">· {ev.actor} · {timeAgo(ev.at)}</span></li>
                  ))}</ol>
                </div>
              </div>
            </Card>
          ))}
          <ul className="list-disc space-y-1 pl-5 text-[12px] text-ink-400">{q.data?.notes.map((n) => <li key={n}>{n}</li>)}</ul>
        </>
      )}
    </div>
  );
}
