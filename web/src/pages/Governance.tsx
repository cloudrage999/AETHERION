import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, AlertTriangle, CheckCircle2, Clock3, Scissors, ShieldCheck, Wrench } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Change, Classification, DriftProposal, GraphHealth, Page, RetentionPolicy } from "@/lib/types";
import { EmergencyCard, StandInsCard, WindowsCard } from "@/components/Authority";
import { FreezeCard } from "@/components/Freezes";
import { Badge, Button, Card, cx, Empty, ErrorBox, Mono, PageHeader, Spinner } from "@/components/ui";

export const CLASSES: Classification[] = ["public", "internal", "confidential", "restricted"];
export const classTone = (c: string) => (c === "restricted" ? "danger" : c === "confidential" ? "warning" : c === "public" ? "success" : "neutral") as "danger" | "warning" | "success" | "neutral";

function show(v: unknown) {
  return v === undefined || v === null ? <span className="text-ink-500">absent</span> : <Mono>{typeof v === "string" ? v : JSON.stringify(v)}</Mono>;
}

export default function GovernancePage() {
  return (
    <div className="space-y-6">
      <PageHeader icon={<ShieldCheck className="size-5" />} title="Governance"
        subtitle="When changes may start and who decides for whom; how fresh the graph is, how much of it has an owner and a classification, where reality has drifted from intent, and how long observation history is kept." />
      <HealthCard />
      <FreezeCard />
      <WindowsCard />
      <StandInsCard />
      <EmergencyCard />
      <DriftCard />
      <RetentionCard />
    </div>
  );
}

function Coverage({ label, pct, n, of }: { label: string; pct: number; n: number; of: number }) {
  return (
    <div className="min-w-[10rem] flex-1">
      <div className="flex items-baseline justify-between text-[11.5px]"><span className="text-ink-400">{label}</span><span className="font-mono tabular-nums text-ink-200">{n}/{of} · {pct}%</span></div>
      <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-white/10" role="meter" aria-valuenow={pct} aria-valuemax={100} aria-label={label}>
        <div className={cx("h-full rounded-full", pct >= 80 ? "bg-emerald-400" : pct >= 40 ? "bg-aether-400" : "bg-amber-400")} style={{ width: `${Math.max(pct, 2)}%` }} />
      </div>
    </div>
  );
}

function HealthCard() {
  const { slug } = useOrg();
  const q = useQuery({ queryKey: [slug, "graph", "health"], queryFn: () => api.get<GraphHealth>(`/orgs/${slug}/graph/health`), refetchInterval: 30_000 });
  if (q.isPending) return <Card><Spinner /></Card>;
  if (q.error) return <ErrorBox error={q.error} />;
  const h = q.data;
  const c = h.coverage;
  return (
    <Card title={<span className="inline-flex items-center gap-2"><Activity className="size-4 text-aether-300" />Graph health</span>}
      subtitle={`${h.level} · ${h.assumptions[0] ?? ""}`}>
      <div className="flex flex-wrap items-center gap-8">
        <div className="text-center">
          <div className={cx("font-mono text-5xl font-semibold tabular-nums", h.score >= 80 ? "text-emerald-300" : h.score >= 50 ? "text-aether-200" : "text-amber-300")}>{h.score}</div>
          <div className="text-[11px] uppercase tracking-wider text-ink-500">of 100</div>
        </div>
        <div className="flex min-w-0 flex-1 flex-wrap gap-6">
          <Coverage label="Owner assigned" pct={c.owner_pct} n={c.with_owner} of={c.live} />
          <Coverage label="In a project" pct={c.project_pct} n={c.with_project} of={c.live} />
          <Coverage label="Classified by governance" pct={c.classified_pct} n={c.governed} of={c.live} />
        </div>
        <div className="grid grid-cols-2 gap-x-6 gap-y-1 text-[12px] text-ink-400">
          <span>Relationships</span><span className="font-mono tabular-nums text-ink-100">{c.relationships}</span>
          <span>Avg confidence</span><span className="font-mono tabular-nums text-ink-100">{c.avg_confidence}</span>
          <span>Low confidence</span><span className="font-mono tabular-nums text-ink-100">{c.low_confidence}</span>
          <span>Unconnected</span><span className="font-mono tabular-nums text-ink-100">{c.orphans}</span>
        </div>
      </div>
      <table className="table-base mt-5">
        <thead><tr><th>Connection</th><th>Provider</th><th>Entities</th><th>Last discovery</th><th>Freshness</th></tr></thead>
        <tbody>
          {h.connections.map((x) => (
            <tr key={x.id}>
              <td className="text-ink-100">{x.name}</td><td><Mono>{x.provider}</Mono></td><td className="tabular-nums">{x.entities}</td>
              <td>{x.last_discovery_at ? <span title={dateTime(x.last_discovery_at)}>{timeAgo(x.last_discovery_at)}</span> : <span className="text-ink-500">never</span>}</td>
              <td>{x.stale ? <Badge tone="warning" dot>stale</Badge> : <Badge tone="success" dot>fresh</Badge>}</td>
            </tr>
          ))}
          {h.connections.length === 0 && <tr><td colSpan={5} className="py-6 text-center text-ink-500">No connections</td></tr>}
        </tbody>
      </table>
      {h.unknowns.length > 0 && (
        <ul className="mt-4 space-y-1.5 text-[12.5px]">
          {h.unknowns.map((u) => <li key={u.question} className="flex gap-2 text-ink-300"><AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-amber-300" /><span>{u.question} <span className="text-ink-500">· {u.resolved_by}</span></span></li>)}
        </ul>
      )}
    </Card>
  );
}

function DriftCard() {
  const { slug, base, can } = useOrg();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "drift"], queryFn: () => api.get<Page<DriftProposal>>(`/orgs/${slug}/drift`), refetchInterval: 30_000 });
  const fix = useMutation({
    mutationFn: (id: string) => api.post<{ change: Change }>(`/orgs/${slug}/entities/${id}/remediate`, { environment: "development" }),
    onSuccess: (r) => { toast.success("Remediation change opened", { description: r.change.title }); void qc.invalidateQueries({ queryKey: [slug, "drift"] }); navigate(`${base}/changes/${r.change.id}`); },
    onError: (e) => toast.error("Could not remediate", { description: (e as Error).message }),
  });
  return (
    <Card title={<span className="inline-flex items-center gap-2"><Wrench className="size-4 text-nebula-300" />Drift</span>}
      subtitle="Entities with a desired state that observation contradicts. Remediation opens an ordinary change, so policy, approval and verification still apply." bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? (
        <Empty icon={<CheckCircle2 className="size-5" />} title="No drift">Every entity with a desired state matches what discovery last observed.</Empty>
      ) : (
        <table className="table-base">
          <thead><tr><th>Entity</th><th>Differences</th><th>Remediation</th><th /></tr></thead>
          <tbody>
            {q.data.items.map((d) => (
              <tr key={d.entity_id}>
                <td><Link className="text-ink-100 hover:text-aether-300" to={`${base}/inventory/${d.entity_id}`}>{d.name}</Link><div><Mono className="text-[11px] text-ink-500">{d.type}</Mono></div></td>
                <td><ul className="space-y-0.5 text-[12px]">{d.fields.map((f) => <li key={f.key}><Mono className="text-ink-300">{f.key}</Mono>: want {show(f.desired)}, observed {show(f.observed)}</li>)}</ul></td>
                <td>{d.automatable ? <span className="inline-flex items-center gap-2"><Mono>{d.operation}</Mono>{d.destructive && <Badge tone="danger">destructive</Badge>}</span> : <span className="text-[12px] text-ink-500">{d.reason}</span>}</td>
                <td className="text-end">{d.automatable && can("change:create") && <Button size="sm" variant="primary" loading={fix.isPending && fix.variables === d.entity_id} onClick={() => fix.mutate(d.entity_id)}>Remediate</Button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

function RetentionCard() {
  const { slug, can } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "retention"], queryFn: () => api.get<Page<RetentionPolicy>>(`/orgs/${slug}/retention-policies`) });
  const [cls, setCls] = useState<Classification>("restricted");
  const [days, setDays] = useState(90);
  const save = useMutation({
    mutationFn: () => api.put<RetentionPolicy>(`/orgs/${slug}/retention-policies`, { classification: cls, history_days: days }),
    onSuccess: () => { toast.success("Retention policy saved"); void qc.invalidateQueries({ queryKey: [slug, "retention"] }); },
    onError: (e) => toast.error("Could not save", { description: (e as Error).message }),
  });
  const apply = useMutation({
    mutationFn: () => api.post<{ pruned: Record<string, number> }>(`/orgs/${slug}/retention-policies/apply`),
    onSuccess: (r) => { const n = Object.values(r.pruned).reduce((a, b) => a + b, 0); toast.success(`Pruned ${n} history rows`); void qc.invalidateQueries({ queryKey: [slug, "retention"] }); },
    onError: (e) => toast.error("Could not apply", { description: (e as Error).message }),
  });
  return (
    <Card title={<span className="inline-flex items-center gap-2"><Clock3 className="size-4 text-amber-300" />History retention</span>}
      subtitle="Closed observation history older than the policy is pruned for entities of that classification. Current state is never pruned."
      actions={can("inventory:write") && <Button size="sm" variant="ghost" icon={<Scissors className="size-3.5" />} loading={apply.isPending} onClick={() => apply.mutate()}>Apply now</Button>}>
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {CLASSES.map((c) => {
              const p = q.data.items.find((x) => x.classification === c);
              return (
                <div key={c} className="rounded-lg border border-white/[0.06] bg-ink-950/40 p-3">
                  <Badge tone={classTone(c)}>{c}</Badge>
                  <div className="mt-2 font-mono text-xl tabular-nums text-white">{p ? `${p.history_days} d` : "∞"}</div>
                  <div className="text-[11.5px] text-ink-500">{p?.last_applied_at ? `applied ${timeAgo(p.last_applied_at)} · pruned ${p.last_pruned}` : p ? "not applied yet" : "kept forever"}</div>
                </div>
              );
            })}
          </div>
          {can("inventory:write") && (
            <div className="mt-4 flex flex-wrap items-end gap-3 text-[12.5px]">
              <label className="space-y-1"><span className="block text-ink-400">Classification</span>
                <select className="input" value={cls} onChange={(e) => setCls(e.target.value as Classification)}>{CLASSES.map((c) => <option key={c}>{c}</option>)}</select></label>
              <label className="space-y-1"><span className="block text-ink-400">Keep history (days)</span>
                <input className="input w-32" type="number" min={1} max={3650} value={days} onChange={(e) => setDays(Number(e.target.value))} /></label>
              <Button variant="primary" loading={save.isPending} onClick={() => save.mutate()}>Save policy</Button>
            </div>
          )}
        </>
      )}
    </Card>
  );
}

