import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, Boxes, CheckCircle2, Clock, GitPullRequestArrow, Link2, Plug, ShieldCheck, ShieldX, XCircle, Zap } from "lucide-react";
import { Link, useNavigate } from "react-router";
import { api } from "@/lib/api";
import { entityStyle } from "@/lib/entityStyle";
import { humanize, timeAgo } from "@/lib/format";
import { useLive } from "@/lib/live";
import { useOrg } from "@/lib/org";
import { useI18n } from "@/lib/i18n";
import type { AuditVerify, Change, Page, Summary } from "@/lib/types";
import { AttentionCard } from "@/pages/Attention";
import { BarList } from "@/components/BarList";
import { Badge, Card, ConfidenceBar, Empty, ErrorBox, Mono, PageHeader, RiskBadge, SimulatedBadge, Spinner, Stat, StatusBadge } from "@/components/ui";

export default function Dashboard() {
  const { slug, org, base, can } = useOrg();
  const navigate = useNavigate();
  const { t: tr, num } = useI18n();
  const summary = useQuery({ queryKey: [slug, "summary"], queryFn: () => api.get<Summary>(`/orgs/${slug}/summary`) });
  const changes = useQuery({ queryKey: [slug, "changes", "recent"], queryFn: () => api.get<Page<Change>>(`/orgs/${slug}/changes?limit=8`) });
  const chain = useQuery({ queryKey: [slug, "audit", "verify"], queryFn: () => api.get<AuditVerify>(`/orgs/${slug}/audit/verify`), refetchInterval: 60_000, enabled: can("audit:read") });

  if (summary.isPending) return <Spinner />;
  if (summary.error) return <ErrorBox error={summary.error} />;
  const s = summary.data;
  const t = s.totals;

  return (
    <div className="space-y-6">
      <PageHeader
        title={<span>{tr("Command Center")} <span className="text-ink-500">/</span> <span className="text-gradient">{org?.name}</span></span>}
        subtitle={tr("Live state of your platform: what exists, what is changing, and whether you can prove it.")}
        actions={
          <>
            {can("connection:write") && <Link to={`${base}/connections?new=1`} className="inline-flex h-9 items-center gap-2 rounded-lg border border-white/10 bg-white/[0.04] px-3.5 text-[13px] font-medium hover:bg-white/[0.08]"><Plug className="size-4" /> {tr("Connect system")}</Link>}
            {can("change:create") && <Link to={`${base}/changes?new=1`} className="inline-flex h-9 items-center gap-2 rounded-lg bg-gradient-to-b from-aether-400 to-aether-500 px-3.5 text-[13px] font-medium text-ink-950 shadow-[0_8px_24px_-8px_rgb(34_211_238/0.6)] hover:brightness-110"><GitPullRequestArrow className="size-4" /> {tr("Request change")}</Link>}
          </>
        }
      />

      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
        <Stat label={tr("Entities")} value={num(t.entities)} icon={<Boxes className="size-4" />} hint={`${num(s.entity_types.length)} ${tr("types")}`} to={`${base}/inventory`} />
        <Stat label={tr("Relationships")} value={num(t.relationships)} icon={<Link2 className="size-4" />} tone="violet" hint={tr("in the resource graph")} to={`${base}/graph`} />
        <Stat label={tr("Connections")} value={num(t.connections)} icon={<Plug className="size-4" />} hint={`freshest ${timeAgo(s.freshness.newest_discovery)}`} to={`${base}/connections`} />
        <Stat label={tr("Awaiting approval")} value={num(t.changes_awaiting_approval)} icon={<Clock className="size-4" />} tone="warning" hint={tr("changes need a decision")} to={`${base}/changes?status=awaiting_approval`} />
        <Stat label={tr("Verified changes")} value={num(t.changes_succeeded)} icon={<CheckCircle2 className="size-4" />} tone="success" hint={`${num(t.changes_in_flight)} ${tr("in flight")}`} to={`${base}/changes?status=succeeded`} />
        <Stat label={tr("Unsuccessful")} value={num(t.changes_unsuccessful)} icon={<XCircle className="size-4" />} tone="danger" hint={tr("failed, denied or unverified")} to={`${base}/changes`} />
      </div>

      <AttentionCard />

      <div className="grid gap-6 xl:grid-cols-3">
        <Card
          className="xl:col-span-2"
          title={tr("Recent changes")}
          subtitle="Every change is planned, policy-checked, executed in the worker plane and independently verified."
          actions={<Link to={`${base}/changes`} className="text-xs text-aether-300 hover:underline">{tr("View all")}</Link>}
          bodyClass="p-0"
        >
          {changes.data?.items.length ? (
            <table className="table-base">
              <thead>
                <tr><th>Change</th><th>Env</th><th>Risk</th><th>Status</th><th className="text-end">When</th></tr>
              </thead>
              <tbody>
                {changes.data.items.map((c) => (
                  <tr key={c.id} className="cursor-pointer" onClick={() => navigate(`${base}/changes/${c.id}`)}>
                    <td>
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-ink-100">{c.title || c.operation}</span>
                        {c.simulated && <SimulatedBadge />}
                      </div>
                      <Mono className="text-[11px] text-ink-500">{c.operation}</Mono>
                    </td>
                    <td><Badge tone={c.environment === "production" ? "danger" : "neutral"}>{c.environment}</Badge></td>
                    <td><RiskBadge level={c.risk_level} /></td>
                    <td><StatusBadge status={c.status} /></td>
                    <td className="text-end text-xs text-ink-400">{timeAgo(c.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty icon={<GitPullRequestArrow className="size-5" />} title="No changes yet">Request a change to see the plan → policy → execute → verify pipeline in action.</Empty>
          )}
        </Card>

        <div className="space-y-6">
          {can("audit:read") && <Card title="Audit chain" subtitle="Hash-chained, append-only, tamper-evident">
            {chain.data ? (
              <div className="flex items-center gap-4">
                <div className={`grid size-12 place-items-center rounded-xl ${chain.data.valid ? "bg-emerald-400/10 text-emerald-300 ring-1 ring-emerald-400/30" : "bg-rose-400/10 text-rose-300 ring-1 ring-rose-400/30"}`}>
                  {chain.data.valid ? <ShieldCheck className="size-6" /> : <ShieldX className="size-6" />}
                </div>
                <div className="min-w-0">
                  <div className="font-medium text-white">{chain.data.valid ? "Chain intact" : "Chain broken"}</div>
                  <div className="text-xs text-ink-400">{chain.data.entries.toLocaleString()} entries · head #{chain.data.head_seq}</div>
                  <Mono className="block truncate text-[11px] text-ink-500">{chain.data.head_hash}</Mono>
                </div>
              </div>
            ) : chain.error ? <ErrorBox error={chain.error} /> : <Spinner />}
          </Card>}
          <LiveFeed />
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Entities by type" subtitle="Click a type to filter the inventory">
          {s.entity_types.length ? (
            <BarList
              rows={s.entity_types.map((e) => {
                const st = entityStyle(e.type);
                return { label: e.type, value: e.count, icon: <st.icon className="size-3.5" style={{ color: st.color }} /> };
              })}
              onSelect={(type) => navigate(`${base}/inventory?type=${encodeURIComponent(type)}`)}
            />
          ) : (
            <Empty icon={<Boxes className="size-5" />} title="Inventory is empty">Connect a system and run discovery.</Empty>
          )}
        </Card>
        <Card title="How relationships were learned" subtitle="Evidence method and mean confidence. Inferred edges are never presented as fact.">
          {s.relationship_methods.length ? (
            <BarList rows={s.relationship_methods.map((m) => ({ label: humanize(m.method), value: m.count, extra: <ConfidenceBar value={m.avg_confidence} /> }))} />
          ) : (
            <Empty title="No relationships yet" />
          )}
        </Card>
      </div>
    </div>
  );
}

function LiveFeed() {
  const { events, state } = useLive();
  return (
    <Card title="Live events" subtitle="Streamed from the transactional outbox" actions={<Badge tone={state === "live" ? "success" : "warning"} dot>{state}</Badge>} bodyClass="p-0">
      {events.length === 0 ? (
        <Empty icon={<Activity className="size-5" />} title="Waiting for events">Events appear here as changes and discoveries progress.</Empty>
      ) : (
        <ul className="max-h-[300px] divide-y divide-white/[0.04] overflow-y-auto">
          {events.slice(0, 30).map((e) => (
            <li key={e.id} className="flex animate-fade-in items-start gap-3 px-4 py-2.5">
              <span className="mt-0.5 text-aether-300">{e.type.includes("failed") ? <AlertTriangle className="size-3.5 text-rose-300" /> : <Zap className="size-3.5" />}</span>
              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <Mono className="text-[12px] text-ink-100">{e.type}</Mono>
                  <span className="text-[11px] text-ink-500">{timeAgo(e.occurred_at)}</span>
                </div>
                {e.payload?.to != null && <div className="text-[12px] text-ink-400">{String(e.payload.from || "∅")} → <span className="text-ink-200">{String(e.payload.to)}</span></div>}
                {e.payload?.entities_observed != null && <div className="text-[12px] text-ink-400">{String(e.payload.entities_observed)} entities observed</div>}
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
