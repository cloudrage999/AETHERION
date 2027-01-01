import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, BellRing, CheckCircle2, GitCommitHorizontal, HeartPulse, Siren, Target, Users } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { loaded, usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import { useMembers } from "@/components/kit";
import { StartRunbook } from "@/pages/OnCall";
import { Badge, Button, Card, Empty, ErrorBox, Mono, MoreButton, PageHeader, Spinner, Stat, StatusBadge, Tabs } from "@/components/ui";

type Incident = {
  id: string; number: number; title: string; severity: string; status: string; impact: string; service?: string; commander_id?: string;
  started_at: string; time_to_ack_seconds?: number; time_to_resolve_seconds?: number; evidence_id?: string; summary: string;
};
type Entry = { id: string; at: string; actor: string; kind: string; body: string };
type Alert = { id: string; title: string; severity: string; status: string; source: string; service?: string; occurrences: number; last_at: string; rule?: string; incident_id?: string };
type Hypothesis = { kind: string; ref: string; title: string; at: string; confidence: number; evidence: string[]; against: string[] };
type Health = { service_id: string; name: string; title: string; tier: number; state: string; signals: string[]; open_incidents: number; firing_alerts: number; slos: { name: string; state: string; attainment?: number }[] };
type OnCall = { schedule_id: string; schedule: string; user_id: string; source: string; until: string };
type SLO = { id: string; service: string; name: string; objective: number; window_days: number; sli: string; status: { state: string; attainment?: number; budget_remaining_pct?: number; burn_rates: Record<string, number | null> } };
type Execution = { id: string; runbook: string; version: number; steps: { index: number; title: string; status: string; by?: string; note?: string }[]; completed_at?: string };

type Tab = "incidents" | "alerts" | "health" | "oncall" | "slos";

const sevTone = (s: string) => (s === "sev1" ? "danger" : s === "sev2" ? "warning" : s === "sev3" ? "info" : "neutral") as "danger" | "warning" | "info" | "neutral";
const dur = (sec?: number) => sec == null ? "—" : sec >= 3600 ? `${(sec / 3600).toFixed(1)} h` : sec >= 60 ? `${Math.round(sec / 60)} min` : `${sec} s`;
const open = (s: string) => ["triggered", "acknowledged", "mitigated"].includes(s);

export default function IncidentsPage() {
  const { slug, base } = useOrg();
  const [tab, setTab] = useState<Tab>("incidents");
  const incidents = usePaged<{ items: Incident[] }>([slug, "incidents"], `${base}/incidents`, { refetch: 5000 });
  const health = useQuery({ queryKey: [slug, "ops-health"], queryFn: () => api.get<{ items: Health[]; counts: Record<string, number> }>(`${base}/ops/health`), refetchInterval: 10000 });
  const alerts = usePaged<{ items: Alert[] }>([slug, "alerts", "firing"], `${base}/alerts?status=firing`, { refetch: 5000 });
  const live = (incidents.data?.items ?? []).filter((i) => open(i.status));
  const resolved = (incidents.data?.items ?? []).filter((i) => i.time_to_ack_seconds != null);
  const mtta = resolved.length ? resolved.reduce((a, i) => a + (i.time_to_ack_seconds ?? 0), 0) / resolved.length : undefined;
  const hc = health.data?.counts ?? {};
  return (
    <div className="space-y-6">
      <PageHeader icon={<Siren className="size-5" />} title="Incidents & Reliability"
        subtitle="Deduplicated, routed alerts; incidents with a timeline, paging and evidence; SLOs, SLAs and service health computed from recorded facts." />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label="Open incidents" value={`${live.length}${incidents.hasNextPage ? "+" : ""}`} hint={`${live.filter((i) => i.status === "triggered").length} unacknowledged`} tone={live.length ? "danger" : "success"} icon={<Siren className="size-4" />} />
        <Stat label="Firing alerts" value={loaded(alerts)} hint="after dedup and suppression" tone={(alerts.data?.items.length ?? 0) ? "warning" : "success"} icon={<BellRing className="size-4" />} />
        <Stat label="Service health" value={`${hc.healthy ?? 0} healthy`} hint={`${hc.degraded ?? 0} degraded · ${hc.down ?? 0} down · ${hc.unknown ?? 0} unknown`} tone={(hc.down ?? 0) ? "danger" : (hc.degraded ?? 0) ? "warning" : "success"} icon={<HeartPulse className="size-4" />} />
        <Stat label="Mean time to acknowledge" value={dur(mtta == null ? undefined : Math.round(mtta))} hint={`over ${resolved.length} incident(s)`} tone="violet" icon={<Activity className="size-4" />} />
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "incidents", label: "Incidents", count: live.length }, { id: "alerts", label: "Alerts" }, { id: "health", label: "Service health" },
        { id: "oncall", label: "On-call" }, { id: "slos", label: "SLOs" }]} />
      {tab === "incidents" && <Incidents items={incidents.data?.items} pending={incidents.isPending} error={incidents.error} more={incidents} />}
      {tab === "alerts" && <Alerts />}
      {tab === "health" && <HealthView items={health.data?.items} pending={health.isPending} />}
      {tab === "oncall" && <OnCallView />}
      {tab === "slos" && <SLOs />}
    </div>
  );
}

function Incidents({ items, pending, error, more }: { items?: Incident[]; pending: boolean; error: unknown; more: Parameters<typeof MoreButton>[0]["q"] }) {
  const [sel, setSel] = useState<string | null>(null);
  return (
    <div className="grid gap-6 xl:grid-cols-[1fr_520px]">
      <Card title="Incidents" subtitle="Newest first. Sev1 and sev2 need a published postmortem before they close." bodyClass="p-0">
        {pending ? <Spinner /> : error ? <ErrorBox error={error} /> : !items?.length ? <Empty icon={<CheckCircle2 className="size-5" />} title="No incidents">Route alerts with a rule, or run <Mono>aeth incidents open</Mono>.</Empty> : (
          <table className="table-base">
            <thead><tr><th>#</th><th>Severity</th><th>Status</th><th>Title</th><th>Service</th><th>Started</th><th className="text-end">TTA</th></tr></thead>
            <tbody>{items.map((i) => (
              <tr key={i.id} className={sel === i.id ? "bg-white/[0.03]" : "cursor-pointer"} onClick={() => setSel(i.id)}>
                <td className="tabular-nums text-ink-400">#{i.number}</td>
                <td><Badge tone={sevTone(i.severity)}>{i.severity}</Badge></td>
                <td><StatusBadge status={i.status} /></td>
                <td className="text-ink-100">{i.title}{i.impact === "outage" && <Badge tone="danger" className="ms-2">outage</Badge>}</td>
                <td>{i.service ?? "—"}</td>
                <td title={dateTime(i.started_at)}>{timeAgo(i.started_at)}</td>
                <td className="text-end tabular-nums">{dur(i.time_to_ack_seconds)}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      <MoreButton q={more} /></Card>
      {sel ? <IncidentDetail id={sel} /> : <Card title="Details"><Empty title="Select an incident" /></Card>}
    </div>
  );
}

function IncidentDetail({ id }: { id: string }) {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const q = useQuery({ queryKey: [slug, "incident", id], queryFn: () => api.get<{ incident: Incident; timeline: Entry[]; alerts: Alert[]; runbooks: Execution[] }>(`${base}/incidents/${id}`), refetchInterval: 5000 });
  const corr = useQuery({ queryKey: [slug, "incident", id, "corr"], queryFn: () => api.get<{ hypotheses: Hypothesis[]; unknowns: string[] }>(`${base}/incidents/${id}/correlation`) });
  const refresh = () => { void qc.invalidateQueries({ queryKey: [slug, "incident", id] }); void qc.invalidateQueries({ queryKey: [slug, "incidents"] }); };
  const status = useMutation({ mutationFn: (to: string) => api.post(`${base}/incidents/${id}/status`, { status: to }), onSuccess: refresh, onError: (e) => toast.error((e as Error).message) });
  const close = useMutation({ mutationFn: () => api.post(`${base}/incidents/${id}/close`), onSuccess: () => { toast.success("Closed; evidence recorded"); refresh(); }, onError: (e) => toast.error((e as Error).message) });
  const addNote = useMutation({ mutationFn: () => api.post(`${base}/incidents/${id}/notes`, { body: note }), onSuccess: () => { setNote(""); refresh(); }, onError: (e) => toast.error((e as Error).message) });
  const step = useMutation({ mutationFn: (v: { ex: string; idx: number }) => api.post(`${base}/incidents/${id}/runbooks/${v.ex}/steps/${v.idx}`, { status: "done" }), onSuccess: refresh, onError: (e) => toast.error((e as Error).message) });
  if (q.isPending) return <Card title="Details"><Spinner /></Card>;
  if (q.error) return <Card title="Details"><ErrorBox error={q.error} /></Card>;
  const { incident: i, timeline, alerts, runbooks } = q.data;
  const respond = can("ops:respond");
  return (
    <div className="space-y-4">
      <Card title={`#${i.number} ${i.title}`} subtitle={`${i.severity} · ${i.impact} · ${i.service ?? "no service"}`}
        actions={respond && <div className="flex gap-1.5">
          {i.status === "triggered" && <Button size="sm" onClick={() => status.mutate("acknowledged")}>Acknowledge</Button>}
          {["triggered", "acknowledged"].includes(i.status) && <Button size="sm" variant="ghost" onClick={() => status.mutate("mitigated")}>Mitigated</Button>}
          {open(i.status) && <Button size="sm" variant="ghost" onClick={() => status.mutate("resolved")}>Resolve</Button>}
          {i.status === "resolved" && <Button size="sm" onClick={() => close.mutate()}>Close</Button>}
        </div>}>
        <div className="grid grid-cols-3 gap-3 text-[12px]">
          <div><div className="text-ink-500">Status</div><StatusBadge status={i.status} /></div>
          <div><div className="text-ink-500">Time to ack</div>{dur(i.time_to_ack_seconds)}</div>
          <div><div className="text-ink-500">Time to resolve</div>{dur(i.time_to_resolve_seconds)}</div>
        </div>
        {i.evidence_id && <div className="mt-3 text-[12px] text-ink-400">Evidence <Mono>{i.evidence_id}</Mono></div>}
      </Card>
      <Card title="Change correlation" subtitle="Ranked evidence, not a root cause." bodyClass="p-0">
        {corr.isPending ? <Spinner /> : !corr.data?.hypotheses.length ? <div className="p-4 text-[12px] text-ink-400">{corr.data?.unknowns.join(" ") || "No candidates in the window."}</div> : (
          <ul className="divide-y divide-white/[0.05]">{corr.data.hypotheses.slice(0, 6).map((h) => (
            <li key={h.ref} className="flex gap-3 px-4 py-2.5 text-[12px]">
              <GitCommitHorizontal className="mt-0.5 size-4 shrink-0 text-nebula-300" />
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2"><span className="text-ink-100">{h.title}</span><Badge tone="violet">{h.kind.replace("_", " ")}</Badge></div>
                <div className="text-ink-400">{h.evidence.join(" · ")}</div>
                {h.against.length > 0 && <div className="text-ink-500">Against: {h.against.join(" · ")}</div>}
              </div>
              <div className="tabular-nums text-ink-200">{Math.round(h.confidence * 100)}%</div>
            </li>
          ))}</ul>
        )}
      </Card>
      {runbooks.map((x) => (
        <Card key={x.id} title={`Runbook ${x.runbook} v${x.version}`} subtitle={x.completed_at ? "completed" : "in progress"} bodyClass="p-0">
          <ul className="divide-y divide-white/[0.05]">{x.steps.map((st) => (
            <li key={st.index} className="flex items-center gap-3 px-4 py-2 text-[12px]">
              <StatusBadge status={st.status} /><span className="flex-1 text-ink-200">{st.index + 1}. {st.title}</span>
              {respond && st.status === "pending" && open(i.status) && <Button size="sm" variant="ghost" onClick={() => step.mutate({ ex: x.id, idx: st.index })}>Done</Button>}
            </li>
          ))}</ul>
        </Card>
      ))}
      {respond && open(i.status) && <div className="flex justify-end"><StartRunbook incident={id} onDone={refresh} /></div>}
      <Card title="Timeline" subtitle={`${alerts.length} alert(s) linked`} bodyClass="p-0">
        <ol className="max-h-[420px] divide-y divide-white/[0.04] overflow-auto">{timeline.map((t) => (
          <li key={t.id} className="flex gap-3 px-4 py-2 text-[12px]">
            <span className="w-16 shrink-0 tabular-nums text-ink-500" title={dateTime(t.at)}>{new Date(t.at).toLocaleTimeString()}</span>
            <Badge tone={t.kind === "page" || t.kind === "escalate" ? "warning" : t.kind === "status" ? "info" : "neutral"}>{t.kind}</Badge>
            <span className="flex-1 text-ink-200">{t.body}</span>
          </li>
        ))}</ol>
        {respond && i.status !== "closed" && (
          <form className="flex gap-2 border-t border-white/[0.05] p-3" onSubmit={(e) => { e.preventDefault(); if (note.trim()) addNote.mutate(); }}>
            <input className="input flex-1" placeholder="Add a note to the timeline" value={note} onChange={(e) => setNote(e.target.value)} />
            <Button size="sm" type="submit" loading={addNote.isPending}>Add</Button>
          </form>
        )}
      </Card>
    </div>
  );
}

function Alerts() {
  const { slug, base } = useOrg();
  const [status, setStatus] = useState("firing");
  const q = usePaged<{ items: Alert[] }>([slug, "alerts", status], `${base}/alerts?status=${status}`, { refetch: 5000 });
  return (
    <Card title="Alerts" subtitle="Repeats of an open alert only raise its count. Rules route, group into incidents, create tasks or suppress."
      actions={<Tabs value={status} onChange={setStatus} tabs={[{ id: "firing", label: "Firing" }, { id: "suppressed", label: "Suppressed" }, { id: "resolved", label: "Resolved" }]} />} bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : !q.data.items.length ? <Empty icon={<BellRing className="size-5" />} title={`No ${status} alerts`}>Send alerts to <Mono>POST /alerts</Mono> or point Alertmanager at <Mono>/alerts/alertmanager</Mono>.</Empty> : (
        <table className="table-base">
          <thead><tr><th>Severity</th><th>Title</th><th>Source</th><th>Service</th><th>Rule</th><th className="text-end">Count</th><th>Last</th></tr></thead>
          <tbody>{q.data.items.map((a) => (
            <tr key={a.id}>
              <td><Badge tone={a.severity === "critical" ? "danger" : a.severity === "high" ? "warning" : a.severity === "warning" ? "info" : "neutral"}>{a.severity}</Badge></td>
              <td className="text-ink-100">{a.title}</td><td>{a.source}</td><td>{a.service ?? "—"}</td><td>{a.rule ?? "—"}</td>
              <td className="text-end tabular-nums">{a.occurrences}</td><td title={dateTime(a.last_at)}>{timeAgo(a.last_at)}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
    <MoreButton q={q} /></Card>
  );
}

function HealthView({ items, pending }: { items?: Health[]; pending: boolean }) {
  if (pending) return <Spinner />;
  if (!items?.length) return <Card><Empty icon={<HeartPulse className="size-5" />} title="No services yet">Register services with <Mono>POST /ops/services</Mono>.</Empty></Card>;
  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{items.map((h) => (
      <Card key={h.service_id} title={h.title} subtitle={`${h.name} · tier ${h.tier}`} actions={<StatusBadge status={h.state} />}>
        <div className="space-y-2 text-[12px]">
          <div className="flex gap-4 text-ink-400"><span>{h.open_incidents} incident(s)</span><span>{h.firing_alerts} firing alert(s)</span></div>
          {h.slos.map((s) => <div key={s.name} className="flex items-center justify-between"><span className="text-ink-300"><Target className="me-1 inline size-3.5" />{s.name}</span><span className="flex items-center gap-2">{s.attainment != null && <span className="tabular-nums">{s.attainment.toFixed(3)}%</span>}<StatusBadge status={s.state} /></span></div>)}
          {h.signals.map((s, k) => <div key={k} className="text-ink-500">• {s}</div>)}
        </div>
      </Card>
    ))}</div>
  );
}

function OnCallView() {
  const { slug, base } = useOrg();
  const members = useMembers();
  const q = useQuery({ queryKey: [slug, "oncall"], queryFn: () => api.get<{ items: OnCall[] }>(`${base}/oncall/now`), refetchInterval: 30000 });
  return (
    <Card title="On call now" subtitle="Rotations hand off on schedule; overrides layer on top. Paging is delivered as in-product notifications." bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : !q.data.items.length ? <Empty icon={<Users className="size-5" />} title="No schedules">Create one under On-call and runbooks.</Empty> : (
        <table className="table-base">
          <thead><tr><th>Schedule</th><th>On call</th><th>Source</th><th>Until</th></tr></thead>
          <tbody>{q.data.items.map((o) => (
            <tr key={o.schedule_id}><td className="text-ink-100">{o.schedule}</td><td>{members.name(o.user_id)}</td><td><Badge tone={o.source === "override" ? "violet" : "neutral"}>{o.source}</Badge></td><td>{dateTime(o.until)}</td></tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}

function SLOs() {
  const { slug, base } = useOrg();
  const q = useQuery({ queryKey: [slug, "slos"], queryFn: () => api.get<{ items: SLO[] }>(`${base}/slos`), refetchInterval: 15000 });
  return (
    <Card title="Service level objectives" subtitle="Multiwindow burn-rate alerts: fast (1h and 5m at 14.4x) pages, slow (6h and 30m at 6x) warns." bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : !q.data.items.length ? <Empty icon={<Target className="size-5" />} title="No SLOs">Define one and push good/total samples to <Mono>/slos/ID/samples</Mono>.</Empty> : (
        <table className="table-base">
          <thead><tr><th>Service</th><th>SLO</th><th className="text-end">Objective</th><th className="text-end">Attainment</th><th className="text-end">Budget left</th><th className="text-end">Burn 1h</th><th>State</th></tr></thead>
          <tbody>{q.data.items.map((o) => (
            <tr key={o.id}>
              <td>{o.service}</td><td className="text-ink-100" title={o.sli}>{o.name}</td>
              <td className="text-end tabular-nums">{o.objective}% / {o.window_days}d</td>
              <td className="text-end tabular-nums">{o.status.attainment != null ? `${o.status.attainment.toFixed(3)}%` : "—"}</td>
              <td className="text-end tabular-nums">{o.status.budget_remaining_pct != null ? `${o.status.budget_remaining_pct.toFixed(1)}%` : "—"}</td>
              <td className="text-end tabular-nums">{o.status.burn_rates["1h"] != null ? `${o.status.burn_rates["1h"]}x` : "—"}</td>
              <td><StatusBadge status={o.status.state} /></td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}
