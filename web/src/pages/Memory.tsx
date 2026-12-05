import { useQuery } from "@tanstack/react-query";
import { BookMarked, CircleHelp, Gauge, Network, Search, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import { Badge, Card, Empty, ErrorBox, Mono, PageHeader, Spinner, Stat, Tabs } from "@/components/ui";

type Hit = { kind: string; id: string; title: string; subtitle: string; status?: string; at?: string; score: number };
type Decision = { id: string; number: number; title: string; status: string; tags: string[]; review_due: boolean; decided_at?: string; created_at: string; author: string };
type Lesson = { id: string; title: string; body: string; source_kind: string; tags: string[]; created_at: string };
type Finding = { id: string; detector: string; title: string; severity: string; status: string; failure_mode: string; detection: string; degraded_behavior: string; recovery: string; note: string; last_seen: string };
type Unknown = { id: string; kind: string; description: string; impact: string; status: string; detected_by: string; note: string; last_seen: string };
type Integration = { kind: string; id: string; name: string; provider: string; score: number; level: string; reasons: string[]; age_seconds?: number };

type Tab = "search" | "decisions" | "lessons" | "findings" | "unknowns" | "integrations";
const sevTone = (s: string) => (s === "high" ? "danger" : s === "medium" ? "warning" : "info") as "danger" | "warning" | "info";
const levelTone = (s: string) => (s === "good" ? "success" : s === "fair" ? "warning" : "danger") as "success" | "warning" | "danger";
const decTone = (s: string) => (s === "accepted" ? "success" : s === "proposed" ? "info" : "neutral") as "success" | "info" | "neutral";
const hitLink: Record<string, (id: string) => string> = {
  service: () => "incidents", entity: (id) => `inventory/${id}`, environment: (id) => `environments/${id}`, change: (id) => `changes/${id}`,
  incident: () => "incidents", decision: () => "memory", lesson: () => "memory", runbook: () => "incidents", project: () => "settings",
};

export default function MemoryPage() {
  const { slug, base } = useOrg();
  const [tab, setTab] = useState<Tab>("search");
  const [q, setQ] = useState("");
  const search = useQuery({ queryKey: [slug, "mem-search", q], enabled: q.trim().length >= 2, queryFn: () => api.get<{ items: Hit[]; searched: string[] }>(`${base}/search?q=${encodeURIComponent(q.trim())}`) });
  const decisions = useQuery({ queryKey: [slug, "mem-dec"], queryFn: () => api.get<{ items: Decision[] }>(`${base}/decisions`) });
  const lessons = useQuery({ queryKey: [slug, "mem-les"], enabled: tab === "lessons", queryFn: () => api.get<{ items: Lesson[] }>(`${base}/lessons`) });
  const findings = useQuery({ queryKey: [slug, "mem-find"], queryFn: () => api.get<{ items: Finding[] }>(`${base}/evolution/findings`) });
  const unknowns = useQuery({ queryKey: [slug, "mem-unk"], queryFn: () => api.get<{ items: Unknown[] }>(`${base}/unknowns`) });
  const integrations = useQuery({ queryKey: [slug, "mem-int"], queryFn: () => api.get<{ items: Integration[]; score: number }>(`${base}/integrations/health`) });
  const openF = (findings.data?.items ?? []).filter((f) => f.status === "open");
  const spofs = (findings.data?.items ?? []).filter((f) => f.detector === "spof" && f.status !== "resolved");
  const openU = (unknowns.data?.items ?? []).filter((u) => u.status === "open");
  return (
    <div className="space-y-6">
      <PageHeader icon={<BookMarked className="size-5" />} title="Engineering memory"
        subtitle="Decisions, lessons and what they are about; single points of failure, things worth changing and things nobody knows yet. Everything here comes from recorded facts." />
      <div className="grid gap-4 sm:grid-cols-4">
        <Stat label="Decisions" value={`${decisions.data?.items.length ?? "—"}`} hint={`${(decisions.data?.items ?? []).filter((d) => d.review_due).length} due for review`} tone="violet" icon={<Network className="size-4" />} />
        <Stat label="Single points of failure" value={`${spofs.length}`} hint={`${openF.length} open findings in total`} tone="danger" icon={<ShieldAlert className="size-4" />} />
        <Stat label="Known unknowns" value={`${openU.length}`} hint="open" tone="warning" icon={<CircleHelp className="size-4" />} />
        <Stat label="Integration health" value={integrations.data && integrations.data.items.length > 0 ? `${integrations.data.score}/100` : "—"} hint={`${(integrations.data?.items ?? []).filter((i) => i.level === "poor").length} poor`} tone="info" icon={<Gauge className="size-4" />} />
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "search", label: "Search" }, { id: "decisions", label: "Decisions" }, { id: "lessons", label: "Lessons" }, { id: "findings", label: "Findings", count: openF.length }, { id: "unknowns", label: "Unknowns", count: openU.length }, { id: "integrations", label: "Integrations" }]} />
      {tab === "search" && (
        <Card title="Search" subtitle="Services, inventory, environments, changes, incidents, decisions, lessons, runbooks and projects you are allowed to read." bodyClass="p-0">
          <div className="flex items-center gap-2 border-b border-white/5 p-3">
            <Search className="size-4 text-ink-500" aria-hidden />
            <input aria-label="Search" className="input" placeholder="Type at least two characters" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          {q.trim().length < 2 ? <Empty title="Search everything">Every word must match.</Empty> : search.isPending ? <Spinner /> : search.error ? <ErrorBox error={search.error} /> : search.data.items.length === 0 ? <Empty title="No matches" /> : (
            <table className="table-base"><thead><tr><th>Kind</th><th>Title</th><th>Detail</th><th>Status</th></tr></thead>
              <tbody>{search.data.items.map((h) => (
                <tr key={h.kind + h.id}><td><Badge tone="neutral">{h.kind}</Badge></td>
                  <td><Link className="text-ink-100 hover:underline" to={`/orgs/${slug}/${hitLink[h.kind]?.(h.id) ?? ""}`}>{h.title}</Link></td>
                  <td className="max-w-md truncate text-[12px] text-ink-400">{h.subtitle}</td><td className="text-[12px]">{h.status}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "decisions" && (
        <Card title="Architecture decisions" subtitle="Accepted decisions do not change; a new decision supersedes them. Record with aeth decision add." bodyClass="p-0">
          {decisions.isPending ? <Spinner /> : decisions.error ? <ErrorBox error={decisions.error} /> : decisions.data.items.length === 0 ? <Empty title="No decisions yet" /> : (
            <table className="table-base"><thead><tr><th>ADR</th><th>Title</th><th>Status</th><th>Tags</th><th>Decided</th></tr></thead>
              <tbody>{decisions.data.items.map((d) => (
                <tr key={d.id}><td><Mono>ADR-{d.number}</Mono></td><td className="text-ink-100">{d.title}</td>
                  <td><Badge tone={decTone(d.status)}>{d.status}</Badge>{d.review_due && <Badge tone="warning">review due</Badge>}</td>
                  <td className="text-[12px]">{d.tags.join(", ")}</td><td className="text-[12px] text-ink-500">{d.decided_at ? timeAgo(d.decided_at) : "—"}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "lessons" && (
        <Card title="Lessons" subtitle="From published postmortems (aeth lessons import) and recorded by hand." bodyClass="p-0">
          {lessons.isPending ? <Spinner /> : lessons.error ? <ErrorBox error={lessons.error} /> : lessons.data.items.length === 0 ? <Empty title="No lessons yet" /> : (
            <table className="table-base"><thead><tr><th>Lesson</th><th>Source</th><th>When</th></tr></thead>
              <tbody>{lessons.data.items.map((l) => (
                <tr key={l.id}><td className="text-ink-100">{l.title}<div className="max-w-xl text-[12px] text-ink-400">{l.body}</div></td><td className="text-[12px]">{l.source_kind}</td><td className="text-[12px] text-ink-500">{timeAgo(l.created_at)}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "findings" && (
        <Card title="Findings and SPOF register" subtitle="Detected hourly. A finding resolves itself when the condition is gone; accept one only with a reason." bodyClass="p-0">
          {findings.isPending ? <Spinner /> : findings.error ? <ErrorBox error={findings.error} /> : findings.data.items.length === 0 ? <Empty title="Nothing found">Run aeth evolution detect.</Empty> : (
            <table className="table-base"><thead><tr><th>Severity</th><th>Finding</th><th>Register</th><th>Status</th></tr></thead>
              <tbody>{findings.data.items.map((f) => (
                <tr key={f.id}><td><Badge tone={sevTone(f.severity)}>{f.severity}</Badge></td>
                  <td className="text-ink-100">{f.title}<div className="text-[11px] text-ink-500">{f.detector.replace("_", " ")} · seen {timeAgo(f.last_seen)}</div></td>
                  <td className="text-[12px] text-ink-400">{f.detector === "spof" ? (f.recovery ? <>fails: {f.failure_mode || "—"} · detect: {f.detection || "—"} · recover: {f.recovery}</> : <span className="text-amber-300">failure mode and recovery not recorded</span>) : f.note}</td>
                  <td><Badge tone={f.status === "open" ? "warning" : "neutral"}>{f.status}</Badge></td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "unknowns" && (
        <Card title="Known unknowns" subtitle="Gaps in what AETHERION can see. Automatic entries close when the gap does." bodyClass="p-0">
          {unknowns.isPending ? <Spinner /> : unknowns.error ? <ErrorBox error={unknowns.error} /> : unknowns.data.items.length === 0 ? <Empty title="No known gaps" /> : (
            <table className="table-base"><thead><tr><th>Kind</th><th>Unknown</th><th>Status</th><th>Seen</th></tr></thead>
              <tbody>{unknowns.data.items.map((u) => (
                <tr key={u.id}><td className="text-[12px]">{u.kind.replace("_", " ")}</td><td className="text-ink-100">{u.description}<div className="text-[11px] text-ink-500">{u.impact}{u.note && ` · ${u.note}`}</div></td>
                  <td><Badge tone={u.status === "open" ? "warning" : "neutral"}>{u.status}</Badge></td><td className="text-[12px] text-ink-500">{timeAgo(u.last_seen)}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "integrations" && (
        <Card title="Integration health" subtitle="Freshness against the expected interval (60%) and error-free operation (40%)." bodyClass="p-0">
          {integrations.isPending ? <Spinner /> : integrations.error ? <ErrorBox error={integrations.error} /> : integrations.data.items.length === 0 ? <Empty title="No integrations yet" /> : (
            <table className="table-base"><thead><tr><th>Name</th><th>Kind</th><th>Score</th><th>Why</th></tr></thead>
              <tbody>{integrations.data.items.map((i) => (
                <tr key={i.kind + i.id}><td className="text-ink-100">{i.name}<div className="text-[11px] text-ink-500">{i.provider}</div></td><td className="text-[12px]">{i.kind.replace("_", " ")}</td>
                  <td><Badge tone={levelTone(i.level)} dot>{i.score} {i.level}</Badge></td><td className="text-[12px] text-ink-400">{i.reasons.join("; ") || "fresh and error-free"}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
    </div>
  );
}
