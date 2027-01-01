import { useQuery } from "@tanstack/react-query";
import { GitBranch, Rocket, ShieldCheck, Undo2 } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import { Badge, Card, Empty, ErrorBox, Mono, MoreButton, PageHeader, Spinner, Stat, Tabs } from "@/components/ui";

type Run = { id: string; external_id: string; number?: number; status: string; commit_sha: string; duration_s?: number; started_at?: string; tests?: { tests: number; failures: number; errors: number } };
type Pipeline = { id: string; name: string; provider: string; repo: string; last_run?: Run; success_rate?: number };
type Gate = { name: string; status: string; detail: string };
type Step = { name: string; status: string; traffic_pct: number; health_checked?: string };
type Deployment = { id: string; version: string; stage: string; strategy: string; status: string; reason: string; gates: Gate[]; steps: Step[]; rollback_of?: string; created_at: string; started_by: string };
type Release = { id: string; version: string; status: string; created_by: string; approved_by?: string; created_at: string; deployed: { stage: string; status: string }[] };

type Tab = "deployments" | "pipelines" | "releases";
const tone = (s: string) => (["succeeded", "pass", "approved"].includes(s) ? "success" : ["failed", "fail", "blocked"].includes(s) ? "danger" : ["in_progress", "running"].includes(s) ? "info" : s === "rolled_back" ? "warning" : "neutral") as "success" | "danger" | "info" | "warning" | "neutral";

function DeploymentRow({ d }: { d: Deployment }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <tr className="cursor-pointer" onClick={() => setOpen(!open)}>
        <td className="text-ink-100">{d.version}{d.rollback_of && <Badge tone="warning">rollback</Badge>}</td>
        <td>{d.stage}</td>
        <td className="text-[12px]">{d.strategy}</td>
        <td><Badge tone={tone(d.status)} dot>{d.status}</Badge></td>
        <td className="text-[12px] text-ink-300">{d.reason || d.steps.map((s) => `${s.name}: ${s.status}`).join(" · ")}</td>
        <td className="text-[12px] text-ink-500">{timeAgo(d.created_at)}</td>
      </tr>
      {open && (
        <tr><td colSpan={6} className="bg-white/[0.02]">
          <div className="grid gap-1 py-2 text-[12px]">
            {d.gates.map((g) => <div key={g.name} className="flex gap-2"><Badge tone={tone(g.status)}>{g.status}</Badge><span className="w-28 text-ink-200">{g.name}</span><span className="text-ink-400">{g.detail}</span></div>)}
          </div>
        </td></tr>
      )}
    </>
  );
}

export default function DeliveryPage() {
  const { slug, base } = useOrg();
  const [tab, setTab] = useState<Tab>("deployments");
  const pipelines = useQuery({ queryKey: [slug, "pipelines"], queryFn: () => api.get<{ items: Pipeline[] }>(`${base}/pipelines`) });
  const deps = usePaged<{ items: Deployment[] }>([slug, "deployments"], `${base}/deployments`, { refetch: 5000 });
  const rels = usePaged<{ items: Release[] }>([slug, "releases"], `${base}/releases`, { enabled: tab === "releases" });
  const d = deps.data?.items ?? [];
  return (
    <div className="space-y-6">
      <PageHeader icon={<Rocket className="size-5" />} title="Delivery"
        subtitle="CI runs and tests reported by your pipelines, releases approved by someone other than their author, and deployments that only start when every gate passes. Canaries stop and roll back when the service degrades." />
      <div className="grid gap-4 sm:grid-cols-4">
        <Stat label="Pipelines" value={`${pipelines.data?.items.length ?? 0}`} hint="runs from webhooks or the API" tone="info" icon={<GitBranch className="size-4" />} />
        <Stat label="In progress" value={`${d.filter((x) => x.status === "in_progress").length}`} hint="deployments now" tone="violet" icon={<Rocket className="size-4" />} />
        <Stat label="Blocked by gates" value={`${d.filter((x) => x.status === "blocked").length}`} hint="recent attempts" tone="warning" icon={<ShieldCheck className="size-4" />} />
        <Stat label="Rolled back" value={`${d.filter((x) => x.status === "rolled_back").length}`} hint="recent deployments" tone="danger" icon={<Undo2 className="size-4" />} />
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "deployments", label: "Deployments" }, { id: "pipelines", label: "Pipelines" }, { id: "releases", label: "Releases" }]} />
      {tab === "deployments" && (
        <Card title="Deployments" subtitle="Select a row to see its gates." bodyClass="p-0">
          {deps.isPending ? <Spinner /> : deps.error ? <ErrorBox error={deps.error} /> : d.length === 0 ? <Empty title="No deployments yet">Start one with <Mono>aeth deploy</Mono>.</Empty> : (
            <table className="table-base"><thead><tr><th>Release</th><th>Stage</th><th>Strategy</th><th>Status</th><th>Detail</th><th>When</th></tr></thead>
              <tbody>{d.map((x) => <DeploymentRow key={x.id} d={x} />)}</tbody></table>
          )}
        <MoreButton q={deps} /></Card>
      )}
      {tab === "pipelines" && (
        <Card title="Pipelines" bodyClass="p-0">
          {pipelines.isPending ? <Spinner /> : pipelines.error ? <ErrorBox error={pipelines.error} /> : pipelines.data.items.length === 0 ? <Empty title="No pipelines yet">Register one with <Mono>aeth pipelines create</Mono>.</Empty> : (
            <table className="table-base"><thead><tr><th>Pipeline</th><th>Provider</th><th>Last run</th><th>Tests</th><th>Success rate</th></tr></thead>
              <tbody>{pipelines.data.items.map((p) => (
                <tr key={p.id}>
                  <td className="text-ink-100">{p.name}<div className="text-[11px] text-ink-500">{p.repo}</div></td>
                  <td className="text-[12px]">{p.provider}</td>
                  <td>{p.last_run ? <><Badge tone={tone(p.last_run.status)} dot>{p.last_run.status}</Badge> <Mono>{p.last_run.commit_sha.slice(0, 10)}</Mono></> : "—"}</td>
                  <td className="text-[12px]">{p.last_run?.tests ? `${p.last_run.tests.tests - p.last_run.tests.failures - p.last_run.tests.errors}/${p.last_run.tests.tests} passed` : "—"}</td>
                  <td className="tabular-nums">{p.success_rate !== undefined ? `${Math.round(p.success_rate * 100)}%` : "—"}</td>
                </tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "releases" && (
        <Card title="Releases" bodyClass="p-0">
          {rels.isPending ? <Spinner /> : rels.error ? <ErrorBox error={rels.error} /> : (
            <table className="table-base"><thead><tr><th>Version</th><th>Status</th><th>Created by</th><th>Approved by</th><th>Deployed</th></tr></thead>
              <tbody>{rels.data.items.map((r) => (
                <tr key={r.id}>
                  <td className="text-ink-100">{r.version}</td>
                  <td><Badge tone={tone(r.status)}>{r.status}</Badge></td>
                  <td className="text-[12px]">{r.created_by}</td>
                  <td className="text-[12px]">{r.approved_by ?? "—"}</td>
                  <td className="text-[12px]">{r.deployed.map((x) => `${x.stage}: ${x.status}`).join(" · ") || "—"}</td>
                </tr>
              ))}</tbody></table>
          )}
        <MoreButton q={rels} /></Card>
      )}
    </div>
  );
}
