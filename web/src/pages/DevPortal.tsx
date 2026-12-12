import { useQuery } from "@tanstack/react-query";
import { Code2, FileJson, GitBranch, Package, Search, Workflow } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import { Badge, Card, Empty, ErrorBox, Mono, PageHeader, Spinner, Stat, Tabs } from "@/components/ui";

type Api = { id: string; name: string; title: string; service?: string; latest_version?: string; operations?: number; updated_at?: string; last_contract?: string };
type Op = { method: string; path: string; summary?: string; deprecated?: boolean; params: { name: string; in: string; required: boolean; type?: string }[]; responses: string[]; secured: boolean };
type Version = { id: string; version: string; operations: number; breaking_changes: number; changes: { kind: string; operation: string; detail: string; breaking: boolean }[]; created_at: string };
type Step = { kind: string; id: string; title: string; status?: string; at?: string; data?: Record<string, unknown> };
type Trace = { issue: string; commits: Step[]; runs: Step[]; releases: Step[]; deployments: Step[]; stages_reached: string[]; summary: string };
type Repo = { url: string; pipelines: number; services: string[]; last_run_status?: string; last_run_at?: string; commits: number; open_high_findings: number; coverage_pct?: number };
type Dep = { name: string; ecosystem: string; licenses: string[]; versions: { version: string; services: string[] }[]; services: number; version_drift: boolean; copyleft: boolean };
type Dash = { my_services: { id: string; name: string; tier: number; open_incidents: number }[]; my_changes: { id: string; title: string; status: string }[]; awaiting_others_approval: { id: string; title: string }[]; failing_pipelines: { id: string; name: string; repo: string; url: string }[]; recent_deployments: { id: string; service: string; version: string; stage: string; status: string; created_at: string }[] };
type ArchNode = { id: string; kind: string; label: string; layer: number; data?: Record<string, unknown> };
type ArchEdge = { from: string; to: string; kind: string };

type Tab = "me" | "apis" | "trace" | "repos" | "deps" | "architecture";
const methodTone = (m: string) => (m === "GET" ? "info" : m === "DELETE" ? "danger" : m === "POST" ? "success" : "warning") as "info" | "danger" | "success" | "warning";

export default function DevPortalPage() {
  const { slug, base } = useOrg();
  const [tab, setTab] = useState<Tab>("me");
  const [apiSel, setApiSel] = useState("");
  const [issue, setIssue] = useState("");
  const [depQ, setDepQ] = useState("");
  const dash = useQuery({ queryKey: [slug, "dp-dash"], queryFn: () => api.get<Dash>(`${base}/me/dashboard`) });
  const apis = useQuery({ queryKey: [slug, "dp-apis"], queryFn: () => api.get<{ items: Api[] }>(`${base}/apis`) });
  const current = apiSel || apis.data?.items[0]?.name || "";
  const explore = useQuery({ queryKey: [slug, "dp-explore", current], enabled: tab === "apis" && !!current && !!apis.data?.items.find((a) => a.name === current)?.latest_version, queryFn: () => api.get<{ version: string; operations: Op[]; schemas: string[] }>(`${base}/apis/${current}`) });
  const versions = useQuery({ queryKey: [slug, "dp-versions", current], enabled: tab === "apis" && !!current, queryFn: () => api.get<{ items: Version[] }>(`${base}/apis/${current}/versions`) });
  const trace = useQuery({ queryKey: [slug, "dp-trace", issue], enabled: tab === "trace" && /^([A-Z][A-Z0-9]{1,9}-\d+|#\d+)$/.test(issue.trim()), queryFn: () => api.get<Trace>(`${base}/trace?issue=${encodeURIComponent(issue.trim())}`) });
  const repos = useQuery({ queryKey: [slug, "dp-repos"], enabled: tab === "repos", queryFn: () => api.get<{ items: Repo[] }>(`${base}/repos`) });
  const deps = useQuery({ queryKey: [slug, "dp-deps", depQ], enabled: tab === "deps", queryFn: () => api.get<{ items: Dep[] }>(`${base}/dependencies?q=${encodeURIComponent(depQ)}`) });
  const arch = useQuery({ queryKey: [slug, "dp-arch"], enabled: tab === "architecture", queryFn: () => api.get<{ nodes: ArchNode[]; edges: ArchEdge[] }>(`${base}/architecture`) });
  const d = dash.data;
  return (
    <div className="space-y-6">
      <PageHeader icon={<Code2 className="size-5" />} title="Developer portal"
        subtitle="Your services and work, the API catalog with contract checks, where an issue has got to, repositories, dependencies and how the system fits together." />
      <div className="grid gap-4 sm:grid-cols-4">
        <Stat label="My services" value={`${d?.my_services.length ?? "—"}`} hint={`${(d?.my_services ?? []).reduce((a, s) => a + s.open_incidents, 0)} open incidents`} tone="info" icon={<Workflow className="size-4" />} />
        <Stat label="Failing pipelines" value={`${d?.failing_pipelines.length ?? "—"}`} hint="on my services" tone="danger" icon={<GitBranch className="size-4" />} />
        <Stat label="APIs" value={`${apis.data?.items.length ?? "—"}`} hint={`${(apis.data?.items ?? []).filter((a) => a.last_contract === "failed").length} failing contract checks`} tone="violet" icon={<FileJson className="size-4" />} />
        <Stat label="My open changes" value={`${d?.my_changes.length ?? "—"}`} hint={`${d?.awaiting_others_approval.length ?? 0} others await approval`} tone="warning" icon={<Package className="size-4" />} />
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "me", label: "My work" }, { id: "apis", label: "APIs" }, { id: "trace", label: "Trace an issue" }, { id: "repos", label: "Repositories" }, { id: "deps", label: "Dependencies" }, { id: "architecture", label: "Architecture" }]} />
      {tab === "me" && (dash.isPending ? <Spinner /> : dash.error ? <ErrorBox error={dash.error} /> : (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="My services" bodyClass="p-0">{d!.my_services.length === 0 ? <Empty title="You own no services" /> : (
            <table className="table-base"><tbody>{d!.my_services.map((s) => <tr key={s.id}><td className="text-ink-100">{s.name}</td><td className="text-[12px]">tier {s.tier}</td><td>{s.open_incidents > 0 ? <Badge tone="danger">{s.open_incidents} open incident(s)</Badge> : <Badge tone="success">quiet</Badge>}</td></tr>)}</tbody></table>)}</Card>
          <Card title="Failing pipelines" bodyClass="p-0">{d!.failing_pipelines.length === 0 ? <Empty title="All green" /> : (
            <table className="table-base"><tbody>{d!.failing_pipelines.map((p) => <tr key={p.id}><td className="text-ink-100">{p.name}</td><td className="max-w-xs truncate text-[12px]">{p.repo}</td><td>{p.url && <a className="text-[12px] text-aether-300 hover:underline" href={p.url} target="_blank" rel="noreferrer">open run</a>}</td></tr>)}</tbody></table>)}</Card>
          <Card title="My open changes" bodyClass="p-0">{d!.my_changes.length === 0 ? <Empty title="Nothing in flight" /> : (
            <table className="table-base"><tbody>{d!.my_changes.map((c) => <tr key={c.id}><td className="text-ink-100">{c.title}</td><td><Badge tone="info">{c.status}</Badge></td></tr>)}</tbody></table>)}</Card>
          <Card title="Recent deployments of my services" bodyClass="p-0">{d!.recent_deployments.length === 0 ? <Empty title="No deployments yet" /> : (
            <table className="table-base"><tbody>{d!.recent_deployments.map((x) => <tr key={x.id}><td className="text-ink-100">{x.service} <Mono>{x.version}</Mono></td><td className="text-[12px]">{x.stage}</td><td><Badge tone={x.status === "succeeded" ? "success" : x.status === "failed" || x.status === "rolled_back" ? "danger" : "info"}>{x.status}</Badge></td><td className="text-[12px] text-ink-500">{timeAgo(x.created_at)}</td></tr>)}</tbody></table>)}</Card>
        </div>
      ))}
      {tab === "apis" && (
        <div className="grid gap-4 lg:grid-cols-[18rem_1fr]">
          <Card title="Catalog" bodyClass="p-0">
            {apis.isPending ? <Spinner /> : apis.error ? <ErrorBox error={apis.error} /> : apis.data.items.length === 0 ? <Empty title="No APIs yet">Register one with <Mono>aeth api add NAME</Mono>.</Empty> : (
              <ul>{apis.data.items.map((a) => (
                <li key={a.id}><button type="button" onClick={() => setApiSel(a.name)} className={`w-full border-b border-white/5 px-4 py-2.5 text-start hover:bg-white/[0.03] ${a.name === current ? "bg-white/[0.05]" : ""}`}>
                  <div className="text-[13px] text-ink-100">{a.title || a.name}</div>
                  <div className="text-[11px] text-ink-500">{a.service ?? "no service"} · {a.latest_version ? `v${a.latest_version}, ${a.operations} operations` : "no contract"}{a.last_contract && <> · contract {a.last_contract}</>}</div>
                </button></li>
              ))}</ul>
            )}
          </Card>
          <div className="space-y-4">
            <Card title={current ? `Operations of ${current}` : "Operations"} subtitle={explore.data ? `version ${explore.data.version} · ${explore.data.schemas.length} schemas` : undefined} bodyClass="p-0">
              {!current ? <Empty title="Pick an API" /> : explore.isPending ? <Empty title="No contract imported">Import one with <Mono>aeth api import {current} openapi.yaml</Mono>.</Empty> : explore.error ? <ErrorBox error={explore.error} /> : (
                <table className="table-base"><thead><tr><th>Method</th><th>Path</th><th>Parameters</th><th>Responses</th></tr></thead>
                  <tbody>{explore.data.operations.map((o) => (
                    <tr key={o.method + o.path}><td><Badge tone={methodTone(o.method)}>{o.method}</Badge></td>
                      <td><Mono>{o.path}</Mono>{o.deprecated && <Badge tone="warning">deprecated</Badge>}<div className="text-[11px] text-ink-500">{o.summary}</div></td>
                      <td className="text-[12px]">{o.params.map((p) => `${p.name}${p.required ? "*" : ""} (${p.in})`).join(", ") || "—"}</td>
                      <td className="text-[12px]">{o.responses.join(", ")}</td></tr>
                  ))}</tbody></table>
              )}
            </Card>
            <Card title="Versions" subtitle="Breaking changes are compared against the previous version." bodyClass="p-0">
              {versions.isPending ? <Spinner /> : versions.error ? <ErrorBox error={versions.error} /> : (versions.data?.items.length ?? 0) === 0 ? <Empty title="No versions yet" /> : (
                <table className="table-base"><thead><tr><th>Version</th><th>Operations</th><th>Changes</th><th>Imported</th></tr></thead>
                  <tbody>{versions.data!.items.map((v) => (
                    <tr key={v.id}><td><Mono>{v.version}</Mono></td><td className="tabular-nums">{v.operations}</td>
                      <td className="text-[12px]">{v.breaking_changes > 0 && <Badge tone="danger">{v.breaking_changes} breaking</Badge>}{v.changes.slice(0, 4).map((c) => <div key={c.kind + c.operation} className={c.breaking ? "text-rose-300" : "text-ink-400"}>{c.operation}: {c.detail}</div>)}</td>
                      <td className="text-[12px] text-ink-500">{timeAgo(v.created_at)}</td></tr>
                  ))}</tbody></table>
              )}
            </Card>
          </div>
        </div>
      )}
      {tab === "trace" && (
        <Card title="Trace an issue" subtitle="From commits that mention it to pipeline runs, releases and deployments." bodyClass="p-0">
          <div className="flex items-center gap-2 border-b border-white/5 p-3"><Search className="size-4 text-ink-500" aria-hidden />
            <input aria-label="Issue key" className="input max-w-xs" placeholder="PROJ-123 or #123" value={issue} onChange={(e) => setIssue(e.target.value)} /></div>
          {!trace.data ? (trace.error ? <ErrorBox error={trace.error} /> : <Empty title="Type an issue key" />) : (
            <div className="space-y-3 p-4">
              <div className="text-[13px] text-ink-100">{trace.data.summary}</div>
              {(["commits", "runs", "releases", "deployments"] as const).map((k) => (
                <div key={k}><div className="mb-1 text-[11px] uppercase tracking-wider text-ink-500">{k} ({trace.data![k].length})</div>
                  {trace.data![k].map((st) => <div key={st.id} className="flex gap-2 text-[12px]"><Mono>{st.kind === "commit" ? st.id.slice(0, 10) : st.title}</Mono>{st.kind === "commit" && <span>{st.title}</span>}{st.status && <Badge tone={st.status === "succeeded" || st.status === "approved" ? "success" : st.status === "failed" ? "danger" : "info"}>{st.status}</Badge>}</div>)}
                </div>
              ))}
            </div>
          )}
        </Card>
      )}
      {tab === "repos" && (
        <Card title="Repositories" subtitle="Seen in pipelines, scans, coverage reports and commits." bodyClass="p-0">
          {repos.isPending ? <Spinner /> : repos.error ? <ErrorBox error={repos.error} /> : repos.data.items.length === 0 ? <Empty title="No repositories seen yet" /> : (
            <table className="table-base"><thead><tr><th>Repository</th><th>Services</th><th>Last run</th><th>High findings</th><th>Coverage</th><th>Commits</th></tr></thead>
              <tbody>{repos.data.items.map((r) => (
                <tr key={r.url}><td className="max-w-sm truncate text-ink-100">{r.url}</td><td className="text-[12px]">{r.services.join(", ") || "—"}</td>
                  <td>{r.last_run_status ? <Badge tone={r.last_run_status === "succeeded" ? "success" : r.last_run_status === "failed" ? "danger" : "info"}>{r.last_run_status}</Badge> : "—"}</td>
                  <td className="tabular-nums">{r.open_high_findings}</td><td className="tabular-nums">{r.coverage_pct !== undefined && r.coverage_pct !== null ? `${r.coverage_pct}%` : "—"}</td><td className="tabular-nums">{r.commits}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "deps" && (
        <Card title="Dependencies" subtitle="Packages in the latest release of each service, from SBOMs." bodyClass="p-0">
          <div className="border-b border-white/5 p-3"><input aria-label="Package" className="input max-w-xs" placeholder="Filter by package" value={depQ} onChange={(e) => setDepQ(e.target.value)} /></div>
          {deps.isPending ? <Spinner /> : deps.error ? <ErrorBox error={deps.error} /> : deps.data.items.length === 0 ? <Empty title="No packages found">Upload SBOMs and attach artifacts to releases.</Empty> : (
            <table className="table-base"><thead><tr><th>Package</th><th>Versions</th><th>Services</th><th>Licenses</th></tr></thead>
              <tbody>{deps.data.items.slice(0, 300).map((x) => (
                <tr key={x.ecosystem + x.name}><td className="text-ink-100">{x.name}<div className="text-[11px] text-ink-500">{x.ecosystem}</div></td>
                  <td className="text-[12px]">{x.versions.map((v) => <div key={v.version}><Mono>{v.version}</Mono> <span className="text-ink-500">{v.services.join(", ")}</span></div>)}{x.version_drift && <Badge tone="warning">drift</Badge>}</td>
                  <td className="tabular-nums">{x.services}</td><td className="text-[12px]">{x.licenses.join(", ")}{x.copyleft && <Badge tone="violet">copyleft</Badge>}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "architecture" && (
        <Card title="Architecture" subtitle="Callers on the left, what they depend on to the right; inventory last.">
          {arch.isPending ? <Spinner /> : arch.error ? <ErrorBox error={arch.error} /> : arch.data.nodes.length === 0 ? <Empty title="No services yet" /> : <Layers nodes={arch.data.nodes} edges={arch.data.edges} />}
        </Card>
      )}
    </div>
  );
}

function Layers({ nodes, edges }: { nodes: ArchNode[]; edges: ArchEdge[] }) {
  const layers = [...new Set(nodes.map((n) => n.layer))].sort((a, b) => a - b);
  const label = Object.fromEntries(nodes.map((n) => [n.id, n.label]));
  const tone = (k: string) => (k === "service" ? "border-aether-400/30 bg-aether-400/[0.06]" : k === "api" ? "border-violet-400/30 bg-violet-400/[0.06]" : "border-white/10 bg-white/[0.03]");
  return (
    <div className="flex gap-6 overflow-x-auto pb-2">
      {layers.map((l) => (
        <div key={l} className="min-w-52 space-y-2">
          {nodes.filter((n) => n.layer === l).map((n) => {
            const out = edges.filter((e) => e.from === n.id);
            return (
              <div key={n.id} className={`rounded-lg border px-3 py-2 ${tone(n.kind)}`}>
                <div className="text-[12px] text-ink-100">{n.label}</div>
                <div className="text-[10px] uppercase tracking-wider text-ink-500">{n.kind}{n.data?.tier ? ` · tier ${String(n.data.tier)}` : ""}{n.data?.type ? ` · ${String(n.data.type)}` : ""}</div>
                {out.map((e) => <div key={e.to + e.kind} className="text-[11px] text-ink-400">{e.kind.replace("_", " ")} → {label[e.to] ?? e.to}</div>)}
              </div>
            );
          })}
        </div>
      ))}
    </div>
  );
}
