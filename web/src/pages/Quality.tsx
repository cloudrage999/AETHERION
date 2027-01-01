import { useQuery } from "@tanstack/react-query";
import { Bug, FileSearch, KeyRound, Percent, ScanSearch } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import { Badge, Card, Empty, ErrorBox, Mono, MoreButton, PageHeader, Spinner, Stat, Tabs } from "@/components/ui";

type Scan = { id: string; repo: string; commit: string; tool: string; category: string; findings: number; new_findings: number; created_at: string };
type Finding = { id: string; fingerprint: string; rule_id: string; severity: string; message: string; file: string; line?: number; tool: string; category: string; new: boolean; status: string };
type Suppression = { id: string; repo: string; fingerprint?: string; rule_id?: string; path_prefix: string; reason: string; expires_at?: string; created_by: string; active: boolean };
type Coverage = { id: string; commit: string; percent: number; format: string; created_at: string };
type Gate = { block_severity: string; block_categories: string[]; block_secrets: boolean; max_new_findings: number; min_coverage?: number; required_categories: string[]; configured: boolean };

type Tab = "findings" | "scans" | "suppressions" | "coverage";
const sevTone = (s: string) => (s === "critical" || s === "high" ? "danger" : s === "medium" ? "warning" : s === "low" ? "info" : "neutral") as "danger" | "warning" | "info" | "neutral";

export default function QualityPage() {
  const { slug, base } = useOrg();
  const [tab, setTab] = useState<Tab>("findings");
  const [repo, setRepo] = useState("");
  const scans = usePaged<{ items: Scan[] }>([slug, "cq-scans"], `${base}/quality/scans`, { size: 200 });
  const repos = [...new Set((scans.data?.items ?? []).map((s) => s.repo))];
  const current = repo || repos[0] || "";
  const latest = (scans.data?.items ?? []).find((s) => s.repo === current);
  const q = `repo=${encodeURIComponent(current)}${latest ? `&commit=${latest.commit}` : ""}`;
  const findings = usePaged<{ items: Finding[] }>([slug, "cq-findings", q], `${base}/quality/findings?${q}`, { enabled: !!current, size: 500 });
  const sups = useQuery({ queryKey: [slug, "cq-sup", current], enabled: tab === "suppressions", queryFn: () => api.get<{ items: Suppression[] }>(`${base}/quality/suppressions?repo=${encodeURIComponent(current)}`) });
  const cov = usePaged<{ items: Coverage[] }>([slug, "cq-cov", current], `${base}/quality/coverage?repo=${encodeURIComponent(current)}`, { enabled: !!current });
  const gate = useQuery({ queryKey: [slug, "cq-gate"], queryFn: () => api.get<{ gate: Gate }>(`${base}/quality/gate`) });
  const evalQ = useQuery({ queryKey: [slug, "cq-eval", q], enabled: !!latest, queryFn: () => api.get<{ passed: boolean; configured: boolean; checks: { name: string; status: string; detail: string }[] }>(`${base}/quality/evaluate?${q}`) });
  const f = findings.data?.items ?? [];
  const more = findings.hasNextPage ? "+" : "";
  const open = f.filter((x) => x.status === "open");
  const lastCov = cov.data?.items[0];
  return (
    <div className="space-y-6">
      <PageHeader icon={<ScanSearch className="size-5" />} title="Code quality"
        subtitle="Findings from Semgrep, SonarQube, Clang-Tidy, Cppcheck, Gitleaks, Trivy, Grype, OSV-Scanner, sanitizers and formatters, normalized into one list. New findings are those the previous scan of the same tool did not have. The quality gate decides whether a release may deploy." />
      <div className="flex flex-wrap items-center gap-3">
        <label className="text-[12px] text-ink-400" htmlFor="cq-repo">Repository</label>
        <select id="cq-repo" className="input max-w-md" value={current} onChange={(e) => setRepo(e.target.value)}>
          {repos.length === 0 && <option value="">no scans yet</option>}
          {repos.map((r) => <option key={r} value={r}>{r}</option>)}
        </select>
        {latest && <span className="text-[12px] text-ink-500">latest commit <Mono>{latest.commit.slice(0, 10)}</Mono></span>}
      </div>
      <div className="grid gap-4 sm:grid-cols-4">
        <Stat label="Open findings" value={`${open.length}${more}`} hint={`${open.filter((x) => x.new).length} new`} tone="warning" icon={<Bug className="size-4" />} />
        <Stat label="High or critical" value={`${open.filter((x) => x.severity === "high" || x.severity === "critical").length}${more}`} hint="open" tone="danger" icon={<FileSearch className="size-4" />} />
        <Stat label="Secrets" value={`${open.filter((x) => x.category === "secrets").length}${more}`} hint="unsuppressed" tone="violet" icon={<KeyRound className="size-4" />} />
        <Stat label="Coverage" value={lastCov ? `${lastCov.percent}%` : "—"} hint={lastCov ? `${lastCov.format}, ${timeAgo(lastCov.created_at)}` : "no report"} tone="info" icon={<Percent className="size-4" />} />
      </div>
      <Card title="Quality gate" subtitle={gate.data?.gate.configured ? `Blocks ${gate.data.gate.block_severity} and above in ${gate.data.gate.block_categories.join(", ")}${gate.data.gate.min_coverage !== undefined ? `; coverage at least ${gate.data.gate.min_coverage}%` : ""}` : "Not configured: deployments skip the quality check. Set it with aeth quality gate set."}>
        {evalQ.data ? (
          <div className="grid gap-1 text-[12px]">
            <div><Badge tone={evalQ.data.passed ? "success" : "danger"} dot>{evalQ.data.passed ? "passing" : "failing"}</Badge> for the latest commit</div>
            {evalQ.data.checks.map((c) => <div key={c.name} className="flex gap-2"><Badge tone={c.status === "pass" ? "success" : "danger"}>{c.status}</Badge><span className="w-28 text-ink-200">{c.name}</span><span className="text-ink-400">{c.detail}</span></div>)}
          </div>
        ) : <span className="text-[12px] text-ink-500">Upload a scan to evaluate.</span>}
      </Card>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "findings", label: "Findings" }, { id: "scans", label: "Scans" }, { id: "suppressions", label: "Suppressions" }, { id: "coverage", label: "Coverage" }]} />
      {tab === "findings" && (
        <Card title="Findings" subtitle="Latest scan of every tool for the latest commit." bodyClass="p-0">
          {!current ? <Empty title="No scans yet">Upload one with <Mono>aeth quality upload results.sarif</Mono>.</Empty> : findings.isPending ? <Spinner /> : findings.error ? <ErrorBox error={findings.error} /> : f.length === 0 ? <Empty title="No findings">The latest scans are clean.</Empty> : (
            <table className="table-base"><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Tool</th><th>Status</th></tr></thead>
              <tbody>{f.map((x) => (
                <tr key={x.id}>
                  <td><Badge tone={sevTone(x.severity)}>{x.severity}</Badge>{x.new && <Badge tone="info">new</Badge>}</td>
                  <td className="text-ink-100">{x.rule_id}<div className="max-w-md truncate text-[11px] text-ink-500">{x.message}</div></td>
                  <td><Mono>{x.file}{x.line ? `:${x.line}` : ""}</Mono></td>
                  <td className="text-[12px]">{x.tool} · {x.category}</td>
                  <td className="text-[12px]">{x.status}</td>
                </tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "scans" && (
        <Card title="Scans" bodyClass="p-0">
          {scans.isPending ? <Spinner /> : scans.error ? <ErrorBox error={scans.error} /> : (
            <table className="table-base"><thead><tr><th>Tool</th><th>Category</th><th>Commit</th><th>Findings</th><th>New</th><th>When</th></tr></thead>
              <tbody>{scans.data.items.filter((s) => !current || s.repo === current).map((s) => (
                <tr key={s.id}><td className="text-ink-100">{s.tool}</td><td className="text-[12px]">{s.category}</td><td><Mono>{s.commit.slice(0, 10)}</Mono></td>
                  <td className="tabular-nums">{s.findings}</td><td className="tabular-nums">{s.new_findings}</td><td className="text-[12px] text-ink-500">{timeAgo(s.created_at)}</td></tr>
              ))}</tbody></table>
          )}
        <MoreButton q={scans} /></Card>
      )}
      {tab === "suppressions" && (
        <Card title="Suppressions" subtitle="Every suppression has a reason and an expiry. Secrets can only be suppressed one finding at a time, for at most 30 days." bodyClass="p-0">
          {sups.isPending ? <Spinner /> : sups.error ? <ErrorBox error={sups.error} /> : sups.data.items.length === 0 ? <Empty title="No suppressions" /> : (
            <table className="table-base"><thead><tr><th>Match</th><th>Reason</th><th>By</th><th>Expires</th><th>State</th></tr></thead>
              <tbody>{sups.data.items.map((s) => (
                <tr key={s.id}><td><Mono>{s.fingerprint ? s.fingerprint.slice(0, 12) : `${s.rule_id}${s.path_prefix ? ` in ${s.path_prefix}` : ""}`}</Mono></td>
                  <td className="text-[12px]">{s.reason}</td><td className="text-[12px]">{s.created_by}</td><td className="text-[12px]">{s.expires_at ? new Date(s.expires_at).toLocaleDateString() : "—"}</td>
                  <td><Badge tone={s.active ? "success" : "neutral"}>{s.active ? "active" : "inactive"}</Badge></td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "coverage" && (
        <Card title="Coverage" subtitle="Newest first." bodyClass="p-0">
          {cov.isPending ? <Spinner /> : cov.error ? <ErrorBox error={cov.error} /> : (cov.data?.items.length ?? 0) === 0 ? <Empty title="No coverage reports">Upload one with <Mono>aeth quality coverage coverage.xml</Mono>.</Empty> : (
            <table className="table-base"><thead><tr><th>Commit</th><th>Line coverage</th><th>Format</th><th>When</th></tr></thead>
              <tbody>{cov.data!.items.map((c) => (
                <tr key={c.id}><td><Mono>{c.commit.slice(0, 10)}</Mono></td>
                  <td><div className="flex items-center gap-2"><div className="h-1.5 w-32 rounded-full bg-white/10"><div className="h-1.5 rounded-full bg-sky-400" style={{ width: `${Math.min(100, c.percent)}%` }} /></div><span className="tabular-nums">{c.percent}%</span></div></td>
                  <td className="text-[12px]">{c.format}</td><td className="text-[12px] text-ink-500">{timeAgo(c.created_at)}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
    </div>
  );
}
