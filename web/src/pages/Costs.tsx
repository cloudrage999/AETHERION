import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Lightbulb, Plus, Receipt, Trash2, Upload, Wallet, XCircle } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api, tokenStore } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Budget, BudgetAlert, CostFinding, CostImport, CostRate, CostRecommendation, CostReport, Page, Project } from "@/lib/types";
import { BarList } from "@/components/BarList";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, Empty, ErrorBox, Mono, PageHeader, Spinner, Stat, Tabs } from "@/components/ui";

const DIMS = ["project", "team", "product", "service", "environment", "resource", "connection", "entity", "source", "attribution", "month"] as const;
const fmt = (n: number, cur?: string) => `${n.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}${cur ? ` ${cur}` : ""}`;

type Tab = "spend" | "budgets" | "recs" | "waste" | "imports" | "rates";

export default function CostsPage() {
  const { slug, base } = useOrg();
  const [tab, setTab] = useState<Tab>("spend");
  const report = useQuery({ queryKey: [slug, "costs", "report", "org"], queryFn: () => api.get<CostReport>(`${base}/costs/report?group_by=org`) });
  const budgets = useQuery({ queryKey: [slug, "budgets"], queryFn: () => api.get<Page<Budget>>(`${base}/budgets`) });
  const recs = useQuery({ queryKey: [slug, "cost-recs", ""], queryFn: () => api.get<Page<CostRecommendation>>(`${base}/cost-recommendations`) });
  const totals = Object.entries(report.data?.totals ?? {});
  const over = (budgets.data?.items ?? []).filter((b) => b.status === "over").length;
  const warn = (budgets.data?.items ?? []).filter((b) => b.status === "warning").length;
  const savings = (recs.data?.items ?? []).filter((r) => r.status === "open").reduce<Record<string, number>>((a, r) => ({ ...a, [r.currency || "?"]: (a[r.currency || "?"] ?? 0) + r.impact_monthly }), {});
  return (
    <div className="space-y-6">
      <PageHeader icon={<Wallet className="size-5" />} title="Costs & Budgets" subtitle="Imported actuals and estimates, attributed to projects, teams and resources. Actuals and estimates are never added together, and currencies are never converted." />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label="Actual this month" value={totals.length ? totals.map(([c, t]) => fmt(t.actual, c)).join(" · ") : "no data"} hint="imported actuals" icon={<Receipt className="size-4" />} />
        <Stat label="Estimated this month" value={totals.length ? totals.map(([c, t]) => fmt(t.estimate, c)).join(" · ") : "no data"} hint="kept separate from actuals" tone="violet" />
        <Stat label="Budgets" value={`${budgets.data?.items.length ?? 0}`} hint={over ? `${over} over · ${warn} at risk` : warn ? `${warn} at risk` : "all on track"} tone={over ? "danger" : warn ? "warning" : "success"} icon={<AlertTriangle className="size-4" />} />
        <Stat label="Open savings" value={Object.keys(savings).length ? Object.entries(savings).map(([c, v]) => fmt(v, c)).join(" · ") : "none"} hint="per month, from recommendations" tone="info" icon={<Lightbulb className="size-4" />} />
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[
        { id: "spend", label: "Spend" }, { id: "budgets", label: "Budgets", count: budgets.data?.items.length }, { id: "recs", label: "Recommendations", count: recs.data?.items.length },
        { id: "waste", label: "Waste" }, { id: "imports", label: "Imports" }, { id: "rates", label: "Rate card" },
      ]} />
      {tab === "spend" && <Spend />}
      {tab === "budgets" && <Budgets />}
      {tab === "recs" && <Recommendations />}
      {tab === "waste" && <Waste />}
      {tab === "imports" && <Imports />}
      {tab === "rates" && <Rates />}
    </div>
  );
}

function Spend() {
  const { slug, base } = useOrg();
  const [by, setBy] = useState<(typeof DIMS)[number]>("project");
  const q = useQuery({ queryKey: [slug, "costs", "report", by], queryFn: () => api.get<CostReport>(`${base}/costs/report?group_by=${by}`) });
  const currencies = [...new Set((q.data?.items ?? []).map((r) => r.currency))];
  return (
    <div className="grid gap-6 xl:grid-cols-[1fr_360px]">
      <Card title="Actual spend this month" subtitle="One bar per group; estimates are shown beside each value, never summed into it."
        actions={<select aria-label="Group by" className="input h-8 w-40 py-0 text-[12.5px]" value={by} onChange={(e) => setBy(e.target.value as typeof by)}>{DIMS.map((d) => <option key={d}>{d}</option>)}</select>}>
        {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? <Empty icon={<Receipt className="size-5" />} title="No cost data this month">Import a billing export under Imports, or with <Mono>aeth costs import</Mono>.</Empty> : (
          <div className="space-y-6">
            {currencies.map((cur) => (
              <div key={cur}>
                {currencies.length > 1 && <div className="mb-2 text-[11px] uppercase tracking-wider text-ink-500">{cur}</div>}
                <BarList format={(n) => fmt(n, cur)} rows={q.data.items.filter((r) => r.currency === cur).map((r) => ({
                  label: r.key, value: r.actual,
                  extra: r.estimate > 0 ? <span className="text-[11px] text-violet-300" title="estimate, not included in the bar">est {fmt(r.estimate)}</span> : r.low_confidence_actual > 0 ? <span className="text-[11px] text-amber-300">low confidence {fmt(r.low_confidence_actual)}</span> : undefined,
                }))} />
              </div>
            ))}
          </div>
        )}
      </Card>
      <Card title="Table view" bodyClass="p-0">
        <table className="table-base">
          <thead><tr><th>{by}</th><th className="text-right">Actual</th><th className="text-right">Estimate</th></tr></thead>
          <tbody>{(q.data?.items ?? []).map((r) => <tr key={r.key + r.currency}><td className="max-w-[140px] truncate font-mono text-[12px]">{r.key}</td><td className="text-right tabular-nums">{fmt(r.actual, r.currency)}</td><td className="text-right tabular-nums text-violet-300">{fmt(r.estimate)}</td></tr>)}</tbody>
        </table>
      </Card>
    </div>
  );
}

function Meter({ b }: { b: Budget }) {
  const pct = Math.min(100, b.percent_used);
  const fpct = Math.min(100, (100 * b.forecast) / b.amount);
  const tone = b.status === "over" ? "bg-rose-400" : b.status === "warning" ? "bg-amber-400" : "bg-aether-400";
  return (
    <div className="relative h-2 rounded-full bg-white/[0.06]" title={`${b.percent_used}% used, forecast ${fmt(b.forecast, b.currency)}`}>
      <div className="absolute inset-y-0 left-0 rounded-full bg-white/[0.08]" style={{ width: `${fpct}%` }} />
      <div className={`absolute inset-y-0 left-0 rounded-[4px] ${tone}`} style={{ width: `${pct}%` }} />
      {b.thresholds.filter((t) => t <= 100).map((t) => <span key={t} className="absolute -top-0.5 h-3 w-px bg-ink-400/60" style={{ left: `${t}%` }} />)}
    </div>
  );
}

function Budgets() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "budgets"], queryFn: () => api.get<Page<Budget>>(`${base}/budgets`) });
  const alerts = useQuery({ queryKey: [slug, "budget-alerts"], queryFn: () => api.get<Page<BudgetAlert>>(`${base}/budget-alerts`) });
  const projects = useQuery({ queryKey: [slug, "projects"], queryFn: () => api.get<Page<Project>>(`${base}/projects`) });
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ name: "", scope_kind: "org", scope_id: "", parent_id: "", amount: 1000, currency: "EUR", period: "monthly", enforce: false });
  const create = useMutation({
    mutationFn: () => api.post(`${base}/budgets`, f),
    onSuccess: () => { toast.success("Budget created"); setOpen(false); void qc.invalidateQueries({ queryKey: [slug, "budgets"] }); void qc.invalidateQueries({ queryKey: [slug, "budget-alerts"] }); },
  });
  const archive = useMutation({ mutationFn: (id: string) => api.del(`${base}/budgets/${id}`), onSuccess: () => void qc.invalidateQueries({ queryKey: [slug, "budgets"] }), onError: (e) => toast.error((e as Error).message) });
  const roots = (q.data?.items ?? []).filter((b) => !b.parent_id);
  return (
    <div className="grid gap-6 xl:grid-cols-[1fr_340px]">
      <Card title="Budgets" subtitle="Current period. Enforced budgets refuse environment installs whose estimate would exceed them." actions={can("cost:write") && <Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setOpen(true)}>New budget</Button>}>
        {q.isPending ? <Spinner /> : (q.data?.items ?? []).length === 0 ? <Empty icon={<Wallet className="size-5" />} title="No budgets yet" /> : (
          <div className="space-y-5">
            {(q.data?.items ?? []).map((b) => (
              <div key={b.id} className={b.parent_id ? "ml-6 border-l border-white/[0.06] pl-4" : ""}>
                <div className="mb-1.5 flex flex-wrap items-center gap-2 text-[13px]">
                  <span className="font-medium text-ink-100">{b.name}</span>
                  <Badge>{b.scope_kind}: {b.scope_label}</Badge>
                  {b.enforce && <Badge tone="violet">enforced</Badge>}
                  {b.status !== "ok" && <Badge tone={b.status === "over" ? "danger" : "warning"} dot>{b.status === "over" ? "over budget" : "at risk"}</Badge>}
                  <span className="ml-auto tabular-nums text-ink-300">{fmt(b.spent)} / {fmt(b.amount, b.currency)}</span>
                  {can("cost:write") && <button aria-label="Archive budget" className="text-ink-500 hover:text-rose-300" onClick={() => archive.mutate(b.id)}><Trash2 className="size-3.5" /></button>}
                </div>
                <Meter b={b} />
                <div className="mt-1 flex gap-4 text-[11px] text-ink-500"><span>{b.period} · {b.percent_used}% used</span><span>forecast {fmt(b.forecast, b.currency)}</span>{b.allocated_to_children > 0 && <span>{fmt(b.allocated_to_children, b.currency)} allocated to projects</span>}</div>
              </div>
            ))}
          </div>
        )}
      </Card>
      <Card title="Alerts" subtitle="Each threshold fires once per period and notifies admins and the budget owner." bodyClass="p-0">
        {(alerts.data?.items ?? []).length === 0 ? <Empty title="No alerts" /> : (
          <ul>{alerts.data!.items.map((a) => (
            <li key={a.budget_id + a.period_key + a.threshold} className="border-b border-white/[0.04] px-4 py-2.5">
              <div className="flex items-center gap-2 text-[12.5px]"><AlertTriangle className={`size-3.5 ${a.threshold >= 100 ? "text-rose-300" : "text-amber-300"}`} /><span className="text-ink-100">{a.budget}</span><span className="ml-auto text-ink-400">{a.threshold}%</span></div>
              <div className="text-[11px] text-ink-500">{fmt(a.spent)} of {fmt(a.amount, a.currency)} · {timeAgo(a.fired_at)}</div>
            </li>
          ))}</ul>
        )}
      </Card>
      <Modal open={open} onClose={() => setOpen(false)} title="New budget" footer={<><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" disabled={!f.name} loading={create.isPending} onClick={() => create.mutate()}>Create</Button></>}>
        <div className="space-y-4">
          <label className="block"><span className="label">Name</span><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></label>
          <div className="grid grid-cols-2 gap-3">
            <label className="block"><span className="label">Scope</span><select className="input" value={f.scope_kind} onChange={(e) => setF({ ...f, scope_kind: e.target.value, scope_id: "" })}>{["org", "project", "team"].map((k) => <option key={k}>{k}</option>)}</select></label>
            {f.scope_kind === "project" && <label className="block"><span className="label">Project</span><select className="input" value={f.scope_id} onChange={(e) => setF({ ...f, scope_id: e.target.value })}><option value="">Choose…</option>{(projects.data?.items ?? []).map((p) => <option key={p.id} value={p.id}>{p.slug}</option>)}</select></label>}
            {f.scope_kind === "team" && <label className="block"><span className="label">Team</span><input className="input" value={f.scope_id} onChange={(e) => setF({ ...f, scope_id: e.target.value })} /></label>}
          </div>
          <div className="grid grid-cols-3 gap-3">
            <label className="block"><span className="label">Amount</span><input className="input" type="number" min={1} value={f.amount} onChange={(e) => setF({ ...f, amount: Number(e.target.value) })} /></label>
            <label className="block"><span className="label">Currency</span><input className="input font-mono uppercase" maxLength={3} value={f.currency} onChange={(e) => setF({ ...f, currency: e.target.value.toUpperCase() })} /></label>
            <label className="block"><span className="label">Period</span><select className="input" value={f.period} onChange={(e) => setF({ ...f, period: e.target.value })}>{["monthly", "quarterly", "yearly"].map((p) => <option key={p}>{p}</option>)}</select></label>
          </div>
          {roots.length > 0 && <label className="block"><span className="label">Allocate from (optional)</span><select className="input" value={f.parent_id} onChange={(e) => setF({ ...f, parent_id: e.target.value })}><option value="">Standalone budget</option>{roots.map((b) => <option key={b.id} value={b.id}>{b.name} ({fmt(b.amount - b.allocated_to_children, b.currency)} unallocated)</option>)}</select></label>}
          <label className="flex items-center gap-2 text-[13px] text-ink-200"><input type="checkbox" checked={f.enforce} onChange={(e) => setF({ ...f, enforce: e.target.checked })} />Refuse provisioning that would exceed this budget</label>
          {create.error && <ErrorBox error={create.error} />}
        </div>
      </Modal>
    </div>
  );
}

const riskTone = { low: "success", medium: "warning", high: "danger" } as const;

function Recommendations() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const [status, setStatus] = useState("");
  const q = useQuery({ queryKey: [slug, "cost-recs", status], queryFn: () => api.get<Page<CostRecommendation>>(`${base}/cost-recommendations${status ? `?status=${status}` : ""}`) });
  const refresh = useMutation({ mutationFn: () => api.post<{ opened: number; resolved: number }>(`${base}/cost-recommendations/refresh`), onSuccess: (r) => { toast.success(`${r.opened} new, ${r.resolved} resolved`); void qc.invalidateQueries({ queryKey: [slug, "cost-recs"] }); } });
  const decide = useMutation({ mutationFn: ([id, d, note]: [string, string, string]) => api.post(`${base}/cost-recommendations/${id}/decide`, { decision: d, note }), onSuccess: () => void qc.invalidateQueries({ queryKey: [slug, "cost-recs"] }), onError: (e) => toast.error((e as Error).message) });
  return (
    <Card title="Optimisation recommendations" subtitle="Each one carries its evidence, monthly impact, risk, change cost and how to roll back."
      actions={<div className="flex gap-2"><select aria-label="Status" className="input h-8 w-36 py-0 text-[12.5px]" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">open & accepted</option>{["dismissed", "resolved"].map((s) => <option key={s}>{s}</option>)}</select>{can("cost:write") && <Button size="sm" loading={refresh.isPending} onClick={() => refresh.mutate()}>Refresh</Button>}</div>} bodyClass="p-0">
      {q.isPending ? <Spinner /> : (q.data?.items ?? []).length === 0 ? <Empty icon={<Lightbulb className="size-5" />} title="Nothing to recommend" /> : (
        <ul>{q.data!.items.map((r) => (
          <li key={r.id} className="border-b border-white/[0.04] px-5 py-4">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[13.5px] font-medium text-ink-100">{r.title}</span>
              <Badge tone={riskTone[r.risk]}>risk {r.risk}</Badge><Badge>change cost {r.change_cost}</Badge>
              {r.status !== "open" && <Badge tone={r.status === "accepted" ? "violet" : "neutral"}>{r.status}</Badge>}
              <span className="ml-auto tabular-nums text-emerald-300">{r.impact_monthly > 0 ? `${fmt(r.impact_monthly, r.currency)}/mo` : "attribution"}</span>
            </div>
            <p className="mt-1.5 text-[12px] text-ink-400"><span className="text-ink-500">Rollback:</span> {r.rollback}</p>
            <p className="mt-0.5 text-[11.5px] text-ink-500">Evidence: {String((r.evidence.finding as CostFinding | undefined)?.basis ?? "")} · {r.subject}{r.action.path ? <> · action <Mono>{r.action.method} {r.action.path}</Mono></> : null}{r.decision_note ? ` · note: ${r.decision_note}` : ""}</p>
            {can("cost:write") && (r.status === "open" || r.status === "accepted") && (
              <div className="mt-2 flex gap-1">
                {r.status === "open" && <Button size="sm" icon={<CheckCircle2 className="size-3.5" />} onClick={() => decide.mutate([r.id, "accepted", ""])}>Accept</Button>}
                <Button size="sm" variant="ghost" icon={<XCircle className="size-3.5" />} onClick={() => { const n = window.prompt("Why dismiss this recommendation?"); if (n) decide.mutate([r.id, "dismissed", n]); }}>Dismiss</Button>
              </div>
            )}
          </li>
        ))}</ul>
      )}
    </Card>
  );
}

function Waste() {
  const { slug, base } = useOrg();
  const [idle, setIdle] = useState(14);
  const q = useQuery({ queryKey: [slug, "waste", idle], queryFn: () => api.get<{ items: CostFinding[] }>(`${base}/costs/waste?idle_days=${idle}`) });
  return (
    <Card title="Orphaned, idle and unattributed spend" subtitle="Basis tells you where the number comes from: imported actuals, a provisioning estimate or a declared resource cost."
      actions={<label className="flex items-center gap-2 text-[12px] text-ink-400">idle after<input className="input h-8 w-16 py-0" type="number" min={0} value={idle} onChange={(e) => setIdle(Number(e.target.value))} />days</label>} bodyClass="p-0">
      {q.isPending ? <Spinner /> : (q.data?.items ?? []).length === 0 ? <Empty icon={<CheckCircle2 className="size-5" />} title="No waste found" /> : (
        <table className="table-base">
          <thead><tr><th>Finding</th><th>Subject</th><th className="text-right">Monthly</th><th>Basis</th></tr></thead>
          <tbody>{q.data!.items.map((f) => (
            <tr key={f.kind + f.subject}><td><Badge tone={f.kind === "orphan_cost" ? "danger" : f.kind === "unattributed_cost" ? "warning" : "neutral"}>{f.kind.replace(/_/g, " ")}</Badge></td><td className="text-ink-100">{f.label}</td><td className="text-right tabular-nums">{fmt(f.monthly, f.currency)}</td><td className="text-xs text-ink-400">{f.basis}</td></tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}

function Imports() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "cost-imports"], queryFn: () => api.get<Page<CostImport>>(`${base}/costs/imports`) });
  const [f, setF] = useState({ source: "", kind: "actual", currency: "EUR", granularity: "day" });
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<{ accepted: number; updated: number; rejected: number; errors: { row: number; key?: string; error: string }[] } | null>(null);
  const upload = useMutation({
    mutationFn: async () => {
      const text = await file!.text();
      const qs = new URLSearchParams(f).toString();
      const res = await fetch(`/api/v1${base}/costs/import?${qs}`, { method: "POST", body: text, headers: { "Content-Type": "text/csv", Authorization: `Bearer ${tokenStore.get() ?? ""}` } });
      const body = await res.json();
      if (!res.ok) throw new Error(body?.error?.message ?? res.statusText);
      return body;
    },
    onSuccess: (r) => { setResult(r); void qc.invalidateQueries({ queryKey: [slug] }); },
  });
  return (
    <div className="grid gap-6 xl:grid-cols-[380px_1fr]">
      {can("cost:write") && (
        <Card title="Import a CSV" subtitle="Columns: key, period_start, period_end, amount, and optionally currency, confidence, entity_id, resource_id, environment_id, project, team, product, service. Other columns become labels.">
          <div className="space-y-3">
            <label className="block"><span className="label">Source</span><input className="input font-mono" placeholder="cloud-bill" value={f.source} onChange={(e) => setF({ ...f, source: e.target.value })} /></label>
            <div className="grid grid-cols-3 gap-2">
              <label className="block"><span className="label">Kind</span><select className="input" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}><option>actual</option><option>estimate</option></select></label>
              <label className="block"><span className="label">Currency</span><input className="input font-mono uppercase" maxLength={3} value={f.currency} onChange={(e) => setF({ ...f, currency: e.target.value.toUpperCase() })} /></label>
              <label className="block"><span className="label">Granularity</span><select className="input" value={f.granularity} onChange={(e) => setF({ ...f, granularity: e.target.value })}>{["hour", "day", "month"].map((g) => <option key={g}>{g}</option>)}</select></label>
            </div>
            <input type="file" accept=".csv,text/csv" className="block w-full text-[12px] text-ink-300" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            <Button variant="primary" icon={<Upload className="size-3.5" />} disabled={!file || !f.source} loading={upload.isPending} onClick={() => upload.mutate()}>Import</Button>
            {upload.error && <ErrorBox error={upload.error} />}
            {result && (
              <div className="rounded-lg border border-white/[0.07] p-3 text-[12px]">
                <div className="text-ink-200">{result.accepted} new · {result.updated} updated · {result.rejected} rejected</div>
                {result.errors.slice(0, 8).map((e) => <div key={e.row} className="text-rose-300">row {e.row}{e.key ? ` (${e.key})` : ""}: {e.error}</div>)}
              </div>
            )}
          </div>
        </Card>
      )}
      <Card title="Import history" bodyClass="p-0">
        {q.isPending ? <Spinner /> : (q.data?.items ?? []).length === 0 ? <Empty title="No imports yet" /> : (
          <table className="table-base">
            <thead><tr><th>Source</th><th>Kind</th><th>Rows</th><th>By</th><th>When</th></tr></thead>
            <tbody>{q.data!.items.map((i) => (
              <tr key={i.id}><td><Mono>{i.source}</Mono> <span className="text-[11px] text-ink-500">{i.format}</span></td><td><Badge tone={i.kind === "estimate" ? "violet" : "neutral"}>{i.kind}</Badge></td><td className="text-xs text-ink-300">{i.accepted} new · {i.updated} updated · {i.rejected > 0 ? <span className="text-rose-300">{i.rejected} rejected</span> : "0 rejected"}</td><td className="text-xs text-ink-400">{i.imported_by}</td><td className="text-xs text-ink-400">{dateTime(i.created_at)}</td></tr>
            ))}</tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

function Rates() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "cost-rates"], queryFn: () => api.get<Page<CostRate>>(`${base}/cost-rates`) });
  const [f, setF] = useState({ provider: "", operation: "", monthly: 0, currency: "EUR" });
  const save = useMutation({ mutationFn: () => api.put(`${base}/cost-rates`, f), onSuccess: () => { toast.success("Rate saved"); void qc.invalidateQueries({ queryKey: [slug, "cost-rates"] }); } });
  const del = useMutation({ mutationFn: (id: string) => api.del(`${base}/cost-rates/${id}`), onSuccess: () => void qc.invalidateQueries({ queryKey: [slug, "cost-rates"] }) });
  return (
    <Card title="Rate card" subtitle="Monthly price of what one provider operation creates. Used only for estimates; it never changes actuals." bodyClass="p-0">
      <table className="table-base">
        <thead><tr><th>Provider</th><th>Operation</th><th className="text-right">Monthly</th><th>Updated</th><th /></tr></thead>
        <tbody>
          {(q.data?.items ?? []).map((r) => (
            <tr key={r.id}><td><Mono>{r.provider}</Mono></td><td><Mono>{r.operation}</Mono></td><td className="text-right tabular-nums">{fmt(r.monthly, r.currency)}</td><td className="text-xs text-ink-400">{timeAgo(r.updated_at)}</td><td className="text-right">{can("cost:write") && <button aria-label="Delete rate" className="text-ink-500 hover:text-rose-300" onClick={() => del.mutate(r.id)}><Trash2 className="size-3.5" /></button>}</td></tr>
          ))}
          {can("cost:write") && (
            <tr>
              <td><input className="input h-8" placeholder="provider" value={f.provider} onChange={(e) => setF({ ...f, provider: e.target.value })} /></td>
              <td><input className="input h-8" placeholder="operation" value={f.operation} onChange={(e) => setF({ ...f, operation: e.target.value })} /></td>
              <td><div className="flex gap-1"><input className="input h-8 w-24" type="number" min={0} value={f.monthly} onChange={(e) => setF({ ...f, monthly: Number(e.target.value) })} /><input className="input h-8 w-16 font-mono uppercase" maxLength={3} value={f.currency} onChange={(e) => setF({ ...f, currency: e.target.value.toUpperCase() })} /></div></td>
              <td colSpan={2}><Button size="sm" variant="primary" disabled={!f.provider || !f.operation} loading={save.isPending} onClick={() => save.mutate()}>Save rate</Button>{save.error && <ErrorBox error={save.error} />}</td>
            </tr>
          )}
        </tbody>
      </table>
    </Card>
  );
}
