import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRightLeft, CheckCircle2, FlaskConical, Pause, Play, Plus, RotateCcw, ShieldCheck, XCircle } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import { ENVIRONMENTS } from "@/components/Authority";
import { FormModal, useGet } from "@/components/kit";
import type { Connection, Migration, MigrationApproval, MigrationMapping, MigrationReject, MigrationRun, MigrationWave, Page } from "@/lib/types";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, Empty, ErrorBox, Mono, MoreButton, PageHeader, Spinner, StatusBadge } from "@/components/ui";

type Detail = { migration: Migration; mapping?: MigrationMapping; waves: MigrationWave[]; runs: MigrationRun[]; approvals: MigrationApproval[] };

const compatTone = { same: "success", widening: "info", narrowing: "warning", incompatible: "danger", source_only: "warning", target_only: "neutral" } as const;

export default function MigrationsPage() {
  const { slug, base, can } = useOrg();
  const [sel, setSel] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const q = usePaged<Page<Migration>>([slug, "migrations"], `${base}/migrations`);
  return (
    <div className="space-y-6">
      <PageHeader icon={<ArrowRightLeft className="size-5" />} title="Data Migrations"
        subtitle="Assess, map, rehearse and move data in checksummed, resumable chunks. Nothing is cut over or decommissioned without a second person."
        actions={can("migration:write") ? <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setOpen(true)}>New migration</Button> : undefined} />
      <div className="grid gap-6 xl:grid-cols-[340px_1fr]">
        <Card title="Migrations" bodyClass="p-0">
          {q.isPending ? <Spinner /> : (q.data?.items ?? []).length === 0 ? <Empty icon={<ArrowRightLeft className="size-5" />} title="No migrations yet" /> : (
            <ul>{q.data!.items.map((m) => (
              <li key={m.id}><button className={`w-full border-b border-white/[0.04] px-4 py-3 text-start hover:bg-white/[0.02] ${sel === m.id ? "bg-white/[0.04]" : ""}`} onClick={() => setSel(m.id)}>
                <div className="flex items-center gap-2"><span className="text-[13.5px] text-ink-100">{m.name}</span><span className="ms-auto"><StatusBadge status={m.status} /></span></div>
                <div className="mt-0.5 font-mono text-[11px] text-ink-500">{m.source_connection}:{m.source_schema} → {m.target_connection}:{m.target_schema}</div>
              </button></li>
            ))}</ul>
          )}
        <MoreButton q={q} /></Card>
        {sel ? <MigrationDetail id={sel} /> : <Card><Empty title="Select a migration" /></Card>}
      </div>
      <CreateModal open={open} onClose={() => setOpen(false)} onCreated={(id) => { setOpen(false); setSel(id); void q.refetch(); }} />
    </div>
  );
}

function CreateModal({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (id: string) => void }) {
  const { slug, base } = useOrg();
  const conns = useQuery({ queryKey: [slug, "connections"], queryFn: () => api.get<Page<Connection>>(`${base}/connections`), enabled: open });
  const [f, setF] = useState({ name: "", source_connection_id: "", source_schema: "public", target_connection_id: "", target_schema: "public", chunk_rows: 10000, max_parallel: 4, rows_per_second: 0 });
  const create = useMutation({ mutationFn: () => api.post<{ migration: Migration }>(`${base}/migrations`, f), onSuccess: (r) => { toast.success("Migration created"); onCreated(r.migration.id); } });
  const pg = (conns.data?.items ?? []).filter((c) => c.provider === "postgresql");
  return (
    <Modal open={open} onClose={onClose} title="New migration" footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!f.name || !f.source_connection_id || !f.target_connection_id} loading={create.isPending} onClick={() => create.mutate()}>Create</Button></>}>
      <div className="space-y-4">
        <label className="block"><span className="label">Name</span><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="crm-consolidation" /></label>
        {(["source", "target"] as const).map((side) => (
          <div key={side} className="grid grid-cols-2 gap-3">
            <label className="block"><span className="label">{side === "source" ? "Source" : "Target"} connection</span><select className="input" value={f[`${side}_connection_id`]} onChange={(e) => setF({ ...f, [`${side}_connection_id`]: e.target.value })}><option value="">Choose…</option>{pg.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></label>
            <label className="block"><span className="label">Schema</span><input className="input font-mono" value={f[`${side}_schema`]} onChange={(e) => setF({ ...f, [`${side}_schema`]: e.target.value })} /></label>
          </div>
        ))}
        <div className="grid grid-cols-3 gap-3">
          <label className="block"><span className="label">Rows per chunk</span><input className="input" type="number" value={f.chunk_rows} onChange={(e) => setF({ ...f, chunk_rows: Number(e.target.value) })} /></label>
          <label className="block"><span className="label">Max parallel</span><input className="input" type="number" value={f.max_parallel} onChange={(e) => setF({ ...f, max_parallel: Number(e.target.value) })} /></label>
          <label className="block"><span className="label">Rows/s limit</span><input className="input" type="number" value={f.rows_per_second} onChange={(e) => setF({ ...f, rows_per_second: Number(e.target.value) })} /></label>
        </div>
        <p className="text-[12px] text-ink-500">Consistency mode: <b>offline</b>. Writes to the source must stop during a copy; validation reports any drift. CDC and replication modes are listed but not supported yet.</p>
        {create.error && <ErrorBox error={create.error} />}
      </div>
    </Modal>
  );
}

type Check = { id: string; state: "ok" | "warning" | "blocked" | "unknown"; detail: string };
const checkTone = { ok: "success", warning: "warning", blocked: "danger", unknown: "neutral" } as const;
const checkName: Record<string, string> = { final_check: "Final validation", backup: "Backup of the source", target_backup: "Backups of the target", holds: "Freezes and windows", source_impact: "Depends on the source", target_impact: "Depends on the target", references: "Still points at the source" };

function ReadinessCard({ id }: { id: string }) {
  const q = useGet<{ environment: string; ready: boolean; checks: Check[] }>(`/migrations/${id}/readiness`, { refetch: 30_000 });
  return (
    <Card title="Ready to cut over?" subtitle="Read again when the cutover is decided, and kept as evidence." bodyClass="p-0">
      {q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : !q.data ? <Spinner /> : (
        <table className="table-base"><thead><tr><th>Check</th><th>State</th><th>Detail</th></tr></thead>
          <tbody>{q.data.checks.map((c, i) => <tr key={i}><td className="whitespace-nowrap text-ink-100">{checkName[c.id] ?? c.id}</td><td><Badge tone={checkTone[c.state]}>{c.state}</Badge></td><td className="text-[12.5px]">{c.detail}</td></tr>)}</tbody></table>
      )}
    </Card>
  );
}

function MigrationDetail({ id }: { id: string }) {
  const { slug, base, can } = useOrg();
  const [cutover, setCutover] = useState(false);
  const [decide, setDecide] = useState<{ a: MigrationApproval; approve: boolean } | null>(null);
  const qc = useQueryClient();
  const key = [slug, "migration", id];
  const q = useQuery({ queryKey: key, queryFn: () => api.get<Detail>(`${base}/migrations/${id}`), refetchInterval: 4000 });
  const rejects = usePaged<Page<MigrationReject>>([...key, "rejects"], `${base}/migrations/${id}/rejects?status=open`, { refetch: 6000 });
  const act = useMutation({
    mutationFn: ([path, body]: [string, Record<string, unknown>?]) => api.post(`${base}/migrations/${id}${path}`, body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key }), onError: (e) => toast.error((e as Error).message),
  });
  if (q.isPending) return <Card><Spinner /></Card>;
  if (q.error) return <Card><ErrorBox error={q.error} /></Card>;
  const { migration: m, mapping, waves, runs, approvals } = q.data;
  const a = m.assessment;
  const pending = approvals.filter((x) => x.status === "pending");
  return (
    <div className="space-y-6">
      <Card title={<span className="flex items-center gap-2">{m.name} <StatusBadge status={m.status} /></span>} subtitle={<Mono>{m.source_connection}:{m.source_schema} → {m.target_connection}:{m.target_schema} · {m.mode}</Mono>}
        actions={can("migration:write") && <div className="flex gap-2">
          {["draft", "assessed", "rolled_back"].includes(m.status) && <Button size="sm" onClick={() => act.mutate(["/assess"])}>Assess</Button>}
          {m.status === "assessed" && waves.length > 0 && waves.every((w) => w.status === "accepted") && <Button size="sm" variant="primary" onClick={() => setCutover(true)}>Request cutover</Button>}
          {m.status === "cut_over" && <Button size="sm" onClick={() => { const r = window.prompt("Why decommission the source?"); if (r) act.mutate(["/decommission", { reason: r }]); }}>Request decommission</Button>}
        </div>}>
        {!a ? <div className="text-[12.5px] text-ink-400">{m.status === "assessing" ? "Assessing both schemas…" : m.assess_error ?? "Run an assessment to compare the schemas."}</div> : (
          <div className="space-y-4 text-[12.5px]">
            <div className="flex flex-wrap gap-4 text-ink-300"><span>{a.tables.length} tables</span><span>{a.total_rows.toLocaleString()} rows</span><span>order: {a.dependency_levels.map((l) => l.join(", ")).join(" → ")}</span>{a.compare.identical && <Badge tone="success">schemas identical</Badge>}</div>
            {a.blockers.length > 0 && <div className="rounded-md border border-rose-400/20 bg-rose-400/5 px-3 py-2 text-rose-200">{a.blockers.map((b) => <div key={b}>Blocker: {b}</div>)}</div>}
            <table className="table-base">
              <thead><tr><th>Table</th><th className="text-end">Rows</th><th>Chunking</th><th>Columns</th><th>Notes</th></tr></thead>
              <tbody>{a.tables.map((t) => (
                <tr key={t.table}>
                  <td className="font-mono text-[12px]">{t.table}</td>
                  <td className="text-end tabular-nums">{t.rows.toLocaleString()}</td>
                  <td>{t.chunked ? <Badge tone="info">by {t.key}</Badge> : <Badge tone="warning">unchunked</Badge>}</td>
                  <td><div className="flex flex-wrap gap-1">{t.columns.filter((c) => c.compat !== "same").map((c) => <Badge key={c.column} tone={compatTone[c.compat as keyof typeof compatTone] ?? "neutral"} title={c.note}>{c.column}: {c.compat.replace("_", " ")}</Badge>)}{t.columns.every((c) => c.compat === "same") && <span className="text-ink-500">all identical</span>}</div></td>
                  <td className="max-w-[260px] text-[11.5px] text-ink-500">{[...t.blockers, ...t.warnings].join(" · ")}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </Card>
      {mapping && (
        <Card title={`Mapping v${mapping.version}`} subtitle={<span>digest <Mono>{mapping.digest.slice(0, 16)}</Mono> · by {mapping.created_by}{mapping.approved_by ? ` · approved by ${mapping.approved_by}` : " · awaiting review"}</span>}
          actions={!mapping.approved_by && can("migration:approve") && <Button size="sm" icon={<ShieldCheck className="size-3.5" />} onClick={() => act.mutate([`/mappings/${mapping.version}/approve`])}>Approve</Button>}>
          <div className="grid gap-3 md:grid-cols-2">{mapping.spec.tables.map((t) => (
            <div key={t.source} className="rounded-md border border-white/[0.05] p-3 text-[12px]">
              <div className="mb-1 font-mono text-ink-100">{t.source} → {t.target} {t.key && <span className="text-ink-500">(key {t.key})</span>}</div>
              {t.columns.map((c) => <div key={c.target} className="font-mono text-[11.5px] text-ink-400">{c.source ?? "—"} → {c.target}{c.transform && <span className="text-violet-300"> [{c.transform}]</span>}</div>)}
            </div>
          ))}</div>
          {mapping.warnings.length > 0 && <div className="mt-3 text-[11.5px] text-amber-200">{mapping.warnings.join(" · ")}</div>}
        </Card>
      )}
      {cutover && <FormModal title="Request cutover" subtitle="A final validation compares all tables, then somebody else decides." submit="Request cutover" done="Cutover requested" onClose={() => setCutover(false)}
        fields={[{ name: "reason", label: "Why cut over now?", required: true }, { name: "environment", label: "Environment", type: "select", required: true, initial: "production", options: ENVIRONMENTS.map((e) => ({ value: e, label: e })), hint: "Its change freezes and maintenance windows apply." },
          { name: "no_backup_reason", label: "Why no backup is needed", hint: "Only if the source has no good backup of the last 24 hours." }]}
        onSubmit={async (v, b) => { await api.post(`${b}/migrations/${id}/cutover`, v); void q.refetch(); }} />}
      {decide && <FormModal title={decide.approve ? `Approve the ${decide.a.kind}` : `Reject the ${decide.a.kind}`} subtitle={decide.a.reason} submit={decide.approve ? "Approve" : "Reject"} done="Decision recorded" onClose={() => setDecide(null)}
        fields={[{ name: "note", label: "Note", hint: "Required during a change freeze or outside the maintenance windows: why it cannot wait." }]}
        onSubmit={async (v, b) => { await api.post(`${b}/migrations/${id}/approvals/${decide.a.id}/decide`, { decision: decide.approve ? "approve" : "reject", note: v.note }); void q.refetch(); }} />}
      {(m.status === "cutover_pending" || (m.status === "assessed" && waves.length > 0 && waves.every((w) => w.status === "accepted"))) && <ReadinessCard id={id} />}
      {pending.length > 0 && (
        <Card title="Waiting for a decision">
          {pending.map((p) => (
            <div key={p.id} className="flex items-center gap-3 text-[12.5px]">
              <Badge tone="warning">{p.kind}</Badge><span className="text-ink-200">{p.reason}</span><span className="text-ink-500">requested by {p.requested_by}</span>
              {can("migration:approve") && <span className="ms-auto flex gap-1"><Button size="sm" icon={<CheckCircle2 className="size-3.5" />} onClick={() => setDecide({ a: p, approve: true })}>Approve</Button><Button size="sm" variant="ghost" icon={<XCircle className="size-3.5" />} onClick={() => setDecide({ a: p, approve: false })}>Reject</Button></span>}
            </div>
          ))}
        </Card>
      )}
      <Waves m={m} waves={waves} runs={runs} act={(p, b) => act.mutate([p, b])} />
      {(rejects.data?.items ?? []).length > 0 && (
        <Card title={`Rejected records (${rejects.data!.items.length} open)`} subtitle="Rows the target refused. Fix the cause, then re-drive the wave." bodyClass="p-0">
          <table className="table-base"><thead><tr><th>Table</th><th>Key</th><th>Reason</th></tr></thead>
            <tbody>{rejects.data!.items.map((r) => <tr key={r.id}><td className="font-mono text-[12px]">{r.table}</td><td className="font-mono text-[12px]">{r.key || "—"}</td><td className="text-[12px] text-rose-200">{r.reason}</td></tr>)}</tbody></table>
        <MoreButton q={rejects} /></Card>
      )}
      {["assessed", "cut_over"].includes(m.status) && runs.some((r) => r.kind === "copy") && can("migration:write") && <Rollback id={id} />}
    </div>
  );
}

function Waves({ m, waves, runs, act }: { m: Migration; waves: MigrationWave[]; runs: MigrationRun[]; act: (path: string, body?: Record<string, unknown>) => void }) {
  const { can } = useOrg();
  const [selRun, setSelRun] = useState<string | null>(null);
  return (
    <Card title="Waves & runs" subtitle="Each wave has an owner, a window and acceptance criteria. Chunks are checksummed and resumable.">
      {waves.length === 0 ? <Empty title="No waves planned" >Plan waves with <Mono>aeth migrations wave</Mono> or the API.</Empty> : (
        <div className="space-y-4">{waves.map((w) => {
          const wr = runs.filter((r) => r.wave_id === w.id);
          const active = wr.find((r) => ["planning", "running", "paused", "validating"].includes(r.status));
          return (
            <div key={w.id} className="rounded-lg border border-white/[0.05] p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[13px] font-medium text-ink-100">{w.position}. {w.name}</span><StatusBadge status={w.status} />
                <span className="font-mono text-[11.5px] text-ink-500">{w.tables.join(", ")}</span>
                <span className="text-[11px] text-ink-500">max {w.acceptance.max_rejected} rejects{w.window_end ? ` · window until ${new Date(w.window_end).toLocaleString()}` : ""}</span>
                {can("migration:write") && m.status === "assessed" && (
                  <span className="ms-auto flex gap-1">
                    {!active && <Button size="sm" variant="ghost" icon={<FlaskConical className="size-3.5" />} onClick={() => act(`/waves/${w.id}/runs`, { kind: "dry_run", sample: 100 })}>Dry run</Button>}
                    {!active && w.status !== "accepted" && <Button size="sm" icon={<Play className="size-3.5" />} onClick={() => { if (window.confirm("Confirm writes to the source tables are stopped for this copy (offline mode).")) act(`/waves/${w.id}/runs`, { kind: "copy", confirm_source_quiesced: true }); }}>Copy</Button>}
                    {active?.status === "running" && <Button size="sm" variant="ghost" icon={<Pause className="size-3.5" />} onClick={() => act(`/runs/${active.id}/pause`)}>Pause</Button>}
                    {active?.status === "paused" && <Button size="sm" icon={<Play className="size-3.5" />} onClick={() => act(`/runs/${active.id}/resume`)}>Resume</Button>}
                    {!active && (w.status === "rejected" || w.status === "failed") && <Button size="sm" variant="ghost" icon={<RotateCcw className="size-3.5" />} onClick={() => act(`/waves/${w.id}/redrive`)}>Re-drive</Button>}
                  </span>
                )}
              </div>
              <div className="mt-2 flex flex-wrap gap-2">{wr.map((r) => (
                <button key={r.id} onClick={() => setSelRun(selRun === r.id ? null : r.id)} className="rounded-md border border-white/[0.06] px-2 py-1 text-start text-[11.5px] hover:bg-white/[0.03]">
                  <span className="text-ink-200">{r.kind.replace("_", " ")}</span> <StatusBadge status={r.status} />{r.accepted != null && <Badge tone={r.accepted ? "success" : "danger"} className="ms-1">{r.accepted ? "accepted" : "not accepted"}</Badge>}
                  <span className="ms-1 text-ink-500">{r.summary?.totals ? `${r.summary.totals.rows.toLocaleString()} rows · ${r.summary.totals.rejected} rejected` : ""} · {timeAgo(r.started_at)}</span>
                </button>
              ))}</div>
              {selRun && wr.some((r) => r.id === selRun) && <RunDetail migID={m.id} runID={selRun} />}
            </div>
          );
        })}</div>
      )}
    </Card>
  );
}

function RunDetail({ migID, runID }: { migID: string; runID: string }) {
  const { slug, base } = useOrg();
  const q = useQuery({ queryKey: [slug, "migration-run", runID], queryFn: () => api.get<{ run: MigrationRun }>(`${base}/migrations/${migID}/runs/${runID}`), refetchInterval: 3000 });
  if (!q.data) return <Spinner />;
  const r = q.data.run;
  return (
    <div className="mt-3 space-y-3 text-[12px]">
      {r.summary?.reasons && r.summary.reasons.length > 0 && <div className="text-rose-200">{r.summary.reasons.join(" · ")}</div>}
      {r.adjustments.length > 0 && <div className="text-ink-400">Parallelism adjusted {r.adjustments.length}× (now {r.parallel}): {r.adjustments.map((x) => `${x.from}→${x.to}`).join(", ")}</div>}
      <div className="flex flex-wrap gap-1">{(r.chunks ?? []).map((c) => (
        <span key={c.id} title={`${c.table} #${c.seq} [${c.lo ?? "−∞"}, ${c.hi ?? "∞"}) · ${c.rows ?? 0} rows · ${c.attempts} attempts${c.error ? ` · ${c.error}` : ""}`}
          className={`h-3 w-5 rounded-sm ${c.status === "succeeded" ? (c.rejected ? "bg-amber-400/70" : "bg-emerald-400/70") : c.status === "failed" ? "bg-rose-400/80" : c.status === "queued" ? "animate-pulse bg-sky-400/60" : "bg-white/10"}`} />
      ))}</div>
      {r.validation && (
        <table className="table-base"><thead><tr><th>Table</th><th className="text-end">Source</th><th className="text-end">Target</th><th className="text-end">Expected</th><th>Sample</th><th>Result</th></tr></thead>
          <tbody>{r.validation.map((v) => <tr key={v.table}><td className="font-mono">{v.table}</td><td className="text-end tabular-nums">{v.source_rows}</td><td className="text-end tabular-nums">{v.target_rows}</td><td className="text-end tabular-nums">{v.expected_rows}</td><td>{v.sampled} rows{v.sample_mismatches.length > 0 && <span className="text-rose-300"> · {v.sample_mismatches.length} differ</span>}</td><td>{v.ok ? <Badge tone="success">ok</Badge> : <Badge tone="danger" title={v.notes.join(" ")}>failed</Badge>}</td></tr>)}</tbody></table>
      )}
    </div>
  );
}

function Rollback({ id }: { id: string }) {
  const { slug, base } = useOrg();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const plan = useQuery({ queryKey: [slug, "migration", id, "rollback"], queryFn: () => api.get<{ plan: { feasibility: string; steps: string[]; caveats: string[]; requires_acknowledgement: boolean } }>(`${base}/migrations/${id}/rollback-plan`), enabled: open });
  const run = useMutation({ mutationFn: () => api.post(`${base}/migrations/${id}/rollback`, { reason, acknowledge_partial: true }), onSuccess: () => { toast.success("Rollback started"); setOpen(false); void qc.invalidateQueries({ queryKey: [slug, "migration", id] }); } });
  return (
    <>
      <div className="flex justify-end"><Button variant="ghost" icon={<RotateCcw className="size-4" />} onClick={() => setOpen(true)}>Plan a rollback…</Button></div>
      <Modal open={open} onClose={() => setOpen(false)} title="Rollback" footer={<><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button variant="danger" disabled={!reason || plan.data?.plan.feasibility === "none"} loading={run.isPending} onClick={() => run.mutate()}>Roll back</Button></>}>
        {!plan.data ? <Spinner /> : (
          <div className="space-y-3 text-[12.5px]">
            <div>Feasibility: <Badge tone={plan.data.plan.feasibility === "full" ? "success" : plan.data.plan.feasibility === "partial" ? "warning" : "danger"}>{plan.data.plan.feasibility}</Badge></div>
            <ul className="list-disc ps-4 text-ink-300">{plan.data.plan.steps.map((s) => <li key={s}>{s}</li>)}</ul>
            {plan.data.plan.caveats.length > 0 && <ul className="list-disc ps-4 text-amber-200">{plan.data.plan.caveats.map((s) => <li key={s}>{s}</li>)}</ul>}
            <label className="block"><span className="label">Reason</span><input className="input" value={reason} onChange={(e) => setReason(e.target.value)} /></label>
            {run.error && <ErrorBox error={run.error} />}
          </div>
        )}
      </Modal>
    </>
  );
}
