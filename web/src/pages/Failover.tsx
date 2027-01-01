import { ArrowDown, ArrowUp, Plus, ShieldAlert, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { FormModal, Loaded, num, useAct, useGet, who } from "@/components/kit";
import { Modal } from "@/components/Modal";
import { cleanParams, ParamForm } from "@/components/ParamForm";
import { Badge, Button, Card, ErrorBox, Mono, PageHeader, Spinner, StatusBadge } from "@/components/ui";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { bytes, dateTime, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Connection, Provider } from "@/lib/types";

type Step = { name: string; connection_id?: string; operation?: string; params?: Record<string, unknown>; manual?: string; restores_service?: boolean };
type Plan = { id: string; name: string; description: string; environment: string; rto_target_s: number; rpo_target_bytes?: number; failover: Step[]; failback: Step[] };
type Run = { id: string; direction: string; rehearsal: boolean; status: string; current_step: number; error?: string; evidence_id?: string; started_by: string; started_at: string; finished_at?: string;
  steps: (Step & { status: string; change_id?: string; change_status?: string; confirmed_by?: string; note?: string })[];
  result?: { rto_s?: number; rto_target_s: number; rto_met?: boolean; rpo_bytes?: number; rpo_target_bytes?: number; rpo_met?: boolean; targets_met: boolean; notes?: string[] } };

const live = (r: Run) => r.status === "running" || r.status === "waiting_confirmation";

export default function FailoverPage() {
  const { can } = useOrg();
  const q = useGet<{ items: Plan[] }>("/failover/plans");
  const conns = useGet<{ items: Connection[] }>("/connections");
  const [adding, setAdding] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  const cname = (id?: string) => conns.data?.items.find((c) => c.id === id)?.name ?? id;
  return (
    <div className="space-y-6">
      <PageHeader icon={<ShieldAlert className="size-5" />} title="Failover" subtitle="Ordered steps to move a system to its standby and back. Each automated step is an ordinary change: planned, approved and verified."
        actions={can("change:create") && <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setAdding(true)}>New plan</Button>} />
      <Card title="Plans" bodyClass="p-0"><Loaded q={q} empty="No failover plans yet">{(items) => (
        <table className="table-base"><thead><tr><th>Plan</th><th>Environment</th><th>Back within</th><th>Data loss allowed</th><th>Steps</th></tr></thead>
          <tbody>{items.map((p) => <tr key={p.id}><td><button className="text-start text-ink-100 hover:underline" onClick={() => setSel(p.id)}>{p.name}</button><div className="text-[11px] text-ink-500">{p.description}</div></td><td>{p.environment}</td><td>{p.rto_target_s} s</td><td>{p.rpo_target_bytes == null ? "not set" : bytes(p.rpo_target_bytes)}</td><td>{p.failover.length} there, {p.failback?.length ?? 0} back</td></tr>)}</tbody></table>
      )}</Loaded></Card>
      {adding && <PlanForm conns={conns.data?.items ?? []} onClose={() => setAdding(false)} />}
      {sel && <PlanDetail id={sel} cname={cname} onClose={() => setSel(null)} />}
    </div>
  );
}

function StepList({ steps, cname }: { steps: Step[]; cname: (id?: string) => string | undefined }) {
  if (!steps?.length) return <p className="text-[13px] text-ink-500">No steps.</p>;
  return <ol className="list-decimal space-y-1 ps-5 text-[13px] text-ink-200">{steps.map((s) => <li key={s.name}><span className="text-ink-100">{s.name}</span>: {s.manual ? <>by hand: {s.manual}</> : <><Mono>{s.operation}</Mono> on {cname(s.connection_id)}</>}{s.restores_service && <Badge tone="success" className="ms-2">service is back</Badge>}</li>)}</ol>;
}

function PlanDetail({ id, cname, onClose }: { id: string; cname: (id?: string) => string | undefined; onClose: () => void }) {
  const { can, slug } = useOrg();
  const q = useGet<{ plan: Plan; runs: Run[] }>(`/failover/plans/${id}`, { refetch: 3000 });
  const { act, busy } = useAct();
  const [start, setStart] = useState<"failover" | "failback" | null>(null);
  const [stop, setStop] = useState<Run | null>(null);
  const [note, setNote] = useState("");
  const allowed = can("change:create");
  if (q.error || !q.data) return <Modal open onClose={onClose} title="Failover plan">{q.error ? <ErrorBox error={q.error} /> : <Spinner />}</Modal>;
  const { plan: p, runs } = q.data;
  const active = runs?.some(live);
  if (start) return (
    <FormModal title={start === "failover" ? `Move ${p.name} to its standby` : `Move ${p.name} back`} submit="Start" done="Run started" onClose={() => setStart(null)}
      subtitle="This changes the real systems that the plan names, also when it is a rehearsal. A run that stops halfway is not undone by itself."
      fields={[{ name: "kind", label: "Kind of run", type: "select", required: true, initial: "rehearsal", options: [{ value: "rehearsal", label: "Rehearsal: recorded as practice" }, { value: "real", label: "Real" }] }, { name: "confirm", label: `Type ${p.name} to confirm`, required: true }]}
      onSubmit={(v, b) => { if (v.confirm !== p.name) return Promise.reject(new Error("The name does not match the plan.")); return api.post(`${b}/failover/plans/${id}/runs`, { direction: start, rehearsal: v.kind === "rehearsal" }); }} />
  );
  if (stop) return (
    <FormModal title="Stop this run" subtitle="Steps that have been applied stay applied. The evidence lists them." submit="Stop the run" done="Run stopped" onClose={() => setStop(null)} fields={[{ name: "reason", label: "Reason", required: true }]} onSubmit={(v, b) => api.post(`${b}/failover/runs/${stop.id}/abort`, v)} />
  );
  return (
    <Modal open wide onClose={onClose} title={p.name} subtitle={p.description}>
      <div className="space-y-5">
        <div className="grid gap-4 md:grid-cols-2"><div><h3 className="label">To the standby</h3><StepList steps={p.failover} cname={cname} /></div><div><h3 className="label">Back</h3><StepList steps={p.failback} cname={cname} /></div></div>
        {allowed && <div className="flex gap-2"><Button variant="danger" disabled={active} onClick={() => setStart("failover")}>Move to the standby</Button>{!!p.failback?.length && <Button disabled={active} onClick={() => setStart("failback")}>Move back</Button>}</div>}
        <section><h3 className="label">Runs</h3>{!runs?.length ? <p className="text-[13px] text-ink-500">Never run. A rehearsal shows whether the plan meets its targets.</p> : runs.map((r) => (
          <div key={r.id} className="mb-3 rounded-lg border border-white/[0.07] p-3 text-[13px]">
            <div className="flex flex-wrap items-center gap-2"><StatusBadge status={r.status} /><span className="text-ink-100">{r.direction === "failover" ? "To the standby" : "Back"}</span>{r.rehearsal && <Badge tone="info">rehearsal</Badge>}<span className="flex-1 text-ink-500" title={dateTime(r.started_at)}>{who(r.started_by)}, {timeAgo(r.started_at)}</span>
              {r.evidence_id && <Link className="text-aether-300 underline" to={`/orgs/${slug}/evidence/${r.evidence_id}`}>Evidence</Link>}{allowed && live(r) && <Button size="sm" variant="danger" onClick={() => setStop(r)}>Stop</Button>}</div>
            <ol className="mt-2 space-y-1">{r.steps.map((s, i) => <li key={s.name} className="flex flex-wrap items-center gap-2"><StatusBadge status={s.status} /><span>{s.name}</span>{s.change_id && <Link className="text-aether-300 underline" to={`/orgs/${slug}/changes/${s.change_id}`}>change{s.change_status && `: ${s.change_status.replace(/_/g, " ")}`}</Link>}{s.confirmed_by && <span className="text-ink-500">confirmed by {who(s.confirmed_by)}</span>}
              {r.status === "waiting_confirmation" && i === r.current_step && <div className="w-full rounded-lg bg-amber-400/[0.07] p-2"><p className="text-ink-100">{s.manual}</p>{allowed && <div className="mt-2 flex gap-2"><input aria-label="What you did" className="input flex-1" placeholder="What you did" value={note} onChange={(e) => setNote(e.target.value)} /><Button size="sm" variant="success" loading={busy === "confirm"} onClick={() => void act("confirm", (b) => api.post(`${b}/failover/runs/${r.id}/confirm`, { step: s.name, note }), "Confirmed").then((x) => x && setNote(""))}>This step is done</Button></div>}</div>}</li>)}</ol>
            {r.result && <p className="mt-2 text-ink-300">{r.result.rto_s != null ? `Service back after ${Math.round(r.result.rto_s)} s (target ${r.result.rto_target_s} s). ` : ""}{r.result.rpo_bytes != null ? `${bytes(r.result.rpo_bytes)} of data lost. ` : "Data loss was not measured. "}<Badge tone={r.result.targets_met ? "success" : "warning"}>{r.result.targets_met ? "targets met" : "targets not shown to be met"}</Badge></p>}
            {r.error && <p className="mt-2 text-rose-300">{r.error}</p>}
          </div>
        ))}</section>
      </div>
    </Modal>
  );
}

type Draft = Step & { kind: "auto" | "manual" };

function PlanForm({ conns, onClose }: { conns: Connection[]; onClose: () => void }) {
  const provs = useQuery({ queryKey: ["providers"], queryFn: () => api.get<{ items: Provider[] }>("/providers") });
  const [there, setThere] = useState<Draft[]>([{ kind: "auto", name: "" }]);
  const [back, setBack] = useState<Draft[]>([]);
  const clean = (ds: Draft[]): Step[] => ds.map((d) => {
    if (d.kind === "manual") return { name: d.name, manual: d.manual, restores_service: d.restores_service };
    const op = provs.data?.items.find((p) => p.name === conns.find((c) => c.id === d.connection_id)?.provider)?.operations.find((o) => o.name === d.operation);
    return { name: d.name, connection_id: d.connection_id, operation: d.operation, params: cleanParams(op?.params ?? [], d.params ?? {}), restores_service: d.restores_service };
  });
  return (
    <FormModal title="New failover plan" done="Plan created" onClose={onClose}
      fields={[{ name: "name", label: "Name", required: true, hint: "Lowercase letters, digits, - and _" }, { name: "description", label: "Description" }, { name: "environment", label: "Environment", required: true, initial: "production" }, { name: "rto", label: "Service must be back within (seconds)", type: "number", required: true, initial: "300" }, { name: "rpo", label: "Data loss allowed (bytes)", type: "number", hint: "0 for none; empty to set no target" }]}
      onSubmit={(v, b) => api.post(`${b}/failover/plans`, { name: v.name, description: v.description, environment: v.environment, rto_target_s: num(v.rto), rpo_target_bytes: num(v.rpo), failover: clean(there), failback: clean(back) })}>
      <Steps title="Steps to the standby" steps={there} set={setThere} conns={conns} provs={provs.data?.items ?? []} />
      <Steps title="Steps back" steps={back} set={setBack} conns={conns} provs={provs.data?.items ?? []} />
    </FormModal>
  );
}

function Steps({ title, steps, set, conns, provs }: { title: string; steps: Draft[]; set: (s: Draft[]) => void; conns: Connection[]; provs: Provider[] }) {
  const put = (i: number, d: Partial<Draft>) => set(steps.map((s, k) => (k === i ? { ...s, ...d } : s)));
  const swap = (i: number, j: number) => { const n = [...steps]; [n[i], n[j]] = [n[j], n[i]]; set(n); };
  return (
    <fieldset><legend className="label">{title}</legend>
      <div className="space-y-3">{steps.map((s, i) => {
        const ops = provs.find((p) => p.name === conns.find((c) => c.id === s.connection_id)?.provider)?.operations ?? [];
        const op = ops.find((o) => o.name === s.operation);
        return (
          <div key={i} className="space-y-2 rounded-lg border border-white/[0.07] p-3">
            <div className="flex gap-2"><input className="input flex-1" aria-label={`${title}: name of step ${i + 1}`} placeholder="Step name" required value={s.name} onChange={(e) => put(i, { name: e.target.value })} />
              <select className="input w-32" aria-label={`${title}: kind of step ${i + 1}`} value={s.kind} onChange={(e) => put(i, { kind: e.target.value as Draft["kind"] })}><option value="auto">Automated</option><option value="manual">By hand</option></select>
              {i > 0 && <Button type="button" size="sm" variant="ghost" aria-label="Move up" onClick={() => swap(i, i - 1)}><ArrowUp className="size-3.5" /></Button>}{i < steps.length - 1 && <Button type="button" size="sm" variant="ghost" aria-label="Move down" onClick={() => swap(i, i + 1)}><ArrowDown className="size-3.5" /></Button>}
              <Button type="button" size="sm" variant="ghost" aria-label="Remove step" onClick={() => set(steps.filter((_, k) => k !== i))}><Trash2 className="size-3.5" /></Button></div>
            {s.kind === "manual" ? <textarea className="input w-full" aria-label={`${title}: instructions of step ${i + 1}`} required rows={2} placeholder="What the person must do" value={s.manual ?? ""} onChange={(e) => put(i, { manual: e.target.value })} /> : <>
              <div className="flex gap-2"><select className="input flex-1" aria-label={`${title}: connection of step ${i + 1}`} required value={s.connection_id ?? ""} onChange={(e) => put(i, { connection_id: e.target.value, operation: "", params: {} })}><option value="">Connection…</option>{conns.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select>
                <select className="input flex-1" aria-label={`${title}: operation of step ${i + 1}`} required value={s.operation ?? ""} onChange={(e) => put(i, { operation: e.target.value, params: {} })}><option value="">Operation…</option>{ops.map((o) => <option key={o.name} value={o.name}>{o.title}</option>)}</select></div>
              {op && <><ParamForm params={op.params} values={s.params ?? {}} onChange={(params) => put(i, { params })} /><p className="text-xs text-ink-500">A value may use a fact from an earlier step, such as <Mono>$fence.wal_lsn</Mono>.</p></>}</>}
            <label className="flex items-center gap-2 text-[12.5px] text-ink-300"><input type="checkbox" checked={!!s.restores_service} onChange={(e) => put(i, { restores_service: e.target.checked })} />The service is back after this step</label>
          </div>
        );
      })}<Button type="button" size="sm" onClick={() => set([...steps, { kind: "auto", name: "" }])}>Add a step</Button></div>
    </fieldset>
  );
}
