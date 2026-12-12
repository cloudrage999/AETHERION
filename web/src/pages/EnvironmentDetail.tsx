import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, ArrowUpRight, Container, FileCheck2, History, Hourglass, Package, RotateCcw, Sparkles, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime, humanize } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Blueprint, Connection, Environment, EnvironmentRevision, Page, PlanAction, PromotionRule, UpgradePlan, UpgradeResponse } from "@/lib/types";
import { Modal } from "@/components/Modal";
import { ResourceDag } from "@/components/ResourceDag";
import { Badge, Button, Card, ErrorBox, Hash, JsonView, KV, Mono, SimulatedBadge, Spinner, StatusBadge } from "@/components/ui";
import { ProgressBar, ttlLeft } from "./Environments";

export default function EnvironmentDetail() {
  const { id = "" } = useParams();
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const [confirm, setConfirm] = useState(false);
  const [extend, setExtend] = useState(false);
  const [promote, setPromote] = useState(false);
  const [upgrade, setUpgrade] = useState<null | "upgrade" | "rollback">(null);
  const q = useQuery({
    queryKey: [slug, "environment", id],
    queryFn: () => api.get<Environment>(`/orgs/${slug}/environments/${id}`),
    refetchInterval: (query) => {
      const s = query.state.data?.status;
      return s === "provisioning" || s === "upgrading" || s === "tearing_down" ? 2_000 : 20_000;
    },
  });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: [slug, "environment", id] });
    void qc.invalidateQueries({ queryKey: [slug, "environments"] });
    void qc.invalidateQueries({ queryKey: [slug, "environment", id, "revisions"] });
  };
  const teardown = useMutation({
    mutationFn: (reason: string) => api.post<Environment>(`/orgs/${slug}/environments/${id}/teardown`, { reason }),
    onSuccess: () => { toast.success("Teardown started", { description: "Dependents first; each removal is independently verified." }); setConfirm(false); refresh(); },
  });
  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const e = q.data;
  const ttl = ttlLeft(e.expires_at);
  const all = e.resources ?? [];
  const res = all.filter((r) => !r.retire);
  const retiring = all.filter((r) => r.retire);
  const canTeardown = can("environment:write") && ["ready", "failed", "teardown_failed"].includes(e.status);
  const simulated = res.some((r) => r.simulated);

  return (
    <div className="space-y-5">
      <Link to={`${base}/environments`} className="inline-flex items-center gap-1.5 text-[12.5px] text-ink-400 hover:text-ink-200"><ArrowLeft className="size-3.5" /> Environments</Link>
      <Card>
        <div className="flex flex-wrap items-start gap-4">
          <span className="grid size-11 place-items-center rounded-xl border border-aether-400/30 bg-aether-400/10"><Container className="size-5 text-aether-300" /></span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-xl font-semibold text-white">{e.name}</h1>
              <Badge tone={e.type === "production" ? "danger" : "info"}>{e.type}</Badge>
              <StatusBadge status={e.status} />
              {simulated && <SimulatedBadge />}
              {e.purpose === "blueprint_test" && <Badge tone="violet">blueprint test</Badge>}
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[12.5px] text-ink-400">
              <Link to={`${base}/blueprints/${e.blueprint_id}`} className="inline-flex items-center gap-1 hover:text-aether-300"><Package className="size-3.5" />{e.blueprint_name}@{e.blueprint_version}</Link>
              <span>owner {e.owner}</span>
              {e.promoted_from && <Link to={`${base}/environments/${e.promoted_from}`} className="inline-flex items-center gap-1 hover:text-aether-300"><ArrowUpRight className="size-3.5" />promoted</Link>}
              <span className="inline-flex items-center gap-1"><History className="size-3.5" />revision {e.revision}</span>
              <ProgressBar env={e} />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {e.evidence_id && <Link to={`${base}/evidence/${e.evidence_id}`}><Button icon={<FileCheck2 className="size-4" />}>Evidence</Button></Link>}
            {can("environment:write") && ["ready", "provisioning", "failed"].includes(e.status) && <Button icon={<Hourglass className="size-4" />} onClick={() => setExtend(true)}>Set TTL</Button>}
            {can("environment:write") && e.purpose !== "blueprint_test" && ["ready", "failed"].includes(e.status) && <Button icon={<Sparkles className="size-4" />} onClick={() => setUpgrade("upgrade")}>Upgrade</Button>}
            {can("environment:write") && ["ready", "failed"].includes(e.status) && e.revision > 1 && <Button icon={<RotateCcw className="size-4" />} onClick={() => setUpgrade("rollback")}>Roll back</Button>}
            {can("environment:write") && e.status === "ready" && <Button icon={<ArrowUpRight className="size-4" />} onClick={() => setPromote(true)}>Promote</Button>}
            {canTeardown && <Button variant="danger" icon={<Trash2 className="size-4" />} onClick={() => setConfirm(true)}>{e.status === "teardown_failed" ? "Retry teardown" : "Tear down"}</Button>}
          </div>
        </div>
        {e.error && <div className="mt-4 rounded-lg border border-rose-500/25 bg-rose-500/[0.07] px-3 py-2 text-[12.5px] text-rose-200">{e.error}</div>}
        <div className="mt-5 grid gap-6 md:grid-cols-2">
          <KV items={[
            ["Expires", e.expires_at ? <span key="x">{dateTime(e.expires_at)} <Badge tone={ttl.tone}>{ttl.text}</Badge></span> : "no TTL"],
            ["Teardown reason", e.teardown_reason ?? "—"],
            ["Created", dateTime(e.created_at)],
            ["Blueprint digest", <Hash key="d" value={e.blueprint_digest} n={22} />],
          ]} />
          <div>
            <div className="label">Inputs</div>
            <JsonView value={e.inputs} />
          </div>
        </div>
      </Card>

      <Card title="Resources" subtitle="Live state. Each node is a change request; teardown runs right to left.">
        <ResourceDag height={Math.max(220, 90 * Math.min(res.length, 5))}
          nodes={res.map((r) => ({ id: r.resource_id, title: r.title, operation: r.operation, provider: r.provider, dependsOn: r.depends_on, status: r.status, teardown: r.teardown_operation ?? null, simulated: r.simulated }))} />
        <div className="mt-4 overflow-x-auto">
          <table className="table-base">
            <thead><tr><th>Resource</th><th>Connection</th><th>Operation</th><th>Status</th><th>Apply change</th><th>Teardown change</th></tr></thead>
            <tbody>
              {[...res, ...retiring].map((r) => (
                <tr key={r.resource_id} className={r.retire ? "opacity-70" : undefined}>
                  <td><div className="flex items-center gap-2 font-medium text-ink-100">{r.title || r.resource_id}{r.retire && <Badge tone="warning">being removed</Badge>}</div><Mono className="text-[11px] text-ink-500">{r.resource_id}</Mono></td>
                  <td><div className="flex items-center gap-2 text-ink-300">{r.connection_name}{r.simulated && <SimulatedBadge />}</div></td>
                  <td><Mono className="text-[11px]">{r.operation}</Mono><div className="text-[11px] text-ink-500">{r.teardown_operation ? `↩ ${r.teardown_operation}` : "no teardown (retained)"}</div></td>
                  <td><StatusBadge status={r.status} /></td>
                  <td>{r.change_id ? <Link className="inline-flex items-center gap-2 hover:text-aether-300" to={`${base}/changes/${r.change_id}`}><StatusBadge status={r.change_status} /></Link> : <span className="text-ink-500">—</span>}</td>
                  <td>{r.teardown_change_id ? <Link className="inline-flex items-center gap-2 hover:text-aether-300" to={`${base}/changes/${r.teardown_change_id}`}><StatusBadge status={r.teardown_change_status} /></Link> : <span className="text-ink-500">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <RevisionsCard envId={e.id} />

      <Modal open={confirm} onClose={() => setConfirm(false)} title={`Tear down ${e.name}?`}
        subtitle="Resources are removed in reverse dependency order. Each removal is a change that policy may route for approval, and is independently verified."
        footer={<><Button variant="ghost" onClick={() => setConfirm(false)}>Cancel</Button><Button variant="danger" loading={teardown.isPending} onClick={() => teardown.mutate("requested from console")}>Tear down</Button></>}>
        <ul className="space-y-1 text-[13px] text-ink-300">
          {all.filter((r) => r.status === "applied" || r.status === "teardown_failed").reverse().map((r) => (
            <li key={r.resource_id} className="flex items-center gap-2"><Trash2 className="size-3.5 text-rose-300" />{r.title || r.resource_id}<Mono className="text-[11px] text-ink-500">{r.teardown_operation ?? "retained (no teardown)"}</Mono></li>
          ))}
        </ul>
        {teardown.error && <div className="mt-3"><ErrorBox error={teardown.error} /></div>}
      </Modal>
      {extend && <ExtendModal env={e} onClose={() => { setExtend(false); refresh(); }} />}
      {promote && <PromoteModal env={e} onClose={() => setPromote(false)} />}
      {upgrade && <UpgradeModal env={e} kind={upgrade} onClose={() => { setUpgrade(null); refresh(); }} />}
    </div>
  );
}

function ExtendModal({ env, onClose }: { env: Environment; onClose: () => void }) {
  const { slug } = useOrg();
  const [hours, setHours] = useState(8);
  const m = useMutation({
    mutationFn: () => api.post<Environment>(`/orgs/${slug}/environments/${env.id}/extend`, { ttl_hours: hours }),
    onSuccess: () => { toast.success("TTL updated"); onClose(); },
  });
  return (
    <Modal open onClose={onClose} title="Set TTL" subtitle={`New expiry counted from now. The blueprint's maximum applies. ${humanize(env.status)} environments only.`}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={m.isPending} onClick={() => m.mutate()}>Save</Button></>}>
      <label>
        <span className="label">Hours from now (0 clears the TTL if the blueprint allows it)</span>
        <input className="input" type="number" min={0} value={hours} onChange={(e) => setHours(parseInt(e.target.value || "0", 10))} />
      </label>
      {m.error && <div className="mt-3"><ErrorBox error={m.error} /></div>}
    </Modal>
  );
}

function PromoteModal({ env, onClose }: { env: Environment; onClose: () => void }) {
  const { slug, base } = useOrg();
  const navigate = useNavigate();
  const rules = useQuery({ queryKey: [slug, "environments", "rules"], queryFn: () => api.get<Page<PromotionRule>>(`/orgs/${slug}/promotion-rules`) });
  const conns = useQuery({ queryKey: [slug, "connections"], queryFn: () => api.get<Page<Connection>>(`/orgs/${slug}/connections`) });
  const allowed = (rules.data?.items ?? []).filter((r) => r.from_type === env.type);
  const [to, setTo] = useState("");
  const [name, setName] = useState(`${env.name}-next`);
  const [ttl, setTtl] = useState<number | "">("");
  const [bindings, setBindings] = useState<Record<string, string>>({});
  const target = to || allowed[0]?.to_type || "";
  const rule = allowed.find((r) => r.to_type === target);
  const m = useMutation({
    mutationFn: () => api.post<Environment>(`/orgs/${slug}/environments/${env.id}/promote`, { name, type: target, bindings, ...(ttl !== "" ? { ttl_hours: ttl } : {}) }),
    onSuccess: (n) => { toast.success("Promotion started", { description: `${n.name} (${n.type}) is provisioning from the same signed blueprint.` }); onClose(); navigate(`${base}/environments/${n.id}`); },
  });
  const conn = (id: string) => conns.data?.items.find((c) => c.id === id);
  return (
    <Modal open onClose={onClose} wide title={`Promote ${env.name}`}
      subtitle={`Installs ${env.blueprint_name}@${env.blueprint_version} (same digest) as a new environment. Production-tier connections need a production or DR target.`}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" icon={<ArrowUpRight className="size-4" />} disabled={!target || !name} loading={m.isPending} onClick={() => m.mutate()}>Promote</Button></>}>
      {rules.isPending ? <Spinner /> : !allowed.length ? (
        <p className="text-[13px] text-amber-200">No promotion rule allows promoting a {env.type} environment. An org admin can add one on the Environments page.</p>
      ) : (
        <div className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-3">
            <label><span className="label">Target type</span><select className="input" value={target} onChange={(e) => setTo(e.target.value)}>{allowed.map((r) => <option key={r.id}>{r.to_type}</option>)}</select></label>
            <label><span className="label">Name</span><input className="input" value={name} onChange={(e) => setName(e.target.value.toLowerCase())} /></label>
            <label><span className="label">TTL (hours)</span><input className="input" type="number" min={0} value={ttl} placeholder="blueprint default" onChange={(e) => setTtl(e.target.value === "" ? "" : parseInt(e.target.value, 10))} /></label>
          </div>
          {rule && <p className="text-[12px] text-ink-400">Rule: {[rule.min_ready_minutes ? `ready for at least ${rule.min_ready_minutes} minutes` : "", rule.require_same_inputs ? "inputs must stay identical" : ""].filter(Boolean).join(", ") || "no extra conditions"}.</p>}
          <div className="rounded-lg border border-white/[0.06] bg-ink-950/40 p-4">
            <div className="mb-3 text-[13px] font-medium text-white">Bindings</div>
            <div className="grid gap-4 sm:grid-cols-2">
              {Object.entries(env.bindings).map(([slot, cid]) => {
                const cur = conn(cid);
                const opts = (conns.data?.items ?? []).filter((c) => c.provider === cur?.provider);
                return (
                  <label key={slot}>
                    <span className="label">{slot}</span>
                    <select className="input" value={bindings[slot] ?? cid} onChange={(e) => setBindings({ ...bindings, [slot]: e.target.value })}>
                      {opts.map((c) => <option key={c.id} value={c.id}>{c.name}{c.tier === "production" ? " (production)" : ""}</option>)}
                    </select>
                  </label>
                );
              })}
            </div>
          </div>
          {m.error && <ErrorBox error={m.error} />}
        </div>
      )}
    </Modal>
  );
}

const actionTone: Record<PlanAction, "success" | "info" | "warning" | "danger" | "neutral"> = {
  unchanged: "neutral", add: "success", update: "info", replace: "warning", remove: "danger", retain: "warning", adopt: "neutral",
};

function PlanView({ plan }: { plan: UpgradePlan }) {
  const order: PlanAction[] = ["add", "update", "replace", "remove", "retain", "adopt", "unchanged"];
  const steps = [...plan.steps].sort((a, b) => order.indexOf(a.action) - order.indexOf(b.action));
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-[13px] text-ink-300">
        <Badge tone="info">{plan.kind}</Badge>
        <Mono>{plan.from_version}</Mono><span className="text-ink-500">→</span><Mono>{plan.to_version}</Mono>
        <span className="text-ink-500">· revision {plan.revision} · {plan.changes} change{plan.changes === 1 ? "" : "s"}</span>
      </div>
      <div className="overflow-x-auto rounded-lg border border-white/[0.06]">
        <table className="table-base">
          <thead><tr><th>Resource</th><th>Action</th><th>What happens</th></tr></thead>
          <tbody>
            {steps.map((st) => {
              const fp = (st.from?.params ?? {}) as Record<string, unknown>;
              const tp = (st.to?.params ?? {}) as Record<string, unknown>;
              const diff = Object.keys({ ...fp, ...tp }).filter((k) => JSON.stringify(fp[k]) !== JSON.stringify(tp[k]));
              return (
                <tr key={st.resource}>
                  <td><Mono>{st.resource}</Mono></td>
                  <td><Badge tone={actionTone[st.action]}>{st.action}</Badge></td>
                  <td className="text-[12.5px] text-ink-300">
                    {st.detail && <div>{st.detail}</div>}
                    {(st.action === "update" || st.action === "replace") && diff.map((k) => (
                      <div key={k} className="font-mono text-[11px]"><span className="text-ink-500">{k}:</span> <span className="text-rose-300 line-through">{String(fp[k] ?? "∅")}</span> <span className="text-emerald-300">{String(tp[k] ?? "∅")}</span></div>
                    ))}
                    {st.action === "add" && <div className="font-mono text-[11px] text-emerald-300">{String(st.to?.operation ?? "")}</div>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="text-[12px] text-ink-500">New and changed resources are applied first. Replaced and removed resources are torn down afterwards, dependents first. Every step is a change request that policy may route for approval.</p>
    </div>
  );
}

function UpgradeModal({ env, kind, onClose }: { env: Environment; kind: "upgrade" | "rollback"; onClose: () => void }) {
  const { slug } = useOrg();
  const bps = useQuery({ queryKey: [slug, "blueprints"], queryFn: () => api.get<Page<Blueprint>>(`/orgs/${slug}/blueprints`), enabled: kind === "upgrade" });
  const versions = (bps.data?.items ?? []).filter((b) => b.name === env.blueprint_name && (b.status === "published" || b.id === env.blueprint_id));
  const [version, setVersion] = useState(env.blueprint_version);
  const [inputs, setInputs] = useState<Record<string, string>>(() => Object.fromEntries(Object.entries(env.inputs).map(([k, v]) => [k, String(v)])));
  const [reason, setReason] = useState("");
  const body = () => kind === "rollback" ? { reason } : {
    version, reason,
    inputs: Object.fromEntries(Object.entries(inputs).filter(([k, v]) => String(env.inputs[k]) !== v).map(([k, v]) => [k, v])),
  };
  const path = `/orgs/${slug}/environments/${env.id}/${kind}`;
  const preview = useQuery({
    queryKey: [slug, "upgrade-plan", env.id, kind, JSON.stringify(body())],
    queryFn: () => api.post<UpgradeResponse>(path, { ...body(), dry_run: true }),
    retry: false,
  });
  const m = useMutation({
    mutationFn: () => api.post<UpgradeResponse>(path, body()),
    onSuccess: (r) => { toast.success(kind === "rollback" ? "Rollback started" : "Upgrade started", { description: `Revision ${r.plan.revision}: ${r.plan.changes} change(s).` }); onClose(); },
  });
  const plan = preview.data?.plan;
  return (
    <Modal open onClose={onClose} wide title={kind === "rollback" ? `Roll back ${env.name}` : `Upgrade ${env.name}`}
      subtitle={kind === "rollback" ? "Returns to the last successful revision before this one: its blueprint version, inputs and bindings." : `Move to another signed version of ${env.blueprint_name}, or change inputs. Review the plan before starting.`}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button variant="primary" icon={kind === "rollback" ? <RotateCcw className="size-4" /> : <Sparkles className="size-4" />} disabled={!plan || plan.changes === 0 && kind === "upgrade" && version === env.blueprint_version} loading={m.isPending} onClick={() => m.mutate()}>
          {kind === "rollback" ? "Start rollback" : "Start upgrade"}</Button></>}>
      <div className="space-y-4">
        {kind === "upgrade" && (
          <div className="grid gap-4 sm:grid-cols-3">
            <label><span className="label">Version</span>
              <select className="input" value={version} onChange={(ev) => setVersion(ev.target.value)}>
                {versions.length ? versions.map((b) => <option key={b.id} value={b.version}>{b.version}{b.id === env.blueprint_id ? " (current)" : ""}</option>) : <option>{env.blueprint_version}</option>}
              </select>
            </label>
            {Object.keys(inputs).map((k) => (
              <label key={k}><span className="label">{k}</span><input className="input" value={inputs[k]} onChange={(ev) => setInputs({ ...inputs, [k]: ev.target.value })} /></label>
            ))}
          </div>
        )}
        <label><span className="label">Reason (recorded in the revision and audit log)</span><input className="input" value={reason} onChange={(ev) => setReason(ev.target.value)} placeholder="optional" /></label>
        {preview.isPending ? <Spinner /> : preview.error ? <ErrorBox error={preview.error} /> : plan && <PlanView plan={plan} />}
        {m.error && <ErrorBox error={m.error} />}
      </div>
    </Modal>
  );
}

function RevisionsCard({ envId }: { envId: string }) {
  const { slug } = useOrg();
  const q = useQuery({
    queryKey: [slug, "environment", envId, "revisions"],
    queryFn: () => api.get<Page<EnvironmentRevision>>(`/orgs/${slug}/environments/${envId}/revisions`),
    refetchInterval: 10_000,
  });
  const [open, setOpen] = useState<number | null>(null);
  const items = q.data?.items ?? [];
  return (
    <Card title="Revisions" subtitle="Every install, upgrade and rollback, with the plan that produced it.">
      {q.isPending ? <Spinner /> : (
        <ol className="relative space-y-3 border-s border-white/10 ps-5">
          {items.map((r) => (
            <li key={r.revision} className="relative">
              <span className="absolute -start-[26px] top-1.5 size-2.5 rounded-full border border-ink-900 bg-aether-400" />
              <button type="button" className="flex w-full flex-wrap items-center gap-2 text-start" onClick={() => setOpen(open === r.revision ? null : r.revision)}>
                <span className="font-mono text-[12px] text-ink-400">#{r.revision}</span>
                <Badge tone={r.kind === "rollback" ? "warning" : r.kind === "upgrade" ? "info" : "neutral"}>{r.kind}</Badge>
                <Mono>{r.blueprint_version}</Mono>
                <StatusBadge status={r.status} />
                <span className="text-[12px] text-ink-500">{dateTime(r.created_at)}</span>
                {r.reason && <span className="text-[12px] text-ink-300">· {r.reason}</span>}
                {r.plan.length > 0 && <span className="ms-auto text-[11px] text-ink-500">{r.plan.filter((p) => p.action !== "unchanged").length} change(s)</span>}
              </button>
              {open === r.revision && r.plan.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {r.plan.map((p) => <span key={p.resource} className="inline-flex items-center gap-1 rounded-md border border-white/[0.06] px-2 py-0.5 text-[11px]"><Mono>{p.resource}</Mono><Badge tone={actionTone[p.action]}>{p.action}</Badge></span>)}
                </div>
              )}
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}
