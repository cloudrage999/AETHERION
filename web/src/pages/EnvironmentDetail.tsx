import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, ArrowUpRight, Container, FileCheck2, Hourglass, Package, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime, humanize } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Connection, Environment, Page, PromotionRule } from "@/lib/types";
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
  const q = useQuery({
    queryKey: [slug, "environment", id],
    queryFn: () => api.get<Environment>(`/orgs/${slug}/environments/${id}`),
    refetchInterval: (query) => {
      const s = query.state.data?.status;
      return s === "provisioning" || s === "tearing_down" ? 2_000 : 20_000;
    },
  });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: [slug, "environment", id] });
    void qc.invalidateQueries({ queryKey: [slug, "environments"] });
  };
  const teardown = useMutation({
    mutationFn: (reason: string) => api.post<Environment>(`/orgs/${slug}/environments/${id}/teardown`, { reason }),
    onSuccess: () => { toast.success("Teardown started", { description: "Dependents first; each removal is independently verified." }); setConfirm(false); refresh(); },
  });
  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const e = q.data;
  const ttl = ttlLeft(e.expires_at);
  const res = e.resources ?? [];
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
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[12.5px] text-ink-400">
              <Link to={`${base}/blueprints/${e.blueprint_id}`} className="inline-flex items-center gap-1 hover:text-aether-300"><Package className="size-3.5" />{e.blueprint_name}@{e.blueprint_version}</Link>
              <span>owner {e.owner}</span>
              {e.promoted_from && <Link to={`${base}/environments/${e.promoted_from}`} className="inline-flex items-center gap-1 hover:text-aether-300"><ArrowUpRight className="size-3.5" />promoted</Link>}
              <ProgressBar env={e} />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {e.evidence_id && <Link to={`${base}/evidence/${e.evidence_id}`}><Button icon={<FileCheck2 className="size-4" />}>Evidence</Button></Link>}
            {can("environment:write") && ["ready", "provisioning", "failed"].includes(e.status) && <Button icon={<Hourglass className="size-4" />} onClick={() => setExtend(true)}>Set TTL</Button>}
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
              {res.map((r) => (
                <tr key={r.resource_id}>
                  <td><div className="font-medium text-ink-100">{r.title || r.resource_id}</div><Mono className="text-[11px] text-ink-500">{r.resource_id}</Mono></td>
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

      <Modal open={confirm} onClose={() => setConfirm(false)} title={`Tear down ${e.name}?`}
        subtitle="Resources are removed in reverse dependency order. Each removal is a change that policy may route for approval, and is independently verified."
        footer={<><Button variant="ghost" onClick={() => setConfirm(false)}>Cancel</Button><Button variant="danger" loading={teardown.isPending} onClick={() => teardown.mutate("requested from console")}>Tear down</Button></>}>
        <ul className="space-y-1 text-[13px] text-ink-300">
          {res.filter((r) => r.status === "applied" || r.status === "teardown_failed").reverse().map((r) => (
            <li key={r.resource_id} className="flex items-center gap-2"><Trash2 className="size-3.5 text-rose-300" />{r.title || r.resource_id}<Mono className="text-[11px] text-ink-500">{r.teardown_operation ?? "retained (no teardown)"}</Mono></li>
          ))}
        </ul>
        {teardown.error && <div className="mt-3"><ErrorBox error={teardown.error} /></div>}
      </Modal>
      {extend && <ExtendModal env={e} onClose={() => { setExtend(false); refresh(); }} />}
      {promote && <PromoteModal env={e} onClose={() => setPromote(false)} />}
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
