import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, ArrowUpRight, Container, Gauge, Ghost, Hourglass, Plus, Rocket, X } from "lucide-react";
import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Blueprint, Connection, Environment, EnvironmentQuota, Orphan, Page, ParamSpec, Project, PromotionRule } from "@/lib/types";
import { Modal } from "@/components/Modal";
import { cleanParams, ParamForm } from "@/components/ParamForm";
import { Badge, Button, Card, cx, Empty, ErrorBox, Mono, PageHeader, SimulatedBadge, Spinner, StatusBadge, Tabs } from "@/components/ui";

const filters = [
  { id: "", label: "All" },
  { id: "provisioning", label: "Provisioning" },
  { id: "ready", label: "Ready" },
  { id: "failed", label: "Failed" },
  { id: "upgrading", label: "Upgrading" },
  { id: "tearing_down", label: "Tearing down" },
  { id: "torn_down", label: "Torn down" },
] as const;

export const ENV_TYPES = ["development", "test", "staging", "production", "dr", "preview", "sandbox", "performance"];

export function ttlLeft(iso?: string): { text: string; tone: "neutral" | "warning" | "danger" } {
  if (!iso) return { text: "no TTL", tone: "neutral" };
  const ms = new Date(iso).getTime() - Date.now();
  if (ms <= 0) return { text: "expired", tone: "danger" };
  const h = Math.floor(ms / 3_600_000);
  const m = Math.floor((ms % 3_600_000) / 60_000);
  return { text: h >= 48 ? `${Math.round(h / 24)}d left` : h > 0 ? `${h}h ${m}m left` : `${m}m left`, tone: h < 2 ? "warning" : "neutral" };
}

export function ProgressBar({ env }: { env: Environment }) {
  const { total, applied, done } = env.progress;
  const tearing = env.status === "tearing_down" || env.status === "torn_down" || env.status === "teardown_failed";
  const pct = total ? Math.round(((tearing ? done - applied : applied) / total) * 100) : 0;
  return (
    <div className="flex items-center gap-2">
      <span className="h-1.5 w-24 overflow-hidden rounded-full bg-white/10">
        <span className={cx("block h-full rounded-full transition-all duration-700",
          env.status === "failed" || env.status === "teardown_failed" ? "bg-rose-400" : tearing ? "bg-amber-400" : "bg-gradient-to-r from-aether-400 to-emerald-400")}
          style={{ width: `${Math.max(pct, 4)}%` }} />
      </span>
      <span className="font-mono text-[11px] tabular-nums text-ink-400">{tearing ? `${Math.max(done - applied, 0)}` : applied}/{total}</span>
    </div>
  );
}

export default function Environments() {
  const { slug, base, can } = useOrg();
  const navigate = useNavigate();
  const [sp, setSp] = useSearchParams();
  const status = sp.get("status") ?? "";
  const q = useQuery({
    queryKey: [slug, "environments", status],
    queryFn: () => api.get<Page<Environment>>(`/orgs/${slug}/environments${status ? `?status=${status}` : ""}`),
    refetchInterval: 15_000,
  });
  const open = sp.get("new") === "1";
  const setOpen = (v: boolean) => {
    const n = new URLSearchParams(sp);
    if (v) n.set("new", "1");
    else n.delete("new");
    setSp(n, { replace: true });
  };

  return (
    <div>
      <PageHeader
        icon={<Container className="size-5" />}
        title="Environments"
        subtitle="Installed blueprints with an owner, bindings and a TTL. Expired environments are torn down automatically and the teardown is verified."
        actions={can("environment:write") && <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setOpen(true)}>New environment</Button>}
      />
      <div className="mb-4 overflow-x-auto">
        <Tabs tabs={filters.map((f) => ({ id: f.id, label: f.label }))} value={status as (typeof filters)[number]["id"]}
          onChange={(v) => { const n = new URLSearchParams(sp); if (v) n.set("status", v); else n.delete("status"); setSp(n); }} />
      </div>
      <Card bodyClass="p-0">
        {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : q.data.items.length === 0 ? (
          <Empty icon={<Container className="size-5" />} title="No environments">Install a published blueprint to create one.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead><tr><th>Environment</th><th>Blueprint</th><th>Type</th><th>Progress</th><th>Status</th><th>TTL</th><th>Owner</th></tr></thead>
              <tbody>
                {q.data.items.map((e) => {
                  const ttl = ttlLeft(e.expires_at);
                  const live = e.status === "ready" || e.status === "provisioning" || e.status === "failed";
                  return (
                    <tr key={e.id} className="cursor-pointer" onClick={() => navigate(`${base}/environments/${e.id}`)}>
                      <td><div className="font-medium text-ink-100">{e.name}</div><div className="text-[11px] text-ink-500">created {timeAgo(e.created_at)}</div></td>
                      <td><Mono>{e.blueprint_name}@{e.blueprint_version}</Mono></td>
                      <td><Badge tone={e.type === "production" ? "danger" : "neutral"}>{e.type}</Badge></td>
                      <td><ProgressBar env={e} /></td>
                      <td><StatusBadge status={e.status} /></td>
                      <td>{live ? <Badge tone={ttl.tone}><Hourglass className="size-3" />{ttl.text}</Badge> : <span className="text-ink-500">—</span>}</td>
                      <td className="text-xs text-ink-400">{e.owner}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <div className="mt-5 grid gap-5 lg:grid-cols-2">
        <PromotionRules />
        <Orphans />
        <Quotas />
      </div>
      {open && <InstallModal open onClose={() => setOpen(false)} />}
    </div>
  );
}

function PromotionRules() {
  const { slug, can } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "environments", "rules"], queryFn: () => api.get<Page<PromotionRule>>(`/orgs/${slug}/promotion-rules`) });
  const [from, setFrom] = useState("test");
  const [to, setTo] = useState("staging");
  const [mins, setMins] = useState(0);
  const [same, setSame] = useState(true);
  const refresh = () => void qc.invalidateQueries({ queryKey: [slug, "environments", "rules"] });
  const add = useMutation({
    mutationFn: () => api.post(`/orgs/${slug}/promotion-rules`, { from_type: from, to_type: to, min_ready_minutes: mins, require_same_inputs: same }),
    onSuccess: () => { toast.success("Promotion rule added"); refresh(); },
    onError: (e) => toast.error("Could not add rule", { description: (e as Error).message }),
  });
  const del = useMutation({ mutationFn: (id: string) => api.del(`/orgs/${slug}/promotion-rules/${id}`), onSuccess: refresh });
  return (
    <Card title={<span className="inline-flex items-center gap-2"><ArrowUpRight className="size-4 text-aether-300" />Promotion rules</span>}
      subtitle="Deny-by-default. A promoted environment pins the same signed blueprint version; isolation and change policy still apply.">
      {q.data?.items.length ? (
        <ul className="space-y-2">
          {q.data.items.map((r) => (
            <li key={r.id} className="flex items-center gap-2 rounded-lg border border-white/[0.06] bg-ink-950/40 px-3 py-2 text-[12.5px]">
              <Badge>{r.from_type}</Badge><ArrowRight className="size-3.5 text-ink-500" /><Badge tone={r.to_type === "production" ? "danger" : "info"}>{r.to_type}</Badge>
              <span className="text-ink-400">{[r.min_ready_minutes ? `ready ≥ ${r.min_ready_minutes} min` : "", r.require_same_inputs ? "identical inputs" : ""].filter(Boolean).join(" · ") || "no extra conditions"}</span>
              {can("org:admin") && <button className="ms-auto text-ink-500 hover:text-rose-300" title="Remove rule" onClick={() => del.mutate(r.id)}><X className="size-3.5" /></button>}
            </li>
          ))}
        </ul>
      ) : <p className="text-[13px] text-ink-400">No rules: no environment can be promoted.</p>}
      {can("org:admin") && (
        <div className="mt-4 flex flex-wrap items-end gap-2 border-t border-white/[0.06] pt-4">
          <label><span className="label">From</span><select className="input" value={from} onChange={(e) => setFrom(e.target.value)}>{ENV_TYPES.map((t) => <option key={t}>{t}</option>)}</select></label>
          <label><span className="label">To</span><select className="input" value={to} onChange={(e) => setTo(e.target.value)}>{ENV_TYPES.map((t) => <option key={t}>{t}</option>)}</select></label>
          <label className="w-28"><span className="label">Ready ≥ min</span><input className="input" type="number" min={0} value={mins} onChange={(e) => setMins(parseInt(e.target.value || "0", 10))} /></label>
          <label className="flex h-9 items-center gap-2 text-[12.5px] text-ink-200"><input type="checkbox" className="size-4 accent-aether-400" checked={same} onChange={(e) => setSame(e.target.checked)} />Identical inputs</label>
          <Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} loading={add.isPending} onClick={() => add.mutate()}>Add</Button>
        </div>
      )}
    </Card>
  );
}

function Meter({ label, used, max }: { label: string; used: number; max: number }) {
  const pct = max > 0 ? Math.min(100, Math.round((used / max) * 100)) : 100;
  const at = used >= max;
  return (
    <div className="min-w-[9rem] flex-1">
      <div className="flex items-baseline justify-between text-[11.5px]"><span className="text-ink-400">{label}</span>
        <span className="font-mono tabular-nums text-ink-200">{used}/{max}{at && <span className="ms-1.5 text-rose-300">at limit</span>}</span></div>
      <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-white/10" role="meter" aria-valuenow={used} aria-valuemax={max} aria-label={label}>
        <div className={cx("h-full rounded-full", at ? "bg-rose-400" : pct >= 80 ? "bg-amber-400" : "bg-aether-400")} style={{ width: `${Math.max(pct, 3)}%` }} />
      </div>
    </div>
  );
}

function Quotas() {
  const { slug, can } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "environments", "quotas"], queryFn: () => api.get<Page<EnvironmentQuota>>(`/orgs/${slug}/environment-quotas`), refetchInterval: 30_000 });
  const [scope, setScope] = useState("");
  const [envs, setEnvs] = useState<number | "">(10);
  const [owner, setOwner] = useState<number | "">("");
  const [res, setRes] = useState<number | "">("");
  const [ttl, setTtl] = useState<number | "">("");
  const refresh = () => void qc.invalidateQueries({ queryKey: [slug, "environments", "quotas"] });
  const n = (v: number | "") => (v === "" ? undefined : v);
  const add = useMutation({
    mutationFn: () => api.post(`/orgs/${slug}/environment-quotas`, { env_type: scope, max_environments: n(envs), max_per_owner: n(owner), max_resources: n(res), max_ttl_hours: n(ttl) }),
    onSuccess: () => { toast.success("Quota added"); refresh(); },
    onError: (e) => toast.error("Could not add quota", { description: (e as Error).message }),
  });
  const del = useMutation({ mutationFn: (id: string) => api.del(`/orgs/${slug}/environment-quotas/${id}`), onSuccess: refresh });
  const num = (v: number | "", set: (x: number | "") => void, label: string, ph = "no limit") => (
    <label className="w-28"><span className="label">{label}</span><input className="input" type="number" min={0} placeholder={ph} value={v} onChange={(e) => set(e.target.value === "" ? "" : parseInt(e.target.value, 10))} /></label>
  );
  return (
    <Card className="lg:col-span-2" title={<span className="inline-flex items-center gap-2"><Gauge className="size-4 text-aether-300" />Quotas</span>}
      subtitle="Limits on live environments, checked when environments are created, promoted, upgraded or extended. Torn-down environments free their share.">
      {q.isPending ? <Spinner /> : q.data?.items.length ? (
        <ul className="space-y-2">
          {q.data.items.map((x) => (
            <li key={x.id} className="flex flex-wrap items-center gap-4 rounded-lg border border-white/[0.06] bg-ink-950/40 px-3 py-2.5">
              <Badge tone={x.env_type ? "info" : "neutral"}>{x.env_type || "all types"}</Badge>
              {x.max_environments != null && <Meter label="Environments" used={x.usage.environments} max={x.max_environments} />}
              {x.max_resources != null && <Meter label="Resources" used={x.usage.resources} max={x.max_resources} />}
              <span className="text-[12px] text-ink-400">{[x.max_per_owner != null ? `${x.max_per_owner} per owner` : "", x.max_ttl_hours != null ? `TTL ≤ ${x.max_ttl_hours}h` : ""].filter(Boolean).join(" · ")}</span>
              {can("org:admin") && <button className="ms-auto text-ink-500 hover:text-rose-300" title="Remove quota" onClick={() => del.mutate(x.id)}><X className="size-3.5" /></button>}
            </li>
          ))}
        </ul>
      ) : <p className="text-[13px] text-ink-400">No quotas: environments are limited only by blueprint constraints and policy.</p>}
      {can("org:admin") && (
        <div className="mt-4 flex flex-wrap items-end gap-2 border-t border-white/[0.06] pt-4">
          <label><span className="label">Scope</span><select className="input" value={scope} onChange={(e) => setScope(e.target.value)}><option value="">all types</option>{ENV_TYPES.map((t) => <option key={t}>{t}</option>)}</select></label>
          {num(envs, setEnvs, "Environments")}
          {num(owner, setOwner, "Per owner")}
          {num(res, setRes, "Resources")}
          {num(ttl, setTtl, "Max TTL (h)")}
          <Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} loading={add.isPending} onClick={() => add.mutate()}>Add</Button>
        </div>
      )}
    </Card>
  );
}

const orphanTone = { retained: "warning", teardown_failed: "danger", still_observed: "danger", expired: "warning" } as const;

function Orphans() {
  const { slug, base } = useOrg();
  const navigate = useNavigate();
  const q = useQuery({ queryKey: [slug, "environments", "orphans"], queryFn: () => api.get<Page<Orphan>>(`/orgs/${slug}/environment-orphans`), refetchInterval: 30_000 });
  return (
    <Card title={<span className="inline-flex items-center gap-2"><Ghost className="size-4 text-amber-300" />Possible orphans</span>}
      subtitle="Resources environments may have left behind: retained, failed teardown, seen again after a verified teardown, or past their TTL.">
      {q.isPending ? <Spinner /> : !q.data?.items.length ? (
        <p className="text-[13px] text-emerald-300/90">Nothing left behind.</p>
      ) : (
        <ul className="space-y-2">
          {q.data.items.map((o, i) => (
            <li key={i} className="cursor-pointer rounded-lg border border-white/[0.06] bg-ink-950/40 px-3 py-2 hover:border-white/15" onClick={() => navigate(`${base}/environments/${o.environment_id}`)}>
              <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
                <Badge tone={orphanTone[o.kind]}>{o.kind.replace("_", " ")}</Badge>
                <span className="font-medium text-ink-100">{o.environment_name}</span>
                {o.resource_id && <Mono className="text-[11px]">{o.resource_id}</Mono>}
                {o.connection_name && <span className="text-ink-500">on {o.connection_name}</span>}
              </div>
              <div className="mt-0.5 text-[11.5px] text-ink-400">{o.detail}</div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** Installs a published blueprint. Without a preset blueprint it offers a picker. */
export function InstallModal({ open, onClose, blueprint }: { open: boolean; onClose: () => void; blueprint?: Blueprint }) {
  const { slug, base } = useOrg();
  const navigate = useNavigate();
  const published = useQuery({
    queryKey: [slug, "blueprints", "published"],
    queryFn: () => api.get<Page<Blueprint>>(`/orgs/${slug}/blueprints?status=published`),
    enabled: open && !blueprint,
  });
  const [pick, setPick] = useState(blueprint?.id ?? "");
  const full = useQuery({
    queryKey: [slug, "blueprints", pick],
    queryFn: () => api.get<Blueprint>(`/orgs/${slug}/blueprints/${pick}`),
    enabled: open && !!pick && !blueprint?.spec,
  });
  const bp = blueprint?.spec ? blueprint : full.data;
  const spec = bp?.spec;
  const conns = useQuery({ queryKey: [slug, "connections"], queryFn: () => api.get<Page<Connection>>(`/orgs/${slug}/connections`), enabled: open });
  const types = spec?.constraints.environment_types?.length ? spec.constraints.environment_types : ENV_TYPES;
  const [name, setName] = useState("");
  const [type, setType] = useState("");
  const [ttl, setTtl] = useState<number | "">("");
  const [inputs, setInputs] = useState<Record<string, unknown>>({});
  const [bindings, setBindings] = useState<Record<string, string>>({});
  const [project, setProject] = useState("");
  const projects = useQuery({ queryKey: [slug, "projects"], queryFn: () => api.get<Page<Project>>(`/orgs/${slug}/projects`) });
  const inputSpecs: ParamSpec[] = useMemo(
    () => (spec?.inputs ?? []).map((i) => ({ name: i.name, type: i.type, required: !!i.required, description: i.description ?? (i.pattern ? `must match ${i.pattern}` : ""), enum: i.enum, default: i.default })),
    [spec],
  );
  const effType = type || types[0];
  const create = useMutation({
    mutationFn: () => api.post<Environment>(`/orgs/${slug}/environments`, {
      name, type: effType, blueprint_id: bp!.id, inputs: cleanParams(inputSpecs, inputs), bindings,
      ...(ttl !== "" ? { ttl_hours: ttl } : {}), ...(project ? { project_id: project } : {}),
    }),
    onSuccess: (e) => {
      toast.success("Environment provisioning", { description: `${e.progress.total} resources, each through the change pipeline.` });
      onClose();
      navigate(`${base}/environments/${e.id}`);
    },
  });
  const ready = !!bp && /^[a-z][a-z0-9-]{1,62}$/.test(name) && (spec?.bindings ?? []).every((b) => bindings[b.name]);
  return (
    <Modal open={open} onClose={onClose} wide title={bp ? `Install ${bp.title || bp.name}` : "New environment"}
      subtitle="The signature is verified before anything runs. Each resource becomes a change: planned, policy-checked, applied and independently verified."
      footer={<>
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button variant="primary" icon={<Rocket className="size-4" />} disabled={!ready} loading={create.isPending} onClick={() => create.mutate()}>Provision</Button>
      </>}>
      <div className="space-y-5">
        {!blueprint && (
          <label>
            <span className="label">Blueprint</span>
            <select className="input" value={pick} onChange={(e) => { setPick(e.target.value); setInputs({}); setBindings({}); setType(""); }}>
              <option value="">Select a published blueprint…</option>
              {published.data?.items.map((b) => <option key={b.id} value={b.id}>{b.title || b.name} · {b.name}@{b.version}</option>)}
            </select>
          </label>
        )}
        {spec && (
          <>
            <div className="grid gap-4 sm:grid-cols-3">
              <label>
                <span className="label">Name <span className="text-aether-400">*</span></span>
                <input className="input" value={name} placeholder="pe-1234" onChange={(e) => setName(e.target.value.toLowerCase())} />
              </label>
              <label>
                <span className="label">Type</span>
                <select className="input" value={effType} onChange={(e) => setType(e.target.value)}>{types.map((t) => <option key={t}>{t}</option>)}</select>
              </label>
              <label>
                <span className="label">TTL (hours){spec.constraints.require_ttl && <span className="text-aether-400"> *</span>}</span>
                <input className="input" type="number" min={0} max={spec.constraints.max_ttl_hours || 8760} value={ttl}
                  placeholder={spec.constraints.max_ttl_hours ? `max ${spec.constraints.max_ttl_hours} (default)` : "none"}
                  onChange={(e) => setTtl(e.target.value === "" ? "" : parseInt(e.target.value, 10))} />
              </label>
            </div>
            <label className="block">
              <span className="label">Project (needed when a binding is a managed resource)</span>
              <select className="input" value={project} onChange={(e) => setProject(e.target.value)}>
                <option value="">No project</option>
                {projects.data?.items.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.slug})</option>)}
              </select>
            </label>
            <div className="rounded-lg border border-white/[0.06] bg-ink-950/40 p-4">
              <div className="mb-3 text-[13px] font-medium text-white">Bindings</div>
              <div className="grid gap-4 sm:grid-cols-2">
                {spec.bindings.map((b) => {
                  const opts = (conns.data?.items ?? []).filter((c) => c.provider === b.provider);
                  const sel = opts.find((c) => c.id === bindings[b.name]);
                  return (
                    <label key={b.name}>
                      <span className="label">{b.name} <Badge tone="violet">{b.provider}</Badge></span>
                      <select className="input" value={bindings[b.name] ?? ""} onChange={(e) => setBindings({ ...bindings, [b.name]: e.target.value })}>
                        <option value="">{opts.length ? "Select a connection…" : `No ${b.provider} connections`}</option>
                        {opts.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                      </select>
                      {sel?.simulated && <span className="mt-1 inline-flex items-center gap-1 text-[11px] text-nebula-200"><SimulatedBadge /> no real system will change</span>}
                    </label>
                  );
                })}
              </div>
            </div>
            {inputSpecs.length > 0 && (
              <div className="rounded-lg border border-white/[0.06] bg-ink-950/40 p-4">
                <div className="mb-3 text-[13px] font-medium text-white">Inputs</div>
                <ParamForm params={inputSpecs} values={inputs} onChange={setInputs} />
              </div>
            )}
          </>
        )}
        {full.isFetching && <Spinner />}
        {create.error && <ErrorBox error={create.error} />}
      </div>
    </Modal>
  );
}
