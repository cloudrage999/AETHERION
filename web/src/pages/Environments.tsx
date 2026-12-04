import { useMutation, useQuery } from "@tanstack/react-query";
import { Container, Hourglass, Plus, Rocket } from "lucide-react";
import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Blueprint, Connection, Environment, Page, ParamSpec } from "@/lib/types";
import { Modal } from "@/components/Modal";
import { cleanParams, ParamForm } from "@/components/ParamForm";
import { Badge, Button, Card, cx, Empty, ErrorBox, Mono, PageHeader, SimulatedBadge, Spinner, StatusBadge, Tabs } from "@/components/ui";

const filters = [
  { id: "", label: "All" },
  { id: "provisioning", label: "Provisioning" },
  { id: "ready", label: "Ready" },
  { id: "failed", label: "Failed" },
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
      {open && <InstallModal open onClose={() => setOpen(false)} />}
    </div>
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
  const inputSpecs: ParamSpec[] = useMemo(
    () => (spec?.inputs ?? []).map((i) => ({ name: i.name, type: i.type, required: !!i.required, description: i.description ?? (i.pattern ? `must match ${i.pattern}` : ""), enum: i.enum, default: i.default })),
    [spec],
  );
  const effType = type || types[0];
  const create = useMutation({
    mutationFn: () => api.post<Environment>(`/orgs/${slug}/environments`, {
      name, type: effType, blueprint_id: bp!.id, inputs: cleanParams(inputSpecs, inputs), bindings,
      ...(ttl !== "" ? { ttl_hours: ttl } : {}),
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
                <input className="input" value={name} placeholder="pr-1234" onChange={(e) => setName(e.target.value.toLowerCase())} />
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
