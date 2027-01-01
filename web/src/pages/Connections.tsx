import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, KeyRound, Pencil, Plug, Plus, RefreshCw } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Connection, Page, Provider } from "@/lib/types";
import { ConnectionEdit } from "@/components/ConnectionEdit";
import { ConnectionTest, useStoredSecret } from "@/components/ConnectionTest";
import { Modal } from "@/components/Modal";
import { cleanParams, ParamForm } from "@/components/ParamForm";
import { Badge, Button, Card, cx, Empty, ErrorBox, Mono, PageHeader, SimulatedBadge, Spinner, StatusBadge } from "@/components/ui";

export default function Connections() {
  const { slug, can } = useOrg();
  const qc = useQueryClient();
  const [sp, setSp] = useSearchParams();
  const q = useQuery({ queryKey: [slug, "connections"], queryFn: () => api.get<Page<Connection>>(`/orgs/${slug}/connections`), refetchInterval: 15_000 });
  const discover = useMutation({
    mutationFn: (id: string) => api.post<{ run_id: string }>(`/orgs/${slug}/connections/${id}/discover`),
    onSuccess: () => {
      toast.info("Discovery started", { description: "Running in the execution plane" });
      void qc.invalidateQueries({ queryKey: [slug, "connections"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const [editing, setEditing] = useState<Connection | null>(null);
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
        icon={<Plug className="size-5" />}
        title="Connections"
        subtitle="Systems AETHERION observes or manages. Credentials are stored as references and only brokered to workers per job."
        actions={can("connection:write") && <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setOpen(true)}>Add connection</Button>}
      />
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? (
        <Card><Empty icon={<Plug className="size-5" />} title="No connections yet">Add a PostgreSQL server or the simulated demo platform to start discovery.</Empty></Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {q.data.items.map((c) => (
            <div key={c.id} className="panel panel-hover flex flex-col p-5">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="truncate font-semibold text-white">{c.name}</div>
                  <Mono className="text-[11px] text-ink-500">{c.provider}</Mono>
                </div>
                <StatusBadge status={c.status} />
              </div>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {c.simulated && <SimulatedBadge />}
                <Badge>{c.management_mode}</Badge>
                {c.tier === "production" && <Badge tone="danger">production</Badge>}
                {c.has_secret && <Badge tone="info"><KeyRound className="size-3" /> credential ref</Badge>}
              </div>
              {c.last_error && <p className="mt-3 line-clamp-4 break-words text-[12px] text-rose-300" title={c.last_error}>{c.last_error}</p>}
              {!!c.warnings?.length && (
                <details className="mt-3 text-[12px] text-amber-200">
                  <summary className="cursor-pointer">Read only in part: {c.warnings.length} {c.warnings.length === 1 ? "note" : "notes"}</summary>
                  <ul className="mt-1 max-h-40 space-y-1 overflow-y-auto break-words text-ink-300">{c.warnings.map((w) => <li key={w}>{w}</li>)}</ul>
                </details>
              )}
              <div className="mt-4 grid grid-cols-2 gap-3 border-t border-white/[0.05] pt-4 text-[12px]">
                <div><div className="text-ink-500">Entities</div><div className="text-lg font-semibold tabular-nums text-white">{c.entity_count}</div></div>
                <div><div className="text-ink-500">Last discovery</div><div className="mt-1 text-ink-200">{timeAgo(c.last_discovery_at)}</div>
                  <div className="text-[11px] text-ink-500">{c.status === "retired" ? "retired" : c.discover_every_minutes === 0 ? "only when asked" : c.next_discovery_at ? `next ${dateTime(c.next_discovery_at)}` : "scheduled after the first"}</div></div>
              </div>
              <div className="mt-4 flex items-center justify-between">
                <span className="text-[11px] text-ink-500">by {c.created_by}</span>
                <div className="flex gap-2">
                {can("connection:write") && c.status !== "retired" && <Button size="sm" variant="ghost" icon={<Pencil className="size-3.5" />} onClick={() => setEditing(c)}>Edit</Button>}
                {can("discovery:run") && c.status !== "retired" && (
                  <Button size="sm" icon={<RefreshCw className={cx("size-3.5", discover.isPending && discover.variables === c.id && "animate-spin")} />} onClick={() => discover.mutate(c.id)} disabled={discover.isPending && discover.variables === c.id}>
                    Discover
                  </Button>
                )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
      {editing && <ConnectionEdit key={editing.id} c={editing} onClose={() => setEditing(null)} />}
      {open && <ConnectionWizard onClose={() => setOpen(false)} />}
    </div>
  );
}

function ConnectionWizard({ onClose }: { onClose: () => void }) {
  const { slug } = useOrg();
  const qc = useQueryClient();
  const provs = useQuery({ queryKey: ["providers"], queryFn: () => api.get<Page<Provider>>("/providers"), staleTime: 300_000 });
  const [step, setStep] = useState(0);
  const [prov, setProv] = useState<Provider | null>(null);
  const [name, setName] = useState("");
  const [config, setConfig] = useState<Record<string, unknown>>({});
  const [secretMode, setSecretMode] = useState<"none" | "store" | "ref">("none");
  const [secretValue, setSecretValue] = useState("");
  const [secretRef, setSecretRef] = useState("");
  const [discoverNow, setDiscoverNow] = useState(true);
  const [tier, setTier] = useState<"unspecified" | "production" | "non_production">("unspecified");

  const store = useStoredSecret(slug);
  const settings = async () => ({
    provider: prov!.name, config: cleanParams(prov!.config, config),
    secret_ref: secretMode === "ref" ? secretRef.trim() : secretMode === "store" ? await store(name || prov!.name, secretValue) : "",
  });
  const create = useMutation({
    mutationFn: async () => {
      return api.post<{ connection: Connection; discovery_run_id?: string }>(`/orgs/${slug}/connections`, {
        ...(await settings()), name, management_mode: "observed", tier, discover: discoverNow,
      });
    },
    onSuccess: (r) => {
      toast.success("Connection created", { description: r.discovery_run_id ? "Discovery started" : undefined });
      void qc.invalidateQueries({ queryKey: [slug, "connections"] });
      onClose();
    },
  });

  const stepsLabels = ["Provider", "Configure", "Credentials"];
  return (
    <Modal
      open
      wide
      onClose={onClose}
      title="Add connection"
      subtitle="Connections start in observed mode: AETHERION discovers but does not change anything until you request a change."
      footer={
        <>
          {step > 0 && <Button variant="ghost" onClick={() => setStep(step - 1)}>Back</Button>}
          {step < 2 ? (
            <Button variant="primary" disabled={!prov || (step === 1 && !name)} onClick={() => setStep(step + 1)}>Continue</Button>
          ) : (
            <Button variant="primary" loading={create.isPending} onClick={() => create.mutate()} disabled={(secretMode === "store" && !secretValue) || (secretMode === "ref" && !secretRef)}>Create connection</Button>
          )}
        </>
      }
    >
      <ol className="mb-5 flex items-center gap-2 text-[12px]">
        {stepsLabels.map((l, i) => (
          <li key={l} className="flex items-center gap-2">
            <span className={cx("grid size-5 place-items-center rounded-full text-[10px] font-semibold", i < step ? "bg-emerald-400/20 text-emerald-300" : i === step ? "bg-aether-400/20 text-aether-200 ring-1 ring-aether-400/50" : "bg-white/5 text-ink-500")}>{i < step ? <Check className="size-3" /> : i + 1}</span>
            <span className={i === step ? "text-white" : "text-ink-400"}>{l}</span>
            {i < 2 && <span className="mx-1 h-px w-8 bg-white/10" />}
          </li>
        ))}
      </ol>

      {step === 0 && (provs.isPending ? <Spinner /> : (
        <div className="grid gap-3 sm:grid-cols-2">
          {provs.data?.items.map((p) => (
            <button key={p.name} onClick={() => { setProv(p); setConfig({}); setName(p.simulated ? "demo-platform (simulated)" : ""); }} className={cx("rounded-xl border p-4 text-start transition", prov?.name === p.name ? "border-aether-400/60 bg-aether-400/[0.06]" : "border-white/[0.08] bg-white/[0.02] hover:border-white/20")}>
              <div className="flex items-center justify-between"><span className="font-medium text-white">{p.display_name}</span>{p.simulated && <SimulatedBadge />}</div>
              <div className="mt-1 text-[12px] text-ink-400">{p.category} · v{p.version} · {p.operations.length} operations</div>
              <div className="mt-2 text-[11.5px] text-ink-500">{p.secret_hint}</div>
            </button>
          ))}
        </div>
      ))}

      {step === 1 && prov && (
        <div className="space-y-4">
          <label className="block"><span className="label">Name</span><input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. orders-db-prod" autoFocus /></label>
          <ParamForm params={prov.config} values={config} onChange={setConfig} />
          <div>
            <span className="label">Tier</span>
            <div className="flex gap-2">
              {(["unspecified", "non_production", "production"] as const).map((t) => (
                <button key={t} type="button" onClick={() => setTier(t)} className={cx("flex-1 rounded-lg border px-3 py-2 text-[12.5px]", tier === t ? "border-aether-400/60 bg-aether-400/[0.06] text-white" : "border-white/[0.08] text-ink-300 hover:border-white/20")}>
                  {t === "unspecified" ? "Unspecified" : t === "production" ? "Production" : "Non-production"}
                </button>
              ))}
            </div>
            <span className="mt-1 block text-[11px] text-ink-500">Production-tier connections can only be bound by production and DR environments, so lower environments never touch production data.</span>
          </div>
          {prov.limitations.length > 0 && (
            <ul className="rounded-lg border border-amber-400/20 bg-amber-400/[0.05] p-3 text-[12px] text-amber-200">
              {prov.limitations.map((l) => <li key={l}>• {l}</li>)}
            </ul>
          )}
        </div>
      )}

      {step === 2 && prov && (
        <div className="space-y-4">
          <p className="text-[12.5px] text-ink-400">{prov.secret_hint} Secrets are encrypted at rest (AES-256-GCM), never logged, and handed to a worker only for the duration of a job.</p>
          <div className="flex gap-2">
            {(["none", "store", "ref"] as const).map((m) => (
              <button key={m} onClick={() => setSecretMode(m)} className={cx("flex-1 rounded-lg border px-3 py-2 text-[12.5px]", secretMode === m ? "border-aether-400/60 bg-aether-400/[0.06] text-white" : "border-white/[0.08] text-ink-300 hover:border-white/20")}>
                {m === "none" ? "No credential" : m === "store" ? "Store new secret" : "Existing reference"}
              </button>
            ))}
          </div>
          {secretMode === "store" && <label className="block"><span className="label">Secret value</span><input className="input font-mono" type="password" value={secretValue} onChange={(e) => setSecretValue(e.target.value)} placeholder="password or token" autoComplete="new-password" /></label>}
          {secretMode === "ref" && <label className="block"><span className="label">Reference</span><input className="input font-mono" value={secretRef} onChange={(e) => setSecretRef(e.target.value)} placeholder="local:name · env:AETHER_SECRET_NAME · vault:path" /></label>}
          <label className="flex items-center gap-2 text-[13px] text-ink-200"><input type="checkbox" className="size-4 accent-aether-400" checked={discoverNow} onChange={(e) => setDiscoverNow(e.target.checked)} /> Run discovery immediately</label>
          <ConnectionTest slug={slug} input={settings} disabled={(secretMode === "store" && !secretValue) || (secretMode === "ref" && !secretRef)} />
          {create.error && <ErrorBox error={create.error} />}
        </div>
      )}
    </Modal>
  );
}
