import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { useOrg } from "@/lib/org";
import type { Connection, Page, Provider } from "@/lib/types";
import { ConnectionTest, useStoredSecret } from "./ConnectionTest";
import { Modal } from "./Modal";
import { cleanParams, ParamForm } from "./ParamForm";
import { Button, ErrorBox, Spinner } from "./ui";

const schedules = [[0, "Only when asked"], [15, "Every 15 minutes"], [60, "Every hour"], [360, "Every 6 hours"], [1440, "Every day"], [10080, "Every week"]] as const;
const every = (m: number) => (m % 1440 === 0 ? `Every ${m / 1440} days` : m % 60 === 0 ? `Every ${m / 60} hours` : `Every ${m} minutes`);

/** Changes or retires a connection. Only what was edited is sent. */
export function ConnectionEdit({ c, onClose }: { c: Connection; onClose: () => void }) {
  const { slug } = useOrg();
  const qc = useQueryClient();
  const provs = useQuery({ queryKey: ["providers"], queryFn: () => api.get<Page<Provider>>("/providers"), staleTime: 300_000 });
  const prov = provs.data?.items.find((p) => p.name === c.provider);
  const [name, setName] = useState(c.name);
  const [tier, setTier] = useState<string>(c.tier ?? "unspecified");
  const [schedule, setSchedule] = useState(c.discover_every_minutes);
  const [config, setConfig] = useState(c.config);
  const [secretMode, setSecretMode] = useState<"keep" | "store" | "ref" | "none">("keep");
  const [secret, setSecret] = useState("");
  const [retiring, setRetiring] = useState(false);
  const [why, setWhy] = useState("");
  const done = (text: string, detail?: string) => { toast.success(text, { description: detail }); void qc.invalidateQueries({ queryKey: [slug, "connections"] }); onClose(); };

  const store = useStoredSecret(slug);
  const tried = async () => ({
    connection_id: c.id, config: prov ? cleanParams(prov.config, config) : undefined,
    secret_ref: secretMode === "keep" ? undefined : secretMode === "ref" ? secret.trim() : secretMode === "store" ? await store(name, secret) : "",
  });
  const save = useMutation({
    mutationFn: async () => {
      const patch: Record<string, unknown> = {};
      if (name !== c.name) patch.name = name;
      if (tier !== (c.tier ?? "unspecified")) patch.tier = tier;
      if (schedule !== c.discover_every_minutes) patch.discover_every_minutes = schedule;
      if (prov && config !== c.config) patch.config = cleanParams(prov.config, config);
      if (secretMode === "none") patch.secret_ref = "";
      if (secretMode === "ref") patch.secret_ref = secret.trim();
      if (secretMode === "store") {
        patch.secret_ref = await store(name, secret);
      }
      if (Object.keys(patch).length) await api.patch(`/orgs/${slug}/connections/${c.id}`, patch);
      const reconnect = "config" in patch || "secret_ref" in patch;
      if (reconnect) await api.post(`/orgs/${slug}/connections/${c.id}/discover`);
      return reconnect;
    },
    onSuccess: (reconnect) => done("Connection saved", reconnect ? "Reading it again with the new settings" : undefined),
  });
  const retire = useMutation({ mutationFn: () => api.post(`/orgs/${slug}/connections/${c.id}/retire`, { reason: why }), onSuccess: () => done("Connection retired") });

  if (retiring) {
    return (
      <Modal open onClose={onClose} title={`Retire ${c.name}?`} subtitle="AETHERION stops reading and changing this system. Its inventory, changes and evidence stay on record. This cannot be undone here."
        footer={<><Button variant="ghost" onClick={() => setRetiring(false)}>Back</Button><Button variant="danger" loading={retire.isPending} disabled={!why.trim()} onClick={() => retire.mutate()}>Retire connection</Button></>}>
        <label className="block"><span className="label">Reason</span><input className="input" value={why} onChange={(e) => setWhy(e.target.value)} autoFocus /></label>
        {retire.error && <div className="mt-4"><ErrorBox error={retire.error} /></div>}
      </Modal>
    );
  }
  return (
    <Modal open wide onClose={onClose} title={`Edit ${c.name}`} subtitle="Changing the configuration makes plans that wait for approval be planned again."
      footer={<><Button variant="ghost" className="me-auto text-rose-300" onClick={() => setRetiring(true)}>Retire…</Button><Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button variant="primary" loading={save.isPending} disabled={!name.trim() || ((secretMode === "store" || secretMode === "ref") && !secret.trim())} onClick={() => save.mutate()}>Save</Button></>}>
      <div className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-3">
          <label className="block"><span className="label">Name</span><input className="input" value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label className="block"><span className="label">Tier</span>
            <select className="input" value={tier} onChange={(e) => setTier(e.target.value)}><option value="unspecified">Unspecified</option><option value="non_production">Non-production</option><option value="production">Production</option></select></label>
          <label className="block"><span className="label">Discovery</span>
            <select className="input" value={schedule} onChange={(e) => setSchedule(Number(e.target.value))}>
              {!schedules.some(([m]) => m === c.discover_every_minutes) && <option value={c.discover_every_minutes}>{every(c.discover_every_minutes)}</option>}
              {schedules.map(([m, l]) => <option key={m} value={m}>{l}</option>)}
            </select></label>
        </div>
        {provs.isPending ? <Spinner /> : prov ? <ParamForm params={prov.config} values={config} onChange={setConfig} /> : <p className="text-[12.5px] text-amber-200">The provider {c.provider} is not installed, so its configuration cannot be edited.</p>}
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="block"><span className="label">Credential</span>
            <select className="input" value={secretMode} onChange={(e) => { setSecretMode(e.target.value as typeof secretMode); setSecret(""); }}>
              <option value="keep">{c.has_secret ? "Keep the current one" : "None"}</option><option value="store">Store a new secret</option><option value="ref">Use an existing reference</option>{c.has_secret && <option value="none">Remove it</option>}
            </select></label>
          {secretMode === "store" && <label className="block"><span className="label">Secret value</span><input className="input font-mono" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" /></label>}
          {secretMode === "ref" && <label className="block"><span className="label">Reference</span><input className="input font-mono" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="local:name · env:AETHER_SECRET_NAME · vault:path" /></label>}
        </div>
        <ConnectionTest slug={slug} input={tried} disabled={!prov || ((secretMode === "store" || secretMode === "ref") && !secret.trim())} />
        {save.error && <ErrorBox error={save.error} />}
      </div>
    </Modal>
  );
}
