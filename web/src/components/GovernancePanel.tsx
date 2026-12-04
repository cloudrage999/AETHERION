import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Classification, Governance } from "@/lib/types";
import { CLASSES, classTone } from "@/pages/Governance";
import { Modal } from "./Modal";
import { Badge, Button, Card, ErrorBox, KV, Mono, Spinner } from "./ui";

const MODES = ["managed", "observed", "external", "imported", "retired"];

export function GovernancePanel({ id, desired }: { id: string; desired?: Record<string, unknown> | null }) {
  const { slug, can } = useOrg();
  const [edit, setEdit] = useState(false);
  const q = useQuery({ queryKey: [slug, "entities", "governance", id], queryFn: () => api.get<Governance>(`/orgs/${slug}/entities/${id}/governance`) });
  if (q.isPending) return <Card title="Governance"><Spinner /></Card>;
  if (q.error) return <ErrorBox error={q.error} />;
  const g = q.data;
  const loc = [g.location.region, g.location.zone].filter(Boolean).join(" / ");
  return (
    <Card title={<span className="inline-flex items-center gap-2"><ShieldCheck className="size-4 text-aether-300" />Governance</span>}
      subtitle="Set by people; discovery never overwrites it"
      actions={can("inventory:write") && <Button size="sm" variant="ghost" icon={<Pencil className="size-3.5" />} onClick={() => setEdit(true)}>Edit</Button>}>
      <KV items={[
        ["Owner", g.owner_ref || <span className="text-ink-500">unassigned</span>],
        ["Management", <Badge key="m">{g.management_mode}</Badge>],
        ["Classification", <span key="c" className="inline-flex items-center gap-2"><Badge tone={classTone(g.classification)}>{g.classification}</Badge><span className="text-[11px] text-ink-500">{g.classification_source}</span></span>],
        ["Location", loc || <span className="text-ink-500">unknown</span>],
        ["Residency", g.location.residency || <span className="text-ink-500">unknown</span>],
        ["Desired state", desired ? <Mono key="d" className="break-all text-[11px]">{JSON.stringify(desired)}</Mono> : <span className="text-ink-500">none</span>],
        ...(g.governed_at ? [["Governed", `${dateTime(g.governed_at)} by ${g.governed_by ?? "?"}`] as [string, string]] : []),
      ]} />
      {edit && <EditModal id={id} g={g} desired={desired} onClose={() => setEdit(false)} />}
    </Card>
  );
}

function EditModal({ id, g, desired, onClose }: { id: string; g: Governance; desired?: Record<string, unknown> | null; onClose: () => void }) {
  const { slug } = useOrg();
  const qc = useQueryClient();
  const [owner, setOwner] = useState(g.owner_ref);
  const [mode, setMode] = useState(g.management_mode);
  const [cls, setCls] = useState<Classification>(g.classification);
  const [region, setRegion] = useState(g.location.region);
  const [zone, setZone] = useState(g.location.zone);
  const [res, setRes] = useState(g.location.residency);
  const [want, setWant] = useState(desired ? JSON.stringify(desired) : "");
  const save = useMutation({
    mutationFn: () => {
      let ds: unknown = null;
      if (want.trim()) ds = JSON.parse(want);
      return api.patch<Governance>(`/orgs/${slug}/entities/${id}`, {
        owner_ref: owner, management_mode: mode, classification: cls, location: { region, zone, residency: res }, desired_state: ds,
      });
    },
    onSuccess: () => { toast.success("Governance saved"); void qc.invalidateQueries({ queryKey: [slug, "entities"] }); void qc.invalidateQueries({ queryKey: [slug, "drift"] }); onClose(); },
    onError: (e) => toast.error("Could not save", { description: (e as Error).message }),
  });
  const field = (label: string, el: React.ReactNode) => <label className="block space-y-1 text-[12.5px]"><span className="text-ink-400">{label}</span>{el}</label>;
  return (
    <Modal open onClose={onClose} title="Edit governance" footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={save.isPending} onClick={() => save.mutate()}>Save</Button></>}>
      <div className="grid gap-3 sm:grid-cols-2">
        {field("Owner", <input className="input" value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="team:payments" />)}
        {field("Management mode", <select className="input" value={mode} onChange={(e) => setMode(e.target.value)}>{MODES.map((m) => <option key={m}>{m}</option>)}</select>)}
        {field("Classification", <select className="input" value={cls} onChange={(e) => setCls(e.target.value as Classification)}>{CLASSES.map((c) => <option key={c}>{c}</option>)}</select>)}
        {field("Residency", <input className="input" value={res} onChange={(e) => setRes(e.target.value)} placeholder="EU" />)}
        {field("Region", <input className="input" value={region} onChange={(e) => setRegion(e.target.value)} placeholder="eu-west-1" />)}
        {field("Zone", <input className="input" value={zone} onChange={(e) => setZone(e.target.value)} placeholder="eu-west-1a" />)}
      </div>
      <div className="mt-3">{field("Desired state (JSON, empty clears)", <textarea className="input h-20 font-mono text-[12px]" value={want} onChange={(e) => setWant(e.target.value)} placeholder='{"lifecycle_state":"active"}' />)}</div>
    </Modal>
  );
}
