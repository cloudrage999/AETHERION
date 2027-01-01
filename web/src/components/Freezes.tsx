import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Snowflake } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { ChangeFreeze, Page } from "@/lib/types";
import { Modal } from "./Modal";
import { Badge, Button, Card, cx, Empty, ErrorBox, Spinner } from "./ui";

const ENVIRONMENTS = ["production", "dr", "staging", "performance", "preview", "sandbox", "test", "development"];
const where = (f: ChangeFreeze) => (f.environments.length ? f.environments.join(", ") : "all environments");

function useFreezes() {
  const { slug } = useOrg();
  return useQuery({ queryKey: [slug, "change-freezes"], queryFn: () => api.get<Page<ChangeFreeze>>(`/orgs/${slug}/change-freezes`), refetchInterval: 60_000 });
}

/** Says on the change list that a freeze is in force. */
export function FreezeBanner() {
  const active = useFreezes().data?.items.filter((f) => f.state === "active") ?? [];
  if (!active.length) return null;
  return (
    <div className="mb-4 space-y-1 rounded-lg border border-aether-400/25 bg-aether-400/[0.06] px-4 py-3 text-[13px] text-ink-200" role="status">
      {active.map((f) => (
        <div key={f.id} className="flex items-start gap-2">
          <Snowflake className="mt-0.5 size-4 shrink-0 text-aether-300" />
          <span><b className="text-white">{f.name}</b>: changes to {where(f)} need an admin or owner until {dateTime(f.ends_at)}. {f.reason}</span>
        </div>
      ))}
    </div>
  );
}

const local = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);

export function FreezeCard() {
  const { slug, can } = useOrg();
  const qc = useQueryClient();
  const q = useFreezes();
  const manage = can("policy:manage");
  const [adding, setAdding] = useState(false);
  const [ending, setEnding] = useState<ChangeFreeze | null>(null);
  const [why, setWhy] = useState("");
  const [f, setF] = useState({ name: "", reason: "", environments: ["production"], from: "", until: local(new Date(Date.now() + 86_400_000)) });
  const done = (text: string) => { toast.success(text); setAdding(false); setEnding(null); setWhy(""); void qc.invalidateQueries({ queryKey: [slug, "change-freezes"] }); };
  const create = useMutation({
    mutationFn: () => api.post(`/orgs/${slug}/change-freezes`, {
      name: f.name, reason: f.reason, environments: f.environments, ends_at: new Date(f.until).toISOString(), ...(f.from && { starts_at: new Date(f.from).toISOString() }),
    }),
    onSuccess: () => done("Change freeze declared"),
  });
  const end = useMutation({ mutationFn: () => api.post(`/orgs/${slug}/change-freezes/${ending!.id}/end`, { reason: why }), onSuccess: () => done("Change freeze ended") });
  return (
    <Card title={<span className="inline-flex items-center gap-2"><Snowflake className="size-4 text-aether-300" />Change freezes</span>}
      subtitle="During a freeze, every change to its environments waits for an admin or owner, who must say why it cannot wait."
      actions={manage && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>Declare freeze</Button>} bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : q.data.items.length === 0 ? <Empty title="No change freezes" /> : (
        <table className="table-base">
          <thead><tr><th>Freeze</th><th>Environments</th><th>From</th><th>Until</th><th>State</th><th /></tr></thead>
          <tbody>
            {q.data.items.slice(0, 10).map((x) => (
              <tr key={x.id}>
                <td><div className="text-ink-100">{x.name}</div><div className="text-[12px] text-ink-400">{x.reason}</div>{x.end_reason && <div className="text-[12px] text-ink-500">Ended by {x.ended_by}: {x.end_reason}</div>}</td>
                <td>{where(x)}</td><td>{dateTime(x.starts_at)}</td><td>{dateTime(x.ended_at ?? x.ends_at)}</td>
                <td><Badge tone={x.state === "active" ? "info" : "neutral"} dot={x.state === "active"}>{x.state}</Badge></td>
                <td className="text-end">{manage && (x.state === "active" || x.state === "scheduled") && <Button size="sm" variant="ghost" onClick={() => setEnding(x)}>End</Button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <Modal open={adding} onClose={() => setAdding(false)} title="Declare a change freeze" subtitle="It ends by itself and lasts at most 90 days."
        footer={<><Button variant="ghost" onClick={() => setAdding(false)}>Cancel</Button><Button variant="primary" loading={create.isPending} disabled={!f.name.trim() || !f.reason.trim() || !f.until} onClick={() => create.mutate()}>Declare freeze</Button></>}>
        <div className="space-y-4">
          <label className="block"><span className="label">Name</span><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Year end" maxLength={120} /></label>
          <label className="block"><span className="label">Reason</span><input className="input" value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} maxLength={1000} /></label>
          <div>
            <span className="label">Environments</span>
            <div className="flex flex-wrap gap-2">
              {ENVIRONMENTS.map((e) => {
                const on = f.environments.includes(e);
                return <button key={e} type="button" aria-pressed={on} onClick={() => setF({ ...f, environments: on ? f.environments.filter((x) => x !== e) : [...f.environments, e] })}
                  className={cx("rounded-lg border px-2.5 py-1 text-[12.5px]", on ? "border-aether-400/60 bg-aether-400/[0.06] text-white" : "border-white/[0.08] text-ink-300 hover:border-white/20")}>{e}</button>;
              })}
            </div>
            {f.environments.length === 0 && <span className="mt-1 block text-[11px] text-ink-500">None selected: the freeze covers all environments.</span>}
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <label className="block"><span className="label">From (empty: now)</span><input className="input" type="datetime-local" value={f.from} onChange={(e) => setF({ ...f, from: e.target.value })} /></label>
            <label className="block"><span className="label">Until</span><input className="input" type="datetime-local" value={f.until} onChange={(e) => setF({ ...f, until: e.target.value })} /></label>
          </div>
          {create.error && <ErrorBox error={create.error} />}
        </div>
      </Modal>
      <Modal open={!!ending} onClose={() => setEnding(null)} title={`End “${ending?.name}”`}
        footer={<><Button variant="ghost" onClick={() => setEnding(null)}>Cancel</Button><Button variant="primary" loading={end.isPending} disabled={!why.trim()} onClick={() => end.mutate()}>End freeze</Button></>}>
        <label className="block"><span className="label">Why does it end early?</span><input className="input" value={why} onChange={(e) => setWhy(e.target.value)} autoFocus /></label>
        {end.error && <div className="mt-4"><ErrorBox error={end.error} /></div>}
      </Modal>
    </Card>
  );
}
