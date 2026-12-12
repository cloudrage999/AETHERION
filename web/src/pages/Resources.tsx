import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, Check, HandCoins, Plus, Scale, Server, Undo2, X } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Connection, ManagedResource, Page, Project, ResourceAllocation } from "@/lib/types";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, cx, Empty, ErrorBox, KV, Mono, PageHeader, Spinner, StatusBadge } from "@/components/ui";

const KINDS = ["infrastructure", "data", "platform", "service"];

export default function Resources() {
  const { slug, base, can } = useOrg();
  const { id } = useParams();
  const navigate = useNavigate();
  const [sp, setSp] = useSearchParams();
  const list = useQuery({ queryKey: [slug, "resources"], queryFn: () => api.get<Page<ManagedResource>>(`/orgs/${slug}/resources`), refetchInterval: 20_000 });
  const pending = useQuery({ queryKey: [slug, "resources", "allocations", "requested"], queryFn: () => api.get<Page<ResourceAllocation>>(`/orgs/${slug}/resource-allocations?status=requested`) });
  const selected = id ?? list.data?.items[0]?.id;
  const onboarding = sp.get("new") === "1";
  const setOnboarding = (v: boolean) => { const n = new URLSearchParams(sp); if (v) n.set("new", "1"); else n.delete("new"); setSp(n, { replace: true }); };
  return (
    <div>
      <PageHeader icon={<Server className="size-5" />} title="Resources"
        subtitle="Systems contributed by resource owners, with explicit ownership and rights. Projects use a resource only through an allocation someone else approved."
        actions={can("resource:write") && <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setOnboarding(true)}>Onboard resource</Button>} />
      {(pending.data?.items.length ?? 0) > 0 && can("resource:approve") && <PendingInbox items={pending.data!.items} />}
      {list.isPending ? <Spinner /> : list.error ? <ErrorBox error={list.error} /> : !list.data.items.length ? (
        <Card><Empty icon={<Server className="size-5" />} title="No resources onboarded">Onboard a connection to record who owns it, who holds which rights, and which projects may use it.</Empty></Card>
      ) : (
        <div className="grid gap-5 lg:grid-cols-[320px_1fr]">
          <div className="space-y-2">
            {list.data.items.map((r) => (
              <button key={r.id} onClick={() => navigate(`${base}/resources/${r.id}`)}
                className={cx("panel block w-full p-3 text-start transition", r.id === selected ? "ring-1 ring-aether-400/40" : "hover:border-white/15")}>
                <div className="flex items-center gap-2"><Server className="size-4 text-aether-300" /><span className="truncate font-medium text-white">{r.name}</span><span className="ms-auto"><StatusBadge status={r.availability} /></span></div>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-[12px] text-ink-400">
                  <Badge>{r.kind}</Badge><span>{r.owner_party}</span>
                  <span className="ms-auto font-mono tabular-nums">{r.active_allocations}{r.max_allocations ? `/${r.max_allocations}` : ""} allocated</span>
                </div>
              </button>
            ))}
          </div>
          {selected && <ResourceDetail id={selected} />}
        </div>
      )}
      {onboarding && <OnboardModal onClose={(rid) => { setOnboarding(false); if (rid) navigate(`${base}/resources/${rid}`); }} />}
    </div>
  );
}

function PendingInbox({ items }: { items: ResourceAllocation[] }) {
  const { slug } = useOrg();
  const qc = useQueryClient();
  const decide = useMutation({
    mutationFn: ({ id, approve }: { id: string; approve: boolean }) => api.post(`/orgs/${slug}/resource-allocations/${id}/${approve ? "approve" : "reject"}`, {}),
    onSuccess: (_, v) => { toast.success(v.approve ? "Allocation approved" : "Allocation rejected"); void qc.invalidateQueries({ queryKey: [slug, "resources"] }); },
    onError: (e) => toast.error("Could not decide", { description: (e as Error).message }),
  });
  return (
    <Card className="mb-5" title={<span className="inline-flex items-center gap-2"><HandCoins className="size-4 text-amber-300" />Allocation requests</span>} subtitle="You cannot decide requests you made yourself.">
      <ul className="space-y-2">
        {items.map((a) => (
          <li key={a.id} className="flex flex-wrap items-center gap-3 rounded-lg border border-white/[0.06] bg-ink-950/40 px-3 py-2 text-[12.5px]">
            <span className="font-medium text-ink-100">{a.resource_name}</span><span className="text-ink-500">→</span><Badge tone="info">{a.project_slug}</Badge>
            <span className="text-ink-300">{a.purpose}</span>
            <span className="text-ink-500">{dateTime(a.created_at)}</span>
            <span className="ms-auto flex gap-2">
              <Button size="sm" variant="success" icon={<Check className="size-3.5" />} onClick={() => decide.mutate({ id: a.id, approve: true })}>Approve</Button>
              <Button size="sm" variant="ghost" icon={<X className="size-3.5" />} onClick={() => decide.mutate({ id: a.id, approve: false })}>Reject</Button>
            </span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function ResourceDetail({ id }: { id: string }) {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const [request, setRequest] = useState(false);
  const q = useQuery({ queryKey: [slug, "resources", id], queryFn: () => api.get<ManagedResource>(`/orgs/${slug}/resources/${id}`), refetchInterval: 15_000 });
  const refresh = () => void qc.invalidateQueries({ queryKey: [slug, "resources"] });
  const reclaim = useMutation({
    mutationFn: (aid: string) => api.post<ResourceAllocation>(`/orgs/${slug}/resource-allocations/${aid}/reclaim`, { reason: "reclaimed from console" }),
    onSuccess: (a) => { toast.success(a.status === "reclaimed" ? "Allocation reclaimed" : "Reclaim started", { description: a.status === "reclaiming" ? "New environments are refused now; it completes when the project's environments are torn down." : undefined }); refresh(); },
    onError: (e) => toast.error("Could not reclaim", { description: (e as Error).message }),
  });
  const retire = useMutation({
    mutationFn: () => api.post(`/orgs/${slug}/resources/${id}/retire`, { reason: "retired from console" }),
    onSuccess: () => { toast.success("Resource retired", { description: "The record is kept; it can no longer be allocated." }); refresh(); },
    onError: (e) => toast.error("Could not retire", { description: (e as Error).message }),
  });
  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const r = q.data;
  const u = r.usage;
  return (
    <div className="min-w-0 space-y-5">
      <Card>
        <div className="flex flex-wrap items-start gap-3">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2"><h2 className="text-lg font-semibold text-white">{r.name}</h2><Badge>{r.kind}</Badge><StatusBadge status={r.availability} /></div>
            <p className="mt-1 text-[13px] text-ink-400">{r.description || "No description."}</p>
          </div>
          <div className="flex gap-2">
            {r.status === "available" && can("resource:request") && <Button variant="primary" icon={<HandCoins className="size-4" />} onClick={() => setRequest(true)}>Request allocation</Button>}
            {r.status !== "retired" && can("resource:write") && <Button variant="ghost" icon={<Archive className="size-4" />} loading={retire.isPending} onClick={() => retire.mutate()}>Retire</Button>}
          </div>
        </div>
        <div className="mt-5 grid gap-6 md:grid-cols-2">
          <KV items={[
            ["Owner", <span key="o">{r.owner_party}{r.owner_contact && <span className="text-ink-500"> · {r.owner_contact}</span>}</span>],
            ["Connection", <Link key="c" className="hover:text-aether-300" to={`${base}/connections`}>{r.connection_name} <Mono className="text-[11px] text-ink-500">{r.provider}</Mono></Link>],
            ["Tier", r.tier === "production" ? <Badge key="t" tone="danger">production</Badge> : r.tier.replace("_", "-")],
            ["Capacity", r.max_allocations ? `${r.active_allocations} of ${r.max_allocations} allocations` : `${r.active_allocations} allocations (no limit)`],
            ["Onboarded", dateTime(r.created_at)],
          ]} />
          <div>
            <div className="label inline-flex items-center gap-1.5"><Scale className="size-3.5" />Rights (explicit, never assumed)</div>
            <div className="grid grid-cols-3 gap-2">
              {(["ip", "data", "infrastructure"] as const).map((k) => (
                <div key={k} className="rounded-lg border border-white/[0.06] bg-ink-950/40 px-3 py-2"><div className="text-[11px] uppercase tracking-wide text-ink-500">{k === "ip" ? "IP" : k}</div><div className="mt-0.5 text-[13px] text-ink-100">{r.rights[k]}</div></div>
              ))}
            </div>
            {r.rights.notes && <p className="mt-2 text-[12px] text-ink-400">{r.rights.notes}</p>}
          </div>
        </div>
        {r.retired_reason && <p className="mt-3 text-[12px] text-ink-400">Retired: {r.retired_reason}</p>}
      </Card>
      {u && (
        <Card title="Usage for the owner" subtitle={`Last ${u.window_days} days of changes that ran on this resource.`}>
          <div className="grid gap-3 sm:grid-cols-4">
            {[["Changes", u.changes], ["Succeeded", u.succeeded], ["Failed", u.failed], ["Success rate", u.success_rate == null ? "—" : `${Math.round(u.success_rate * 100)}%`]].map(([k, v]) => (
              <div key={k} className="rounded-lg border border-white/[0.06] bg-ink-950/40 px-3 py-2.5"><div className="text-[11.5px] text-ink-400">{k}</div><div className="mt-0.5 font-mono text-xl tabular-nums text-white">{v}</div></div>
            ))}
          </div>
          {u.by_project.length > 0 && (
            <table className="table-base mt-4">
              <thead><tr><th>Project</th><th>Changes (30 days)</th><th>Live environments</th></tr></thead>
              <tbody>{u.by_project.map((p) => <tr key={p.project_id}><td><Badge tone="info">{p.project_slug}</Badge></td><td className="font-mono tabular-nums">{p.changes}</td><td className="font-mono tabular-nums">{p.live_environments}</td></tr>)}</tbody>
            </table>
          )}
        </Card>
      )}
      <Card title="Allocations" subtitle="Requested, approved by someone other than the requester, and reclaimed when no longer needed." bodyClass="p-0">
        {!r.allocations?.length ? <p className="p-4 text-[13px] text-ink-400">No allocations yet.</p> : (
          <table className="table-base">
            <thead><tr><th>Project</th><th>Purpose</th><th>Status</th><th>Live envs</th><th>Decision</th><th /></tr></thead>
            <tbody>{r.allocations.map((a) => (
              <tr key={a.id}>
                <td><Badge tone="info">{a.project_slug}</Badge></td>
                <td className="text-ink-300">{a.purpose}</td>
                <td><StatusBadge status={a.status} /></td>
                <td className="font-mono tabular-nums">{a.live_environments}</td>
                <td className="text-[12px] text-ink-400">{a.decided_at ? `${dateTime(a.decided_at)}${a.decision_note ? ` · ${a.decision_note}` : ""}` : "—"}</td>
                <td>{a.status === "active" && can("resource:write") && <Button size="sm" variant="ghost" icon={<Undo2 className="size-3.5" />} loading={reclaim.isPending} onClick={() => reclaim.mutate(a.id)}>Reclaim</Button>}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>
      {request && <RequestModal r={r} onClose={() => { setRequest(false); refresh(); }} />}
    </div>
  );
}

function RequestModal({ r, onClose }: { r: ManagedResource; onClose: () => void }) {
  const { slug } = useOrg();
  const projects = useQuery({ queryKey: [slug, "projects"], queryFn: () => api.get<Page<Project>>(`/orgs/${slug}/projects`) });
  const [project, setProject] = useState("");
  const [purpose, setPurpose] = useState("");
  const pid = project || projects.data?.items[0]?.id || "";
  const m = useMutation({
    mutationFn: () => api.post(`/orgs/${slug}/resources/${r.id}/allocations`, { project_id: pid, purpose }),
    onSuccess: () => { toast.success("Allocation requested", { description: "Someone else with approval rights must approve it." }); onClose(); },
  });
  return (
    <Modal open onClose={onClose} title={`Request ${r.name}`} subtitle="Grants nothing until a different person approves it."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!pid || !purpose.trim()} loading={m.isPending} onClick={() => m.mutate()}>Request</Button></>}>
      <div className="space-y-4">
        <label className="block"><span className="label">Project</span>
          <select className="input" value={pid} onChange={(e) => setProject(e.target.value)}>{projects.data?.items.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.slug})</option>)}</select>
        </label>
        <label className="block"><span className="label">Purpose</span><input className="input" value={purpose} onChange={(e) => setPurpose(e.target.value)} placeholder="What the project needs it for" /></label>
        {m.error && <ErrorBox error={m.error} />}
      </div>
    </Modal>
  );
}

function OnboardModal({ onClose }: { onClose: (id?: string) => void }) {
  const { slug } = useOrg();
  const qc = useQueryClient();
  const conns = useQuery({ queryKey: [slug, "connections"], queryFn: () => api.get<Page<Connection>>(`/orgs/${slug}/connections`) });
  const [f, setF] = useState({ connection_id: "", name: "", kind: "infrastructure", owner_party: "", owner_contact: "", description: "", ip: "", data: "", infrastructure: "", notes: "", max: "" });
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const conn = f.connection_id || conns.data?.items[0]?.id || "";
  const m = useMutation({
    mutationFn: () => api.post<ManagedResource>(`/orgs/${slug}/resources`, {
      connection_id: conn, name: f.name, kind: f.kind, owner_party: f.owner_party, owner_contact: f.owner_contact, description: f.description,
      rights: { ip: f.ip, data: f.data, infrastructure: f.infrastructure, notes: f.notes || undefined }, max_allocations: f.max ? parseInt(f.max, 10) : undefined,
    }),
    onSuccess: (r) => { toast.success("Resource onboarded", { description: "Environments on this connection now need an approved allocation." }); void qc.invalidateQueries({ queryKey: [slug, "resources"] }); onClose(r.id); },
  });
  const step = (n: number, title: string) => <div className="mb-2 flex items-center gap-2 text-[13px] font-medium text-white"><span className="grid size-5 place-items-center rounded-full bg-aether-400/15 text-[11px] text-aether-300">{n}</span>{title}</div>;
  return (
    <Modal open wide onClose={() => onClose()} title="Onboard a resource" subtitle="Record what it is, who provides it and who holds which rights. Nothing is assumed."
      footer={<><Button variant="ghost" onClick={() => onClose()}>Cancel</Button><Button variant="primary" loading={m.isPending} disabled={!conn || !f.name || !f.owner_party || !f.ip || !f.data || !f.infrastructure} onClick={() => m.mutate()}>Onboard</Button></>}>
      <div className="space-y-5">
        <div>{step(1, "What")}
          <div className="grid gap-3 sm:grid-cols-3">
            <label><span className="label">Connection</span><select className="input" value={conn} onChange={set("connection_id")}>{conns.data?.items.map((c) => <option key={c.id} value={c.id}>{c.name} ({c.provider})</option>)}</select></label>
            <label><span className="label">Name</span><input className="input" value={f.name} onChange={set("name")} /></label>
            <label><span className="label">Kind</span><select className="input" value={f.kind} onChange={set("kind")}>{KINDS.map((k) => <option key={k}>{k}</option>)}</select></label>
          </div>
          <label className="mt-3 block"><span className="label">Description</span><input className="input" value={f.description} onChange={set("description")} /></label>
        </div>
        <div>{step(2, "Who provides it")}
          <div className="grid gap-3 sm:grid-cols-3">
            <label><span className="label">Owner (party)</span><input className="input" value={f.owner_party} onChange={set("owner_party")} /></label>
            <label><span className="label">Contact</span><input className="input" value={f.owner_contact} onChange={set("owner_contact")} /></label>
            <label><span className="label">Max allocations</span><input className="input" type="number" min={1} value={f.max} onChange={set("max")} placeholder="no limit" /></label>
          </div>
        </div>
        <div>{step(3, "Who holds which rights")}
          <div className="grid gap-3 sm:grid-cols-3">
            <label><span className="label">IP</span><input className="input" value={f.ip} onChange={set("ip")} /></label>
            <label><span className="label">Data</span><input className="input" value={f.data} onChange={set("data")} /></label>
            <label><span className="label">Infrastructure</span><input className="input" value={f.infrastructure} onChange={set("infrastructure")} /></label>
          </div>
          <label className="mt-3 block"><span className="label">Notes (contract reference, limits)</span><input className="input" value={f.notes} onChange={set("notes")} /></label>
        </div>
        {m.error && <ErrorBox error={m.error} />}
      </div>
    </Modal>
  );
}
