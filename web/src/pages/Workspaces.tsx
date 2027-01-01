import { Laptop, Plus } from "lucide-react";
import { useState } from "react";
import { FieldInput, FormModal, list, Loaded, num, opt, useAct, useGet, who, type Field } from "@/components/kit";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, CopyButton, ErrorBox, KV, Mono, PageHeader, Spinner, StatusBadge } from "@/components/ui";
import { api, qs } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { dateTime, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Connection } from "@/lib/types";

type Snapshot = { id: string; name: string; status: string; error?: string; created_at: string };
type Workspace = { id: string; name: string; owner: string; ide: string; image: string; cpus: number; memory_mb: number; allow_egress: boolean; status: string; pending_action?: string; stop_reason?: string; expires_at: string; last_activity_at: string; error?: string; snapshots?: Snapshot[] };
type Settings = { connection_id?: string; images: Record<string, string>; forwarder_image: string; helper_image: string; bind_address: string; access_host: string; max_per_user: number; max_cpus: number; max_memory_mb: number; default_ttl_hours: number; max_ttl_hours: number; idle_stop_minutes: number; allow_egress: boolean; devcontainer_images: string[]; configured: boolean };
type Access = { url: string; token?: string; token_use: string; ssh?: { command: string; ssh_config: string; known_hosts: string; links: Record<string, string>; notes: string[] } };

const IDES = [{ value: "openvscode", label: "VS Code in the browser (OpenVSCode)" }, { value: "code-server", label: "VS Code in the browser (code-server)" }, { value: "theia", label: "Theia in the browser" }, { value: "ssh", label: "Desktop editor or terminal over SSH" }];

export default function WorkspacesPage() {
  const { can } = useOrg();
  const admin = can("org:admin");
  const [all, setAll] = useState(false);
  const settings = useGet<{ settings: Settings }>("/workspaces/settings");
  const q = useGet<{ items: Workspace[] }>(`/workspaces${qs({ all: all && "true" })}`, { refetch: 4000 });
  const { act, busy } = useAct();
  const { me } = useAuth();
  const [form, setForm] = useState<"new" | "settings" | null>(null);
  const [from, setFrom] = useState<Snapshot | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [drop, setDrop] = useState<Workspace | null>(null);
  const [access, setAccess] = useState<Access | null>(null);
  const write = can("devportal:write");
  const st = settings.data?.settings;
  const go = (w: Workspace, name: string, run: (b: string) => Promise<unknown>, done: string) => void act(name + w.id, run, done);
  const fields = (v: Record<string, string>): Field[] => [
    { name: "name", label: "Name", required: true, hint: "Lowercase letters, digits and dashes" }, { name: "ide", label: "Editor", type: "select", required: true, initial: "openvscode", options: IDES },
    ...(v.ide === "ssh" ? [{ name: "ssh_keys", label: "Your public SSH keys", type: "textarea" as const, required: true, hint: "One per line, such as the content of ~/.ssh/id_ed25519.pub" }] : []),
    { name: "cpus", label: `CPUs (at most ${st?.max_cpus})`, type: "number", required: true, initial: String(Math.min(2, st?.max_cpus ?? 2)) }, { name: "memory_mb", label: `Memory in MB (at most ${st?.max_memory_mb})`, type: "number", required: true, initial: String(Math.min(4096, st?.max_memory_mb ?? 4096)) },
    { name: "ttl_hours", label: `Delete after (hours, at most ${st?.max_ttl_hours})`, type: "number", required: true, initial: String(st?.default_ttl_hours ?? 24) },
    ...(st?.allow_egress ? [{ name: "allow_egress", label: "Allow it to reach the internet", type: "checkbox" as const }] : []),
    ...(st?.devcontainer_images?.length ? [{ name: "devcontainer", label: "devcontainer.json", type: "textarea" as const, hint: "Optional. Paste the file's content" }] : []),
  ];
  return (
    <div className="space-y-6">
      <PageHeader icon={<Laptop className="size-5" />} title="Workspaces" subtitle="Your own development machines in containers. They stop when nobody uses them and are deleted when they expire."
        actions={<>{admin && <Button onClick={() => setForm("settings")} disabled={!st}>Settings</Button>}{write && <Button variant="primary" icon={<Plus className="size-4" />} disabled={!st?.configured} onClick={() => { setFrom(null); setForm("new"); }}>New workspace</Button>}</>} />
      {settings.error ? <ErrorBox error={settings.error} /> : st && !st.configured && <Card><p className="text-[13px] text-ink-300">Workspaces are not set up yet. {admin ? "Choose the Docker host that runs them under Settings." : "An administrator has to choose the Docker host that runs them."}</p></Card>}
      <Card title={all ? "All workspaces" : "My workspaces"} actions={admin && <label className="flex items-center gap-2 text-[12.5px] text-ink-300"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />Show everyone's</label>} bodyClass="p-0">
        <Loaded q={q} empty="No workspaces">{(items) => (
          <table className="table-base"><thead><tr><th>Workspace</th><th>Status</th><th>Size</th><th>Last used</th><th>Deleted on</th><th /></tr></thead>
            <tbody>{items.map((w) => (
              <tr key={w.id}><td><button className="text-start text-ink-100 hover:underline" onClick={() => setOpen(w.id)}>{w.name}</button><div className="text-[11px] text-ink-500">{w.ide}{all && `, ${who(w.owner)}`}</div></td>
                <td>{w.pending_action ? <Badge tone="info">{w.pending_action}…</Badge> : <StatusBadge status={w.status} />}{w.error && <div className="max-w-xs truncate text-[11px] text-rose-300" title={w.error}>{w.error}</div>}{w.status === "stopped" && w.stop_reason && <div className="text-[11px] text-ink-500">{w.stop_reason}</div>}</td>
                <td>{w.cpus} CPU, {w.memory_mb} MB</td><td className="text-ink-400">{timeAgo(w.last_activity_at)}</td><td className="text-ink-400">{dateTime(w.expires_at)}</td>
                <td className="text-end">{write && !w.pending_action && <>
                  {w.status === "running" && who(w.owner) === me?.user.email && <Button size="sm" variant="primary" loading={busy === `open${w.id}`} onClick={() => void act(`open${w.id}`, (b) => api.get<{ access: Access }>(`${b}/workspaces/${w.id}/access`)).then((r) => r && setAccess(r.access))}>Connect</Button>}
                  {w.status === "running" && <Button size="sm" variant="ghost" onClick={() => go(w, "stop", (b) => api.post(`${b}/workspaces/${w.id}/stop`), "Stopping")}>Stop</Button>}
                  {w.status === "stopped" && <Button size="sm" variant="ghost" onClick={() => go(w, "start", (b) => api.post(`${b}/workspaces/${w.id}/start`), "Starting")}>Start</Button>}
                  <Button size="sm" variant="ghost" onClick={() => setDrop(w)}>Delete</Button></>}</td></tr>
            ))}</tbody></table>
        )}</Loaded>
      </Card>
      {form === "new" && <FormModal title={from ? `New workspace from ${from.name}` : "New workspace"} done="Creating the workspace" onClose={() => setForm(null)} fields={fields}
        onSubmit={(v, b) => api.post(`${b}/workspaces`, { name: v.name, ide: v.ide, cpus: num(v.cpus), memory_mb: num(v.memory_mb), ttl_hours: num(v.ttl_hours), allow_egress: !!v.allow_egress, from_snapshot: from?.id, devcontainer: opt(v.devcontainer), ssh_keys: v.ide === "ssh" ? v.ssh_keys.split("\n").map((k) => k.trim()).filter(Boolean) : undefined })} />}
      {form === "settings" && st && <SettingsForm st={st} onClose={() => setForm(null)} />}
      {drop && <FormModal title={`Delete ${drop.name}`} subtitle="The files in it are lost, except in its snapshots." submit="Delete" done="Deleting" onClose={() => setDrop(null)} fields={[{ name: "confirm", label: `Type ${drop.name} to confirm`, required: true }]}
        onSubmit={(v, b) => (v.confirm === drop.name ? api.del(`${b}/workspaces/${drop.id}`) : Promise.reject(new Error("The name does not match.")))} />}
      {access && <AccessDialog a={access} onClose={() => setAccess(null)} />}
      {open && <Detail id={open} write={write} onClose={() => setOpen(null)} onUse={(s) => { setOpen(null); setFrom(s); setForm("new"); }} />}
    </div>
  );
}

function AccessDialog({ a, onClose }: { a: Access; onClose: () => void }) {
  return (
    <Modal open onClose={onClose} title="Connect" subtitle={a.token_use}>
      {a.ssh ? <div className="space-y-3 text-[13px]">
        <div className="flex items-center gap-2"><Mono>{a.ssh.command}</Mono><CopyButton value={a.ssh.command} /></div>
        <div className="flex flex-wrap gap-2">{Object.entries(a.ssh.links).map(([k, l]) => <a key={k} className="text-aether-300 underline" href={l}>Open in {k}</a>)}</div>
        <div><div className="label">For ~/.ssh/config <CopyButton value={a.ssh.ssh_config} /></div><pre className="overflow-auto rounded-lg bg-ink-950/70 p-3 text-[12px]">{a.ssh.ssh_config}</pre></div>
        <div><div className="label">For ~/.ssh/known_hosts <CopyButton value={a.ssh.known_hosts} /></div><pre className="overflow-auto rounded-lg bg-ink-950/70 p-3 text-[12px]">{a.ssh.known_hosts}</pre></div>
        <ul className="list-disc ps-5 text-ink-400">{a.ssh.notes.map((n) => <li key={n}>{n}</li>)}</ul></div>
        : <div className="space-y-3 text-[13px]"><a className="text-aether-300 underline" href={a.url} target="_blank" rel="noreferrer">Open the editor</a>{a.token && <div className="flex items-center gap-2"><span className="text-ink-400">Token</span><Mono>{a.token.slice(0, 6)}…</Mono><CopyButton value={a.token} /></div>}</div>}
    </Modal>
  );
}

function Detail({ id, write, onClose, onUse }: { id: string; write: boolean; onClose: () => void; onUse: (s: Snapshot) => void }) {
  const q = useGet<{ workspace: Workspace }>(`/workspaces/${id}`, { refetch: 3000 });
  const { act, busy } = useAct();
  const [hours, setHours] = useState("8");
  const [name, setName] = useState("");
  const w = q.data?.workspace;
  return (
    <Modal open wide onClose={onClose} title={w?.name ?? "Workspace"}>{q.error ? <ErrorBox error={q.error} /> : !w ? <Spinner /> : (
      <div className="space-y-5">
        <KV items={[["Image", <Mono key="i">{w.image}</Mono>], ["Size", `${w.cpus} CPU, ${w.memory_mb} MB`], ["Internet access", w.allow_egress ? "yes" : "no"], ["Deleted on", dateTime(w.expires_at)]]} />
        {write && <form className="flex items-end gap-2" onSubmit={(e) => { e.preventDefault(); void act("extend", (b) => api.post(`${b}/workspaces/${id}/extend`, { hours: Number(hours) }), "Extended"); }}><FieldInput f={{ name: "hours", label: "Keep it for (hours from now)", type: "number", required: true }} value={hours} onChange={setHours} /><Button type="submit" loading={busy === "extend"}>Extend</Button></form>}
        <section><h3 className="label">Snapshots</h3><ul className="divide-y divide-white/[0.05] text-[13px]">{(w.snapshots ?? []).map((s) => <li key={s.id} className="flex items-center gap-2 py-2"><span className="flex-1 text-ink-100">{s.name}</span><StatusBadge status={s.status} /><span className="text-ink-500">{timeAgo(s.created_at)}</span>{write && s.status === "ready" && <Button size="sm" variant="ghost" onClick={() => onUse(s)}>New workspace from it</Button>}{write && <Button size="sm" variant="ghost" loading={busy === s.id} onClick={() => void act(s.id, (b) => api.del(`${b}/workspaces/snapshots/${s.id}`), "Deleting the snapshot")}>Delete</Button>}</li>)}</ul>
          {write && <form className="mt-2 flex gap-2" onSubmit={(e) => { e.preventDefault(); void act("snap", (b) => api.post(`${b}/workspaces/${id}/snapshots`, { name }), "Taking a snapshot").then((r) => r && setName("")); }}><input aria-label="Snapshot name" className="input flex-1" required placeholder="before-upgrade" value={name} onChange={(e) => setName(e.target.value)} /><Button type="submit" loading={busy === "snap"}>Take a snapshot</Button></form>}</section>
      </div>
    )}</Modal>
  );
}

function SettingsForm({ st, onClose }: { st: Settings; onClose: () => void }) {
  const conns = useGet<{ items: Connection[] }>("/connections");
  const n = (name: keyof Settings, label: string, hint?: string): Field => ({ name, label, type: "number", required: true, initial: String(st[name]), hint });
  return (
    <FormModal title="Workspace settings" submit="Save" done="Settings saved" onClose={onClose}
      fields={[{ name: "connection_id", label: "Docker host", type: "select", required: true, initial: st.connection_id, options: (conns.data?.items ?? []).filter((c) => c.provider === "docker").map((c) => ({ value: c.id, label: c.name })), hint: "Use a host that runs nothing else: people run their own code on it" },
        { name: "forwarder_image", label: "Forwarder image", initial: st.forwarder_image }, { name: "helper_image", label: "Helper image", initial: st.helper_image }, { name: "bind_address", label: "Address the host listens on", initial: st.bind_address }, { name: "access_host", label: "Host name people connect to", initial: st.access_host },
        { name: "images", label: "Editor images", type: "textarea", rows: 3, initial: Object.entries(st.images ?? {}).map(([k, v]) => `${k}=${v}`).join("\n"), hint: "One editor=image per line; an editor without one uses its default, and ssh needs its own image" },
        n("max_per_user", "Workspaces per person"), n("max_cpus", "Most CPUs"), n("max_memory_mb", "Most memory (MB)"), n("default_ttl_hours", "Usual lifetime (hours)"), n("max_ttl_hours", "Longest lifetime (hours)"), n("idle_stop_minutes", "Stop after this long without use (minutes)", "0 means never"),
        { name: "allow_egress", label: "People may ask for internet access", type: "checkbox", initial: st.allow_egress ? "true" : "" }, { name: "devcontainer_images", label: "Images a devcontainer.json may use", type: "textarea", rows: 2, initial: (st.devcontainer_images ?? []).join("\n"), hint: "One prefix per line; empty turns devcontainer.json off" }]}
      onSubmit={(v, b) => api.put(`${b}/workspaces/settings`, { connection_id: v.connection_id, forwarder_image: v.forwarder_image, helper_image: v.helper_image, bind_address: v.bind_address, access_host: v.access_host,
        images: Object.fromEntries(v.images.split("\n").filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1).trim()])),
        max_per_user: num(v.max_per_user), max_cpus: num(v.max_cpus), max_memory_mb: num(v.max_memory_mb), default_ttl_hours: num(v.default_ttl_hours), max_ttl_hours: num(v.max_ttl_hours), idle_stop_minutes: num(v.idle_stop_minutes), allow_egress: !!v.allow_egress, devcontainer_images: list(v.devcontainer_images) })} />
  );
}
