import { MapPin, Plug, Plus, RadioTower } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Connection } from "@/lib/types";
import { FormModal, Loaded, useAct, useGet, who } from "@/components/kit";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, CopyButton, Empty, KV, Mono, PageHeader } from "@/components/ui";

type Agent = { id: string; status: string; site?: string; cert_not_after?: string; enrolled_at: string; last_seen_at?: string; revoked_at?: string; revoked_by?: string };
type Enrollment = { worker_id: string; token: string; expires_at: string };
type Conn = Connection & { site?: string | null };
const QUIET = 5 * 60_000; // an agent asks for work every few seconds

function health(a: Agent): { text: string; tone: "success" | "warning" | "danger" | "neutral" } {
  if (a.status === "revoked") return { text: "locked out", tone: "neutral" };
  if (a.cert_not_after && new Date(a.cert_not_after).getTime() < Date.now()) return { text: "certificate expired", tone: "danger" };
  if (!a.last_seen_at) return { text: "never connected", tone: "warning" };
  return Date.now() - new Date(a.last_seen_at).getTime() > QUIET ? { text: "silent", tone: "warning" } : { text: "connected", tone: "success" };
}

const SITE = /^[a-z0-9][a-z0-9-]{0,62}$/;

export default function EdgeAgentsPage() {
  const { can } = useOrg();
  const header = <PageHeader icon={<RadioTower className="size-5" />} title="Edge agents" subtitle="Workers inside networks that cannot be reached from here. They connect out to AETHERION, and only they touch the systems of their site." />;
  return can("org:admin") ? <Agents header={header} /> : <div className="space-y-6">{header}<Empty icon={<RadioTower className="size-5" />} title="Only administrators manage edge agents" /></div>;
}

function Agents({ header }: { header: React.ReactNode }) {
  const { can } = useOrg();
  const agents = useGet<{ items: Agent[] }>("/edge-agents", { refetch: 20_000 });
  const conns = useGet<{ items: Conn[] }>("/connections");
  const { act, busy } = useAct();
  const [adding, setAdding] = useState(false);
  const [made, setMade] = useState<(Enrollment & { site: string }) | null>(null);
  const [revoking, setRevoking] = useState<Agent | null>(null);
  const [moving, setMoving] = useState<Conn | null>(null);
  const live = (agents.data?.items ?? []).filter((a) => a.status !== "revoked");
  const sites = [...new Set([...live.map((a) => a.site), ...(conns.data?.items ?? []).map((c) => c.site)].filter((s): s is string => !!s))].sort();
  const ready = (s: string) => live.filter((a) => a.site === s && health(a).tone === "success").length;
  const origin = window.location.origin;
  return (
    <div className="space-y-6">
      {header}
      <Card title="Agents" bodyClass="p-0" subtitle="Run at least two in each site, so that work goes on when one stops."
        actions={<Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>Add agent</Button>}>
        <Loaded q={agents} icon={<RadioTower className="size-5" />} empty="No edge agents" hint="You need one only for systems the normal workers cannot reach.">{(items) => (
          <table className="table-base"><thead><tr><th>Agent</th><th>Site</th><th>State</th><th>Last contact</th><th>Certificate until</th><th /></tr></thead>
            <tbody>{items.map((a) => { const h = health(a); return (
              <tr key={a.id}><td><Mono className="text-ink-100">{a.id}</Mono><div className="text-xs text-ink-500">since {dateTime(a.enrolled_at)}</div></td><td>{a.site}</td>
                <td><Badge tone={h.tone} dot={h.tone === "success"}>{h.text}</Badge>{a.revoked_at && <div className="text-xs text-ink-500">{timeAgo(a.revoked_at)} by {who(a.revoked_by)}</div>}</td>
                <td>{a.last_seen_at ? timeAgo(a.last_seen_at) : "never"}</td><td>{a.cert_not_after ? dateTime(a.cert_not_after) : "—"}</td>
                <td className="text-end">{a.status !== "revoked" && <Button size="sm" variant="ghost" onClick={() => setRevoking(a)}>Lock out</Button>}</td></tr>
            ); })}</tbody></table>
        )}</Loaded>
      </Card>

      <Card title="Who reaches which system" bodyClass="p-0" subtitle="A connection with a site is handled only by that site's agents. Without one, the normal workers handle it.">
        {sites.filter((s) => !ready(s) && conns.data?.items.some((c) => c.site === s)).map((s) => (
          <p key={s} role="status" className="border-b border-white/[0.05] px-4 py-3 text-[13px] text-amber-200">No agent of {s} is connected, so work for its systems waits.</p>
        ))}
        <Loaded q={conns} icon={<Plug className="size-5" />} empty="No connections">{(items) => (
          <table className="table-base"><thead><tr><th>Connection</th><th>Type</th><th>Handled by</th><th /></tr></thead>
            <tbody>{[...items].sort((a, b) => Number(!!b.site) - Number(!!a.site)).map((c) => (
              <tr key={c.id}><td className="text-ink-100">{c.name}</td><td>{c.provider}</td><td>{c.site ? <span className="flex items-center gap-1.5"><MapPin className="size-3.5 text-aether-300" />agents of {c.site}</span> : "normal workers"}</td>
                <td className="text-end">{can("connection:write") && c.status !== "retired" && <Button size="sm" variant="ghost" onClick={() => setMoving(c)}>Change</Button>}</td></tr>
            ))}</tbody></table>
        )}</Loaded>
      </Card>

      {adding && (
        <FormModal title="Add an edge agent" subtitle="Creates a token that one agent uses once to enroll." submit="Create token" onClose={() => setAdding(false)}
          fields={[
            { name: "worker_id", label: "Name of the agent", required: true, placeholder: "edge-plant-7-a", hint: "Lowercase letters, digits, dots and dashes. A locked-out name cannot be used again." },
            { name: "site", label: "Site", required: true, placeholder: "plant-7", hint: sites.length ? `The network it runs in. In use: ${sites.join(", ")}.` : "The network it runs in." },
            { name: "ttl", label: "Token valid for", type: "select", required: true, initial: "60", options: [["15", "15 minutes"], ["60", "1 hour"], ["480", "8 hours"], ["1440", "24 hours"]].map(([value, label]) => ({ value, label })) },
          ]}
          onSubmit={async (v, base) => {
            const r = await api.post<{ enrollment: Enrollment }>(`${base}/edge-agents/enrollments`, { worker_id: v.worker_id.trim(), site: v.site.trim(), ttl_minutes: Number(v.ttl) });
            setMade({ ...r.enrollment, site: v.site.trim() });
          }} />
      )}
      <Modal open={!!made} wide onClose={() => setMade(null)} title="Start the agent" subtitle="Copy this now. The token is not shown again." footer={<Button variant="primary" onClick={() => setMade(null)}>Done</Button>}>
        {made && <StartAgent e={made} origin={origin} />}
      </Modal>
      <Modal open={!!revoking} onClose={() => setRevoking(null)} title={`Lock out ${revoking?.id}?`} subtitle="Its next request is refused. This cannot be undone: to use the machine again, enroll it under a new name."
        footer={<><Button variant="ghost" onClick={() => setRevoking(null)}>Cancel</Button><Button variant="danger" loading={busy === "revoke"} onClick={() => void act("revoke", (base) => api.post(`${base}/edge-agents/${encodeURIComponent(revoking!.id)}/revoke`), "Agent locked out").then(() => setRevoking(null))}>Lock out</Button></>}>
        <p className="text-[13px] text-ink-300">{revoking?.site && live.filter((a) => a.site === revoking.site).length === 1 ? `It is the only agent of ${revoking.site}. Work for that site waits until you add another.` : "The other agents of its site take over its work."}</p>
      </Modal>
      {moving && (
        <FormModal title={`Who handles ${moving.name}?`} submit="Save" done="Saved. It applies to work that starts from now on." onClose={() => setMoving(null)}
          fields={[{ name: "site", label: "Site", initial: moving.site ?? "", placeholder: "empty: the normal workers", hint: sites.length ? `Sites in use: ${sites.join(", ")}.` : "No site has an agent yet. Work for a site waits until one connects." }]}
          onSubmit={(v, base) => {
            const site = v.site.trim();
            if (site && !SITE.test(site)) throw new Error("A site name has lowercase letters, digits and dashes.");
            return api.patch(`${base}/connections/${moving.id}`, { site });
          }} />
      )}
    </div>
  );
}

function StartAgent({ e, origin }: { e: Enrollment & { site: string }; origin: string }) {
  const command = [`AETHER_CONTROL_PLANE_URL=${origin}`, `AETHER_WORKER_ID=${e.worker_id}`, "AETHER_WORKER_IDENTITY_DIR=/var/lib/aeth-worker", `AETHER_WORKER_ENROLL_TOKEN=${e.token}`, "aeth-worker"].join(" \\\n");
  return (
    <div className="space-y-4">
      <KV items={[["Agent", <Mono key="a">{e.worker_id}</Mono>], ["Site", e.site], ["Token works until", dateTime(e.expires_at)]]} />
      <p className="text-[13px] text-ink-300">Run this on a machine inside {e.site}. It needs outbound HTTPS to this address and nothing else from outside.</p>
      <div className="flex items-start gap-2 rounded-lg border border-white/10 bg-ink-950 p-3"><pre className="flex-1 overflow-x-auto whitespace-pre-wrap break-all font-mono text-[12px] text-ink-100">{command}</pre><CopyButton value={command} /></div>
      <p className="text-[13px] text-ink-400">Agents sign in with a certificate, so the control plane must serve HTTPS itself and run with <Mono>AETHER_WORKER_AUTH=mtls+token</Mono> or <Mono>mtls</Mono>. Otherwise enrolling is refused.</p>
    </div>
  );
}
