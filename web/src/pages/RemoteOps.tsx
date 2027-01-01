import { useMutation, useQueryClient } from "@tanstack/react-query";
import { KeyRound, MonitorSmartphone, ShieldAlert, TerminalSquare, Timer } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { Link } from "react-router";
import { FormModal, num, opt, useGet } from "@/components/kit";
import type { Change } from "@/lib/types";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { loaded, usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import { Badge, Button, Card, Empty, ErrorBox, Mono, MoreButton, PageHeader, Spinner, Stat, Tabs } from "@/components/ui";

type Target = { id: string; name: string; protocol: string; host: string; port: number; username: string; tier: string; credential_mode: string; require_approval: boolean; max_minutes: number; record: boolean; active_sessions: number };
type Grant = { id: string; target_id: string; target_name: string; requested_by: string; reason: string; minutes: number; status: string; decided_by?: string; expires_at?: string; created_at: string; change_id?: string; change_title?: string };
type Session = { id: string; target_name: string; protocol: string; actor: string; mode: string; status: string; started_at: string; expires_at: string; end_reason?: string; recording?: string; key_fingerprint?: string };

type Tab = "targets" | "requests" | "sessions";
const tone = (s: string) => (["approved", "active"].includes(s) ? "success" : ["denied", "revoked"].includes(s) ? "danger" : s === "pending" ? "warning" : "neutral") as "success" | "danger" | "warning" | "neutral";

export default function RemoteOpsPage() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const [tab, setTab] = useState<Tab>("targets");
  const targets = usePaged<{ items: Target[] }>([slug, "rm-targets"], `${base}/remote/targets`);
  const grants = usePaged<{ items: Grant[] }>([slug, "rm-grants"], `${base}/remote/access-requests`, { refetch: 10000 });
  const sessions = usePaged<{ items: Session[] }>([slug, "rm-sessions"], `${base}/remote/sessions`, { refetch: 10000 });
  const refresh = () => { void qc.invalidateQueries({ queryKey: [slug, "rm-grants"] }); void qc.invalidateQueries({ queryKey: [slug, "rm-sessions"] }); };
  const fail = (e: unknown) => toast.error((e as Error).message);
  const decide = useMutation({ mutationFn: (v: { id: string; action: "approve" | "deny" }) => api.post(`${base}/remote/access-requests/${v.id}/${v.action}`, {}), onSuccess: refresh, onError: fail });
  const revoke = useMutation({ mutationFn: (id: string) => api.post(`${base}/remote/sessions/${id}/revoke`, { reason: "revoked from the console" }), onSuccess: () => { toast.success("Session revoked"); refresh(); }, onError: fail });
  const [asking, setAsking] = useState<Target | null>(null);
  const changes = useGet<{ items: Change[] }>("/changes?limit=50", { enabled: !!asking });
  const running = (changes.data?.items ?? []).filter((c) => ["planning", "awaiting_approval", "approved", "executing", "executed", "verifying"].includes(c.status));
  const open = useMutation({
    mutationFn: (grantId: string) => api.post<{ url?: string; certificate?: string }>(`${base}/remote/sessions`, { grant_id: grantId }),
    onSuccess: (r) => { if (r.url) window.open(r.url, "_blank", "noopener"); refresh(); }, onError: fail,
  });
  const g = grants.data?.items ?? [];
  const sx = sessions.data?.items ?? [];
  const pending = g.filter((x) => x.status === "pending");
  return (
    <div className="space-y-6">
      <PageHeader icon={<TerminalSquare className="size-5" />} title="Remote access"
        subtitle="Time-boxed access to servers and desktops. Production access is approved by someone other than the requester. SSH uses short-lived certificates for your own key; RDP and VNC open through Guacamole with the credential encrypted for the gateway, so no browser or agent ever sees it." />
      <div className="grid gap-4 sm:grid-cols-4">
        <Stat label="Targets" value={loaded(targets)} hint="SSH, RDP, VNC" tone="info" icon={<MonitorSmartphone className="size-4" />} />
        <Stat label="Active sessions" value={`${sx.filter((x) => x.status === "active").length}`} hint="right now" tone="violet" icon={<Timer className="size-4" />} />
        <Stat label="Pending requests" value={`${pending.length}`} hint="waiting for approval" tone="warning" icon={<KeyRound className="size-4" />} />
        <Stat label="Revoked" value={`${sx.filter((x) => x.status === "revoked").length}`} hint="recent sessions" tone="danger" icon={<ShieldAlert className="size-4" />} />
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "targets", label: "Targets" }, { id: "requests", label: `Access requests${pending.length ? ` (${pending.length})` : ""}` }, { id: "sessions", label: "Sessions" }]} />
      {asking && <FormModal title={`Access to ${asking.name}`} submit="Request access" onClose={() => setAsking(null)} done="Access requested"
        fields={[{ name: "reason", label: "Why do you need it?", required: true }, { name: "minutes", label: "For how many minutes", type: "number", required: true, initial: String(Math.min(60, asking.max_minutes)) },
          { name: "change_id", label: "For a change", type: "select", placeholder: "No change", options: running.map((c) => ({ value: c.id, label: `${c.title || c.operation} (${c.environment})` })), hint: "The access then ends with the change." }]}
        onSubmit={async (v, b) => { await api.post(`${b}/remote/access-requests`, { target_id: asking.id, reason: v.reason, minutes: num(v.minutes), change_id: opt(v.change_id) }); refresh(); }} />}
      {tab === "targets" && (
        <Card title="Targets" bodyClass="p-0">
          {targets.isPending ? <Spinner /> : targets.error ? <ErrorBox error={targets.error} /> : targets.data.items.length === 0 ? <Empty title="No targets yet">Add one with the API or <Mono>POST /remote/targets</Mono>.</Empty> : (
            <table className="table-base"><thead><tr><th>Target</th><th>Address</th><th>Tier</th><th>Credential</th><th>Limits</th><th /></tr></thead>
              <tbody>{targets.data.items.map((t) => (
                <tr key={t.id}>
                  <td className="text-ink-100">{t.name}<div className="text-[11px] text-ink-500">{t.protocol.toUpperCase()}{t.active_sessions ? ` · ${t.active_sessions} active` : ""}</div></td>
                  <td><Mono>{t.username ? `${t.username}@` : ""}{t.host}:{t.port}</Mono></td>
                  <td><Badge tone={t.tier === "production" ? "danger" : t.tier === "staging" ? "warning" : "neutral"}>{t.tier}</Badge></td>
                  <td className="text-[12px]">{t.credential_mode === "ssh_ca" ? "SSH certificate" : t.credential_mode === "secret" ? "brokered by gateway" : "none"}</td>
                  <td className="text-[12px] text-ink-400">{t.max_minutes} min{t.require_approval ? " · approval" : ""}{t.record ? " · recorded" : ""}</td>
                  <td className="text-end">{can("remote:request") && <Button size="sm" variant="ghost" onClick={() => setAsking(t)}>Request access</Button>}</td>
                </tr>
              ))}</tbody></table>
          )}
        <MoreButton q={targets} /></Card>
      )}
      {tab === "requests" && (
        <Card title="Access requests" bodyClass="p-0">
          {grants.isPending ? <Spinner /> : grants.error ? <ErrorBox error={grants.error} /> : g.length === 0 ? <Empty title="No requests yet" /> : (
            <table className="table-base"><thead><tr><th>Target</th><th>Requested by</th><th>Reason</th><th>Status</th><th>Expires</th><th /></tr></thead>
              <tbody>{g.map((x) => (
                <tr key={x.id}>
                  <td className="text-ink-100">{x.target_name}<div className="text-[11px] text-ink-500">{x.minutes} min · {timeAgo(x.created_at)}</div></td>
                  <td className="text-[12px]">{x.requested_by}</td>
                  <td className="max-w-xs text-[12px] text-ink-300">{x.reason}{x.change_id && <div><Link className="text-aether-300 hover:underline" to={`${base}/changes/${x.change_id}`}>for {x.change_title || "a change"}</Link></div>}</td>
                  <td><Badge tone={tone(x.status)} dot>{x.status}</Badge>{x.decided_by && <div className="text-[11px] text-ink-500">{x.decided_by}</div>}</td>
                  <td className="text-[12px] text-ink-500">{x.expires_at ? new Date(x.expires_at).toLocaleTimeString() : "—"}</td>
                  <td className="space-x-1 text-end">
                    {x.status === "pending" && can("remote:approve") && <><Button size="sm" onClick={() => decide.mutate({ id: x.id, action: "approve" })}>Approve</Button><Button size="sm" variant="ghost" onClick={() => decide.mutate({ id: x.id, action: "deny" })}>Deny</Button></>}
                    {x.status === "approved" && can("remote:request") && <Button size="sm" variant="ghost" onClick={() => open.mutate(x.id)}>Open session</Button>}
                  </td>
                </tr>
              ))}</tbody></table>
          )}
        <MoreButton q={grants} /></Card>
      )}
      {tab === "sessions" && (
        <Card title="Sessions" subtitle="Every ended session is sealed as evidence with its recording reference." bodyClass="p-0">
          {sessions.isPending ? <Spinner /> : sessions.error ? <ErrorBox error={sessions.error} /> : sx.length === 0 ? <Empty title="No sessions yet" /> : (
            <table className="table-base"><thead><tr><th>Target</th><th>User</th><th>Mode</th><th>Status</th><th>Window</th><th>Recording</th><th /></tr></thead>
              <tbody>{sx.map((x) => (
                <tr key={x.id}>
                  <td className="text-ink-100">{x.target_name}</td>
                  <td className="text-[12px]">{x.actor}</td>
                  <td className="text-[12px]">{x.mode === "ssh_certificate" ? "SSH certificate" : "gateway"}</td>
                  <td><Badge tone={tone(x.status)} dot>{x.status}</Badge>{x.end_reason && <div className="max-w-[16rem] truncate text-[11px] text-ink-500">{x.end_reason}</div>}</td>
                  <td className="text-[12px] text-ink-400">{timeAgo(x.started_at)} → {new Date(x.expires_at).toLocaleTimeString()}</td>
                  <td>{x.recording ? <Mono>{x.recording.split("/").slice(-1)[0].slice(0, 8)}</Mono> : <span className="text-[12px] text-ink-500">—</span>}</td>
                  <td className="text-end">{x.status === "active" && can("remote:approve") && <Button size="sm" variant="ghost" onClick={() => revoke.mutate(x.id)}>Revoke</Button>}</td>
                </tr>
              ))}</tbody></table>
          )}
        <MoreButton q={sessions} /></Card>
      )}
    </div>
  );
}
