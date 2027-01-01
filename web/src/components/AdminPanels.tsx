import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, Bot, CheckCircle2, ClipboardCheck, Laptop, LogOut, Plus, ShieldCheck, Trash2, UserMinus, XCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { dateTime, timeAgo } from "@/lib/format";
import { usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import type { AccessReview, LoginSession, Member, OrgSettings, Page, ProjectDetail, ProjectMember, ServiceAccount } from "@/lib/types";
import { Modal } from "./Modal";
import { Badge, Button, Card, CopyButton, Empty, ErrorBox, Mono, MoreButton, Spinner } from "./ui";

/** Organisation-wide settings, each enforced by the server (CAP-ADM-001). */
export function OrgSettingsPanel() {
  const { slug, base, can, org } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "settings"], queryFn: () => api.get<{ settings: OrgSettings }>(`${base}/settings`) });
  const providers = useQuery({ queryKey: ["providers"], queryFn: () => api.get<{ items: { name: string; simulated?: boolean }[] }>(`/providers`) });
  const [f, setF] = useState<OrgSettings | null>(null);
  const [name, setName] = useState("");
  useEffect(() => { if (q.data) setF(q.data.settings); }, [q.data]);
  useEffect(() => { if (org) setName(org.name); }, [org]);
  const save = useMutation({
    mutationFn: () => api.put(`${base}/settings`, { ...f! }),
    onSuccess: () => { toast.success("Settings saved"); void qc.invalidateQueries({ queryKey: [slug, "settings"] }); },
  });
  const rename = useMutation({ mutationFn: () => api.patch(`${base}`, { name }), onSuccess: () => toast.success("Organisation renamed") });
  const admin = can("org:admin");
  if (q.isPending || !f) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const toggle = (p: string) => setF({ ...f, allowed_providers: f.allowed_providers.includes(p) ? f.allowed_providers.filter((x) => x !== p) : [...f.allowed_providers, p] });
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card title="Organisation" subtitle="Display name shown across the console.">
        <div className="flex gap-2">
          <input className="input" value={name} disabled={!admin} onChange={(e) => setName(e.target.value)} />
          {admin && <Button variant="primary" loading={rename.isPending} onClick={() => rename.mutate()}>Rename</Button>}
        </div>
        {rename.error && <div className="mt-3"><ErrorBox error={rename.error} /></div>}
      </Card>
      <Card title="Guardrails" subtitle="Enforced server-side for the API, CLI and console alike.">
        <div className="space-y-4">
          <div>
            <span className="label">Allowed providers {f.allowed_providers.length === 0 && <span className="text-ink-500">(all installed)</span>}</span>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {(providers.data?.items ?? []).map((p) => (
                <button key={p.name} disabled={!admin} onClick={() => toggle(p.name)}
                  className={`rounded-md border px-2 py-1 font-mono text-[11.5px] ${f.allowed_providers.includes(p.name) ? "border-violet-400/50 bg-violet-500/15 text-violet-100" : "border-white/10 text-ink-400"}`}>{p.name}</button>
              ))}
            </div>
          </div>
          <label className="block"><span className="label">Maximum token lifetime (days)</span><input className="input" type="number" min={1} max={365} disabled={!admin} value={f.max_token_ttl_days} onChange={(e) => setF({ ...f, max_token_ttl_days: Number(e.target.value) })} /></label>
          <label className="block"><span className="label">Default environment TTL (hours, 0 for none)</span><input className="input" type="number" min={0} max={8760} disabled={!admin} value={f.default_environment_ttl_hours} onChange={(e) => setF({ ...f, default_environment_ttl_hours: Number(e.target.value) })} /></label>
          <label className="flex items-center gap-2 text-[13px] text-ink-200"><input type="checkbox" disabled={!admin} checked={f.require_project_for_changes} onChange={(e) => setF({ ...f, require_project_for_changes: e.target.checked })} />Every change request must name a project</label>
          <label className="flex items-center gap-2 text-[13px] text-ink-200"><input type="checkbox" disabled={!admin} checked={f.require_second_factor} onChange={(e) => setF({ ...f, require_second_factor: e.target.checked })} />Members need two-factor sign-in, or this organization’s single sign-on</label>
          {save.error && <ErrorBox error={save.error} />}
          {admin && <Button variant="primary" loading={save.isPending} onClick={() => save.mutate()}>Save guardrails</Button>}
        </div>
      </Card>
    </div>
  );
}

/** Row actions for a member: role, sign-out, offboard, remove (CAP-ADM-002, TEN-012, SEC-030). */
export function MemberActions({ m, roles, members }: { m: Member; roles: string[]; members: Member[] }) {
  const { slug, base, can } = useOrg();
  const { me } = useAuth();
  const qc = useQueryClient();
  const [off, setOff] = useState(false);
  const [to, setTo] = useState("");
  const [reason, setReason] = useState("");
  const refresh = () => void qc.invalidateQueries({ queryKey: [slug, "members"] });
  const role = useMutation({ mutationFn: (r: string) => api.patch(`${base}/members/${m.user_id}`, { role: r }), onSuccess: () => { toast.success("Role changed"); refresh(); }, onError: (e) => toast.error(String((e as Error).message)) });
  const signout = useMutation({ mutationFn: () => api.post<{ revoked: number }>(`${base}/members/${m.user_id}/revoke-sessions`, { reason: "signed out by administrator" }), onSuccess: (r) => toast.success(`${r.revoked} sessions revoked`) });
  const offboard = useMutation({
    mutationFn: () => api.post<{ evidence_id: string; tokens_revoked: number }>(`${base}/members/${m.user_id}/offboard`, { transfer_to: to, reason }),
    onSuccess: (r) => { toast.success(`Offboarded: ${r.tokens_revoked} tokens revoked, evidence recorded`); setOff(false); refresh(); },
  });
  if (!can("members:manage") || m.user_id === me?.user.id) return null;
  return (
    <div className="flex items-center justify-end gap-1">
      <select aria-label="Role" className="input h-7 w-28 py-0 text-[12px]" value={m.role} onChange={(e) => role.mutate(e.target.value)}>{roles.map((r) => <option key={r}>{r}</option>)}</select>
      <Button size="sm" variant="ghost" icon={<LogOut className="size-3.5" />} onClick={() => signout.mutate()} title="Sign out everywhere">Sign out</Button>
      {can("org:admin") && <Button size="sm" variant="ghost" icon={<UserMinus className="size-3.5" />} onClick={() => setOff(true)}>Offboard</Button>}
      <Modal open={off} onClose={() => setOff(false)} title={`Offboard ${m.email}`} subtitle="Revokes their tokens and memberships here, transfers everything they own, and records evidence."
        footer={<><Button variant="ghost" onClick={() => setOff(false)}>Cancel</Button><Button variant="danger" disabled={!to || !reason} loading={offboard.isPending} onClick={() => offboard.mutate()}>Offboard</Button></>}>
        <div className="space-y-4">
          <label className="block"><span className="label">Transfer ownership to</span>
            <select className="input" value={to} onChange={(e) => setTo(e.target.value)}><option value="">Choose a member…</option>{members.filter((x) => x.user_id !== m.user_id).map((x) => <option key={x.user_id} value={x.user_id}>{x.email}</option>)}</select></label>
          <label className="block"><span className="label">Reason</span><input className="input" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="left the company" /></label>
          {offboard.error && <ErrorBox error={offboard.error} />}
        </div>
      </Modal>
    </div>
  );
}

/** Non-human identities with their own tokens (CAP-TEN-007). */
export function ServiceAccountsPanel() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "service-accounts"], queryFn: () => api.get<Page<ServiceAccount>>(`${base}/service-accounts`), enabled: can("members:manage") });
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ name: "", description: "", role: "viewer" });
  const [tokFor, setTokFor] = useState<ServiceAccount | null>(null);
  const [tf, setTf] = useState({ name: "", scopes: "read", ttl_days: 30 });
  const [plain, setPlain] = useState<string | null>(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: [slug, "service-accounts"] });
  const create = useMutation({ mutationFn: () => api.post(`${base}/service-accounts`, f), onSuccess: () => { toast.success("Service account created"); setOpen(false); refresh(); } });
  const issue = useMutation({
    mutationFn: () => api.post<{ token: string }>(`${base}/service-accounts/${tokFor!.id}/tokens`, { name: tf.name, scopes: tf.scopes.split(/[\s,]+/).filter(Boolean), ttl_days: tf.ttl_days }),
    onSuccess: (r) => { setPlain(r.token); refresh(); },
  });
  const disable = useMutation({ mutationFn: (id: string) => api.post(`${base}/service-accounts/${id}/disable`, { reason: "disabled from console" }), onSuccess: () => { toast.success("Disabled; tokens revoked"); refresh(); } });
  const revoke = useMutation({ mutationFn: ([a, t]: [string, string]) => api.del(`${base}/service-accounts/${a}/tokens/${t}`), onSuccess: () => { toast.success("Token revoked"); refresh(); } });
  if (!can("members:manage")) return <Empty icon={<Bot className="size-5" />} title="Members administrators manage service accounts" />;
  const closeTok = () => { setTokFor(null); setPlain(null); setTf({ name: "", scopes: "read", ttl_days: 30 }); };
  return (
    <Card title="Service accounts" subtitle="Non-human identities for pipelines and integrations. They cannot log in; they act only through tokens, and audit names them as service:<name>."
      actions={<Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setOpen(true)}>New service account</Button>} bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : q.data.items.length === 0 ? <Empty icon={<Bot className="size-5" />} title="No service accounts" /> : (
        <table className="table-base">
          <thead><tr><th>Account</th><th>Role</th><th>Owner</th><th>Tokens</th><th>State</th><th /></tr></thead>
          <tbody>
            {q.data.items.map((a) => (
              <tr key={a.id}>
                <td><div className="flex items-center gap-2 text-ink-100"><Bot className="size-3.5 text-violet-300" />{a.name}</div><div className="text-xs text-ink-500">{a.description}</div></td>
                <td><Badge>{a.role}</Badge></td>
                <td className="text-xs text-ink-400">{a.owner_email}</td>
                <td>
                  <div className="space-y-1">
                    {(a.tokens ?? []).map((t) => (
                      <div key={t.id} className="flex items-center gap-1.5 text-[11.5px]">
                        <span className={t.revoked_at ? "text-ink-600 line-through" : "text-ink-200"}>{t.name}</span>
                        <span className="text-ink-600">{t.scopes.join(",")}</span>
                        {!t.revoked_at && <button aria-label="Revoke token" className="text-ink-500 hover:text-rose-300" onClick={() => revoke.mutate([a.id, t.id])}><Trash2 className="size-3" /></button>}
                      </div>
                    ))}
                  </div>
                </td>
                <td>{a.disabled_at ? <Badge tone="danger">disabled</Badge> : <Badge tone="success" dot>active</Badge>}</td>
                <td className="text-end">
                  {!a.disabled_at && <div className="flex justify-end gap-1">
                    <Button size="sm" variant="ghost" icon={<Plus className="size-3.5" />} onClick={() => setTokFor(a)}>Token</Button>
                    <Button size="sm" variant="ghost" icon={<Ban className="size-3.5" />} onClick={() => disable.mutate(a.id)}>Disable</Button>
                  </div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <Modal open={open} onClose={() => setOpen(false)} title="New service account" footer={<><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" disabled={!f.name} loading={create.isPending} onClick={() => create.mutate()}>Create</Button></>}>
        <div className="space-y-4">
          <label className="block"><span className="label">Name</span><input className="input font-mono" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="release-pipeline" /></label>
          <label className="block"><span className="label">Description</span><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></label>
          <label className="block"><span className="label">Role</span><select className="input" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{["viewer", "auditor", "developer", "operator", "approver", "admin"].map((r) => <option key={r}>{r}</option>)}</select></label>
          {create.error && <ErrorBox error={create.error} />}
        </div>
      </Modal>
      <Modal open={!!tokFor} onClose={closeTok} title={`Token for ${tokFor?.name ?? ""}`} footer={plain ? <Button variant="primary" onClick={closeTok}>Done</Button> : <><Button variant="ghost" onClick={closeTok}>Cancel</Button><Button variant="primary" disabled={!tf.name} loading={issue.isPending} onClick={() => issue.mutate()}>Issue</Button></>}>
        {plain ? (
          <div className="space-y-3">
            <p className="text-[13px] text-amber-200">Copy this token now. It will not be shown again.</p>
            <div className="flex items-center gap-2 rounded-lg border border-white/10 bg-ink-950 p-3"><Mono className="flex-1 break-all text-ink-100">{plain}</Mono><CopyButton value={plain} /></div>
          </div>
        ) : (
          <div className="space-y-4">
            <label className="block"><span className="label">Name</span><input className="input" value={tf.name} onChange={(e) => setTf({ ...tf, name: e.target.value })} /></label>
            <label className="block"><span className="label">Scopes</span><input className="input font-mono" value={tf.scopes} onChange={(e) => setTf({ ...tf, scopes: e.target.value })} /></label>
            <label className="block"><span className="label">Lifetime (days, capped by organisation settings)</span><input className="input" type="number" min={1} value={tf.ttl_days} onChange={(e) => setTf({ ...tf, ttl_days: Number(e.target.value) })} /></label>
            {issue.error && <ErrorBox error={issue.error} />}
          </div>
        )}
      </Modal>
    </Card>
  );
}

/** Change your own password; other sessions end. */
export function PasswordPanel() {
  const qc = useQueryClient();
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const m = useMutation({
    mutationFn: () => api.post<{ sessions_ended: number }>("/auth/password", { current_password: cur, new_password: next }),
    onSuccess: (r) => {
      setCur(""); setNext(""); setAgain("");
      toast.success(`Password changed. Other sessions signed out: ${r.sessions_ended}`);
      void qc.invalidateQueries({ queryKey: ["me", "sessions"] });
    },
  });
  const problem = next && next.length < 12 ? "Use at least 12 characters." : again && again !== next ? "The new passwords do not match." : "";
  return (
    <Card title="Password" subtitle="Changing it signs out your other sessions. API tokens keep working.">
      <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
        <label className="text-xs text-ink-300">Current password<input className="input mt-1" type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} /></label>
        <label className="text-xs text-ink-300">New password<input className="input mt-1" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} /></label>
        <label className="text-xs text-ink-300">New password again<input className="input mt-1" type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} /></label>
        <Button type="submit" variant="primary" loading={m.isPending} disabled={!cur || next.length < 12 || next !== again}>Change password</Button>
      </form>
      {problem && <p className="mt-2 text-xs text-amber-200">{problem}</p>}
      {m.error && <div className="mt-3"><ErrorBox error={m.error} /></div>}
    </Card>
  );
}

type SecretGrant = { id: string; org: string; pattern: string; reason: string; granted_by: string; created_at: string };

/** Which organizations may use the installation's own secret stores (platform administrators). */
export function SecretGrantsPanel() {
  const { slug } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["secret-grants"], queryFn: () => api.get<Page<SecretGrant>>("/platform/secret-grants") });
  const [org, setOrg] = useState(slug);
  const [pattern, setPattern] = useState("");
  const [reason, setReason] = useState("");
  const refresh = () => void qc.invalidateQueries({ queryKey: ["secret-grants"] });
  const add = useMutation({ mutationFn: () => api.post("/platform/secret-grants", { org, pattern, reason }), onSuccess: () => { setPattern(""); setReason(""); toast.success("Allowed"); refresh(); } });
  const del = useMutation({ mutationFn: (id: string) => api.del(`/platform/secret-grants/${id}`), onSuccess: () => { toast.success("Withdrawn"); refresh(); } });
  return (
    <Card title="Shared secret references" subtitle="env:, vault: and plugin: references read stores that belong to this installation. An organization can use only what is allowed here." bodyClass="p-0">
      <form className="flex flex-wrap items-end gap-3 p-4" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
        <label className="text-xs text-ink-300">Organization<input className="input mt-1" value={org} onChange={(e) => setOrg(e.target.value)} /></label>
        <label className="min-w-[240px] flex-1 text-xs text-ink-300">Reference, or prefix ending in *<input className="input mt-1" value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder="vault:secret/acme/*" /></label>
        <label className="min-w-[200px] flex-1 text-xs text-ink-300">Reason<input className="input mt-1" value={reason} onChange={(e) => setReason(e.target.value)} /></label>
        <Button type="submit" loading={add.isPending} disabled={!org || !pattern || !reason}>Allow</Button>
      </form>
      {add.error && <div className="px-4 pb-4"><ErrorBox error={add.error} /></div>}
      {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : (
        <table className="table-base">
          <thead><tr><th>Organization</th><th>Reference</th><th>Reason</th><th>Allowed by</th><th /></tr></thead>
          <tbody>
            {q.data.items.map((g) => (
              <tr key={g.id}>
                <td>{g.org}</td><td><Mono>{g.pattern}</Mono></td><td className="text-ink-400">{g.reason}</td><td className="text-xs text-ink-400">{g.granted_by}</td>
                <td className="text-end"><Button size="sm" variant="ghost" loading={del.isPending && del.variables === g.id} onClick={() => del.mutate(g.id)}>Withdraw</Button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

/** Your own sessions, with remote sign-out (CAP-TEN-012). */
export function SessionsPanel() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["me", "sessions"], queryFn: () => api.get<Page<LoginSession>>(`/me/sessions`) });
  const refresh = () => void qc.invalidateQueries({ queryKey: ["me", "sessions"] });
  const revoke = useMutation({ mutationFn: (id: string) => api.del(`/me/sessions/${id}`), onSuccess: () => { toast.success("Session revoked"); refresh(); } });
  const others = useMutation({ mutationFn: () => api.post<{ revoked: number }>(`/me/sessions/revoke-others`), onSuccess: (r) => { toast.success(`${r.revoked} other sessions signed out`); refresh(); } });
  return (
    <Card title="Your sessions" subtitle="Sessions of the last 30 days. Signing out a session takes effect on its next request."
      actions={<Button size="sm" icon={<LogOut className="size-3.5" />} loading={others.isPending} onClick={() => others.mutate()}>Sign out other sessions</Button>} bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : (
        <table className="table-base">
          <thead><tr><th>Session</th><th>Started</th><th>Last seen</th><th>State</th><th /></tr></thead>
          <tbody>
            {q.data.items.map((s) => (
              <tr key={s.id}>
                <td><div className="flex items-center gap-2"><Laptop className="size-3.5 text-ink-400" /><span className="max-w-[260px] truncate text-ink-200">{s.user_agent || "unknown client"}</span></div><Mono className="text-[10.5px] text-ink-600">{s.ip}</Mono></td>
                <td className="text-xs text-ink-400">{dateTime(s.created_at)}</td>
                <td className="text-xs text-ink-400">{timeAgo(s.last_seen_at)}</td>
                <td>{s.current ? <Badge tone="violet" dot>this session</Badge> : s.revoked_at ? <Badge title={s.revoke_reason ?? ""}>revoked</Badge> : new Date(s.expires_at) < new Date() ? <Badge>expired</Badge> : <Badge tone="success" dot>active</Badge>}</td>
                <td className="text-end">{!s.current && !s.revoked_at && new Date(s.expires_at) > new Date() && <Button size="sm" variant="ghost" onClick={() => revoke.mutate(s.id)}>Revoke</Button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

/** Periodic certification of every grant, sealed as evidence (CAP-SEC-012). */
export function AccessReviewsPanel() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const q = usePaged<Page<AccessReview>>([slug, "access-reviews"], `${base}/access-reviews`, { enabled: can("org:admin") });
  const [sel, setSel] = useState<string | null>(null);
  const detail = useQuery({ queryKey: [slug, "access-review", sel], queryFn: () => api.get<AccessReview>(`${base}/access-reviews/${sel}`), enabled: !!sel });
  const refresh = () => { void qc.invalidateQueries({ queryKey: [slug, "access-reviews"] }); void qc.invalidateQueries({ queryKey: [slug, "access-review", sel] }); };
  const start = useMutation({ mutationFn: () => api.post<AccessReview>(`${base}/access-reviews`, { name: `Access review ${new Date().toISOString().slice(0, 10)}`, due_days: 14 }), onSuccess: (r) => { setSel(r.id); refresh(); } });
  const decide = useMutation({ mutationFn: ([id, d]: [string, "keep" | "revoke"]) => api.post(`${base}/access-reviews/${sel}/items/${id}/decide`, { decision: d }), onSuccess: refresh, onError: (e) => toast.error((e as Error).message) });
  const complete = useMutation({ mutationFn: () => api.post<AccessReview>(`${base}/access-reviews/${sel}/complete`), onSuccess: (r) => { toast.success(`Review sealed: ${r.revoke} revoked`); refresh(); } });
  if (!can("org:admin")) return <Empty icon={<ClipboardCheck className="size-5" />} title="Organisation admins run access reviews" />;
  const rv = detail.data;
  return (
    <div className="grid gap-6 xl:grid-cols-[340px_1fr]">
      <Card title="Campaigns" actions={<Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} loading={start.isPending} onClick={() => start.mutate()}>Start review</Button>} bodyClass="p-0">
        {q.isPending ? <Spinner /> : (q.data?.items ?? []).length === 0 ? <Empty icon={<ClipboardCheck className="size-5" />} title="No reviews yet" /> : (
          <ul>{q.data!.items.map((r) => (
            <li key={r.id}><button onClick={() => setSel(r.id)} className={`w-full border-b border-white/[0.04] px-4 py-3 text-start hover:bg-white/[0.03] ${sel === r.id ? "bg-white/[0.04]" : ""}`}>
              <div className="flex items-center gap-2 text-[13px] text-ink-100">{r.name}<Badge tone={r.status === "completed" ? "success" : "warning"} className="ms-auto">{r.status}</Badge></div>
              <div className="mt-1 h-1 overflow-hidden rounded bg-white/[0.06]"><div className="h-full bg-violet-400" style={{ width: `${r.total ? (100 * r.decided) / r.total : 0}%` }} /></div>
              <div className="mt-1 text-[11px] text-ink-500">{r.decided}/{r.total} decided · {r.revoke} to revoke · {timeAgo(r.created_at)}</div>
            </button></li>
          ))}</ul>
        )}
      <MoreButton q={q} /></Card>
      <Card title={rv?.name ?? "Select a review"} subtitle={rv ? "Nobody certifies their own access or a service account they own." : undefined}
        actions={rv?.status === "open" && <Button size="sm" variant="primary" icon={<ShieldCheck className="size-3.5" />} disabled={rv.decided < rv.total} loading={complete.isPending} onClick={() => complete.mutate()}>Complete and seal</Button>} bodyClass="p-0">
        {!sel ? <Empty icon={<ClipboardCheck className="size-5" />} title="Pick or start a campaign" /> : detail.isPending ? <Spinner /> : !rv ? null : (
          <>
            {rv.evidence_id && <div className="border-b border-white/[0.05] px-4 py-2 text-[12px] text-emerald-300">Sealed as evidence <Link className="underline" to={`/orgs/${slug}/evidence`}><Mono>{rv.evidence_id.slice(0, 8)}</Mono></Link></div>}
            {complete.error && <div className="p-3"><ErrorBox error={complete.error} /></div>}
            <table className="table-base">
              <thead><tr><th>Subject</th><th>Access</th><th>Last used</th><th>Decision</th></tr></thead>
              <tbody>
                {(rv.items ?? []).map((it) => (
                  <tr key={it.id}>
                    <td><div className="text-ink-100">{it.label}</div><div className="text-[11px] text-ink-500">{it.subject_kind.replace("_", " ")}</div></td>
                    <td><Mono className="text-[11.5px]">{it.access}</Mono></td>
                    <td className="text-xs text-ink-400">{timeAgo(it.last_used_at)}</td>
                    <td>
                      {rv.status === "open" ? (
                        <div className="flex gap-1">
                          <Button size="sm" variant={it.decision === "keep" ? "primary" : "ghost"} icon={<CheckCircle2 className="size-3.5" />} onClick={() => decide.mutate([it.id, "keep"])}>Keep</Button>
                          <Button size="sm" variant={it.decision === "revoke" ? "danger" : "ghost"} icon={<XCircle className="size-3.5" />} onClick={() => decide.mutate([it.id, "revoke"])}>Revoke</Button>
                        </div>
                      ) : <Badge tone={it.decision === "revoke" ? "danger" : "success"}>{it.decision}{it.applied ? " · applied" : ""}</Badge>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </Card>
    </div>
  );
}

/** Project/product settings and membership (CAP-PRJ-001/004). */
export function ProjectAdmin({ id, onClose }: { id: string | null; onClose: () => void }) {
  const { slug, base } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "project", id], queryFn: () => api.get<{ project: ProjectDetail; members: ProjectMember[] }>(`${base}/projects/${id}`), enabled: !!id });
  const members = useQuery({ queryKey: [slug, "members"], queryFn: () => api.get<Page<Member>>(`${base}/members`), enabled: !!id });
  const [add, setAdd] = useState({ user_id: "", role: "contributor" });
  const refresh = () => { void qc.invalidateQueries({ queryKey: [slug, "project", id] }); void qc.invalidateQueries({ queryKey: [slug, "projects"] }); };
  const patch = useMutation({ mutationFn: (b: Record<string, unknown>) => api.patch(`${base}/projects/${id}`, b), onSuccess: refresh, onError: (e) => toast.error((e as Error).message) });
  const put = useMutation({ mutationFn: () => api.put(`${base}/projects/${id}/members/${add.user_id}`, { role: add.role }), onSuccess: () => { setAdd({ user_id: "", role: "contributor" }); refresh(); } });
  const del = useMutation({ mutationFn: (uid: string) => api.del(`${base}/projects/${id}/members/${uid}`), onSuccess: refresh });
  const p = q.data?.project;
  return (
    <Modal open={!!id} onClose={onClose} title={p?.name ?? "Project"} subtitle={p ? `${p.kind ?? "project"} · ${p.access === "members" ? "members only" : "open to the organisation"}` : undefined} footer={<Button onClick={onClose}>Close</Button>}>
      {!p ? <Spinner /> : (
        <div className="space-y-5">
          <div className="grid grid-cols-2 gap-3">
            <label className="block"><span className="label">Kind</span><select className="input" value={p.kind ?? "project"} onChange={(e) => patch.mutate({ kind: e.target.value })}><option value="project">project</option><option value="product">product</option></select></label>
            <label className="block"><span className="label">Access</span><select className="input" value={p.access ?? "open"} onChange={(e) => patch.mutate({ access: e.target.value })}><option value="open">open</option><option value="members">members only</option></select></label>
          </div>
          <div>
            <span className="label">Members</span>
            <ul className="mt-1 divide-y divide-white/[0.05] rounded-lg border border-white/[0.07]">
              {(q.data?.members ?? []).length === 0 && <li className="px-3 py-2 text-[12px] text-ink-500">No project members. Open projects admit every organisation member their role allows.</li>}
              {(q.data?.members ?? []).map((m) => (
                <li key={m.user_id} className="flex items-center gap-2 px-3 py-2 text-[12.5px]"><span className="text-ink-100">{m.email}</span><Badge className="ms-auto" tone={m.role === "lead" ? "violet" : "neutral"}>{m.role}</Badge><button aria-label="Remove member" className="text-ink-500 hover:text-rose-300" onClick={() => del.mutate(m.user_id)}><Trash2 className="size-3.5" /></button></li>
              ))}
            </ul>
            <div className="mt-2 flex gap-2">
              <select className="input" value={add.user_id} onChange={(e) => setAdd({ ...add, user_id: e.target.value })}><option value="">Add a member…</option>{(members.data?.items ?? []).map((m) => <option key={m.user_id} value={m.user_id}>{m.email}</option>)}</select>
              <select className="input w-36" value={add.role} onChange={(e) => setAdd({ ...add, role: e.target.value })}>{["lead", "contributor", "viewer"].map((r) => <option key={r}>{r}</option>)}</select>
              <Button variant="primary" disabled={!add.user_id} loading={put.isPending} onClick={() => put.mutate()}>Add</Button>
            </div>
            {put.error && <div className="mt-2"><ErrorBox error={put.error} /></div>}
          </div>
          <div className="flex items-center justify-between rounded-lg border border-white/[0.07] px-3 py-2">
            <span className="text-[12.5px] text-ink-300">{p.archived_at ? `Archived ${dateTime(p.archived_at)}; no new changes or environments.` : "Archiving stops new changes and environments in this project."}</span>
            <Button size="sm" variant={p.archived_at ? "ghost" : "danger"} onClick={() => patch.mutate({ archived: !p.archived_at })}>{p.archived_at ? "Unarchive" : "Archive"}</Button>
          </div>
        </div>
      )}
    </Modal>
  );
}

/** Helps someone who lost their device and recovery codes (platform administrators). */
export function SecondFactorReset() {
  const [email, setEmail] = useState("");
  const [reason, setReason] = useState("");
  const m = useMutation({ mutationFn: () => api.post("/platform/second-factor/reset", { email, reason }), onSuccess: () => { toast.success("Second factor removed, sessions ended"); setEmail(""); setReason(""); } });
  return (
    <Card title="Lost second factor" subtitle="Removes someone's second factor and signs them out. Check first that it is really them who asks.">
      <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
        <label className="text-xs text-ink-300">Email<input className="input mt-1" type="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label className="min-w-64 flex-1 text-xs text-ink-300">Why, and how you checked<input className="input mt-1" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} /></label>
        <Button type="submit" variant="danger" loading={m.isPending} disabled={!email || !reason.trim()}>Remove second factor</Button>
      </form>
      {m.error && <div className="mt-3"><ErrorBox error={m.error} /></div>}
    </Card>
  );
}
