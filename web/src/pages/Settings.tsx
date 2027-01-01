import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Building2, ClipboardCheck, FolderKanban, KeyRound, Laptop, Lock, LogIn, Plus, Settings as SettingsIcon, Trash2, Users } from "lucide-react";
import { useState, type ReactNode } from "react";
import { useSearchParams } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { useAuth } from "@/lib/auth";
import { useOrg } from "@/lib/org";
import type { Member, Page, ProjectDetail, Token } from "@/lib/types";
import { AccessReviewsPanel, MemberActions, OrgSettingsPanel, PasswordPanel, SecondFactorReset, ProjectAdmin, SecretGrantsPanel, ServiceAccountsPanel, SessionsPanel } from "@/components/AdminPanels";
import { UpdatesPanel } from "@/components/UpdatesPanel";
import { SignInSettings } from "@/components/SignInSettings";
import { SecondFactorPanel } from "@/components/SecondFactor";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, CopyButton, Empty, ErrorBox, Mono, PageHeader, Spinner, Tabs } from "@/components/ui";

type Tab = "org" | "signin" | "members" | "service" | "tokens" | "projects" | "sessions" | "reviews" | "secrets";

const tabLabel = (icon: ReactNode, text: string) => <span className="flex items-center gap-1.5">{icon}{text}</span>;

export default function SettingsPage() {
  const [sp, setSp] = useSearchParams();
  const tab = (sp.get("tab") ?? "members") as Tab;
  const setTab = (t: Tab) => setSp({ tab: t }, { replace: true });
  const { can } = useOrg();
  const { me } = useAuth();
  const platformAdmin = me?.user.platform_admin ?? false;
  return (
    <div className="space-y-6">
      <PageHeader icon={<SettingsIcon className="size-5" />} title="Settings" subtitle="Organisation guardrails, people, single sign-on, service accounts, tokens, projects, sessions and access reviews." />
      <Tabs value={tab} onChange={setTab} tabs={[
        { id: "org", label: tabLabel(<Building2 className="size-3.5" />, "Organisation") },
        { id: "members", label: tabLabel(<Users className="size-3.5" />, "Members") },
        ...(can("org:admin") ? [{ id: "signin" as const, label: tabLabel(<LogIn className="size-3.5" />, "Single sign-on") }] : []),
        { id: "service", label: tabLabel(<Bot className="size-3.5" />, "Service accounts") },
        { id: "tokens", label: tabLabel(<KeyRound className="size-3.5" />, "API tokens") },
        { id: "projects", label: tabLabel(<FolderKanban className="size-3.5" />, "Projects") },
        { id: "sessions", label: tabLabel(<Laptop className="size-3.5" />, "Sign-in and sessions") },
        { id: "reviews", label: tabLabel(<ClipboardCheck className="size-3.5" />, "Access reviews") },
        ...(platformAdmin ? [{ id: "secrets" as const, label: tabLabel(<Lock className="size-3.5" />, "Platform") }] : []),
      ]} />
      {tab === "org" && <OrgSettingsPanel />}
      {tab === "members" && <Members />}
      {tab === "signin" && <SignInSettings />}
      {tab === "service" && <ServiceAccountsPanel />}
      {tab === "tokens" && <Tokens />}
      {tab === "projects" && <Projects />}
      {tab === "sessions" && <><PasswordPanel /><SecondFactorPanel /><SessionsPanel /></>}
      {tab === "reviews" && <AccessReviewsPanel />}
      {tab === "secrets" && platformAdmin && <><UpdatesPanel /><SecretGrantsPanel /><SecondFactorReset /></>}
    </div>
  );
}

function Members() {
  const { slug, can } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "members"], queryFn: () => api.get<Page<Member> & { roles: string[] }>(`/orgs/${slug}/members`) });
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ email: "", display_name: "", role: "viewer", password: "" });
  const add = useMutation({
    mutationFn: () => api.post(`/orgs/${slug}/members`, f),
    onSuccess: () => { toast.success("Member added"); setOpen(false); void qc.invalidateQueries({ queryKey: [slug, "members"] }); },
  });
  return (
    <Card title="Members" subtitle="Deny-by-default RBAC. Roles: owner, admin, operator, developer, approver, viewer, auditor." actions={can("members:manage") && <Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setOpen(true)}>Add member</Button>} bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : (
        <table className="table-base">
          <thead><tr><th>User</th><th>Role</th><th>Joined</th><th /></tr></thead>
          <tbody>
            {q.data.items.map((m) => (
              <tr key={m.user_id}>
                <td><div className="text-ink-100">{m.display_name || m.email}</div><div className="text-xs text-ink-500">{m.email}</div></td>
                <td><Badge tone={m.role === "owner" || m.role === "admin" ? "violet" : m.role === "approver" ? "warning" : "neutral"}>{m.role}</Badge></td>
                <td className="text-xs text-ink-400">{dateTime(m.created_at)}</td>
                <td><MemberActions m={m} roles={q.data.roles} members={q.data.items} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <Modal open={open} onClose={() => setOpen(false)} title="Add member" subtitle="Creates the user if needed, then grants the role in this organization." footer={<><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" loading={add.isPending} onClick={() => add.mutate()}>Add</Button></>}>
        <div className="space-y-4">
          <label className="block"><span className="label">Email</span><input className="input" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} /></label>
          <label className="block"><span className="label">Display name</span><input className="input" value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} /></label>
          <label className="block"><span className="label">Role</span><select className="input" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{(q.data?.roles ?? []).map((r) => <option key={r}>{r}</option>)}</select></label>
          <label className="block"><span className="label">Initial password (new users, ≥12 chars)</span><input className="input" type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} autoComplete="new-password" /></label>
          {add.error && <ErrorBox error={add.error} />}
        </div>
      </Modal>
    </Card>
  );
}

function Tokens() {
  const { slug, can } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "tokens"], queryFn: () => api.get<Page<Token>>(`/orgs/${slug}/tokens`) });
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState("read");
  const [ttl, setTtl] = useState(30);
  const [created, setCreated] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => api.post<{ token: string }>(`/orgs/${slug}/tokens`, { name, scopes: scopes.split(/[\s,]+/).filter(Boolean), ttl_days: ttl }),
    onSuccess: (r) => { setCreated(r.token); void qc.invalidateQueries({ queryKey: [slug, "tokens"] }); },
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api.del(`/orgs/${slug}/tokens/${id}`),
    onSuccess: () => { toast.success("Token revoked"); void qc.invalidateQueries({ queryKey: [slug, "tokens"] }); },
  });
  const close = () => { setOpen(false); setCreated(null); setName(""); };
  return (
    <Card title="API tokens" subtitle="Scoped tokens for automation and the aeth CLI. Shown once; stored as a hash." actions={can("token:manage") && <Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setOpen(true)}>New token</Button>} bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : q.data.items.length === 0 ? <Empty icon={<KeyRound className="size-5" />} title="No tokens" /> : (
        <table className="table-base">
          <thead><tr><th>Name</th><th>Scopes</th><th>Created</th><th>Expires</th><th>Last used</th><th /></tr></thead>
          <tbody>
            {q.data.items.map((t) => (
              <tr key={t.id}>
                <td className="text-ink-100">{t.name}</td>
                <td><div className="flex flex-wrap gap-1">{t.scopes.map((s) => <Badge key={s}>{s}</Badge>)}</div></td>
                <td className="text-xs text-ink-400">{timeAgo(t.created_at)}</td>
                <td className="text-xs text-ink-400">{t.expires_at ? dateTime(t.expires_at) : "never"}</td>
                <td className="text-xs text-ink-400">{timeAgo(t.last_used_at)}</td>
                <td className="text-end">{can("token:manage") && <Button size="sm" variant="ghost" icon={<Trash2 className="size-3.5" />} onClick={() => revoke.mutate(t.id)}>Revoke</Button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <Modal open={open} onClose={close} title="New API token" footer={created ? <Button variant="primary" onClick={close}>Done</Button> : <><Button variant="ghost" onClick={close}>Cancel</Button><Button variant="primary" disabled={!name} loading={create.isPending} onClick={() => create.mutate()}>Create</Button></>}>
        {created ? (
          <div className="space-y-3">
            <p className="text-[13px] text-amber-200">Copy this token now. It will not be shown again.</p>
            <div className="flex items-center gap-2 rounded-lg border border-white/10 bg-ink-950 p-3"><Mono className="flex-1 break-all text-ink-100">{created}</Mono><CopyButton value={created} /></div>
            <Mono className="block text-[11px] text-ink-500">aeth login --token {"<token>"}</Mono>
          </div>
        ) : (
          <div className="space-y-4">
            <label className="block"><span className="label">Name</span><input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="ci-pipeline" /></label>
            <label className="block"><span className="label">Scopes</span><input className="input font-mono" value={scopes} onChange={(e) => setScopes(e.target.value)} /><span className="mt-1 block text-[11px] text-ink-500">read · * · res:* · or individual permissions like change:create</span></label>
            <label className="block"><span className="label">Lifetime (days)</span><input className="input" type="number" min={1} max={365} value={ttl} onChange={(e) => setTtl(Number(e.target.value))} /></label>
            {create.error && <ErrorBox error={create.error} />}
          </div>
        )}
      </Modal>
    </Card>
  );
}

function Projects() {
  const { slug, can } = useOrg();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: [slug, "projects"], queryFn: () => api.get<Page<ProjectDetail>>(`/orgs/${slug}/projects`) });
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ slug: "", name: "", description: "" });
  const [sel, setSel] = useState<string | null>(null);
  const add = useMutation({
    mutationFn: () => api.post(`/orgs/${slug}/projects`, f),
    onSuccess: () => { toast.success("Project created"); setOpen(false); void qc.invalidateQueries({ queryKey: [slug, "projects"] }); },
  });
  return (
    <Card title="Projects" actions={can("project:write") && <Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setOpen(true)}>New project</Button>} bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : (
        <table className="table-base">
          <thead><tr><th>Project</th><th>Slug</th><th>Kind</th><th>Access</th><th>Owner</th><th>Created</th></tr></thead>
          <tbody>
            {q.data.items.map((p) => (
              <tr key={p.id} className="cursor-pointer" onClick={() => setSel(p.id)}><td><div className="text-ink-100">{p.name}{p.archived_at && <Badge className="ms-2">archived</Badge>}</div><div className="text-xs text-ink-500">{p.description}</div></td><td><Mono>{p.slug}</Mono></td><td><Badge tone={p.kind === "product" ? "violet" : "neutral"}>{p.kind ?? "project"}</Badge></td><td className="text-xs text-ink-400">{p.access === "members" ? "members only" : "open"}</td><td className="text-xs text-ink-400">{p.owner_ref}</td><td className="text-xs text-ink-400">{dateTime(p.created_at)}</td></tr>
            ))}
          </tbody>
        </table>
      )}
      <ProjectAdmin id={sel} onClose={() => setSel(null)} />
      <Modal open={open} onClose={() => setOpen(false)} title="New project" footer={<><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" loading={add.isPending} onClick={() => add.mutate()}>Create</Button></>}>
        <div className="space-y-4">
          <label className="block"><span className="label">Name</span><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value, slug: f.slug || "" })} /></label>
          <label className="block"><span className="label">Slug</span><input className="input font-mono" value={f.slug} onChange={(e) => setF({ ...f, slug: e.target.value })} placeholder="lowercase-with-dashes" /></label>
          <label className="block"><span className="label">Description</span><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></label>
          {add.error && <ErrorBox error={add.error} />}
        </div>
      </Modal>
    </Card>
  );
}
