import { Building2, FileKey2, KeyRound, Library, Plus, RefreshCcw, UserRoundCheck } from "lucide-react";
import { useState, type ReactNode } from "react";
import { api, ApiError } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { roleLines, roleMap } from "@/lib/groupRoles";
import { useOrg } from "@/lib/org";
import { FormModal, list, Loaded, opt, useAct, useGet, who, type Field, type Values } from "./kit";
import { Modal } from "./Modal";
import { useStoredSecret } from "./ConnectionTest";
import { Badge, Button, Card, CopyButton, Empty, ErrorBox, KV, Mono, Spinner } from "./ui";

// How people of this organization sign in with their own identity provider. Administrators see it;
// only an owner changes it, because whoever picks the provider can have it say they are anyone.

const ROLES = ["admin", "operator", "approver", "developer", "auditor", "viewer"].map((r) => ({ value: r, label: r }));

type Common = { group_roles: Record<string, string>; default_role: string; jit: boolean; enabled: boolean; updated_by?: string; updated_at?: string };
type Oidc = Common & { issuer: string; client_id: string; client_secret_ref: string; scopes: string[]; groups_claim: string; allowed_domains: string[] };
type Saml = Common & { idp_metadata: string; idp_entity_id: string; email_attribute: string; name_attribute: string; groups_attribute: string; allowed_domains: string[] };
type Ldap = Common & {
  url: string; start_tls: boolean; ca_cert: string; bind_dn: string; bind_password_ref: string; user_base_dn: string; user_filter: string; email_attr: string; name_attr: string;
  group_base_dn: string; group_filter: string; group_name_attr: string;
};

const yes = (b?: boolean) => (b ? "true" : "");
const missing = (e: unknown) => e instanceof ApiError && e.status === 404;

function accessFields(c: Common | undefined, domains?: string[]): Field[] {
  return [
    { name: "group_roles", label: "Groups and their roles", type: "textarea", rows: 4, placeholder: "platform-ops = operator", initial: roleLines(c?.group_roles), hint: "One per line: group = role. People in several groups get the most powerful role. No provider can make an owner." },
    { name: "default_role", label: "Role without a mapped group", type: "select", placeholder: "Refuse the sign-in", options: ROLES, initial: c?.default_role },
    ...(domains ? [{ name: "allowed_domains", label: "Allowed email domains", placeholder: "example.com", initial: domains.join(", "), hint: "Separated by commas. Empty allows every domain." }] : []),
    { name: "jit", label: "Create an account at the first sign-in", type: "checkbox", initial: yes(c?.jit ?? true), hint: "Off: only existing members can sign in this way." },
    { name: "enabled", label: "People can sign in this way", type: "checkbox", initial: yes(c?.enabled ?? true) },
  ];
}
const access = (v: Values) => ({ group_roles: roleMap(v.group_roles), default_role: v.default_role, jit: v.jit === "true", enabled: v.enabled === "true" });

function accessRows(c: Common, domains?: string[]): [ReactNode, ReactNode][] {
  const groups = Object.entries(c.group_roles ?? {});
  return [
    ["Groups", groups.length ? <div key="g" className="space-y-1">{groups.map(([g, r]) => <div key={g}><Mono>{g}</Mono> <Badge>{r}</Badge></div>)}</div> : "none mapped"],
    ["Without a mapped group", c.default_role ? <Badge key="d">{c.default_role}</Badge> : "refused"],
    ...(domains ? [["Email domains", domains.length ? domains.join(", ") : "all"] as [ReactNode, ReactNode]] : []),
    ["New people", c.jit ? "get an account at the first sign-in" : "must be members already"],
    ["Changed", `${timeAgo(c.updated_at)} by ${who(c.updated_by)}`],
  ];
}

const Copyable = ({ value }: { value: string }) => <span className="flex items-center gap-1"><Mono className="break-all">{value}</Mono><CopyButton value={value} /></span>;
const state = (c: Common) => <Badge tone={c.enabled ? "success" : "neutral"} dot={c.enabled}>{c.enabled ? "on" : "off"}</Badge>;

/** One way to sign in: what is set, or that nothing is. */
function Provider<T>({ title, icon, subtitle, path, none, children, actions }: {
  title: string; icon: ReactNode; subtitle: string; path: string; none: string; children: (data: T) => ReactNode; actions: (data?: T) => ReactNode;
}) {
  const q = useGet<T>(path);
  const unset = missing(q.error);
  return (
    <Card title={<span className="flex items-center gap-2">{icon}{title}</span>} subtitle={subtitle} actions={q.isPending ? null : actions(unset ? undefined : q.data)}>
      {q.isPending ? <Spinner /> : unset ? <Empty title="Not set up">{none}</Empty> : q.error ? <ErrorBox error={q.error} /> : children(q.data as T)}
    </Card>
  );
}

export function SignInSettings() {
  const { org, can } = useOrg();
  if (!can("org:admin")) return <Empty icon={<FileKey2 className="size-5" />} title="Only administrators see how this organization signs in" />;
  const owner = org?.role === "owner";
  return (
    <div className="space-y-6">
      {!owner && <p className="text-[13px] text-ink-400">Only an owner can change the sign-in providers. Provisioning tokens and the directory check are open to administrators.</p>}
      <div className="grid gap-6 xl:grid-cols-2">
        <OidcCard owner={owner} />
        <SamlCard owner={owner} />
      </div>
      <LdapCard owner={owner} />
      <ScimCard />
    </div>
  );
}

function OidcCard({ owner }: { owner: boolean }) {
  const { slug } = useOrg();
  const store = useStoredSecret(slug);
  const [form, setForm] = useState<{ c?: Oidc } | null>(null);
  const c = form?.c;
  const redirect = `${window.location.origin}/api/v1/auth/oidc/callback`;
  return (
    <>
      <Provider<{ sso: Oidc; callback_url: string }> title="OpenID Connect" icon={<KeyRound className="size-4 text-aether-300" />} path="/sso"
        subtitle="Keycloak, Okta, Microsoft Entra ID, Google and others." none="People sign in with an email address and a password."
        actions={(d) => owner && <Button size="sm" onClick={() => setForm({ c: d?.sso })}>{d ? "Change" : "Set up"}</Button>}>
        {({ sso, callback_url }) => <KV items={[["State", state(sso)], ["Issuer", <Mono key="i" className="break-all">{sso.issuer}</Mono>], ["Client", <Mono key="c">{sso.client_id}</Mono>], ["Redirect address", <Copyable key="r" value={callback_url} />], ["Groups claim", <Mono key="g">{sso.groups_claim}</Mono>], ...accessRows(sso, sso.allowed_domains)]} />}
      </Provider>
      {form && (
        <FormModal title="OpenID Connect" submit="Save" done="Sign-in settings saved" onClose={() => setForm(null)}
          subtitle={<>Register a confidential client in your provider with this redirect address: <Mono className="break-all">{redirect}</Mono>. Behind a proxy, use the address this card shows after saving.</>}
          fields={[
            { name: "issuer", label: "Issuer address", required: true, placeholder: "https://keycloak.example.com/realms/acme", initial: c?.issuer },
            { name: "client_id", label: "Client ID", required: true, initial: c?.client_id },
            { name: "secret", label: "Client secret", type: "password", hint: c ? "Empty keeps the stored one." : "Stored encrypted. Leave it empty to use a reference instead." },
            { name: "client_secret_ref", label: "Or a secret reference", placeholder: "vault:kv/sso#secret", initial: c?.client_secret_ref },
            { name: "scopes", label: "Scopes", initial: (c?.scopes ?? ["openid", "email", "profile"]).join(", ") },
            { name: "groups_claim", label: "Claim that holds the groups", initial: c?.groups_claim ?? "groups" },
            ...accessFields(c, c?.allowed_domains ?? []),
          ]}
          onSubmit={async (v, base) => api.put(`${base}/sso`, {
            issuer: v.issuer, client_id: v.client_id, client_secret_ref: v.secret ? await store("oidc-secret", v.secret) : v.client_secret_ref,
            scopes: list(v.scopes), groups_claim: v.groups_claim, allowed_domains: list(v.allowed_domains), ...access(v),
          })} />
      )}
    </>
  );
}

function SamlCard({ owner }: { owner: boolean }) {
  const { act, busy } = useAct();
  const { slug } = useOrg();
  const [form, setForm] = useState<{ c?: Saml } | null>(null);
  const [removing, setRemoving] = useState(false);
  const c = form?.c;
  const origin = `${window.location.origin}/api/v1/auth/saml/${slug}`;
  return (
    <>
      <Provider<{ saml: Saml; service_provider: { entity_id: string; acs_url: string } }> title="SAML" icon={<Building2 className="size-4 text-aether-300" />} path="/sso/saml"
        subtitle="ADFS, Shibboleth and other SAML 2.0 providers." none="Set it up when your provider does not speak OpenID Connect."
        actions={(d) => owner && <div className="flex gap-2">{d && <Button size="sm" variant="ghost" onClick={() => setRemoving(true)}>Remove</Button>}<Button size="sm" onClick={() => setForm({ c: d?.saml })}>{d ? "Change" : "Set up"}</Button></div>}>
        {({ saml, service_provider: sp }) => <KV items={[["State", state(saml)], ["Provider", <Mono key="i" className="break-all">{saml.idp_entity_id}</Mono>], ["Our entity ID", <Copyable key="e" value={sp.entity_id} />], ["Reply address (ACS)", <Copyable key="a" value={sp.acs_url} />],
          ["Attributes", <Mono key="m">{[saml.email_attribute, saml.name_attribute, saml.groups_attribute].join(", ")}</Mono>], ...accessRows(saml, saml.allowed_domains)]} />}
      </Provider>
      {form && (
        <FormModal title="SAML" submit="Save" done="Sign-in settings saved" onClose={() => setForm(null)}
          subtitle={<>Give your provider our metadata: <Mono className="break-all">{origin}/metadata</Mono>. It is served once these settings are saved.</>}
          fields={[
            { name: "idp_metadata", label: "Provider metadata (XML)", type: "textarea", rows: 6, required: true, initial: c?.idp_metadata, hint: "Paste the metadata document your provider publishes. Its certificate decides which answers are trusted." },
            { name: "email_attribute", label: "Attribute with the email address", initial: c?.email_attribute ?? "mail" },
            { name: "name_attribute", label: "Attribute with the name", initial: c?.name_attribute ?? "cn" },
            { name: "groups_attribute", label: "Attribute with the groups", initial: c?.groups_attribute ?? "groups" },
            ...accessFields(c, c?.allowed_domains ?? []),
          ]}
          onSubmit={(v, base) => api.put(`${base}/sso/saml`, { idp_metadata: v.idp_metadata, email_attribute: v.email_attribute, name_attribute: v.name_attribute, groups_attribute: v.groups_attribute, allowed_domains: list(v.allowed_domains), ...access(v) })} />
      )}
      <Modal open={removing} onClose={() => setRemoving(false)} title="Remove SAML sign-in?" subtitle="People who sign in this way need another way in. Their accounts and roles stay."
        footer={<><Button variant="ghost" onClick={() => setRemoving(false)}>Cancel</Button><Button variant="danger" loading={busy === "remove"} onClick={() => void act("remove", (base) => api.del(`${base}/sso/saml`), "SAML sign-in removed").then(() => setRemoving(false))}>Remove SAML</Button></>}>
        <p className="text-[13px] text-ink-300">To stop it only for a while, choose Change and untick “People can sign in this way”.</p>
      </Modal>
    </>
  );
}

function LdapCard({ owner }: { owner: boolean }) {
  const { slug } = useOrg();
  const store = useStoredSecret(slug);
  const [form, setForm] = useState<{ c?: Ldap } | null>(null);
  const [checking, setChecking] = useState(false);
  const [moving, setMoving] = useState(false);
  const c = form?.c;
  return (
    <>
      <Provider<{ ldap: Ldap }> title="Company directory (LDAP)" icon={<Library className="size-4 text-aether-300" />} path="/ldap"
        subtitle="Active Directory, OpenLDAP and others. People use their directory user name and password." none="Connect a directory when you have no single sign-on provider."
        actions={(d) => <div className="flex flex-wrap gap-2">
          {d && <Button size="sm" variant="ghost" icon={<UserRoundCheck className="size-3.5" />} onClick={() => setChecking(true)}>Check a person</Button>}
          {d && <Button size="sm" variant="ghost" icon={<RefreshCcw className="size-3.5" />} onClick={() => setMoving(true)}>Bring in everyone</Button>}
          {owner && <Button size="sm" onClick={() => setForm({ c: d?.ldap })}>{d ? "Change" : "Set up"}</Button>}
        </div>}>
        {({ ldap }) => <KV items={[["State", state(ldap)], ["Server", <Mono key="u">{ldap.url}{ldap.start_tls ? " (StartTLS)" : ""}</Mono>], ["Reads as", <Mono key="b">{ldap.bind_dn}</Mono>], ["People", <Mono key="p">{ldap.user_base_dn}</Mono>], ["Groups under", ldap.group_base_dn ? <Mono key="g">{ldap.group_base_dn}</Mono> : "memberOf only"], ...accessRows(ldap)]} />}
      </Provider>
      {form && (
        <FormModal title="Company directory (LDAP)" submit="Save" done="Sign-in settings saved" onClose={() => setForm(null)} subtitle="Use a read-only service account. The control plane must be able to reach the server."
          fields={[
            { name: "url", label: "Server address", required: true, placeholder: "ldaps://ldap.example.com", initial: c?.url },
            { name: "start_tls", label: "Encrypt with StartTLS", type: "checkbox", initial: yes(c?.start_tls), hint: "For ldap:// addresses. Passwords are never sent unencrypted over a network." },
            { name: "ca_cert", label: "CA certificate (PEM), when it is your own", type: "textarea", rows: 3, initial: c?.ca_cert },
            { name: "bind_dn", label: "Service account DN", required: true, placeholder: "cn=aetherion,ou=system,dc=example,dc=com", initial: c?.bind_dn },
            { name: "secret", label: "Service account password", type: "password", hint: c ? "Empty keeps the stored one." : "Stored encrypted. Leave it empty to use a reference instead." },
            { name: "bind_password_ref", label: "Or a secret reference", placeholder: "vault:kv/ldap#password", initial: c?.bind_password_ref },
            { name: "user_base_dn", label: "Where people are", required: true, placeholder: "ou=people,dc=example,dc=com", initial: c?.user_base_dn },
            { name: "user_filter", label: "Filter that finds a person", initial: c?.user_filter, hint: "{login} stands for what they type. Empty matches uid or mail." },
            { name: "email_attr", label: "Attribute with the email address", initial: c?.email_attr ?? "mail" },
            { name: "name_attr", label: "Attribute with the name", initial: c?.name_attr ?? "cn" },
            { name: "group_base_dn", label: "Where groups are", placeholder: "ou=groups,dc=example,dc=com", initial: c?.group_base_dn },
            { name: "group_filter", label: "Filter that finds a person's groups", initial: c?.group_filter, hint: "{dn} and {uid} stand for the person. Empty uses the usual group types." },
            { name: "group_name_attr", label: "Attribute with the group name", initial: c?.group_name_attr ?? "cn" },
            ...accessFields(c),
          ]}
          onSubmit={async (v, base) => api.put(`${base}/ldap`, {
            url: v.url, start_tls: v.start_tls === "true", ca_cert: v.ca_cert, bind_dn: v.bind_dn, bind_password_ref: v.secret ? await store("ldap-password", v.secret) : v.bind_password_ref,
            user_base_dn: v.user_base_dn, user_filter: v.user_filter, email_attr: v.email_attr, name_attr: v.name_attr, group_base_dn: v.group_base_dn, group_filter: v.group_filter, group_name_attr: v.group_name_attr, ...access(v),
          })} />
      )}
      {checking && <CheckPerson onClose={() => setChecking(false)} />}
      {moving && <BringIn onClose={() => setMoving(false)} />}
    </>
  );
}

type Person = { dn: string; email: string; name: string; groups: string[] | null; role: string };

function CheckPerson({ onClose }: { onClose: () => void }) {
  const { base } = useOrg();
  const [login, setLogin] = useState("");
  const [r, setR] = useState<{ user?: Person; error?: unknown }>({});
  const [busy, setBusy] = useState(false);
  const look = async () => {
    setBusy(true);
    try { setR(await api.post<{ user: Person }>(`${base}/ldap/test`, { login: login.trim() })); } catch (error) { setR({ error }); } finally { setBusy(false); }
  };
  return (
    <Modal open onClose={onClose} title="Check a person" subtitle="Shows what the directory says about someone and the role they would get. No password is needed and nothing changes.">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void look(); }}>
        <div className="flex items-end gap-2"><label className="block flex-1"><span className="label">User name or email</span><input className="input" required value={login} onChange={(e) => setLogin(e.target.value)} /></label><Button type="submit" variant="primary" loading={busy}>Look up</Button></div>
        {r.error ? <ErrorBox error={r.error} /> : null}
        {r.user && <KV items={[["Name", r.user.name], ["Email", r.user.email || "none: this person cannot sign in"], ["Entry", <Mono key="d" className="break-all">{r.user.dn}</Mono>], ["Groups", r.user.groups?.length ? r.user.groups.join(", ") : "none"], ["Role", r.user.role ? <Badge key="r">{r.user.role}</Badge> : "none: the sign-in would be refused"]]} />}
      </form>
    </Modal>
  );
}

type Entry = { email: string; name: string; dn?: string; role?: string; current_role?: string; action: string };
type Plan = { dry_run: boolean; entries: Entry[]; counts: Record<string, number>; truncated: boolean };
const ACTIONS: Record<string, [string, "success" | "warning" | "danger" | "neutral"]> = {
  create: ["joins", "success"], update_role: ["role changes", "warning"], removed: ["is removed", "danger"], unchanged: ["stays as is", "neutral"], owner_kept: ["owner, stays", "neutral"],
  no_access: ["no mapped group", "neutral"], ambiguous: ["several entries share the email", "warning"], no_email: ["no email address", "warning"], not_in_directory: ["not in the directory, stays", "neutral"],
};
const CHANGES = ["create", "update_role", "removed"];

/** Plans first. The server reads the directory again when applying; changing the option throws the plan away. */
function BringIn({ onClose }: { onClose: () => void }) {
  const { act, busy } = useAct();
  const [remove, setRemove] = useState(false);
  const [plan, setPlan] = useState<Plan | null>(null);
  const run = (dry: boolean) => act(dry ? "plan" : "apply", (base) => api.post<Plan>(`${base}/ldap/migrate`, { dry_run: dry, remove_unmatched: remove }), dry ? undefined : "Members updated from the directory").then((p) => { if (p) setPlan(p); });
  const changes = plan ? CHANGES.reduce((n, a) => n + (plan.counts[a] ?? 0), 0) : 0;
  const order = (e: Entry) => (CHANGES.includes(e.action) ? 0 : 1);
  return (
    <Modal open wide onClose={onClose} title="Bring in everyone from the directory" subtitle="Compares the directory with your members and shows the difference before anything changes."
      footer={<><Button variant="ghost" onClick={onClose}>Close</Button><Button loading={busy === "plan"} onClick={() => void run(true)}>{plan ? "Compare again" : "Compare"}</Button>
        {plan?.dry_run && changes > 0 && <Button variant={remove ? "danger" : "primary"} loading={busy === "apply"} onClick={() => void run(false)}>Apply {changes} {changes === 1 ? "change" : "changes"}</Button>}</>}>
      <div className="space-y-4">
        <label className="flex items-start gap-2 text-[13px] text-ink-200"><input type="checkbox" className="mt-0.5" checked={remove} onChange={(e) => { setRemove(e.target.checked); setPlan(null); }} />
          <span>Remove members the directory does not list<span className="block text-xs text-ink-500">Never an owner and never you. Their open sessions are not ended by this; end them under Sessions.</span></span></label>
        {plan && <>
          <p role="status" className="text-[13px] text-ink-200">{plan.dry_run ? (changes ? "Nothing has changed yet. The directory is read again when you apply." : "Your members already match the directory.") : "Done. This is what was changed."}{plan.truncated && " Only the first 5,000 people were read."}</p>
          <div className="max-h-80 overflow-auto" tabIndex={0} role="region" aria-label="Difference to the directory"><table className="table-base"><thead><tr><th>Person</th><th>What happens</th><th>Role now</th><th>Role from groups</th></tr></thead>
            <tbody>{[...plan.entries].sort((a, b) => order(a) - order(b)).slice(0, 500).map((e, i) => {
              const [label, tone] = ACTIONS[e.action] ?? [e.action, "neutral"];
              return <tr key={`${e.email}${e.dn ?? ""}${i}`}><td><div className="text-ink-100">{e.name || e.email}</div><div className="text-xs text-ink-500">{e.email || e.dn}</div></td><td><Badge tone={tone}>{label}</Badge></td><td>{e.current_role || "—"}</td><td>{e.role || "—"}</td></tr>;
            })}</tbody></table></div>
          {plan.entries.length > 500 && <p className="text-xs text-ink-500">500 of {plan.entries.length.toLocaleString()} people shown, those that change first.</p>}
        </>}
      </div>
    </Modal>
  );
}

type Scim = { id: string; name: string; created_by: string; created_at: string; last_used_at?: string; revoked_at?: string };

function ScimCard() {
  const q = useGet<{ items: Scim[]; scim_base_url: string }>("/scim-tokens");
  const { act, busy } = useAct();
  const [adding, setAdding] = useState(false);
  const [made, setMade] = useState<{ token: string; scim_base_url: string } | null>(null);
  return (
    <Card title={<span className="flex items-center gap-2"><UserRoundCheck className="size-4 text-aether-300" />Automatic accounts (SCIM)</span>} bodyClass="p-0"
      subtitle="Your provider creates, changes and removes accounts as people join, move and leave."
      actions={<Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>New provisioning token</Button>}>
      {q.data && <div className="flex flex-wrap items-center gap-2 border-b border-white/[0.05] px-4 py-3 text-[13px] text-ink-300">Address for your provider: <Copyable value={q.data.scim_base_url} /></div>}
      <Loaded q={q} empty="No provisioning tokens" hint="Create one and give it to your provider with the address above. Someone switched off there then loses access here at once.">{(items) => (
        <table className="table-base"><thead><tr><th>Name</th><th>Created</th><th>Last used</th><th>State</th><th /></tr></thead>
          <tbody>{items.map((t) => (
            <tr key={t.id}><td className="text-ink-100">{t.name}</td><td>{dateTime(t.created_at)} by {who(t.created_by)}</td><td>{t.last_used_at ? timeAgo(t.last_used_at) : "never"}</td>
              <td>{t.revoked_at ? <Badge>revoked</Badge> : <Badge tone="success" dot>active</Badge>}</td>
              <td className="text-end">{!t.revoked_at && <Button size="sm" variant="ghost" loading={busy === t.id} onClick={() => void act(t.id, (base) => api.del(`${base}/scim-tokens/${t.id}`), "Token revoked")}>Revoke</Button>}</td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {adding && <FormModal title="New provisioning token" onClose={() => setAdding(false)} fields={[{ name: "name", label: "Name", required: true, placeholder: "okta" }]}
        onSubmit={async (v, base) => setMade(await api.post<{ token: string; scim_base_url: string }>(`${base}/scim-tokens`, { name: opt(v.name) }))} />}
      <Modal open={!!made} onClose={() => setMade(null)} title="Provisioning token" subtitle="Copy it now. It will not be shown again." footer={<Button variant="primary" onClick={() => setMade(null)}>Done</Button>}>
        {made && <KV items={[["Address", <Copyable key="a" value={made.scim_base_url} />], ["Token", <Copyable key="t" value={made.token} />]]} />}
      </Modal>
    </Card>
  );
}
