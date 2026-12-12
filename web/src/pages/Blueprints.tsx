import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, BadgeCheck, FilePlus2, Fingerprint, FlaskConical, KeyRound, Package, Pencil, Rocket, ShieldAlert, ShieldCheck, Stamp } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { toast } from "sonner";
import { api, request } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Blueprint, BlueprintSpec, BlueprintTest, BlueprintValidation, BlueprintVerification, Connection, Page, SigningKey } from "@/lib/types";
import { Modal } from "@/components/Modal";
import { ResourceDag, type DagNode } from "@/components/ResourceDag";
import { Badge, Button, Card, cx, Empty, ErrorBox, Hash, JsonView, KV, Mono, PageHeader, Spinner, StatusBadge, Tabs } from "@/components/ui";
import { InstallModal } from "./Environments";

export function specNodes(spec?: BlueprintSpec, order?: string[]): DagNode[] {
  if (!spec) return [];
  const prov = Object.fromEntries(spec.bindings.map((b) => [b.name, b.provider]));
  const idx = new Map((order ?? spec.resources.map((r) => r.id)).map((id, i) => [id, i]));
  return [...spec.resources]
    .sort((a, b) => (idx.get(a.id) ?? 0) - (idx.get(b.id) ?? 0))
    .map((r) => ({ id: r.id, title: r.title, operation: r.operation, provider: prov[r.binding], dependsOn: r.depends_on ?? [], teardown: r.teardown?.operation ?? null }));
}

export default function Blueprints() {
  const { slug, base, can } = useOrg();
  const { id } = useParams();
  const navigate = useNavigate();
  const [sp, setSp] = useSearchParams();
  const list = useQuery({ queryKey: [slug, "blueprints"], queryFn: () => api.get<Page<Blueprint>>(`/orgs/${slug}/blueprints`) });
  const groups = useMemo(() => {
    const m = new Map<string, Blueprint[]>();
    for (const b of list.data?.items ?? []) m.set(b.name, [...(m.get(b.name) ?? []), b]);
    return [...m.entries()];
  }, [list.data]);
  const selected = id ?? groups[0]?.[1][0]?.id;
  const editor = sp.get("new") === "1";
  const setEditor = (v: boolean) => {
    const n = new URLSearchParams(sp);
    if (v) n.set("new", "1");
    else n.delete("new");
    setSp(n, { replace: true });
  };

  return (
    <div>
      <PageHeader
        icon={<Package className="size-5" />}
        title="Blueprints"
        subtitle="Versioned, signed packages of resources. Installing one creates ordinary changes: policy, approvals and independent verification still apply."
        actions={can("blueprint:write") && <Button variant="primary" icon={<FilePlus2 className="size-4" />} onClick={() => setEditor(true)}>New blueprint</Button>}
      />
      {list.isPending ? <Spinner /> : list.error ? <ErrorBox error={list.error} /> : groups.length === 0 ? (
        <Card><Empty icon={<Package className="size-5" />} title="No blueprints yet">Author one from YAML; it is validated against the installed providers as you type.</Empty></Card>
      ) : (
        <div className="grid gap-5 lg:grid-cols-[300px_1fr]">
          <div className="space-y-3">
            {groups.map(([name, versions]) => (
              <div key={name} className="panel p-3">
                <div className="mb-2 flex items-center gap-2">
                  <Package className="size-4 text-aether-300" />
                  <span className="truncate font-medium text-white">{versions[0].title || name}</span>
                </div>
                <Mono className="text-[11px] text-ink-500">{name}</Mono>
                <div className="mt-2 space-y-1">
                  {versions.map((v) => (
                    <button key={v.id} onClick={() => navigate(`${base}/blueprints/${v.id}`)}
                      className={cx("flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-start text-[12.5px] transition",
                        v.id === selected ? "bg-aether-400/10 text-white ring-1 ring-inset ring-aether-400/30" : "text-ink-300 hover:bg-white/[0.04]")}>
                      <span className="font-mono">v{v.version}</span>
                      {v.signature && <Stamp className="size-3 text-emerald-300" />}
                      <span className="ms-auto"><StatusBadge status={v.status} /></span>
                    </button>
                  ))}
                </div>
              </div>
            ))}
            <SigningKeys />
          </div>
          {selected && <BlueprintDetail id={selected} />}
        </div>
      )}
      <BlueprintEditor open={editor} onClose={() => setEditor(false)} onSaved={(b) => navigate(`${base}/blueprints/${b.id}`)} />
    </div>
  );
}

function SigningKeys() {
  const { slug } = useOrg();
  const q = useQuery({ queryKey: [slug, "blueprints", "keys"], queryFn: () => api.get<Page<SigningKey>>(`/orgs/${slug}/signing-keys`) });
  if (!q.data?.items.length) return null;
  return (
    <div className="panel p-3">
      <div className="mb-2 flex items-center gap-2 text-[12px] font-medium text-ink-200"><KeyRound className="size-3.5 text-nebula-300" /> Signing keys</div>
      {q.data.items.map((k) => (
        <div key={k.key_id} className="text-[11px] text-ink-400">
          <div className="flex items-center gap-1"><Mono className="text-[11px] text-ink-200">{k.key_id}</Mono>{k.revoked_at && <Badge tone="danger">revoked</Badge>}</div>
          <div className="flex items-center gap-1">public <Hash value={k.public_key} n={18} /></div>
        </div>
      ))}
      <p className="mt-2 text-[10.5px] leading-snug text-ink-500">Private halves are sealed with the platform master key and never leave the control plane.</p>
    </div>
  );
}

function BlueprintDetail({ id }: { id: string }) {
  const { slug, can } = useOrg();
  const qc = useQueryClient();
  const [tab, setTab] = useState<"graph" | "inputs" | "tests" | "spec">("graph");
  const [testing, setTesting] = useState(false);
  const [install, setInstall] = useState(false);
  const [edit, setEdit] = useState(false);
  const q = useQuery({ queryKey: [slug, "blueprints", id], queryFn: () => api.get<Blueprint>(`/orgs/${slug}/blueprints/${id}`) });
  const v = useQuery({ queryKey: [slug, "blueprints", id, "verify"], queryFn: () => api.get<BlueprintVerification>(`/orgs/${slug}/blueprints/${id}/verify`) });
  const refresh = () => void qc.invalidateQueries({ queryKey: [slug, "blueprints"] });
  const publish = useMutation({
    mutationFn: () => api.post<Blueprint>(`/orgs/${slug}/blueprints/${id}/publish`),
    onSuccess: () => { toast.success("Published and signed", { description: "This version is now immutable." }); refresh(); },
    onError: (e) => toast.error("Publish failed", { description: (e as Error).message }),
  });
  const retire = useMutation({
    mutationFn: () => api.post<Blueprint>(`/orgs/${slug}/blueprints/${id}/retire`, { reason: "retired from console" }),
    onSuccess: () => { toast.success("Version retired", { description: "Existing environments keep running; new installs are refused." }); refresh(); },
  });
  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const b = q.data;
  const spec = b.spec;
  const nodes = specNodes(spec, b.order);
  return (
    <div className="min-w-0 space-y-5">
      <Card>
        <div className="flex flex-wrap items-start gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold text-white">{b.title || b.name}</h2>
              <Badge tone="info">v{b.version}</Badge>
              <StatusBadge status={b.status} />
              {spec?.metadata.tags?.map((t) => <Badge key={t}>{t}</Badge>)}
            </div>
            <p className="mt-1 max-w-3xl text-[13px] text-ink-400">{b.description || "No description."}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            {b.status === "draft" && can("blueprint:write") && <Button icon={<Pencil className="size-4" />} onClick={() => setEdit(true)}>Edit draft</Button>}
            {b.status !== "retired" && can("blueprint:write") && can("environment:write") && <Button icon={<FlaskConical className="size-4" />} onClick={() => setTesting(true)}>Test</Button>}
            {b.status === "draft" && can("blueprint:publish") && <Button variant="success" icon={<Stamp className="size-4" />} loading={publish.isPending} onClick={() => publish.mutate()}>Sign &amp; publish</Button>}
            {b.status === "published" && can("blueprint:publish") && <Button variant="ghost" icon={<Archive className="size-4" />} loading={retire.isPending} onClick={() => retire.mutate()}>Retire</Button>}
            {b.status === "published" && can("environment:write") && <Button variant="primary" icon={<Rocket className="size-4" />} onClick={() => setInstall(true)}>Install</Button>}
          </div>
        </div>
        <div className="mt-5 grid gap-4 md:grid-cols-2">
          <KV items={[
            ["Package", <Mono key="n">{b.name}@{b.version}</Mono>],
            ["Owner", spec?.metadata.owner || "—"],
            ["Digest", <Hash key="d" value={b.digest} n={22} />],
            ["Environments", spec?.constraints.environment_types?.join(", ") || "any type"],
            ["Max TTL", spec?.constraints.max_ttl_hours ? `${spec.constraints.max_ttl_hours} h${spec.constraints.require_ttl ? " (required)" : ""}` : "none"],
            ["Published", b.published_at ? dateTime(b.published_at) : "not yet"],
          ]} />
          <Provenance v={v.data} loading={v.isPending} />
        </div>
        {b.retired_reason && <p className="mt-3 text-[12px] text-ink-400">Retired: {b.retired_reason}</p>}
      </Card>
      <div>
        <div className="mb-3">
          <Tabs value={tab} onChange={setTab} tabs={[
            { id: "graph", label: "Resource graph", count: b.resources },
            { id: "inputs", label: "Inputs & bindings", count: (spec?.inputs?.length ?? 0) + (spec?.bindings.length ?? 0) },
            { id: "tests", label: "Tests" },
            { id: "spec", label: "Canonical spec" },
          ]} />
        </div>
        {tab === "graph" && (
          <Card subtitle="Applied left to right in dependency order; teardown runs in reverse and is verified.">
            <ResourceDag nodes={nodes} height={Math.max(220, 90 * Math.min(nodes.length, 5))} />
          </Card>
        )}
        {tab === "inputs" && spec && (
          <div className="grid gap-5 lg:grid-cols-2">
            <Card title="Inputs" bodyClass="p-0">
              {spec.inputs?.length ? (
                <table className="table-base">
                  <thead><tr><th>Name</th><th>Type</th><th>Default</th><th>Rules</th></tr></thead>
                  <tbody>{spec.inputs.map((i) => (
                    <tr key={i.name}>
                      <td><div className="font-mono text-[12px] text-ink-100">{i.name}{i.required && <span className="text-aether-400"> *</span>}</div><div className="text-[11px] text-ink-500">{i.description}</div></td>
                      <td><Badge>{i.type}</Badge></td>
                      <td><Mono>{i.default === undefined ? "—" : JSON.stringify(i.default)}</Mono></td>
                      <td className="text-[11px] text-ink-400">{i.enum ? `one of ${i.enum.join(", ")}` : i.pattern ? <Mono className="text-[11px]">{i.pattern}</Mono> : "—"}</td>
                    </tr>
                  ))}</tbody>
                </table>
              ) : <p className="p-4 text-[13px] text-ink-400">No inputs.</p>}
            </Card>
            <Card title="Bindings" subtitle="Filled with connections at install time; credentials stay with the connection.">
              <div className="space-y-2">{spec.bindings.map((bd) => (
                <div key={bd.name} className="flex items-center gap-3 rounded-lg border border-white/[0.06] bg-ink-950/40 px-3 py-2">
                  <Mono className="text-ink-100">{bd.name}</Mono><Badge tone="violet">{bd.provider}</Badge>
                  <span className="truncate text-[12px] text-ink-500">{bd.description}</span>
                </div>
              ))}</div>
            </Card>
          </div>
        )}
        {tab === "spec" && <JsonView value={spec} />}
        {tab === "tests" && <TestRuns id={b.id} />}
      </div>
      {install && <InstallModal blueprint={b} open onClose={() => setInstall(false)} />}
      {testing && spec && <TestModal b={b} spec={spec} onClose={(started) => { setTesting(false); if (started) setTab("tests"); }} />}
      {edit && spec && <BlueprintEditor open onClose={() => setEdit(false)} draft={b} onSaved={() => refresh()} />}
    </div>
  );
}

function TestRuns({ id }: { id: string }) {
  const { slug, base } = useOrg();
  const q = useQuery({
    queryKey: [slug, "blueprints", id, "tests"],
    queryFn: () => api.get<Page<BlueprintTest>>(`/orgs/${slug}/blueprints/${id}/tests`),
    refetchInterval: (query) => (query.state.data?.items.some((t) => t.status === "running") ? 2_000 : 30_000),
  });
  if (q.isPending) return <Spinner />;
  const items = q.data?.items ?? [];
  return (
    <Card subtitle="Each run installs this version into a one-hour non-production environment through the change pipeline, then tears it down. It passes only if both succeed." bodyClass="p-0">
      {!items.length ? <p className="p-4 text-[13px] text-ink-400">Not tested yet.</p> : (
        <table className="table-base">
          <thead><tr><th>Started</th><th>Result</th><th>Install</th><th>Verified teardown</th><th>Environment</th><th>Detail</th></tr></thead>
          <tbody>{items.map((t) => (
            <tr key={t.id}>
              <td className="text-ink-300">{dateTime(t.created_at)}</td>
              <td><StatusBadge status={t.status === "passed" ? "succeeded" : t.status === "running" ? "running" : "failed"} /><span className="ms-2 text-[11px] text-ink-500">{t.status === "running" ? t.stage.replace("_", " ") : t.status}</span></td>
              <td>{t.applied == null ? "—" : t.applied ? <Badge tone="success">ok</Badge> : <Badge tone="danger">failed</Badge>}</td>
              <td>{t.torn_down == null ? "—" : t.torn_down ? <Badge tone="success">ok</Badge> : <Badge tone="danger">incomplete</Badge>}</td>
              <td>{t.environment_id ? <Link className="font-mono text-[12px] hover:text-aether-300" to={`${base}/environments/${t.environment_id}`}>{t.environment_name}</Link> : "—"}</td>
              <td className="max-w-md truncate text-[12px] text-ink-400" title={t.error}>{t.error ?? ""}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}

function TestModal({ b, spec, onClose }: { b: Blueprint; spec: BlueprintSpec; onClose: (started: boolean) => void }) {
  const { slug } = useOrg();
  const qc = useQueryClient();
  const conns = useQuery({ queryKey: [slug, "connections"], queryFn: () => api.get<Page<Connection>>(`/orgs/${slug}/connections`) });
  const [bindings, setBindings] = useState<Record<string, string>>({});
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const nonProd = (c: Connection) => c.tier !== "production";
  const pick = (slot: string, provider: string) => bindings[slot] ?? conns.data?.items.find((c) => c.provider === provider && nonProd(c))?.id ?? "";
  const m = useMutation({
    mutationFn: () => api.post<BlueprintTest>(`/orgs/${slug}/blueprints/${b.id}/tests`, {
      bindings: Object.fromEntries(spec.bindings.map((bd) => [bd.name, pick(bd.name, bd.provider)])),
      inputs: Object.fromEntries(Object.entries(inputs).filter(([, v]) => v !== "")),
    }),
    onSuccess: (t) => { toast.success("Test started", { description: `Installing into ${t.environment_name ?? "an ephemeral environment"}.` }); void qc.invalidateQueries({ queryKey: [slug, "blueprints", b.id, "tests"] }); onClose(true); },
  });
  return (
    <Modal open onClose={() => onClose(false)} title={`Test ${b.name}@${b.version}`}
      subtitle={b.status === "draft" ? "Unsigned drafts can be installed only by the test harness, into a short-lived environment that is torn down afterwards." : "Installs this signed version into a short-lived environment and tears it down."}
      footer={<><Button variant="ghost" onClick={() => onClose(false)}>Cancel</Button><Button variant="primary" icon={<FlaskConical className="size-4" />} loading={m.isPending} onClick={() => m.mutate()}>Run test</Button></>}>
      <div className="space-y-4">
        {spec.bindings.map((bd) => (
          <label key={bd.name} className="block"><span className="label">{bd.name} ({bd.provider})</span>
            <select className="input" value={pick(bd.name, bd.provider)} onChange={(e) => setBindings({ ...bindings, [bd.name]: e.target.value })}>
              {(conns.data?.items ?? []).filter((c) => c.provider === bd.provider && nonProd(c)).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
            </select>
          </label>
        ))}
        {(spec.inputs ?? []).filter((i) => i.required && i.default === undefined).map((i) => (
          <label key={i.name} className="block"><span className="label">{i.name}</span><input className="input" value={inputs[i.name] ?? ""} onChange={(e) => setInputs({ ...inputs, [i.name]: e.target.value })} placeholder={i.description} /></label>
        ))}
        {m.error && <ErrorBox error={m.error} />}
      </div>
    </Modal>
  );
}

function Provenance({ v, loading }: { v?: BlueprintVerification; loading: boolean }) {
  if (loading || !v) return <div className="rounded-lg border border-white/[0.06] p-4"><Spinner label="Verifying signature…" /></div>;
  const signed = !!v.key_id;
  return (
    <div className={cx("rounded-lg border p-4", v.valid ? "border-emerald-400/25 bg-emerald-400/[0.05]" : signed ? "border-rose-400/30 bg-rose-400/[0.06]" : "border-amber-400/25 bg-amber-400/[0.05]")}>
      <div className="flex items-center gap-2 font-medium">
        {v.valid ? <ShieldCheck className="size-5 text-emerald-300" /> : signed ? <ShieldAlert className="size-5 text-rose-300" /> : <Fingerprint className="size-5 text-amber-300" />}
        <span className={v.valid ? "text-emerald-200" : signed ? "text-rose-200" : "text-amber-200"}>
          {v.valid ? "Signature verified" : signed ? "Provenance check failed" : "Unsigned draft"}
        </span>
      </div>
      <p className="mt-1 text-[12px] text-ink-400">
        {v.valid ? "Digest recomputed from the stored spec and the Ed25519 signature checked against the organization's public key, just now."
          : signed ? "Installs of this version are refused." : "Drafts can be edited. Publishing re-validates, signs and freezes the version."}
      </p>
      <div className="mt-3 space-y-1 text-[11.5px] text-ink-400">
        {v.key_id && <div className="flex items-center gap-2"><BadgeCheck className="size-3.5" /> {v.algorithm} key <Mono className="text-[11px]">{v.key_id}</Mono></div>}
        {v.problems?.map((p) => <div key={p} className="text-rose-300">• {p}</div>)}
      </div>
    </div>
  );
}

const TEMPLATE = `apiVersion: aetherion.io/v1
kind: Blueprint
metadata:
  name: preview-schema
  version: 0.1.0
  title: Preview schema
  description: A throwaway schema per preview environment.
inputs:
  - name: database
    type: string
    required: true
constraints:
  environment_types: [preview, development, test]
  max_ttl_hours: 48
  require_ttl: true
bindings:
  - name: db
    provider: postgresql
resources:
  - id: schema
    binding: db
    operation: postgres.create_schema
    params:
      database: \${inputs.database}
      schema: preview_\${env.short_id}
    teardown:
      operation: postgres.drop_schema
      params:
        database: \${inputs.database}
        schema: preview_\${env.short_id}
        cascade: true
`;

function BlueprintEditor({ open, onClose, onSaved, draft }: { open: boolean; onClose: () => void; onSaved: (b: Blueprint) => void; draft?: Blueprint }) {
  const { slug } = useOrg();
  const qc = useQueryClient();
  const [src, setSrc] = useState(() => (draft?.spec ? JSON.stringify(draft.spec, null, 2) : TEMPLATE));
  const [debounced, setDebounced] = useState(src);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(src), 350);
    return () => clearTimeout(t);
  }, [src]);
  const v = useQuery({
    queryKey: [slug, "blueprints", "validate", debounced],
    queryFn: ({ signal }) => fetchValidate(slug, debounced, signal),
    enabled: open && debounced.trim().length > 0,
    placeholderData: (prev) => prev,
  });
  const save = useMutation({
    mutationFn: () => (draft ? api.put<Blueprint>(`/orgs/${slug}/blueprints/${draft.id}`, { source: src }) : api.post<Blueprint>(`/orgs/${slug}/blueprints`, { source: src })),
    onSuccess: (b) => {
      toast.success(draft ? "Draft updated" : "Draft saved", { description: `${b.name}@${b.version} · ${b.digest.slice(0, 19)}…` });
      void qc.invalidateQueries({ queryKey: [slug, "blueprints"] });
      onClose();
      onSaved(b);
    },
  });
  const res = v.data;
  return (
    <Modal open={open} onClose={onClose} wide title={draft ? `Edit ${draft.name}@${draft.version}` : "New blueprint"}
      subtitle="YAML or JSON. Validated live against installed providers: operations, parameter types, templates and dependency cycles."
      footer={<>
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button variant="primary" disabled={!res?.valid} loading={save.isPending} onClick={() => save.mutate()}>{draft ? "Save draft" : "Save as draft"}</Button>
      </>}>
      <div className="grid gap-4 lg:grid-cols-[1.15fr_1fr]">
        <textarea value={src} onChange={(e) => setSrc(e.target.value)} spellCheck={false}
          className="input h-[460px] resize-none font-mono text-[12px] leading-relaxed" aria-label="Blueprint source" />
        <div className="min-w-0 space-y-3">
          {!res ? <Spinner label="Validating…" /> : res.valid ? (
            <>
              <div className="rounded-lg border border-emerald-400/25 bg-emerald-400/[0.05] px-3 py-2 text-[12.5px] text-emerald-200">
                <div className="flex items-center gap-2 font-medium"><ShieldCheck className="size-4" /> Valid blueprint</div>
                <div className="mt-1 break-all font-mono text-[11px] text-emerald-300/80">{res.digest}</div>
              </div>
              <ResourceDag nodes={specNodes(res.spec, res.order)} height={300} />
              <p className="text-[11.5px] text-ink-500">Apply order: {res.order?.join(" → ")}</p>
            </>
          ) : (
            <div className="rounded-lg border border-rose-400/25 bg-rose-400/[0.05] p-3">
              <div className="mb-2 flex items-center gap-2 text-[13px] font-medium text-rose-200"><ShieldAlert className="size-4" /> {res.problems.length} problem{res.problems.length === 1 ? "" : "s"}</div>
              <ul className="max-h-[400px] space-y-1.5 overflow-auto">
                {res.problems.map((p, i) => (
                  <li key={i} className="text-[12px] leading-snug text-rose-100/90"><Mono className="text-[11px] text-rose-300">{p.path}</Mono> {p.message}</li>
                ))}
              </ul>
            </div>
          )}
          {save.error && <ErrorBox error={save.error} />}
        </div>
      </div>
    </Modal>
  );
}

async function fetchValidate(slug: string, source: string, signal?: AbortSignal): Promise<BlueprintValidation> {
  return request<BlueprintValidation>("POST", `/orgs/${slug}/blueprints/validate`, { source }, { signal });
}
