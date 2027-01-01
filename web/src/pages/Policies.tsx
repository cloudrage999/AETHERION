import { Gavel, Plus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { FieldInput, Loaded, useAct, useGet, FormModal, who } from "@/components/kit";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, ErrorBox, Mono, PageHeader } from "@/components/ui";
import { ApiError, api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";

type Test = { name: string; input: Record<string, unknown>; expect: string };
type Policy = { id: string; name: string; description: string; module: string; mode: string; enabled: boolean; version: number; tests: Test[]; updated_by: string; updated_at: string };
type Replay = { days: number; evaluated: number; without_record: number; denied: number; denied_good: number; need_approval: number; unaffected: number; failed: number; first_error?: string; truncated: boolean; changes: { id: string; title: string; environment: string; status: string; would: string; messages: string[] }[]; changes_omitted: number };
type Result = { name: string; expect: string; got: string; pass: boolean; error?: string };

const START = `package aetherion.change

# The change stops here.
deny contains "no destructive change in production without an exact plan" if {
	input.change.environment == "production"
	input.change.destructive
	not input.change.plan_exact
}

# The change needs more approval than the built-in rules ask for.
require_approval contains {"msg": "staging data changes need an admin", "roles": ["admin"]} if {
	input.change.environment == "staging"
	startswith(input.change.operation, "postgres.")
}
`;
const TESTS: Test[] = [
  { name: "blocks an approximate destructive plan", input: { operation: "postgres.drop_table", operation_supported: true, risk_level: "high", environment: "production", destructive: true, plan_exact: false }, expect: "deny" },
];

export default function PoliciesPage() {
  const { can } = useOrg();
  const q = useGet<{ items: Policy[] }>("/change-policies");
  const { act, busy } = useAct();
  const [edit, setEdit] = useState<Policy | "new" | null>(null);
  const [drop, setDrop] = useState<Policy | null>(null);
  const manage = can("policy:manage");
  return (
    <div className="space-y-6">
      <PageHeader icon={<Gavel className="size-5" />} title="Change policies" subtitle="Your own rules for changes, written in Rego. They run on top of the built-in rules and can only make them stricter."
        actions={manage && <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setEdit("new")}>New policy</Button>} />
      <Card title="Policies" bodyClass="p-0"><Loaded q={q} empty="No policies yet" hint="The built-in rules apply to every change, with or without a policy here.">{(items) => (
        <table className="table-base"><thead><tr><th>Policy</th><th>Effect</th><th>Tests</th><th>Version</th><th>Changed</th><th /></tr></thead>
          <tbody>{items.map((p) => (
            <tr key={p.id}><td><button className="text-start text-ink-100 hover:underline" onClick={() => setEdit(p)}>{p.name}</button><div className="text-[11px] text-ink-500">{p.description}</div></td>
              <td>{!p.enabled ? <Badge>off</Badge> : p.mode === "enforce" ? <Badge tone="success">enforced</Badge> : <Badge tone="warning">only recorded</Badge>}</td><td>{p.tests.length}</td><td>v{p.version}</td><td className="text-ink-400">{timeAgo(p.updated_at)} by {who(p.updated_by)}</td>
              <td className="text-end">{manage && <><Button size="sm" variant="ghost" loading={busy === p.id} onClick={() => void act(p.id, (b) => api.put(`${b}/change-policies/${p.id}`, { name: p.name, description: p.description, module: p.module, mode: p.mode, tests: p.tests, enabled: !p.enabled, reason: p.enabled ? "turned off in the console" : "turned on in the console" }))}>{p.enabled ? "Turn off" : "Turn on"}</Button><Button size="sm" variant="ghost" onClick={() => setDrop(p)}>Delete</Button></>}</td></tr>
          ))}</tbody></table>
      )}</Loaded></Card>
      {edit && <Editor p={edit === "new" ? undefined : edit} manage={manage} onClose={() => setEdit(null)} />}
      {drop && <FormModal title={`Delete ${drop.name}`} subtitle="Changes planned from now on are no longer checked by it." submit="Delete" done="Policy deleted" onClose={() => setDrop(null)} fields={[{ name: "reason", label: "Reason", required: true }]}
        onSubmit={(v, b) => api.del(`${b}/change-policies/${drop.id}`, v)} />}
    </div>
  );
}

function Editor({ p, manage, onClose }: { p?: Policy; manage: boolean; onClose: () => void }) {
  const { base } = useOrg();
  const { act, busy } = useAct();
  const [name, setName] = useState(p?.name ?? "");
  const [description, setDescription] = useState(p?.description ?? "");
  const [module, setModule] = useState(p?.module ?? START);
  const [mode, setMode] = useState(p?.mode ?? "audit");
  const [tests, setTests] = useState(JSON.stringify(p?.tests ?? TESTS, null, 2));
  const [reason, setReason] = useState("");
  const [results, setResults] = useState<Result[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [past, setPast] = useState<Replay | null>(null);
  const replay = () => void act("replay", async () => {
    setError(null);
    setPast(null);
    try { setPast(await api.post<Replay>(`${base}/change-policies/replay`, { module, days: 90 })); } catch (e) { setError(e); }
  });
  const run = (save: boolean) => void act(save ? "save" : "check", async () => {
    setError(null);
    setResults(null);
    try {
      let parsed: unknown;
      try { parsed = JSON.parse(tests); } catch (e) { throw new Error(`The tests are not valid JSON: ${(e as Error).message}`); }
      const body = { name, description, module, mode, tests: parsed, enabled: p?.enabled, reason };
      if (!save) { setResults((await api.post<{ tests: Result[] }>(`${base}/change-policies/check`, body)).tests); return; }
      await (p ? api.put(`${base}/change-policies/${p.id}`, body) : api.post(`${base}/change-policies`, body));
      onClose();
    } catch (e) {
      setError(e);
      const d = (e as ApiError).details as { tests?: Result[] } | undefined;
      if (d?.tests) setResults(d.tests);
    }
  });
  return (
    <Modal open wide onClose={onClose} title={p ? p.name : "New change policy"} subtitle="A policy is saved only when its tests pass.">
      <div className="space-y-4">
        {!p && <FieldInput f={{ name: "name", label: "Name", required: true, hint: "Lowercase letters, digits and dashes" }} value={name} onChange={setName} />}
        <FieldInput f={{ name: "description", label: "What it is for" }} value={description} onChange={setDescription} />
        <FieldInput f={{ name: "mode", label: "Effect", type: "select", required: true, options: [{ value: "audit", label: "Only record what it would do" }, { value: "enforce", label: "Enforce it" }] }} value={mode} onChange={setMode} />
        <label className="block"><span className="label">Rules (Rego)</span><textarea className="input w-full font-mono text-[12px]" rows={14} spellCheck={false} value={module} onChange={(e) => setModule(e.target.value)} /></label>
        <label className="block"><span className="label">Tests (JSON)</span><textarea className="input w-full font-mono text-[12px]" rows={8} spellCheck={false} value={tests} onChange={(e) => setTests(e.target.value)} /><span className="text-xs text-ink-500">Each test is a change and the expected result: <Mono>allow</Mono>, <Mono>require_approval</Mono> or <Mono>deny</Mono>.</span></label>
        {manage && <FieldInput f={{ name: "reason", label: "Reason", required: true, hint: "Kept in the audit log with your name" }} value={reason} onChange={setReason} />}
        {results && <ul aria-label="Test results" className="space-y-1 text-[13px]">{results.map((r) => <li key={r.name} className="flex items-center gap-2"><Badge tone={r.pass ? "success" : "danger"}>{r.pass ? "passes" : "fails"}</Badge>{r.name}{!r.pass && <span className="text-ink-400">expected {r.expect}, got {r.got || r.error}</span>}</li>)}</ul>}
        {past && (
          <div role="region" aria-label="On past changes" className="rounded-lg border border-white/10 p-3 text-[13px] text-ink-200">
            <p>Of the {past.evaluated} changes of the last {past.days} days, this draft would have denied <b>{past.denied}</b>{past.denied_good > 0 && ` (${past.denied_good} of them succeeded)`}, asked for more approval for <b>{past.need_approval}</b>, and left {past.unaffected} as they were.{past.failed > 0 && ` It failed on ${past.failed}: ${past.first_error}`}</p>
            {past.without_record > 0 && <p className="mt-1 text-xs text-ink-500">{past.without_record} older changes were left out, because the facts about them were not kept.</p>}
            {past.truncated && <p className="mt-1 text-xs text-ink-500">Only the newest changes of that time were evaluated.</p>}
            {past.changes.length > 0 && <ul className="mt-2 max-h-48 space-y-1 overflow-auto">{past.changes.map((x) => <li key={x.id}><Badge tone={x.would === "deny" ? "danger" : "warning"}>{x.would === "deny" ? "denied" : "more approval"}</Badge> <Link className="text-aether-300 hover:underline" to={`${base}/changes/${x.id}`}>{x.title}</Link> <span className="text-ink-500">{x.environment}, {x.status.replace(/_/g, " ")}: {x.messages.join("; ")}</span></li>)}</ul>}
            {past.changes_omitted > 0 && <p className="mt-1 text-xs text-ink-500">and {past.changes_omitted} more</p>}
          </div>
        )}
        {error ? <ErrorBox error={error} /> : null}
        <div className="flex justify-end gap-2"><Button variant="ghost" onClick={onClose}>Close</Button><Button loading={busy === "replay"} onClick={replay}>Try on past changes</Button><Button loading={busy === "check"} onClick={() => run(false)}>Run the tests</Button>{manage && <Button variant="primary" loading={busy === "save"} disabled={!reason.trim()} onClick={() => run(true)}>Save</Button>}</div>
      </div>
    </Modal>
  );
}
