import { Bot, OctagonX, Plus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useStoredSecret } from "@/components/ConnectionTest";
import { FieldInput, FormModal, list, Loaded, num, useAct, useGet, useList, useMembers, who, type Field } from "@/components/kit";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, CopyButton, ErrorBox, JsonView, KV, Mono, PageHeader, Spinner, StatusBadge, Tabs } from "@/components/ui";
import { ApiError, api } from "@/lib/api";
import { dateTime, humanize, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";

type Endpoint = { id: string; name: string; provider: string; base_url: string; has_secret: boolean; deployment_kind: string; region: string; max_classification: string; enabled: boolean; healthy: boolean; last_check_at?: string; last_check_ok?: boolean; last_error?: string };
type Model = { id: string; name: string; version: string; endpoint_id: string; endpoint: string; upstream_model: string; price_in_per_mtok: number; price_out_per_mtok: number; context_tokens: number; status: string };
type Alias = { alias: string; targets: string[]; models: Model[]; allowed_roles: string[]; agents_allowed: boolean; routing: string; external_max_classification: string };
type Policy = { allowed_regions: string[]; redaction_mode: string; extra_patterns: string[]; user_daily_tokens: number; user_daily_cost: number; rpm: number; kill_switch: boolean; kill_reason?: string };
type Answer = { model: string; model_version?: string; endpoint?: string; content?: string; status: string; refusal?: string; input_tokens: number; output_tokens: number; cost: number; redactions?: Record<string, number>; injection_score: number; latency_ms: number; attempts?: { model: string; endpoint: string; outcome: string; reason?: string }[] };
type Usage = { key: string; requests: number; refused: number; failed: number; input_tokens: number; output_tokens: number; cost: number };
type ToolCall = { id: string; agent: string; tool: string; risk: string; arguments: unknown; reasons: string[]; status: string; decided_by?: string; result_tainted: boolean; created_at: string };
type Agent = { id: string; name: string; owner_id: string; purpose: string; mode: string; role: string; tools: string[]; max_risk: string; daily_tokens: number; daily_cost: number; tool_calls_per_hour: number; expires_at: string; status: string; status_reason?: string; usage_today?: { tokens: number; cost: number; tool_calls_last_hour: number } };
type Template = { name: string; stage: string; purpose: string; role: string; scopes: string[]; max_mode: string; max_risk: string };

const CLASSES = ["public", "internal", "confidential", "restricted"];
const ROLES = ["owner", "admin", "operator", "developer", "approver", "viewer", "auditor"];
const choose = (v: string[]) => v.map((x) => ({ value: x, label: humanize(x) }));
type Tab = "try" | "usage" | "calls" | "agents" | "models" | "limits";

export default function AIGatewayPage() {
  const { can } = useOrg();
  const [tab, setTab] = useState<Tab>("try");
  const policy = useGet<Policy>("/ai/policy", { refetch: 15000 });
  const waiting = useGet<{ items: ToolCall[] }>("/ai/tool-calls?status=pending", { refetch: 5000 });
  const [kill, setKill] = useState(false);
  const on = policy.data?.kill_switch;
  return (
    <div className="space-y-6">
      <PageHeader icon={<Bot className="size-5" />} title="AI gateway" subtitle="Every model call goes through here: who may use which model, with what data, at what cost. Agents ask for tools; people approve the risky ones."
        actions={can("ai:agents") && <Button variant={on ? "success" : "danger"} icon={<OctagonX className="size-4" />} onClick={() => setKill(true)}>{on ? "Allow agents again" : "Stop all agents"}</Button>} />
      {on && <div role="alert" className="rounded-lg border border-rose-500/25 bg-rose-500/[0.07] px-4 py-3 text-[13px] text-rose-200">All agents are stopped; people can still ask models. {policy.data?.kill_reason}</div>}
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "try", label: "Ask a model" }, { id: "usage", label: "Usage and cost" }, { id: "calls", label: "Tool approvals", count: waiting.data?.items.length ?? 0 }, { id: "agents", label: "Agents" }, { id: "models", label: "Models" }, { id: "limits", label: "Limits" }]} />
      {tab === "try" && <Ask />}
      {tab === "usage" && <UsageCard />}
      {tab === "calls" && <Calls />}
      {tab === "agents" && <Agents />}
      {tab === "models" && <Models />}
      {tab === "limits" && <Limits q={policy} />}
      {kill && <FormModal title={on ? "Allow agents again" : "Stop all agents"} subtitle={on ? "Agents can call models and tools again." : "Every model call and tool call by an agent is refused, and waiting tool calls are turned down, until someone allows agents again. People can still ask models."} submit={on ? "Allow" : "Stop"} done={on ? "Agents are allowed again" : "Agents are stopped"} onClose={() => setKill(false)} fields={[{ name: "reason", label: "Reason", required: true }]}
        onSubmit={(v, b) => api.put(`${b}/ai/kill-switch`, { engaged: !on, reason: v.reason })} />}
    </div>
  );
}

function Ask() {
  const { base, can } = useOrg();
  const aliases = useGet<{ items: Alias[] }>("/ai/aliases");
  const [model, setModel] = useState("");
  const [cls, setCls] = useState("internal");
  const [text, setText] = useState("");
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const send = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(null); setAnswer(null);
    try { setAnswer(await api.post<Answer>(`${base}/ai/chat`, { model, classification: cls, messages: [{ role: "user", content: text }] })); } catch (err) {
      setError(err);
      const d = (err as ApiError).details as { request?: Answer } | undefined;
      if (d?.request) setAnswer(d.request);
    } finally { setBusy(false); }
  };
  if (aliases.data && !aliases.data.items.length) return <Card><p className="text-[13px] text-ink-300">No model can be used yet. {can("ai:manage") ? "Under Models, add an endpoint, then a model, then give it a name that people use." : "An AI administrator has to add one."}</p></Card>;
  return (
    <div className="grid gap-6 xl:grid-cols-2">
      <Card title="Question"><form className="space-y-4" onSubmit={(e) => void send(e)}>
        <FieldInput f={{ name: "model", label: "Model", type: "select", required: true, options: (aliases.data?.items ?? []).map((a) => ({ value: a.alias, label: a.alias })) }} value={model} onChange={setModel} />
        <FieldInput f={{ name: "cls", label: "How sensitive is the text", type: "select", required: true, options: choose(CLASSES), hint: "Decides which endpoints may see it" }} value={cls} onChange={setCls} />
        <FieldInput f={{ name: "text", label: "Your question", type: "textarea", required: true, rows: 8 }} value={text} onChange={setText} />
        <div className="flex justify-end"><Button type="submit" variant="primary" loading={busy}>Send</Button></div></form></Card>
      <Card title="Answer">{error ? <ErrorBox error={error} /> : null}{!answer ? !error && <p className="text-[13px] text-ink-500">Nothing sent yet.</p> : (
        <div className="space-y-3 text-[13px]">{answer.content && <p className="whitespace-pre-wrap text-ink-100">{answer.content}</p>}
          <KV items={[["Answered by", answer.model_version ? `${answer.model_version} on ${answer.endpoint}` : "nobody"], ["Tokens", `${answer.input_tokens} in, ${answer.output_tokens} out`], ["Cost", answer.cost.toFixed(6)], ["Removed before sending", Object.entries(answer.redactions ?? {}).map(([k, n]) => `${n} ${humanize(k)}`).join(", ") || "nothing"]]} />
          {!!answer.attempts?.length && <ul className="text-ink-400">{answer.attempts.map((a, i) => <li key={i}>{a.model} on {a.endpoint}: {a.outcome}{a.reason && `, ${a.reason}`}</li>)}</ul>}
          <p className="text-xs text-ink-500">A model can be wrong. An answer here changes nothing by itself.</p></div>
      )}</Card>
    </div>
  );
}

function UsageCard() {
  const [group, setGroup] = useState("model");
  const [days, setDays] = useState("30");
  const q = useGet<{ items: Usage[] }>(`/ai/usage?group=${group}&days=${days}`);
  return (
    <Card title="Usage and cost" actions={<><select aria-label="Group by" className="input h-8 w-36" value={group} onChange={(e) => setGroup(e.target.value)}>{[["model", "Model"], ["model_version", "Model version"], ["endpoint", "Endpoint"], ["deployment_kind", "Where it runs"], ["principal", "Person"], ["agent", "Agent"], ["day", "Day"]].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
      <select aria-label="Period" className="input h-8 w-32" value={days} onChange={(e) => setDays(e.target.value)}>{["1", "7", "30", "90"].map((d) => <option key={d} value={d}>{d} day(s)</option>)}</select></>} bodyClass="p-0">
      <Loaded q={q} empty="No model calls in this period">{(items) => (
        <table className="table-base"><thead><tr><th>{humanize(group)}</th><th className="text-end">Calls</th><th className="text-end">Refused</th><th className="text-end">Failed</th><th className="text-end">Tokens in</th><th className="text-end">Tokens out</th><th className="text-end">Cost</th></tr></thead>
          <tbody>{items.map((u) => <tr key={u.key}><td className="text-ink-100">{who(u.key)}</td>{[u.requests, u.refused, u.failed, u.input_tokens, u.output_tokens].map((n, i) => <td key={i} className="text-end tabular-nums">{n.toLocaleString()}</td>)}<td className="text-end tabular-nums">{u.cost.toFixed(4)}</td></tr>)}</tbody></table>
      )}</Loaded>
    </Card>
  );
}

function Calls() {
  const { can } = useOrg();
  const [status, setStatus] = useState("pending");
  const q = useList<{ items: ToolCall[] }>(`/ai/tool-calls?status=${status}`, { refetch: 5000 });
  const { act, busy } = useAct();
  const go = (c: ToolCall, d: "approve" | "reject") => void act(d + c.id, (b) => api.post(`${b}/ai/tool-calls/${c.id}/${d}`, { note: "" }), d === "approve" ? "Approved" : "Turned down");
  return (
    <Card title="Tool calls" subtitle="What agents asked to do. Check the arguments: they are what will run." actions={<select aria-label="Status" className="input h-8 w-40" value={status} onChange={(e) => setStatus(e.target.value)}>{[["pending", "Waiting"], ["", "All"], ["completed", "Completed"], ["denied", "Denied by the rules"], ["rejected", "Turned down"]].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>} bodyClass="p-0">
      <Loaded q={q} empty="Nothing here">{(items) => <ul className="divide-y divide-white/[0.05]">{items.map((c) => (
        <li key={c.id} className="space-y-2 px-4 py-3 text-[13px]"><div className="flex flex-wrap items-center gap-2"><span className="text-ink-100">{c.agent}</span> wants <Mono>{c.tool}</Mono><Badge tone={c.risk === "destructive" ? "danger" : c.risk === "write" ? "warning" : "neutral"}>{c.risk}</Badge><StatusBadge status={c.status} /><span className="flex-1 text-ink-500">{timeAgo(c.created_at)}{c.decided_by && `, decided by ${who(c.decided_by)}`}</span>
          {can("ai:approve") && c.status === "pending" && <><Button size="sm" variant="success" loading={busy === `approve${c.id}`} onClick={() => go(c, "approve")}>Approve</Button><Button size="sm" variant="danger" loading={busy === `reject${c.id}`} onClick={() => go(c, "reject")}>Turn down</Button></>}</div>
          {c.reasons?.length > 0 && <p className="text-ink-400">{c.reasons.join(". ")}</p>}<JsonView value={c.arguments} /></li>
      ))}</ul>}</Loaded>
    </Card>
  );
}

function Agents() {
  const { can } = useOrg();
  const q = useGet<{ items: Agent[] }>("/ai/agents");
  const templates = useGet<{ items: Template[] }>("/ai/agent-templates");
  const tools = useGet<{ items: { name: string; risk: string }[] }>("/ai/tools");
  const members = useMembers();
  const { act, busy } = useAct();
  const [form, setForm] = useState(false);
  const [revoke, setRevoke] = useState<Agent | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const write = can("ai:agents");
  const fields = (v: Record<string, string>): Field[] => {
    const t = templates.data?.items.find((x) => x.name === v.template);
    return [{ name: "template", label: "Start from", type: "select", placeholder: "Nothing: set everything myself", options: (templates.data?.items ?? []).map((x) => ({ value: x.name, label: x.stage })), hint: t?.purpose }, { name: "name", label: "Name", required: true, hint: "Lowercase letters, digits and dashes" }, { name: "purpose", label: "What it is for", required: true, type: "textarea", rows: 2 },
      { name: "mode", label: "Freedom", type: "select", required: true, initial: "assisted", options: [{ value: "assisted", label: "Assisted: every tool call that is not a plain read needs a person" }, { value: "supervised", label: "Supervised: only destructive tool calls need a person" }, { value: "autonomous", label: "Autonomous, within its limits" }] },
      ...(t ? [] : [{ name: "role", label: "Role", type: "select" as const, required: true, initial: "viewer", options: choose(["viewer", "developer", "operator"]) }, { name: "scopes", label: "Scopes", initial: "read", hint: "Separated by commas" }, { name: "max_risk", label: "Riskiest tool it may ask for", type: "select" as const, required: true, initial: "read", options: choose(["read", "write", "destructive"]) }]),
      { name: "tools", label: "Tools", type: "checks", options: (tools.data?.items ?? []).map((x) => ({ value: x.name, label: `${x.name} (${x.risk})` })) },
      { name: "daily_tokens", label: "Tokens per day", type: "number", required: true, initial: "100000" }, { name: "daily_cost", label: "Cost per day", type: "number", required: true, initial: "5" }, { name: "tool_calls_per_hour", label: "Tool calls per hour", type: "number", required: true, initial: "60" }, { name: "ttl_days", label: "Expires after (days)", type: "number", required: true, initial: "30" }];
  };
  return (
    <Card title="Agents" actions={write && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setForm(true)}>New agent</Button>} bodyClass="p-0">
      <Loaded q={q} empty="No agents yet">{(items) => (
        <table className="table-base"><thead><tr><th>Agent</th><th>Status</th><th>Freedom</th><th>Today</th><th>Expires</th><th>Owner</th><th /></tr></thead>
          <tbody>{items.map((a) => (
            <tr key={a.id}><td className="text-ink-100">{a.name}<div className="max-w-sm text-[11px] text-ink-500">{a.purpose}</div></td><td><StatusBadge status={a.status} />{a.status_reason && <div className="text-[11px] text-ink-500">{a.status_reason}</div>}</td><td>{humanize(a.mode)}<div className="text-[11px] text-ink-500">{a.role}, up to {a.max_risk}</div></td>
              <td className="tabular-nums">{a.usage_today ? `${a.usage_today.tokens.toLocaleString()} of ${a.daily_tokens.toLocaleString()} tokens` : "—"}</td><td>{dateTime(a.expires_at)}</td><td>{members.name(a.owner_id)}</td>
              <td className="text-end">{write && a.status === "active" && <><Button size="sm" variant="ghost" loading={busy === a.id} onClick={() => void act(a.id, (b) => api.post<{ token: string }>(`${b}/ai/agents/${a.id}/tokens`, { ttl_minutes: 60 })).then((r) => r && setToken(r.token))}>Token for an hour</Button><Button size="sm" variant="ghost" onClick={() => setRevoke(a)}>Revoke</Button></>}</td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {form && <FormModal title="New agent" done="Agent created" onClose={() => setForm(false)} fields={fields}
        onSubmit={(v, b) => api.post(`${b}/ai/agents`, { template: v.template, name: v.name, purpose: v.purpose, version: "1", mode: v.mode, role: v.role, scopes: v.scopes === undefined ? undefined : list(v.scopes), max_risk: v.max_risk, tools: list(v.tools), daily_tokens: num(v.daily_tokens), daily_cost: num(v.daily_cost), tool_calls_per_hour: num(v.tool_calls_per_hour), ttl_days: num(v.ttl_days) })} />}
      {revoke && <FormModal title={`Revoke ${revoke.name}`} subtitle="Its tokens stop working at once. This cannot be undone; make a new agent instead." submit="Revoke" done="Agent revoked" onClose={() => setRevoke(null)} fields={[{ name: "reason", label: "Reason", required: true }]} onSubmit={(v, b) => api.post(`${b}/ai/agents/${revoke.id}/revoke`, v)} />}
      {token && <Modal open onClose={() => setToken(null)} title="Agent token" subtitle="Copy it now. It is not shown again and works for one hour."><div className="flex items-center gap-2"><Mono className="break-all">{token}</Mono><CopyButton value={token} /></div></Modal>}
    </Card>
  );
}

function Models() {
  const { can, slug } = useOrg();
  const ends = useGet<{ items: Endpoint[] }>("/ai/endpoints");
  const models = useGet<{ items: Model[] }>("/ai/models");
  const aliases = useGet<{ items: Alias[] }>("/ai/aliases");
  const store = useStoredSecret(slug);
  const { act, busy } = useAct();
  const [form, setForm] = useState<"endpoint" | "model" | null>(null);
  const [alias, setAlias] = useState<Alias | "new" | null>(null);
  const manage = can("ai:manage");
  const a = alias === "new" || !alias ? undefined : alias;
  const active = (models.data?.items ?? []).filter((m) => m.status === "active" || a?.targets.includes(m.id));
  return (
    <div className="space-y-6">
      <Card title="Names people use" subtitle="A name points to one or more models, tried in order. Changing it does not change anyone's code." actions={manage && <Button size="sm" onClick={() => setAlias("new")} disabled={!active.length}>New name</Button>} bodyClass="p-0"><Loaded q={aliases} empty="No names yet">{(items) => (
        <table className="table-base"><thead><tr><th>Name</th><th>Models, in order</th><th>Who</th><th>Agents</th><th /></tr></thead><tbody>{items.map((x) => <tr key={x.alias}><td className="text-ink-100">{x.alias}</td><td>{x.models.map((m) => `${m.name} ${m.version}`).join(", ")}</td><td>{x.allowed_roles.length ? x.allowed_roles.join(", ") : "everyone"}</td><td>{x.agents_allowed ? "yes" : "no"}</td>
          <td className="text-end">{manage && <><Button size="sm" variant="ghost" onClick={() => setAlias(x)}>Edit</Button><Button size="sm" variant="ghost" loading={busy === x.alias} onClick={() => void act(x.alias, (b) => api.post(`${b}/ai/aliases/${x.alias}/rollback`), "Back to the previous models")}>Previous models</Button></>}</td></tr>)}</tbody></table>
      )}</Loaded></Card>
      <Card title="Models" actions={manage && <Button size="sm" onClick={() => setForm("model")} disabled={!ends.data?.items.length}>New model</Button>} bodyClass="p-0"><Loaded q={models} empty="No models yet">{(items) => (
        <table className="table-base"><thead><tr><th>Model</th><th>Endpoint</th><th>Price in / out per million tokens</th><th>Status</th><th /></tr></thead><tbody>{items.map((m) => <tr key={m.id}><td className="text-ink-100">{m.name} {m.version}<div className="text-[11px] text-ink-500">{m.upstream_model}</div></td><td>{m.endpoint}</td><td className="tabular-nums">{m.price_in_per_mtok} / {m.price_out_per_mtok}</td><td><StatusBadge status={m.status} /></td>
          <td className="text-end">{manage && m.status === "active" && <Button size="sm" variant="ghost" loading={busy === m.id} onClick={() => void act(m.id, (b) => api.post(`${b}/ai/models/${m.id}/deprecate`), "Model retired")}>Retire</Button>}</td></tr>)}</tbody></table>
      )}</Loaded></Card>
      <Card title="Endpoints" subtitle="Where models run." actions={manage && <Button size="sm" onClick={() => setForm("endpoint")}>New endpoint</Button>} bodyClass="p-0"><Loaded q={ends} empty="No endpoints yet">{(items) => (
        <table className="table-base"><thead><tr><th>Endpoint</th><th>Where</th><th>Most sensitive data</th><th>Last check</th><th /></tr></thead><tbody>{items.map((e) => <tr key={e.id}><td className="text-ink-100">{e.name}<div className="text-[11px] text-ink-500">{e.provider}, {e.base_url}</div></td><td>{humanize(e.deployment_kind)}{e.region && `, ${e.region}`}</td><td>{e.max_classification}</td>
          <td>{!e.enabled ? <Badge>off</Badge> : e.last_check_ok == null ? <span className="text-ink-500">never</span> : <Badge tone={e.last_check_ok ? "success" : "danger"}>{e.last_check_ok ? "answers" : "does not answer"}</Badge>}{e.last_error && <div className="max-w-xs truncate text-[11px] text-rose-300" title={e.last_error}>{e.last_error}</div>}</td>
          <td className="text-end">{manage && <><Button size="sm" variant="ghost" loading={busy === `c${e.id}`} onClick={() => void act(`c${e.id}`, (b) => api.post(`${b}/ai/endpoints/${e.id}/check`))}>Check</Button><Button size="sm" variant="ghost" loading={busy === e.id} onClick={() => void act(e.id, (b) => api.post(`${b}/ai/endpoints/${e.id}/${e.enabled ? "disable" : "enable"}`))}>{e.enabled ? "Turn off" : "Turn on"}</Button></>}</td></tr>)}</tbody></table>
      )}</Loaded></Card>
      {form === "endpoint" && <FormModal title="New endpoint" done="Endpoint added" onClose={() => setForm(null)}
        fields={[{ name: "name", label: "Name", required: true }, { name: "provider", label: "Speaks the API of", type: "select", required: true, options: [["openai", "OpenAI"], ["anthropic", "Anthropic"], ["google", "Google"], ["vllm", "vLLM"], ["ollama", "Ollama"], ["openai_compatible", "Another server that speaks OpenAI's API"]].map(([value, label]) => ({ value, label })) }, { name: "base_url", label: "Address", required: true, placeholder: "https://models.example.com" }, { name: "key", label: "API key", type: "password", hint: "Stored encrypted; leave empty if it needs none" },
          { name: "deployment_kind", label: "Where it runs", type: "select", required: true, initial: "customer_hosted", options: [["external_api", "Someone else's API"], ["customer_hosted", "A server of ours"], ["dedicated_gpu", "A dedicated GPU"]].map(([value, label]) => ({ value, label })) }, { name: "region", label: "Region" }, { name: "max_classification", label: "Most sensitive data it may see", type: "select", required: true, initial: "internal", options: choose(CLASSES) }]}
        onSubmit={async ({ key, ...v }, b) => api.post(`${b}/ai/endpoints`, { ...v, secret_ref: key ? await store(`ai-${v.name}`, key) : "" })} />}
      {form === "model" && <FormModal title="New model" done="Model added" onClose={() => setForm(null)}
        fields={[{ name: "name", label: "Name", required: true }, { name: "version", label: "Version", required: true, initial: "1" }, { name: "endpoint_id", label: "Endpoint", type: "select", required: true, options: (ends.data?.items ?? []).map((e) => ({ value: e.id, label: e.name })) }, { name: "upstream_model", label: "What the endpoint calls it", required: true }, { name: "pin", label: "Price per million input tokens", type: "number", required: true, initial: "0" }, { name: "pout", label: "Price per million output tokens", type: "number", required: true, initial: "0" }, { name: "context_tokens", label: "Longest input (tokens)", type: "number", initial: "0", hint: "0 if not known" }, { name: "notes", label: "Notes" }]}
        onSubmit={(v, b) => api.post(`${b}/ai/models`, { name: v.name, version: v.version, endpoint_id: v.endpoint_id, upstream_model: v.upstream_model, notes: v.notes, price_in_per_mtok: num(v.pin), price_out_per_mtok: num(v.pout), context_tokens: num(v.context_tokens) ?? 0 })} />}
      {alias && <FormModal title={a ? `Edit ${a.alias}` : "New name"} submit="Save" done="Saved" onClose={() => setAlias(null)}
        fields={(v) => [...(a ? [] : [{ name: "alias", label: "Name", required: true, placeholder: "chat" }]), { name: "targets", label: "Models, tried in the order you tick them", type: "checks", initial: a?.targets.join(","), options: active.map((m) => ({ value: m.id, label: `${m.name} ${m.version} on ${m.endpoint}` })) }, { name: "allowed_roles", label: "Roles that may use it", type: "checks", initial: a?.allowed_roles.join(","), options: choose(ROLES), hint: "None ticked: everyone" }, { name: "agents_allowed", label: "Agents may use it", type: "checkbox", initial: a?.agents_allowed ? "true" : "" },
          { name: "routing", label: "Order", type: "select", required: true, initial: a?.routing ?? "ordered", options: [{ value: "ordered", label: "As ticked" }, { value: "hybrid", label: "Our own servers first, outside APIs as overflow" }] }, ...((v.routing ?? a?.routing) === "hybrid" ? [{ name: "external", label: "Most sensitive data for outside APIs", type: "select" as const, required: true, initial: a?.external_max_classification || "internal", options: choose(CLASSES) }] : [])]}
        onSubmit={(v, b) => api.put(`${b}/ai/aliases/${encodeURIComponent(a?.alias ?? v.alias)}`, { targets: list(v.targets), allowed_roles: list(v.allowed_roles), agents_allowed: !!v.agents_allowed, routing: v.routing, external_max_classification: v.external ?? "" })} />}
    </div>
  );
}

function Limits({ q }: { q: { data?: Policy; error: unknown } }) {
  const { can } = useOrg();
  const [edit, setEdit] = useState(false);
  const p = q.data;
  const any = (n: number, unit: string) => (n ? `${n.toLocaleString()} ${unit}` : "no limit");
  return (
    <Card title="Limits" actions={can("ai:manage") && <Button size="sm" onClick={() => setEdit(true)} disabled={!p}>Change</Button>}>
      {q.error ? <ErrorBox error={q.error} /> : !p ? <Spinner /> : <KV items={[["Secrets and personal data in a question", { redact: "removed before sending", block: "the question is refused", off: "sent as they are" }[p.redaction_mode] ?? p.redaction_mode], ["Also treated as secret", p.extra_patterns.length ? p.extra_patterns.join(", ") : "nothing extra"], ["Regions", p.allowed_regions.length ? p.allowed_regions.join(", ") : "any"], ["Per person and day", `${any(p.user_daily_tokens, "tokens")}, ${any(p.user_daily_cost, "cost")}`], ["Calls per minute", any(p.rpm, "")]]} />}
      {edit && p && <FormModal title="AI limits" submit="Save" done="Limits saved" onClose={() => setEdit(false)}
        fields={[{ name: "redaction_mode", label: "Secrets and personal data in a question", type: "select", required: true, initial: p.redaction_mode, options: [{ value: "redact", label: "Remove them before sending" }, { value: "block", label: "Refuse the question" }, { value: "off", label: "Send as they are" }] }, { name: "extra_patterns", label: "Also treat as secret", type: "textarea", rows: 3, initial: p.extra_patterns.join("\n"), hint: "One regular expression per line" }, { name: "allowed_regions", label: "Allowed regions", initial: p.allowed_regions.join(", "), hint: "Separated by commas; empty allows any" },
          { name: "tokens", label: "Tokens per person and day", type: "number", initial: String(p.user_daily_tokens), hint: "0 means no limit" }, { name: "cost", label: "Cost per person and day", type: "number", initial: String(p.user_daily_cost), hint: "0 means no limit" }, { name: "rpm", label: "Calls per minute", type: "number", initial: String(p.rpm), hint: "0 means no limit" }]}
        onSubmit={(v, b) => api.put(`${b}/ai/policy`, { redaction_mode: v.redaction_mode, extra_patterns: v.extra_patterns.split("\n").map((x) => x.trim()).filter(Boolean), allowed_regions: list(v.allowed_regions), user_daily_tokens: num(v.tokens) ?? 0, user_daily_cost: num(v.cost) ?? 0, rpm: num(v.rpm) ?? 0 })} />}
    </Card>
  );
}
