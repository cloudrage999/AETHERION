import { PhoneCall, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { FormModal, Loaded, num, opt, useAct, useGet, useList, useMembers, type Field } from "@/components/kit";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, ErrorBox, Mono, PageHeader, StatusBadge, Tabs } from "@/components/ui";
import { api } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";

type Shift = { user_id: string; start: string; end: string; source: string };
type Schedule = { id: string; name: string; rotation_hours: number; handoff_at: string; participants: string[]; on_call?: { user_id: string; source: string; until: string } };
type Level = { delay_minutes: number; targets: { kind: string; id: string }[] };
type Escalation = { id: string; name: string; levels: Level[]; repeats: number };
type Runbook = { id: string; name: string; version: number; title: string; description: string; steps: { title: string; detail: string }[]; service_id?: string; created_by: string; created_at: string };
type Rule = { id: string; name: string; priority: number; match: { source?: string; min_severity?: string; service?: string; labels?: Record<string, string> }; service_id?: string; escalation_policy_id?: string; runbook_id?: string; create_incident: boolean; incident_severity?: string; create_task: boolean; suppress: boolean; enabled: boolean };
type Task = { id: string; title: string; description: string; owner_id?: string; due_at?: string; status: string; source: string; overdue: boolean; incident_number?: number };
type Service = { id: string; name: string; title: string };

type Tab = "schedules" | "escalation" | "runbooks" | "rules" | "tasks";
const NAME = "Lowercase letters, digits and dashes";

export default function OnCallPage() {
  const { can } = useOrg();
  const [tab, setTab] = useState<Tab>("schedules");
  const configure = can("ops:configure");
  return (
    <div className="space-y-6">
      <PageHeader icon={<PhoneCall className="size-5" />} title="On-call and runbooks" subtitle="Who is paged, in which order, which alerts lead to an incident, and the steps to follow when one opens." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "schedules", label: "Schedules" }, { id: "escalation", label: "Escalation" }, { id: "runbooks", label: "Runbooks" }, { id: "rules", label: "Alert rules" }, { id: "tasks", label: "Follow-up tasks" }]} />
      {tab === "schedules" && <Schedules configure={configure} />}
      {tab === "escalation" && <Escalations configure={configure} />}
      {tab === "runbooks" && <Runbooks configure={configure} />}
      {tab === "rules" && <Rules configure={configure} />}
      {tab === "tasks" && <Tasks />}
    </div>
  );
}

function Schedules({ configure }: { configure: boolean }) {
  const { can } = useOrg();
  const q = useGet<{ items: Schedule[] }>("/oncall/schedules");
  const members = useMembers();
  const [adding, setAdding] = useState(false);
  const [cover, setCover] = useState<Schedule | null>(null);
  const [shifts, setShifts] = useState<Schedule | null>(null);
  return (
    <Card title="Schedules" subtitle="A rotation hands over after a fixed number of hours. An override covers part of it." actions={configure && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>New schedule</Button>} bodyClass="p-0">
      <Loaded q={q} empty="No schedules yet">{(items) => (
        <table className="table-base"><thead><tr><th>Schedule</th><th>On call now</th><th>Until</th><th>Rotation</th><th>People</th><th /></tr></thead>
          <tbody>{items.map((s) => (
            <tr key={s.id}><td className="text-ink-100">{s.name}</td><td>{s.on_call ? <>{members.name(s.on_call.user_id)} {s.on_call.source === "override" && <Badge tone="violet">override</Badge>}</> : "Nobody"}</td><td>{dateTime(s.on_call?.until)}</td><td>{s.rotation_hours} h</td><td>{s.participants.map(members.name).join(", ")}</td>
              <td className="text-end"><Button size="sm" variant="ghost" onClick={() => setShifts(s)}>Next two weeks</Button>{can("ops:respond") && <Button size="sm" variant="ghost" onClick={() => setCover(s)}>Cover a shift</Button>}</td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {adding && <FormModal title="New schedule" done="Schedule created" onClose={() => setAdding(false)}
        fields={[{ name: "name", label: "Name", required: true, hint: NAME }, { name: "people", label: "People, in order of rotation", type: "checks", options: members.options }, { name: "rotation_hours", label: "Hours per shift", type: "number", required: true, initial: "168" }, { name: "handoff_at", label: "First handover", type: "datetime-local", hint: "Empty means now" }]}
        onSubmit={(v, b) => api.post(`${b}/oncall/schedules`, { name: v.name, participants: v.people ? v.people.split(",") : [], rotation_hours: num(v.rotation_hours), handoff_at: v.handoff_at ? new Date(v.handoff_at).toISOString() : undefined })} />}
      {cover && <FormModal title={`Cover a shift in ${cover.name}`} submit="Save" done="Override added" onClose={() => setCover(null)}
        fields={[{ name: "user_id", label: "Who covers", type: "select", required: true, options: members.options }, { name: "starts_at", label: "From", type: "datetime-local", required: true }, { name: "ends_at", label: "To", type: "datetime-local", required: true }, { name: "reason", label: "Reason" }]}
        onSubmit={(v, b) => api.post(`${b}/oncall/schedules/${cover.id}/overrides`, { ...v, starts_at: new Date(v.starts_at).toISOString(), ends_at: new Date(v.ends_at).toISOString() })} />}
      {shifts && <Shifts s={shifts} name={members.name} onClose={() => setShifts(null)} />}
    </Card>
  );
}

function Shifts({ s, name, onClose }: { s: Schedule; name: (id: string) => string; onClose: () => void }) {
  const q = useGet<{ items: Shift[] }>(`/oncall/schedules/${s.id}/shifts`);
  return <Modal open onClose={onClose} title={`${s.name}: next two weeks`}><Loaded q={q} empty="No shifts">{(items) => (
    <ul className="divide-y divide-white/[0.05] text-[13px]">{items.map((x) => <li key={x.start} className="flex items-center gap-3 py-2"><span className="flex-1 text-ink-100">{name(x.user_id)}</span>{x.source === "override" && <Badge tone="violet">override</Badge>}<span className="text-ink-400">{dateTime(x.start)} to {dateTime(x.end)}</span></li>)}</ul>
  )}</Loaded></Modal>;
}

function Escalations({ configure }: { configure: boolean }) {
  const q = useGet<{ items: Escalation[] }>("/escalation-policies");
  const schedules = useGet<{ items: Schedule[] }>("/oncall/schedules");
  const members = useMembers();
  const [levels, setLevels] = useState(0); // > 0 while the form is open
  const targets = [...(schedules.data?.items ?? []).map((s) => ({ value: `schedule:${s.id}`, label: `Whoever is on call in ${s.name}` })), ...members.options.map((m) => ({ value: `user:${m.value}`, label: m.label }))];
  const label = (t: { kind: string; id: string }) => targets.find((x) => x.value === `${t.kind}:${t.id}`)?.label ?? t.id;
  return (
    <Card title="Escalation policies" subtitle="Each level is paged when the one before it has not acknowledged in time." actions={configure && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setLevels(1)}>New policy</Button>} bodyClass="p-0">
      <Loaded q={q} empty="No escalation policies yet">{(items) => (
        <ul className="divide-y divide-white/[0.05]">{items.map((p) => (
          <li key={p.id} className="px-4 py-3 text-[13px]"><div className="text-ink-100">{p.name}{p.repeats > 0 && <span className="text-ink-500"> · repeats {p.repeats} time(s)</span>}</div>
            <ol className="mt-1 list-decimal ps-5 text-ink-300">{p.levels.map((l, i) => <li key={i}>{l.targets.map(label).join(", ")}, then wait {l.delay_minutes} min</li>)}</ol></li>
        ))}</ul>
      )}</Loaded>
      {levels > 0 && <FormModal title="New escalation policy" done="Policy created" onClose={() => setLevels(0)}
        fields={[{ name: "name", label: "Name", required: true, hint: NAME }, ...Array.from({ length: levels }, (_, i): Field[] => [
          { name: `who${i}`, label: `Level ${i + 1}: page`, type: "checks", options: targets }, { name: `wait${i}`, label: `Level ${i + 1}: wait for an acknowledgement (minutes)`, type: "number", required: true, initial: "10" }]).flat(),
          { name: "repeats", label: "Start again this many times", type: "number", initial: "0" }]}
        onSubmit={(v, b) => api.post(`${b}/escalation-policies`, { name: v.name, repeats: num(v.repeats) ?? 0, levels: Array.from({ length: levels }, (_, i) => ({ delay_minutes: num(v[`wait${i}`]), targets: v[`who${i}`].split(",").filter(Boolean).map((t) => ({ kind: t.split(":")[0], id: t.split(":")[1] })) })) })}>
        {levels < 10 && <Button type="button" size="sm" onClick={() => setLevels(levels + 1)}>Add a level</Button>}
      </FormModal>}
    </Card>
  );
}

function Runbooks({ configure }: { configure: boolean }) {
  const q = useGet<{ items: Runbook[] }>("/runbooks");
  const [edit, setEdit] = useState<Runbook | "new" | null>(null);
  const [view, setView] = useState<Runbook | null>(null);
  return (
    <Card title="Runbooks" subtitle="Start one from an open incident. Saving changes makes a new version; runs in progress keep theirs." actions={configure && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setEdit("new")}>New runbook</Button>} bodyClass="p-0">
      <Loaded q={q} empty="No runbooks yet">{(items) => (
        <table className="table-base"><thead><tr><th>Runbook</th><th>Version</th><th>Steps</th><th>Saved</th><th /></tr></thead>
          <tbody>{items.map((r) => (
            <tr key={r.id}><td><button className="text-start text-ink-100 hover:underline" onClick={() => setView(r)}>{r.title}</button><div className="text-[11px] text-ink-500">{r.name}</div></td><td>v{r.version}</td><td>{r.steps.length}</td><td className="text-ink-400">{timeAgo(r.created_at)}</td>
              <td className="text-end">{configure && <Button size="sm" variant="ghost" onClick={() => setEdit(r)}>Edit</Button>}</td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {view && <Modal open wide onClose={() => setView(null)} title={view.title} subtitle={`${view.name} v${view.version}`}><p className="mb-3 whitespace-pre-wrap text-[13px] text-ink-300">{view.description}</p>
        <ol className="list-decimal space-y-2 ps-5 text-[13px] text-ink-100">{view.steps.map((s, i) => <li key={i}>{s.title}{s.detail && <pre className="mt-1 whitespace-pre-wrap font-sans text-ink-400">{s.detail}</pre>}</li>)}</ol></Modal>}
      {edit && <RunbookForm r={edit === "new" ? undefined : edit} onClose={() => setEdit(null)} />}
    </Card>
  );
}

function RunbookForm({ r, onClose }: { r?: Runbook; onClose: () => void }) {
  const [steps, setSteps] = useState(r?.steps ?? [{ title: "", detail: "" }]);
  const set = (i: number, s: Partial<{ title: string; detail: string }>) => setSteps(steps.map((x, k) => (k === i ? { ...x, ...s } : x)));
  return (
    <FormModal title={r ? `New version of ${r.name}` : "New runbook"} submit="Save" done="Runbook saved" onClose={onClose}
      fields={[...(r ? [] : [{ name: "name", label: "Name", required: true, hint: NAME }]), { name: "title", label: "Title", required: true, initial: r?.title }, { name: "description", label: "When to use it", type: "textarea", initial: r?.description, rows: 2 }]}
      onSubmit={(v, b) => api.post(`${b}/runbooks`, { name: r?.name ?? v.name, title: v.title, description: v.description, service_id: r?.service_id, steps: steps.filter((s) => s.title.trim()) })}>
      <fieldset className="space-y-3"><legend className="label">Steps</legend>{steps.map((s, i) => (
        <div key={i} className="flex gap-2"><span className="pt-2 text-[12px] tabular-nums text-ink-500">{i + 1}.</span><div className="flex-1 space-y-1">
          <input className="input w-full" aria-label={`Step ${i + 1}`} placeholder="What to do" value={s.title} required={i === 0} onChange={(e) => set(i, { title: e.target.value })} />
          <textarea className="input w-full" aria-label={`Step ${i + 1} detail`} rows={2} placeholder="Detail, commands, what to expect" value={s.detail} onChange={(e) => set(i, { detail: e.target.value })} /></div>
          {steps.length > 1 && <Button type="button" size="sm" variant="ghost" aria-label={`Remove step ${i + 1}`} onClick={() => setSteps(steps.filter((_, k) => k !== i))}><Trash2 className="size-3.5" /></Button>}</div>
      ))}<Button type="button" size="sm" onClick={() => setSteps([...steps, { title: "", detail: "" }])}>Add a step</Button></fieldset>
    </FormModal>
  );
}

function Rules({ configure }: { configure: boolean }) {
  const q = useGet<{ items: Rule[] }>("/alert-rules");
  const esc = useGet<{ items: Escalation[] }>("/escalation-policies");
  const books = useGet<{ items: Runbook[] }>("/runbooks");
  const services = useGet<{ items: Service[] }>("/ops/services");
  const { act, busy } = useAct();
  const [edit, setEdit] = useState<Rule | "new" | null>(null);
  const r = edit === "new" || !edit ? undefined : edit;
  const what = (x: Rule) => [x.suppress && "stay quiet", x.create_incident && `open a ${x.incident_severity ?? "sev3"} incident`, x.create_task && "make a task"].filter(Boolean).join(", ") || "only record";
  const when = (m: Rule["match"]) => [m.source && `from ${m.source}`, m.service && `about ${m.service}`, m.min_severity && `${m.min_severity} or worse`, ...Object.entries(m.labels ?? {}).map(([k, v]) => `${k}=${v}`)].filter(Boolean).join(", ") || "every alert";
  return (
    <Card title="Alert rules" subtitle="The first enabled rule that matches decides; a lower number comes first." actions={configure && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setEdit("new")}>New rule</Button>} bodyClass="p-0">
      <Loaded q={q} empty="No rules yet">{(items) => (
        <table className="table-base"><thead><tr><th>Order</th><th>Rule</th><th>When</th><th>Then</th><th>State</th><th /></tr></thead>
          <tbody>{items.map((x) => (
            <tr key={x.id}><td className="tabular-nums">{x.priority}</td><td className="text-ink-100">{x.name}</td><td>{when(x.match)}</td><td>{what(x)}</td><td><Badge tone={x.enabled ? "success" : "neutral"}>{x.enabled ? "on" : "off"}</Badge></td>
              <td className="text-end">{configure && <><Button size="sm" variant="ghost" onClick={() => setEdit(x)}>Edit</Button><Button size="sm" variant="ghost" loading={busy === x.id} onClick={() => void act(x.id, (b) => api.patch(`${b}/alert-rules/${x.id}`, { enabled: !x.enabled }))}>{x.enabled ? "Turn off" : "Turn on"}</Button></>}</td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {edit && <FormModal title={r ? `Edit ${r.name}` : "New alert rule"} submit="Save" done="Rule saved" onClose={() => setEdit(null)}
        fields={[...(r ? [] : [{ name: "name", label: "Name", required: true, hint: NAME }]), { name: "priority", label: "Order", type: "number", required: true, initial: String(r?.priority ?? 100) },
          { name: "source", label: "Only from this source", initial: r?.match.source, placeholder: "alertmanager" }, { name: "service", label: "Only when the alert names this service", initial: r?.match.service },
          { name: "min_severity", label: "Only at this severity or worse", type: "select", placeholder: "Any", initial: r?.match.min_severity, options: ["info", "warning", "high", "critical"].map((v) => ({ value: v, label: v })) },
          { name: "labels", label: "Only with these labels", type: "textarea", rows: 2, hint: "One key=value per line", initial: Object.entries(r?.match.labels ?? {}).map(([k, v]) => `${k}=${v}`).join("\n") },
          { name: "suppress", label: "Stay quiet: record the alert and page nobody", type: "checkbox", initial: r?.suppress ? "true" : "" }, { name: "create_incident", label: "Open an incident, or add to the one that is open", type: "checkbox", initial: r?.create_incident ? "true" : "" },
          { name: "incident_severity", label: "Incident severity", type: "select", initial: r?.incident_severity, options: ["sev1", "sev2", "sev3", "sev4"].map((v) => ({ value: v, label: v })) }, { name: "create_task", label: "Make a follow-up task", type: "checkbox", initial: r?.create_task ? "true" : "" },
          { name: "service_id", label: "Count it against this service", type: "select", initial: r?.service_id, options: (services.data?.items ?? []).map((s) => ({ value: s.id, label: s.title || s.name })) },
          { name: "escalation_policy_id", label: "Page with", type: "select", initial: r?.escalation_policy_id, options: (esc.data?.items ?? []).map((s) => ({ value: s.id, label: s.name })) }, { name: "runbook_id", label: "Start this runbook", type: "select", initial: r?.runbook_id, options: (books.data?.items ?? []).map((s) => ({ value: s.id, label: s.title })) }]}
        onSubmit={(v, b) => {
          const body = { priority: num(v.priority), suppress: !!v.suppress, create_incident: !!v.create_incident, create_task: !!v.create_task, incident_severity: opt(v.incident_severity), service_id: v.service_id, escalation_policy_id: v.escalation_policy_id, runbook_id: v.runbook_id,
            match: { source: opt(v.source), service: opt(v.service), min_severity: opt(v.min_severity), labels: Object.fromEntries(v.labels.split("\n").filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1).trim()])) } };
          return r ? api.patch(`${b}/alert-rules/${r.id}`, body) : api.post(`${b}/alert-rules`, { name: v.name, ...body });
        }} />}
    </Card>
  );
}

function Tasks() {
  const { can } = useOrg();
  const q = useList<{ items: Task[] }>("/ops-tasks");
  const members = useMembers();
  const { act, busy } = useAct();
  const [adding, setAdding] = useState(false);
  const respond = can("ops:respond");
  return (
    <Card title="Follow-up tasks" subtitle="From postmortems, alert rules, or added by hand." actions={respond && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>New task</Button>} bodyClass="p-0">
      <Loaded q={q} empty="No tasks">{(items) => (
        <table className="table-base"><thead><tr><th>Task</th><th>Owner</th><th>Due</th><th>From</th><th>Status</th></tr></thead>
          <tbody>{items.map((t) => (
            <tr key={t.id}><td className="text-ink-100">{t.title}{t.incident_number != null && <Mono className="ms-2">incident #{t.incident_number}</Mono>}</td><td>{members.name(t.owner_id)}</td><td>{t.due_at ? dateTime(t.due_at) : "—"}{t.overdue && <Badge tone="danger" className="ms-2">overdue</Badge>}</td><td>{t.source}</td>
              <td>{respond ? <select aria-label={`Status of ${t.title}`} className="input h-8 w-36" value={t.status} disabled={busy !== ""} onChange={(e) => void act(t.id, (b) => api.patch(`${b}/ops-tasks/${t.id}`, { status: e.target.value }))}>{[["open", "Open"], ["in_progress", "In progress"], ["done", "Done"], ["wont_do", "Will not do"]].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select> : <StatusBadge status={t.status} />}</td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {adding && <FormModal title="New task" done="Task created" onClose={() => setAdding(false)} fields={[{ name: "title", label: "Title", required: true }, { name: "description", label: "Description", type: "textarea" }, { name: "owner_id", label: "Owner", type: "select", options: members.options }, { name: "due_at", label: "Due", type: "datetime-local" }]}
        onSubmit={(v, b) => api.post(`${b}/ops-tasks`, { title: v.title, description: v.description, owner_id: opt(v.owner_id), due_at: v.due_at ? new Date(v.due_at).toISOString() : undefined })} />}
    </Card>
  );
}

/** Starts a runbook in an open incident. */
export function StartRunbook({ incident, onDone }: { incident: string; onDone: () => void }) {
  const q = useGet<{ items: Runbook[] }>("/runbooks");
  const { act, busy } = useAct();
  if (q.error) return <ErrorBox error={q.error} />;
  if (!q.data?.items.length) return null;
  return <select aria-label="Start a runbook" className="input h-7 w-44 text-xs" value="" disabled={busy !== ""} onChange={(e) => void act("start", (b) => api.post(`${b}/incidents/${incident}/runbooks`, { runbook_id: e.target.value }), "Runbook started").then(onDone)}>
    <option value="">Start a runbook…</option>{q.data.items.map((r) => <option key={r.id} value={r.id}>{r.title}</option>)}</select>;
}
