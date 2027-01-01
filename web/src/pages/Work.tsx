import { KanbanSquare, Plus } from "lucide-react";
import { useState } from "react";
import { FormModal, list, Loaded, num, opt, useAct, useGet, useList, useMembers, who, type Field } from "@/components/kit";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, ErrorBox, Mono, PageHeader, Spinner, StatusBadge, Tabs } from "@/components/ui";
import { api, qs } from "@/lib/api";
import { dateTime, humanize, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";

type Item = { id: string; key: string; type: string; title: string; description: string; status: string; priority: string; assignee_id?: string; assignee?: string; reporter: string;
  parent_key?: string; sprint_id?: string; milestone_id?: string; estimate?: number; due_date?: string; labels: string[]; blocked_by: string[]; ext_url?: string; updated_at: string };
type Column = { status: string; count: number; points: number; items: Item[] };
type Sprint = { id: string; name: string; goal: string; start_date: string; end_date: string; status: string; committed_points: number; completed_points: number; items: number; done_items: number };
type Milestone = { id: string; name: string; description: string; due_date?: string; status: string; items: number; done: number; at_risk: boolean };
type Comment = { id: string; kind: string; author: string; body: string; created_at: string };
type Activity = { actor: string; action: string; detail: Record<string, unknown>; at: string };
type Approval = { id: string; item?: string; approver_id: string; requested_by: string; note: string; status: string; decision_note?: string; created_at: string };

const STATUSES = ["backlog", "todo", "in_progress", "in_review", "blocked", "done", "cancelled"];
const TYPES = ["epic", "story", "task", "bug", "issue", "change"];
const PRIORITIES = ["p0", "p1", "p2", "p3"];
const choose = (v: string[]) => v.map((x) => ({ value: x, label: humanize(x) }));
const prioTone = (p: string) => (p === "p0" ? "danger" : p === "p1" ? "warning" : p === "p2" ? "info" : "neutral") as "danger" | "warning" | "info" | "neutral";

type Tab = "board" | "list" | "plan" | "approvals";

export default function WorkPage() {
  const { can } = useOrg();
  const [tab, setTab] = useState<Tab>("board");
  const [sprint, setSprint] = useState("");
  const [mine, setMine] = useState(false);
  const [text, setText] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const sprints = useGet<{ items: Sprint[] }>("/work/sprints");
  const milestones = useGet<{ items: Milestone[] }>("/work/milestones");
  const waiting = useGet<{ items: Approval[] }>("/work/approvals");
  const members = useMembers();
  const write = can("work:write");
  const plans: Field[] = [
    { name: "sprint_id", label: "Sprint", type: "select", options: (sprints.data?.items ?? []).filter((s) => s.status !== "closed").map((s) => ({ value: s.id, label: s.name })), initial: sprint },
    { name: "milestone_id", label: "Milestone", type: "select", options: (milestones.data?.items ?? []).map((m) => ({ value: m.id, label: m.name })) },
  ];
  return (
    <div className="space-y-6">
      <PageHeader icon={<KanbanSquare className="size-5" />} title="Work" subtitle="Tickets, sprints, milestones and sign-offs. Tickets can be linked to services, changes and incidents."
        actions={write && <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setAdding(true)}>New ticket</Button>} />
      <div className="flex flex-wrap items-center gap-3">
        <Tabs value={tab} onChange={setTab} tabs={[{ id: "board", label: "Board" }, { id: "list", label: "List" }, { id: "plan", label: "Sprints and milestones" }, { id: "approvals", label: "Waiting for me", count: waiting.data?.items.length ?? 0 }]} />
        {(tab === "board" || tab === "list") && <>
          <select aria-label="Sprint" className="input w-48" value={sprint} onChange={(e) => setSprint(e.target.value)}><option value="">All sprints</option>{sprints.data?.items.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
          <input aria-label="Search tickets" className="input w-56" placeholder="Words or a key such as AE-12" value={text} onChange={(e) => setText(e.target.value)} />
          {tab === "list" && <label className="flex items-center gap-2 text-[13px] text-ink-300"><input type="checkbox" checked={mine} onChange={(e) => setMine(e.target.checked)} />Only mine</label>}
        </>}
      </div>
      {tab === "board" && <Board sprint={sprint} text={text} onOpen={setOpen} write={write} />}
      {tab === "list" && <ItemList sprint={sprint} text={text} mine={mine} onOpen={setOpen} />}
      {tab === "plan" && <Plan sprints={sprints} milestones={milestones} write={write} />}
      {tab === "approvals" && (
        <Card title="Sign-offs waiting for me" bodyClass="p-0"><Loaded q={waiting} empty="Nothing is waiting for you">{(items) => (
          <ul className="divide-y divide-white/[0.05]">{items.map((a) => <ApprovalRow key={a.id} a={a} name={members.name} decide />)}</ul>
        )}</Loaded></Card>
      )}
      {open && <Ticket id={open} onClose={() => setOpen(null)} plans={plans} write={write} />}
      {adding && (
        <FormModal title="New ticket" done="Ticket created" onClose={() => setAdding(false)}
          fields={[{ name: "title", label: "Title", required: true }, { name: "type", label: "Type", type: "select", required: true, initial: "task", options: choose(TYPES) }, { name: "priority", label: "Priority", type: "select", required: true, initial: "p2", options: choose(PRIORITIES) },
            { name: "description", label: "Description", type: "textarea" }, { name: "assignee_id", label: "Assignee", type: "select", options: members.options }, ...plans,
            { name: "estimate", label: "Estimate (points)", type: "number" }, { name: "due_date", label: "Due", type: "date" }, { name: "labels", label: "Labels", hint: "Separated by commas" }]}
          onSubmit={(v, base) => api.post(`${base}/work/items`, { title: v.title, type: v.type, priority: v.priority, description: v.description, assignee_id: opt(v.assignee_id), sprint_id: opt(v.sprint_id), milestone_id: opt(v.milestone_id), estimate: num(v.estimate), due_date: opt(v.due_date), labels: list(v.labels) })} />
      )}
    </div>
  );
}

function Board({ sprint, text, onOpen, write }: { sprint: string; text: string; onOpen: (k: string) => void; write: boolean }) {
  const q = useGet<{ columns: Column[] }>(`/work/board${qs({ sprint_id: sprint, q: text })}`);
  const { act, busy } = useAct();
  if (q.error) return <ErrorBox error={q.error} />;
  if (!q.data) return <Spinner />;
  return (
    <div className="grid grid-flow-col auto-cols-[minmax(230px,1fr)] gap-3 overflow-x-auto pb-2" role="list" aria-label="Board columns" tabIndex={0}>
      {q.data.columns.filter((c) => c.status !== "cancelled" || c.count).map((c) => (
        <section key={c.status} role="listitem" aria-label={humanize(c.status)} className="panel flex max-h-[70vh] flex-col"
          onDragOver={(e) => write && e.preventDefault()}
          onDrop={(e) => { const key = e.dataTransfer.getData("text/ticket"); if (write && key) void act("move", (b) => api.post(`${b}/work/items/${key}/move`, { status: c.status })); }}>
          <header className="flex items-center justify-between border-b border-white/[0.06] px-3 py-2 text-[12px]"><span className="font-medium text-ink-100">{humanize(c.status)}</span><span className="tabular-nums text-ink-400">{c.count}{c.points > 0 && ` · ${c.points} pts`}</span></header>
          <div className="flex-1 space-y-2 overflow-auto p-2">{c.items.map((i) => (
            <button key={i.id} type="button" draggable={write && !busy} onDragStart={(e) => e.dataTransfer.setData("text/ticket", i.key)} onClick={() => onOpen(i.key)}
              className="block w-full rounded-lg border border-white/[0.07] bg-white/[0.03] p-2.5 text-start text-[12.5px] hover:border-white/20">
              <div className="flex items-center gap-2"><Mono className="text-[11px]">{i.key}</Mono><Badge tone={prioTone(i.priority)}>{i.priority}</Badge>{i.blocked_by.length > 0 && <Badge tone="danger">waits for {i.blocked_by.join(", ")}</Badge>}</div>
              <div className="mt-1 text-ink-100">{i.title}</div>
              <div className="mt-1 text-[11px] text-ink-400">{i.assignee ?? "Nobody yet"}{i.due_date && ` · due ${i.due_date}`}</div>
            </button>
          ))}{c.count > c.items.length && <p className="px-1 py-2 text-center text-[11.5px] text-ink-400">The first {c.items.length} of {c.count}. The list shows all of them.</p>}</div>
        </section>
      ))}
    </div>
  );
}

function ItemList({ sprint, text, mine, onOpen }: { sprint: string; text: string; mine: boolean; onOpen: (k: string) => void }) {
  const q = useList<{ items: Item[] }>(`/work/items${qs({ sprint_id: sprint, q: text, mine: mine && "true" })}`);
  return (
    <Card title="Tickets" bodyClass="p-0"><Loaded q={q} empty="No tickets">{(items) => (
      <table className="table-base"><thead><tr><th>Key</th><th>Title</th><th>Type</th><th>Status</th><th>Priority</th><th>Assignee</th><th>Due</th><th>Updated</th></tr></thead>
        <tbody>{items.map((i) => (
          <tr key={i.id}><td><Mono>{i.key}</Mono></td><td><button className="text-start text-ink-100 hover:underline" onClick={() => onOpen(i.key)}>{i.title}</button></td><td>{i.type}</td><td><StatusBadge status={i.status} /></td>
            <td><Badge tone={prioTone(i.priority)}>{i.priority}</Badge></td><td>{i.assignee ?? "—"}</td><td>{i.due_date ?? "—"}</td><td className="text-ink-400">{timeAgo(i.updated_at)}</td></tr>
        ))}</tbody></table>
    )}</Loaded></Card>
  );
}

function ApprovalRow({ a, name, decide }: { a: Approval; name: (id?: string) => string; decide?: boolean }) {
  const { act, busy } = useAct();
  const go = (decision: string) => void act(decision, (b) => api.post(`${b}/work/approvals/${a.id}/decision`, { decision }), decision === "approved" ? "Signed off" : "Turned down");
  return (
    <li className="flex flex-wrap items-center gap-3 px-4 py-2.5 text-[13px]">
      {a.item && <Mono>{a.item}</Mono>}<span className="flex-1 text-ink-200">{a.note || "Sign-off requested"}<span className="block text-xs text-ink-500">asked of {name(a.approver_id)}, {timeAgo(a.created_at)}</span></span>
      <StatusBadge status={a.status} />
      {decide && a.status === "pending" && <><Button size="sm" variant="success" loading={busy === "approved"} onClick={() => go("approved")}>Sign off</Button><Button size="sm" variant="danger" loading={busy === "rejected"} onClick={() => go("rejected")}>Turn down</Button></>}
    </li>
  );
}

function Ticket({ id, onClose, plans, write }: { id: string; onClose: () => void; plans: Field[]; write: boolean }) {
  const q = useGet<{ item: Item }>(`/work/items/${id}`);
  const comments = useGet<{ items: Comment[] }>(`/work/items/${id}/comments`);
  const activity = useGet<{ items: Activity[] }>(`/work/items/${id}/activity`);
  const approvals = useGet<{ items: Approval[] }>(`/work/items/${id}/approvals`);
  const members = useMembers();
  const { act, busy } = useAct();
  const [body, setBody] = useState("");
  const [dep, setDep] = useState("");
  const [editing, setEditing] = useState(false);
  const [asking, setAsking] = useState(false);
  const i = q.data?.item;
  if (editing && i) return (
    <FormModal title={`Edit ${i.key}`} submit="Save" done="Saved" onClose={() => setEditing(false)}
      fields={[{ name: "title", label: "Title", required: true, initial: i.title }, { name: "description", label: "Description", type: "textarea", initial: i.description, rows: 6 }, { name: "priority", label: "Priority", type: "select", required: true, initial: i.priority, options: choose(PRIORITIES) },
        ...plans.map((f) => ({ ...f, initial: (f.name === "sprint_id" ? i.sprint_id : i.milestone_id) ?? "" })), { name: "estimate", label: "Estimate (points)", type: "number", initial: i.estimate?.toString() }, { name: "due_date", label: "Due", type: "date", initial: i.due_date }, { name: "labels", label: "Labels", initial: i.labels.join(", "), hint: "Separated by commas" }]}
      onSubmit={(v, b) => api.patch(`${b}/work/items/${i.key}`, { title: v.title, description: v.description, priority: v.priority, sprint_id: v.sprint_id, milestone_id: v.milestone_id, estimate: num(v.estimate), due_date: v.due_date, labels: list(v.labels) })} />
  );
  if (asking && i) return (
    <FormModal title={`Ask for a sign-off on ${i.key}`} submit="Ask" done="Asked" onClose={() => setAsking(false)}
      fields={[{ name: "approver_id", label: "Who decides", type: "select", required: true, options: members.options }, { name: "note", label: "What they should check", type: "textarea" }]}
      onSubmit={(v, b) => api.post(`${b}/work/items/${i.key}/approvals`, v)} />
  );
  return (
    <Modal open wide onClose={onClose} title={i ? `${i.key} ${i.title}` : id} subtitle={i && `${i.type}, reported by ${who(i.reporter)}${i.parent_key ? `, part of ${i.parent_key}` : ""}`}>
      {q.error ? <ErrorBox error={q.error} /> : !i ? <Spinner /> : (
        <div className="space-y-5">
          <div className="grid gap-3 sm:grid-cols-3">
            <div><label className="label" htmlFor="t-status">Status</label><select id="t-status" className="input w-full" value={i.status} disabled={!write || busy !== ""} onChange={(e) => void act("status", (b) => api.patch(`${b}/work/items/${i.key}`, { status: e.target.value }))}>{STATUSES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}</select></div>
            <div><label className="label" htmlFor="t-assignee">Assignee</label><select id="t-assignee" className="input w-full" value={i.assignee_id ?? ""} disabled={!write || busy !== ""} onChange={(e) => void act("assignee", (b) => api.patch(`${b}/work/items/${i.key}`, { assignee_id: e.target.value }))}><option value="">Nobody</option>{members.options.map((m) => <option key={m.value} value={m.value}>{m.label}</option>)}</select></div>
            <div className="flex items-end gap-2">{write && <><Button onClick={() => setEditing(true)}>Edit</Button><Button onClick={() => setAsking(true)}>Ask for sign-off</Button></>}</div>
          </div>
          <p className="whitespace-pre-wrap text-[13px] text-ink-200">{i.description || <span className="text-ink-500">No description.</span>}</p>
          <div className="flex flex-wrap items-center gap-2 text-[12px] text-ink-400"><Badge tone={prioTone(i.priority)}>{i.priority}</Badge>{i.estimate != null && <span>{i.estimate} points</span>}{i.due_date && <span>due {i.due_date}</span>}{i.labels.map((l) => <Badge key={l}>{l}</Badge>)}</div>
          <section><h3 className="label">Waits for</h3>
            <div className="flex flex-wrap items-center gap-2">{i.blocked_by.length ? i.blocked_by.map((k) => <Badge key={k} tone="danger">{k}{write && <button aria-label={`Stop waiting for ${k}`} className="ms-1" onClick={() => void act("undep", (b) => api.del(`${b}/work/items/${i.key}/dependencies/${k}`))}>×</button>}</Badge>) : <span className="text-[13px] text-ink-500">Nothing open</span>}
              {write && <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); void act("dep", (b) => api.put(`${b}/work/items/${i.key}/dependencies/${encodeURIComponent(dep.trim())}`)).then((r) => r && setDep("")); }}><input aria-label="Key of a ticket to wait for" className="input h-7 w-32" placeholder="AE-12" required value={dep} onChange={(e) => setDep(e.target.value)} /><Button size="sm" type="submit">Add</Button></form>}</div></section>
          {!!approvals.data?.items.length && <section><h3 className="label">Sign-offs</h3><ul className="divide-y divide-white/[0.05] rounded-lg border border-white/[0.07]">{approvals.data.items.map((a) => <ApprovalRow key={a.id} a={{ ...a, item: undefined }} name={members.name} />)}</ul></section>}
          <section><h3 className="label">Comments</h3>
            <ul className="space-y-2">{comments.data?.items.map((c) => <li key={c.id} className="rounded-lg border border-white/[0.07] p-3 text-[13px]"><div className="text-xs text-ink-500">{who(c.author)}, {timeAgo(c.created_at)}</div><p className="whitespace-pre-wrap text-ink-200">{c.body}</p></li>)}</ul>
            {write && <form className="mt-2 flex gap-2" onSubmit={(e) => { e.preventDefault(); void act("comment", (b) => api.post(`${b}/work/items/${i.key}/comments`, { body })).then((r) => r && setBody("")); }}><input aria-label="Comment" className="input flex-1" required value={body} placeholder="Write a comment; @name@company.com notifies someone" onChange={(e) => setBody(e.target.value)} /><Button type="submit" loading={busy === "comment"}>Comment</Button></form>}</section>
          <details><summary className="cursor-pointer text-[12px] text-ink-400">History ({activity.data?.items.length ?? 0})</summary><ol className="mt-2 max-h-60 space-y-1 overflow-auto text-[12px] text-ink-300">{activity.data?.items.map((a, k) => <li key={k}><span className="text-ink-500">{dateTime(a.at)}</span> {who(a.actor)}: {humanize(a.action)} {Object.keys(a.detail ?? {}).join(", ")}</li>)}</ol></details>
        </div>
      )}
    </Modal>
  );
}

function Plan({ sprints, milestones, write }: { sprints: ReturnType<typeof useGet<{ items: Sprint[] }>>; milestones: ReturnType<typeof useGet<{ items: Milestone[] }>>; write: boolean }) {
  const [form, setForm] = useState<"sprint" | "milestone" | null>(null);
  const [closing, setClosing] = useState<Sprint | null>(null);
  const { act, busy } = useAct();
  return (
    <div className="grid gap-6 xl:grid-cols-2">
      <Card title="Sprints" actions={write && <Button size="sm" onClick={() => setForm("sprint")}>New sprint</Button>} bodyClass="p-0"><Loaded q={sprints} empty="No sprints yet">{(items) => (
        <ul className="divide-y divide-white/[0.05]">{items.map((s) => (
          <li key={s.id} className="flex flex-wrap items-center gap-3 px-4 py-3 text-[13px]"><div className="flex-1"><div className="text-ink-100">{s.name}</div><div className="text-xs text-ink-500">{s.start_date} to {s.end_date} · {s.done_items} of {s.items} done · {s.completed_points} of {s.committed_points} points</div>{s.goal && <div className="text-xs text-ink-400">{s.goal}</div>}</div><StatusBadge status={s.status} />
            {write && s.status === "planned" && <Button size="sm" loading={busy === s.id} onClick={() => void act(s.id, (b) => api.post(`${b}/work/sprints/${s.id}/start`), "Sprint started")}>Start</Button>}
            {write && s.status === "active" && <Button size="sm" onClick={() => setClosing(s)}>Close</Button>}</li>
        ))}</ul>
      )}</Loaded></Card>
      <Card title="Milestones" actions={write && <Button size="sm" onClick={() => setForm("milestone")}>New milestone</Button>} bodyClass="p-0"><Loaded q={milestones} empty="No milestones yet">{(items) => (
        <ul className="divide-y divide-white/[0.05]">{items.map((m) => (
          <li key={m.id} className="flex items-center gap-3 px-4 py-3 text-[13px]"><div className="flex-1"><div className="text-ink-100">{m.name}</div><div className="text-xs text-ink-500">{m.due_date ? `due ${m.due_date}` : "no date"} · {m.done} of {m.items} done</div></div>{m.at_risk && <Badge tone="warning">at risk</Badge>}<StatusBadge status={m.status} /></li>
        ))}</ul>
      )}</Loaded></Card>
      {form === "sprint" && <FormModal title="New sprint" done="Sprint created" onClose={() => setForm(null)} fields={[{ name: "name", label: "Name", required: true }, { name: "goal", label: "Goal" }, { name: "start_date", label: "Starts", type: "date", required: true }, { name: "end_date", label: "Ends", type: "date", required: true }]} onSubmit={(v, b) => api.post(`${b}/work/sprints`, v)} />}
      {form === "milestone" && <FormModal title="New milestone" done="Milestone created" onClose={() => setForm(null)} fields={[{ name: "name", label: "Name", required: true }, { name: "description", label: "Description", type: "textarea" }, { name: "due_date", label: "Due", type: "date" }]} onSubmit={(v, b) => api.post(`${b}/work/milestones`, { ...v, due_date: opt(v.due_date) })} />}
      {closing && <FormModal title={`Close ${closing.name}`} subtitle={`${closing.items - closing.done_items} ticket(s) are not done.`} submit="Close sprint" done="Sprint closed" onClose={() => setClosing(null)}
        fields={[{ name: "carry_to", label: "Move open tickets to", type: "select", placeholder: "Back to the backlog", options: (sprints.data?.items ?? []).filter((s) => s.status === "planned").map((s) => ({ value: s.id, label: s.name })) }]} onSubmit={(v, b) => api.post(`${b}/work/sprints/${closing.id}/close`, v)} />}
    </div>
  );
}
