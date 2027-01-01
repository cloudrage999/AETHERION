import { useQueryClient } from "@tanstack/react-query";
import { CalendarClock, KeyRound, Plus, Send, Siren, UserCheck } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { dateTime, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import { FormModal, list, Loaded, num, opt, useAct, useGet, useMembers, who } from "./kit";
import { Modal } from "./Modal";
import { Badge, Button, Card, ErrorBox, Mono, Spinner } from "./ui";

export const ENVIRONMENTS = ["production", "dr", "staging", "performance", "preview", "sandbox", "test", "development"];
const envs = ENVIRONMENTS.map((e) => ({ value: e, label: e }));
const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const APPROVALS = [{ value: "change:approve", label: "Changes" }, { value: "migration:approve", label: "Migrations and cutovers" }, { value: "remote:approve", label: "Remote access" }];
const iso = (v?: string) => (v ? new Date(v).toISOString() : undefined);
const heading = (icon: ReactNode, text: string) => <span className="inline-flex items-center gap-2">{icon}{text}</span>;

/** Says on every page that the person acts beyond their role, and until when. */
export function ExtraBanner() {
  const { me } = useAuth();
  const { org, base } = useOrg();
  const { act, busy } = useAct();
  const qc = useQueryClient();
  const on = (me?.extra?.[org?.id ?? ""] ?? []).filter((x) => x.kind === "emergency" && new Date(x.until).getTime() > Date.now());
  return on.map((x) => (
    <div key={x.id} role="status" className="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-rose-400/30 bg-rose-400/[0.06] px-4 py-2.5 text-[13px] text-ink-100">
      <Siren className="size-4 shrink-0 text-rose-300" />
      <span className="flex-1">You have emergency access as <b>{x.role}</b> until {dateTime(x.until)}. Everything you do is kept for a review.</span>
      <Button size="sm" loading={busy === "end"} onClick={() => void act("end", async () => { await api.post(`${base}/emergency-access/${x.id}/end`); await qc.invalidateQueries({ queryKey: ["me"] }); }, "Emergency access ended")}>End it now</Button>
    </div>
  ));
}

// ---- maintenance windows ----

type Win = { id: string; name: string; environments: string[]; kind: "weekly" | "once"; days?: number[]; start_time?: string; timezone: string; starts_at?: string; minutes: number; state: string; opens_at?: string; closes_at?: string; end_reason?: string; ended_by?: string };
const length = (m: number) => (m % 60 ? `${m} min` : `${m / 60} h`);
const pattern = (w: Win) => (w.kind === "once" ? `once, ${dateTime(w.starts_at)}` : `${(w.days ?? []).map((d) => DAYS[d]).join(", ")} at ${w.start_time} (${w.timezone})`);

export function WindowsCard() {
  const { can } = useOrg();
  const q = useGet<{ items: Win[] }>("/maintenance-windows", { refetch: 60_000 });
  const [adding, setAdding] = useState(false);
  const [ending, setEnding] = useState<Win | null>(null);
  const manage = can("policy:manage");
  return (
    <Card title={heading(<CalendarClock className="size-4 text-aether-300" />, "Maintenance windows")} bodyClass="p-0"
      subtitle="An environment with a weekly window is changed only inside its windows. Approved changes wait for the next one and are checked again then."
      actions={manage && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>New window</Button>}>
      <Loaded q={q} empty="No maintenance windows" hint="Approved changes start right away.">{(items) => (
        <table className="table-base"><thead><tr><th>Window</th><th>Environments</th><th>When</th><th>Opens</th><th>State</th><th /></tr></thead>
          <tbody>{items.slice(0, 20).map((w) => (
            <tr key={w.id}><td className="text-ink-100">{w.name}{w.end_reason && <div className="text-[12px] text-ink-500">Ended by {who(w.ended_by)}: {w.end_reason}</div>}</td>
              <td>{w.environments.join(", ")}</td><td>{pattern(w)}, {length(w.minutes)}</td>
              <td>{w.state === "open" ? `until ${dateTime(w.closes_at)}` : w.opens_at ? dateTime(w.opens_at) : "—"}</td>
              <td><Badge tone={w.state === "open" ? "success" : "neutral"} dot={w.state === "open"}>{w.state}</Badge></td>
              <td className="text-end">{manage && (w.state === "open" || w.state === "waiting") && <Button size="sm" variant="ghost" onClick={() => setEnding(w)}>End</Button>}</td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {adding && <FormModal title="New maintenance window" submit="Add window" done="Window added" onClose={() => setAdding(false)}
        fields={(v) => [
          { name: "name", label: "Name", required: true, placeholder: "Sunday night" },
          { name: "environments", label: "Environments", type: "checks", options: envs, initial: "production" },
          { name: "kind", label: "Repeats", type: "select", required: true, initial: "weekly", options: [{ value: "weekly", label: "Every week" }, { value: "once", label: "Once, in addition to the weekly windows" }] },
          ...(v.kind === "once" ? [{ name: "starts_at", label: "Starts", type: "datetime-local" as const, required: true }] : [
            { name: "days", label: "Days", type: "checks" as const, options: DAYS.map((d, i) => ({ value: String(i), label: d })), initial: "0" },
            { name: "start_time", label: "Start (HH:MM)", required: true, initial: "23:00" },
            { name: "timezone", label: "Time zone", required: true, initial: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC" }]),
          { name: "minutes", label: "Length in minutes", type: "number", required: true, initial: "180" },
        ]}
        onSubmit={(v, b) => api.post(`${b}/maintenance-windows`, { name: v.name, environments: list(v.environments), kind: v.kind, minutes: num(v.minutes),
          ...(v.kind === "once" ? { starts_at: iso(v.starts_at) } : { days: list(v.days).map(Number), start_time: v.start_time, timezone: v.timezone }) })} />}
      {ending && <FormModal title={`End “${ending.name}”`} subtitle="Without any weekly window, changes to the environment start at any time." submit="End window" done="Window ended" onClose={() => setEnding(null)}
        fields={[{ name: "reason", label: "Why does it end?", required: true }]} onSubmit={(v, b) => api.post(`${b}/maintenance-windows/${ending.id}/end`, v)} />}
    </Card>
  );
}

// ---- stand-ins ----

type StandIn = { id: string; from_user: string; from_email: string; to_user: string; to_email: string; permissions: string[]; reason: string; starts_at: string; ends_at: string; state: string };

export function StandInsCard() {
  const { me } = useAuth();
  const { can } = useOrg();
  const q = useGet<{ items: StandIn[] }>("/stand-ins");
  const members = useMembers();
  const { act, busy } = useAct();
  const [adding, setAdding] = useState(false);
  const mine = APPROVALS.filter((a) => can(a.value));
  const label = (p: string) => APPROVALS.find((a) => a.value === p)?.label ?? p;
  return (
    <Card title={heading(<UserCheck className="size-4 text-emerald-300" />, "Stand-ins")} bodyClass="p-0"
      subtitle="Who approves in whose place while somebody is away. Nobody can approve what they, or the person they stand in for, asked for."
      actions={mine.length > 0 && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>Name my stand-in</Button>}>
      <Loaded q={q} empty="No stand-ins">{(items) => (
        <table className="table-base"><thead><tr><th>Away</th><th>Stand-in</th><th>Approves</th><th>From</th><th>Until</th><th>State</th><th /></tr></thead>
          <tbody>{items.slice(0, 20).map((s) => (
            <tr key={s.id}><td className="text-ink-100">{s.from_email}<div className="text-[12px] text-ink-500">{s.reason}</div></td><td>{s.to_email}</td><td>{s.permissions.map(label).join(", ")}</td>
              <td>{dateTime(s.starts_at)}</td><td>{dateTime(s.ends_at)}</td><td><Badge tone={s.state === "active" ? "success" : "neutral"} dot={s.state === "active"}>{s.state}</Badge></td>
              <td className="text-end">{["active", "scheduled"].includes(s.state) && ([s.from_user, s.to_user].includes(me?.user.id ?? "") || can("members:manage")) && <Button size="sm" variant="ghost" loading={busy === s.id} onClick={() => void act(s.id, (b) => api.post(`${b}/stand-ins/${s.id}/end`), "Stand-in ended")}>End</Button>}</td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {adding && <FormModal title="Name your stand-in" subtitle="They decide with the role you have at that moment, for at most 30 days." submit="Name stand-in" done="Stand-in named" onClose={() => setAdding(false)}
        fields={[
          { name: "to_user", label: "Who", type: "select", required: true, options: members.options.filter((o) => o.value !== me?.user.id) },
          { name: "permissions", label: "What they approve", type: "checks", options: mine, initial: mine.map((m) => m.value).join(",") },
          { name: "starts_at", label: "From (empty: now)", type: "datetime-local" }, { name: "ends_at", label: "Until", type: "datetime-local", required: true },
          { name: "reason", label: "Reason", required: true, placeholder: "On holiday" },
        ]}
        onSubmit={(v, b) => api.post(`${b}/stand-ins`, { to_user: v.to_user, permissions: list(v.permissions), starts_at: iso(v.starts_at), ends_at: iso(v.ends_at), reason: v.reason })} />}
    </Card>
  );
}

// ---- emergency access ----

type Emergency = { id: string; user_id: string; email: string; role: string; reason: string; minutes: number; state: string; requested_at: string; expires_at?: string; ended_at?: string; needs_review: boolean; reviewed_by?: string; justified?: boolean; review_note?: string; evidence_id?: string };
type Listed = { user_id: string; email: string; role: string; max_minutes: number; added_by: string };
const ROLES = ["operator", "approver", "admin"].map((r) => ({ value: r, label: r }));

export function EmergencyCard() {
  const { me } = useAuth();
  const { can, base } = useOrg();
  const q = useGet<{ items: Emergency[] }>("/emergency-access", { refetch: 30_000 });
  const listed = useGet<{ items: Listed[] }>("/emergency-members");
  const members = useMembers();
  const { act, busy } = useAct();
  const qc = useQueryClient();
  const [open, setOpen] = useState<"take" | "list" | "add" | null>(null);
  const [review, setReview] = useState<Emergency | null>(null);
  const manage = can("members:manage");
  const entry = listed.data?.items.find((x) => x.user_id === me?.user.id);
  const decide = (x: Emergency, approve: boolean) => void act(x.id, (b) => api.post(`${b}/emergency-access/${x.id}/decide`, { approve }), approve ? "Access granted" : "Request denied");
  return (
    <Card title={heading(<Siren className="size-4 text-rose-300" />, "Emergency access")} bodyClass="p-0"
      subtitle="A higher role for at most some hours. People on the list take it at once and somebody else reviews it afterwards; everybody else asks first."
      actions={<div className="flex gap-2">{manage && <Button size="sm" variant="ghost" onClick={() => setOpen("list")}>Who may ({listed.data?.items.length ?? 0})</Button>}<Button size="sm" icon={<KeyRound className="size-3.5" />} onClick={() => setOpen("take")}>{entry ? "Take emergency access" : "Ask for emergency access"}</Button></div>}>
      <Loaded q={q} empty="Never used">{(items) => (
        <table className="table-base"><thead><tr><th>Who</th><th>As</th><th>Reason</th><th>When</th><th>State</th><th /></tr></thead>
          <tbody>{items.slice(0, 20).map((x) => (
            <tr key={x.id}><td className="text-ink-100">{x.email}</td><td>{x.role}, {length(x.minutes)}</td><td className="max-w-[320px]">{x.reason}{x.reviewed_by && <div className="text-[12px] text-ink-500">{x.justified ? "Justified" : "Not justified"}, says {who(x.reviewed_by)}: {x.review_note}</div>}</td>
              <td title={dateTime(x.requested_at)}>{timeAgo(x.requested_at)}</td>
              <td>{x.needs_review ? <Badge tone="warning" dot>to review</Badge> : <Badge tone={x.state === "active" ? "danger" : x.state === "pending" ? "warning" : "neutral"} dot={x.state === "active"}>{x.state}</Badge>}</td>
              <td className="whitespace-nowrap text-end">
                {x.state === "pending" && manage && x.user_id !== me?.user.id && <><Button size="sm" loading={busy === x.id} onClick={() => decide(x, true)}>Grant</Button> <Button size="sm" variant="ghost" onClick={() => decide(x, false)}>Deny</Button></>}
                {x.state === "active" && (manage || x.user_id === me?.user.id) && <Button size="sm" variant="ghost" loading={busy === x.id} onClick={() => void act(x.id, async (b) => { await api.post(`${b}/emergency-access/${x.id}/end`); await qc.invalidateQueries({ queryKey: ["me"] }); }, "Emergency access ended")}>End</Button>}
                {["active", "over"].includes(x.state) && can("audit:read") && <Button size="sm" variant={x.needs_review ? "primary" : "ghost"} onClick={() => setReview(x)}>{x.needs_review && manage && x.user_id !== me?.user.id ? "Review" : "What was done"}</Button>}
              </td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {open === "take" && <FormModal title={entry ? "Take emergency access" : "Ask for emergency access"} submit={entry ? "Take access" : "Send request"} done={entry ? "Done" : "Request sent"} onClose={() => setOpen(null)}
        subtitle={entry ? `At once as ${entry.role} for up to ${length(entry.max_minutes)}. Anything beyond that needs a second person.` : "A second person decides. It never includes members, tokens or policy."}
        fields={[
          { name: "reason", label: "What happened, and what will you do?", type: "textarea", rows: 3, required: true },
          { name: "role", label: "Act as", type: "select", required: true, options: ROLES, initial: entry?.role ?? "operator" },
          { name: "minutes", label: "For how many minutes", type: "number", required: true, initial: String(Math.min(60, entry?.max_minutes ?? 60)) },
        ]}
        onSubmit={async (v, b) => { await api.post(`${b}/emergency-access`, { reason: v.reason, role: v.role, minutes: num(v.minutes) }); void qc.invalidateQueries({ queryKey: ["me"] }); }} />}
      {(open === "list" || open === "add") && <Modal open onClose={() => setOpen(null)} title="Who may take emergency access at once" subtitle="Each use is reviewed by somebody else. Nobody can add themselves.">
        <Loaded q={listed} empty="Nobody yet">{(items) => <ul className="space-y-2 text-[13px]">{items.map((x) => (
          <li key={x.user_id} className="flex items-center gap-3"><span className="text-ink-100">{x.email}</span><span className="text-ink-400">as {x.role}, up to {length(x.max_minutes)}</span>
            <Button size="sm" variant="ghost" className="ms-auto" loading={busy === x.user_id} onClick={() => void act(x.user_id, (b) => api.del(`${b}/emergency-members/${x.user_id}`), "Removed from the list")}>Remove</Button></li>))}</ul>}</Loaded>
        <div className="mt-4 flex justify-end"><Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setOpen("add")}>Add somebody</Button></div>
      </Modal>}
      {open === "add" && <FormModal title="Add to the list" submit="Add" done="Added to the list" onClose={() => setOpen("list")}
        fields={[{ name: "user", label: "Who", type: "select", required: true, options: members.options.filter((o) => o.value !== me?.user.id) }, { name: "role", label: "Highest role", type: "select", required: true, options: ROLES, initial: "operator" }, { name: "max_minutes", label: "Longest time in minutes (15 to 480)", type: "number", required: true, initial: "60" }]}
        onSubmit={(v, b) => api.put(`${b}/emergency-members/${v.user}`, { role: v.role, max_minutes: num(v.max_minutes) })} />}
      {review && <Review x={review} decide={review.needs_review && manage && review.user_id !== me?.user.id} base={base} onClose={() => setReview(null)} />}
    </Card>
  );
}

function Review({ x, decide, base, onClose }: { x: Emergency; decide: boolean; base: string; onClose: () => void }) {
  const q = useGet<Emergency & { actions: { seq: number; at: string; action: string; target: string; outcome: string }[]; actions_truncated: boolean }>(`/emergency-access/${x.id}`);
  const { act, busy } = useAct();
  const [note, setNote] = useState("");
  const say = async (justified: boolean) => { if (await act(String(justified), (b) => api.post(`${b}/emergency-access/${x.id}/review`, { justified, note }), "Review recorded")) onClose(); };
  return (
    <Modal open wide onClose={onClose} title={`${x.email} as ${x.role}`} subtitle={x.reason}>
      {q.error ? <ErrorBox error={q.error} /> : !q.data ? <Spinner /> : (
        <div className="space-y-4">
          <div className="max-h-80 overflow-auto" tabIndex={0} aria-label="What was done"><table className="table-base"><thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Outcome</th></tr></thead>
            <tbody>{q.data.actions.map((a) => <tr key={a.seq}><td>{dateTime(a.at)}</td><td><Mono>{a.action}</Mono></td><td><Mono>{a.target}</Mono></td><td>{a.outcome}</td></tr>)}</tbody></table></div>
          {q.data.actions_truncated && <p className="text-[12px] text-amber-200">Only the first entries are shown. The audit log has all of them.</p>}
          {x.evidence_id && <Link className="text-[13px] text-aether-300 hover:underline" to={`${base}/evidence/${x.evidence_id}`}>Evidence of the review</Link>}
          {decide && <div className="space-y-3 border-t border-white/[0.06] pt-4"><label className="block"><span className="label">What you found</span><input className="input w-full" value={note} onChange={(e) => setNote(e.target.value)} /></label>
            <div className="flex justify-end gap-2"><Button variant="danger" disabled={!note.trim()} loading={busy === "false"} onClick={() => void say(false)}>Not justified</Button><Button variant="success" disabled={!note.trim()} loading={busy === "true"} onClick={() => void say(true)}>Justified</Button></div></div>}
        </div>
      )}
    </Modal>
  );
}

// ---- audit streams ----

type Stream = { id: string; name: string; url: string; signed: boolean; authorized: boolean; enabled: boolean; behind: number; last_sent_at?: string; last_error: string; failures: number };

export function StreamsCard() {
  const { can } = useOrg();
  const q = useGet<{ items: Stream[] }>("/audit/streams", { refetch: 15_000 });
  const { act, busy } = useAct();
  const [adding, setAdding] = useState(false);
  const manage = can("org:admin");
  return (
    <Card title={heading(<Send className="size-4 text-aether-300" />, "Sent to other systems")} bodyClass="p-0"
      subtitle="Every audit entry is posted to these addresses, in order and with its hashes, so the receiver notices a gap or a later change."
      actions={manage && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>Add destination</Button>}>
      <Loaded q={q} empty="Sent nowhere">{(items) => (
        <table className="table-base"><thead><tr><th>Destination</th><th>State</th><th>Waiting</th><th>Last sent</th><th /></tr></thead>
          <tbody>{items.map((s) => (
            <tr key={s.id}><td className="text-ink-100">{s.name}<div><Mono className="text-[11px] text-ink-500">{s.url}</Mono></div>{!s.signed && <div className="text-[11px] text-amber-200">not signed</div>}</td>
              <td>{!s.enabled ? <Badge>paused</Badge> : s.failures ? <Badge tone="danger" dot>failing</Badge> : <Badge tone="success" dot>sending</Badge>}{s.last_error && <div className="max-w-[280px] text-[12px] text-rose-200">{s.last_error}</div>}</td>
              <td className="tabular-nums">{s.behind}</td><td>{s.last_sent_at ? timeAgo(s.last_sent_at) : "never"}</td>
              <td className="whitespace-nowrap text-end">{manage && <><Button size="sm" variant="ghost" loading={busy === s.id} onClick={() => void act(s.id, (b) => api.patch(`${b}/audit/streams/${s.id}`, { enabled: !s.enabled }), s.enabled ? "Paused" : "Sending again")}>{s.enabled ? "Pause" : "Go on"}</Button><Button size="sm" variant="ghost" onClick={() => void act(s.id, (b) => api.del(`${b}/audit/streams/${s.id}`), "Destination removed")}>Remove</Button></>}</td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {adding && <FormModal title="Send the audit log to another system" subtitle="JSON lines over HTTPS, as in an audit export." submit="Add destination" done="Destination added" onClose={() => setAdding(false)}
        fields={[
          { name: "name", label: "Name", required: true, placeholder: "SIEM" }, { name: "url", label: "Address", required: true, placeholder: "https://collector.example.com/in" },
          { name: "sign", label: "Signing secret", hint: "Secret reference, such as local:stream-key. The receiver uses it to check X-Aetherion-Signature." },
          { name: "auth", label: "Authorization secret", hint: "Secret reference; its value is sent as the Authorization header." },
          { name: "from_start", label: "Also send what the log already holds", type: "checkbox" },
        ]}
        onSubmit={(v, b) => api.post(`${b}/audit/streams`, { name: v.name, url: v.url, signing_secret_ref: opt(v.sign), authorization_ref: opt(v.auth), from_start: v.from_start === "true" })} />}
    </Card>
  );
}
