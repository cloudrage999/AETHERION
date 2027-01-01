import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpCircle, CheckCircle2, CircleAlert, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { dateTime, timeAgo } from "@/lib/format";
import { FormModal, who } from "./kit";
import { Badge, Button, Card, Empty, ErrorBox, KV, Mono, Spinner } from "./ui";

type Check = { id: string; title: string; state: "pass" | "warn" | "block"; detail: string };
type Update = {
  id: string; from_version: string; to_version: string; package: string; note: string; status: "requested" | "approved" | "installing" | "verified" | "failed" | "cancelled";
  requested_by: string; requested_at: string; approved_by?: string; approved_at?: string; approved_alone: boolean; started_by?: string; started_at?: string; waived_reason?: string;
  seen_at?: string; finished_at?: string; result?: Check[]; close_reason?: string; checks?: Check[];
};

const PATH = "/platform/updates";
const LABEL: Record<Update["status"], [string, "success" | "warning" | "danger" | "neutral" | "info"]> = {
  requested: ["waits for approval", "warning"], approved: ["approved", "info"], installing: ["being installed", "info"], verified: ["installed and checked", "success"], failed: ["failed", "danger"], cancelled: ["cancelled", "neutral"],
};
const ICON = { pass: <CheckCircle2 className="size-4 shrink-0 text-emerald-300" />, warn: <TriangleAlert className="size-4 shrink-0 text-amber-300" />, block: <CircleAlert className="size-4 shrink-0 text-rose-300" /> };
const WORD = { pass: "fine", warn: "look at this", block: "not ready" };

function Checks({ items, label }: { items: Check[]; label: string }) {
  return <ul aria-label={label} className="space-y-2">{items.map((c) => <li key={c.id} className="flex items-start gap-2 text-[13px]">{ICON[c.state]}<span className="text-ink-300"><b className="font-medium text-ink-100">{c.title}</b> <span className="sr-only">({WORD[c.state]})</span> {c.detail}</span></li>)}</ul>;
}

/** Updates of this installation: checked and approved here, installed by a person, then checked by the new version. */
export function UpdatesPanel() {
  const { me } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["platform-updates"], queryFn: () => api.get<{ items: Update[]; version: string }>(PATH), refetchInterval: 10_000, retry: 3 });
  const [form, setForm] = useState<"ask" | "backup" | "start" | "cancel" | null>(null);
  const [error, setError] = useState<unknown>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["platform-updates"] });
  const open = q.data?.items.find((u) => ["requested", "approved", "installing"].includes(u.status));
  const past = q.data?.items.filter((u) => u !== open) ?? [];
  const blocked = open?.checks?.filter((c) => c.state === "block") ?? [];
  const send = async (path: string, body: Record<string, unknown>, method: "post" | "put" = "post") => { await api[method](path, body); await refresh(); };
  const approve = () => { setError(null); send(`${PATH}/${open!.id}/approve`, {}).catch(setError); };
  const mine = open?.requested_by === `user:${me?.user.email}`;
  return (
    <Card title={<span className="flex items-center gap-2"><ArrowUpCircle className="size-4 text-aether-300" />Updates of AETHERION</span>} subtitle="Checked and approved here, installed by a person, then checked by the new version."
      actions={q.data && !open && <Button size="sm" onClick={() => setForm("ask")}>Plan an update</Button>}>
      {/* While the programs are replaced the server is away for a moment; what was last known stays. */}
      {q.isPending ? <Spinner /> : !q.data ? <ErrorBox error={q.error} /> : <div className="space-y-5">
        <p className="text-[13px] text-ink-300">Running now: <Mono className="text-ink-100">{q.data.version}</Mono></p>
        {open && (
          <section aria-label="Open update" className="space-y-4 rounded-lg border border-white/10 p-4">
            <div className="flex flex-wrap items-center gap-3"><h3 className="text-[14px] font-medium text-white">{open.from_version} to {open.to_version}</h3><Badge tone={LABEL[open.status][1]}>{LABEL[open.status][0]}</Badge></div>
            <KV items={[["Why", open.note], ...(open.package ? [["What is installed", <Mono key="p" className="break-all">{open.package}</Mono>] as [string, React.ReactNode]] : []), ["Asked for by", `${who(open.requested_by)}, ${timeAgo(open.requested_at)}`],
              ...(open.approved_by ? [["Approved by", `${who(open.approved_by)}, ${timeAgo(open.approved_at)}${open.approved_alone ? " (there is no second administrator)" : ""}`] as [string, React.ReactNode]] : [])]} />
            {open.checks && <Checks items={open.checks} label="Before the start" />}
            {open.status === "installing" && <p role="status" className="text-[13px] text-ink-200">{open.seen_at ? `${open.to_version} runs and is checking itself. That takes up to ten minutes when no work comes in.` : `Started ${timeAgo(open.started_at)}. Install ${open.to_version} now, in the way you installed AETHERION. New changes wait for up to 30 minutes.`}</p>}
            {error ? <ErrorBox error={error} /> : null}
            <div className="flex flex-wrap gap-2">
              {open.checks && <Button size="sm" onClick={() => setForm("backup")}>Name the backup</Button>}
              {open.status === "requested" && <Button size="sm" variant="primary" onClick={approve}>Approve</Button>}
              {open.status === "approved" && <Button size="sm" variant={blocked.length ? "danger" : "primary"} onClick={() => setForm("start")}>{blocked.length ? "Start anyway…" : "Start installing"}</Button>}
              <Button size="sm" variant="ghost" onClick={() => setForm("cancel")}>Cancel update</Button>
            </div>
            {open.status === "requested" && mine && <p className="text-xs text-ink-400">You asked for it, so another platform administrator approves it. You can only if there is none.</p>}
          </section>
        )}
        {!open && !past.length && <Empty title="No updates recorded yet" />}
        {past.length > 0 && <div className="space-y-3">{past.slice(0, 10).map((u) => (
          <details key={u.id} className="rounded-lg border border-white/[0.06] px-4 py-3"><summary className="cursor-pointer text-[13px] text-ink-100">{u.from_version} to {u.to_version} <Badge tone={LABEL[u.status][1]}>{LABEL[u.status][0]}</Badge> <span className="text-ink-400">{dateTime(u.finished_at ?? u.requested_at)}</span></summary>
            <div className="space-y-3 pt-3">{u.result && <Checks items={u.result} label="Result" />}{u.waived_reason && <p className="text-[13px] text-amber-200">Started although not everything was ready: {u.waived_reason}</p>}{u.close_reason && <p className="text-[13px] text-ink-300">{u.close_reason}</p>}</div></details>
        ))}</div>}
      </div>}
      {form === "ask" && <FormModal title="Plan an update" submit="Ask for approval" done="Update planned" onClose={() => setForm(null)}
        fields={[{ name: "to_version", label: "New version", required: true, placeholder: "v1.4.0", hint: "Exactly as the new programs report it. That is how AETHERION recognizes them." },
          { name: "package", label: "What gets installed", placeholder: "image digest, signed bundle or release" }, { name: "note", label: "Why", type: "textarea", rows: 3, required: true }]}
        onSubmit={(v) => send(PATH, v)} />}
      {form === "backup" && open && <FormModal title="Name the backup to go back to" submit="Save" onClose={() => setForm(null)} subtitle={<>Run <Mono>scripts/backup.sh</Mono> and paste the <Mono>manifest.json</Mono> it writes. It must be less than 24 hours old.</>}
        fields={[{ name: "manifest", label: "manifest.json", type: "textarea", rows: 8, required: true }]}
        onSubmit={async (v) => {
          let m: Record<string, unknown>;
          try { m = JSON.parse(v.manifest) as Record<string, unknown>; } catch { throw new Error("This is not valid JSON. Paste the whole file."); }
          await send(`${PATH}/${open.id}/backup`, m, "put");
        }} />}
      {form === "start" && open && <FormModal title={`Install ${open.to_version} now?`} submit="Start" done="Started. Install the new version now." onClose={() => setForm(null)}
        subtitle="AETHERION installs nothing itself. It holds new changes and waits for the new version." fields={blocked.length ? [{ name: "reason", label: "Why start although not everything is ready?", required: true, type: "textarea", rows: 3 }] : []}
        onSubmit={(v) => send(`${PATH}/${open.id}/start`, { reason: v.reason ?? "" })}>{blocked.length > 0 && <Checks items={blocked} label="Not ready" />}</FormModal>}
      {form === "cancel" && open && <FormModal title="Cancel this update?" submit="Cancel update" done="Update cancelled" onClose={() => setForm(null)}
        subtitle={open.status === "installing" ? "This does not bring the old version back. To go back, restore the backup with the old programs." : undefined}
        fields={[{ name: "reason", label: "Why?", required: true }]} onSubmit={(v) => send(`${PATH}/${open.id}/cancel`, v)} />}
    </Card>
  );
}
