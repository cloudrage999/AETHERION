import { FolderSync, Plus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { FormModal, Loaded, num, useAct, useGet, useList, who, type Field } from "@/components/kit";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, ErrorBox, Hash, KV, PageHeader, Spinner, StatusBadge, Tabs } from "@/components/ui";
import { api } from "@/lib/api";
import { bytes, dateTime, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Connection } from "@/lib/types";

type Transfer = { id: string; source_connection_id: string; source_path: string; target_connection_id: string; target_path: string; status: string; bytes?: number; sha256?: string; verified_by?: string; resumed_from?: number;
  source_encrypted?: boolean; target_encrypted?: boolean; error?: string; evidence_id?: string; requested_by: string; created_at: string; completed_at?: string; attempts: number; reason: string; progress?: { bytes: number; total: number } };
type Tree = { id: string; name: string; source_connection_id: string; source_dir: string; target_connection_id: string; target_dir: string; status: string; pass: number; pending_jobs: number; files: Record<string, number>; bytes: number;
  inventory?: Record<string, unknown>; verification?: Record<string, unknown>; cutover_requested_by?: string; cutover_reason?: string; decided_by?: string; decision_note?: string; evidence_id?: string; error?: string; created_by: string; created_at: string };
type File = { path: string; size: number; state: string; error?: string };
type Limits = { daily_bytes_limit: number; max_bandwidth_bps: number; require_encryption: boolean; updated_by?: string };

/** Providers whose connections hold files. */
const FILES = ["s3", "sftp", "smb", "webdav"];
const GB = 1 << 30;
const MB = 1 << 20;
type Tab = "transfers" | "folders" | "limits";

export default function TransfersPage() {
  const [tab, setTab] = useState<Tab>("transfers");
  const conns = useGet<{ items: Connection[] }>("/connections");
  const files = (conns.data?.items ?? []).filter((c) => FILES.includes(c.provider));
  const options = files.map((c) => ({ value: c.id, label: `${c.name} (${c.provider})` }));
  const name = (id: string) => conns.data?.items.find((c) => c.id === id)?.name ?? id;
  const ends = (dir: boolean): Field[] => [
    { name: "source_connection_id", label: "From", type: "select", required: true, options, hint: options.length ? undefined : "Add an S3, SFTP, SMB or WebDAV connection first" }, { name: "source", label: dir ? "Folder there" : "File there", required: true },
    { name: "target_connection_id", label: "To", type: "select", required: true, options }, { name: "target", label: dir ? "Folder there" : "Path there", required: true, hint: "For S3: bucket/path" },
    { name: "verify", label: "Check of the copy", type: "select", required: true, initial: "readback", options: [{ value: "readback", label: "Read it back and compare checksums" }, { value: "size", label: "Compare sizes only" }] },
    { name: "mbps", label: "Speed limit (MB per second)", type: "number", hint: "Empty: the organization's limit" }, { name: "allow_unencrypted", label: "Allow an unencrypted connection", type: "checkbox", hint: "Needed for plain WebDAV or S3 over HTTP, where the organization permits it" },
  ];
  const body = (v: Record<string, string>) => ({ source_connection_id: v.source_connection_id, target_connection_id: v.target_connection_id, verify: v.verify, bandwidth_bps: Math.round((num(v.mbps) ?? 0) * MB), allow_unencrypted: !!v.allow_unencrypted });
  return (
    <div className="space-y-6">
      <PageHeader icon={<FolderSync className="size-5" />} title="Transfers" subtitle="Copy files between S3, SFTP, SMB and WebDAV. A copy counts as done only after it has been checked at the target." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "transfers", label: "Files" }, { id: "folders", label: "Folder migrations" }, { id: "limits", label: "Limits" }]} />
      {tab === "transfers" && <Files name={name} fields={ends(false)} body={body} />}
      {tab === "folders" && <Trees name={name} fields={ends(true)} body={body} />}
      {tab === "limits" && <LimitsCard />}
    </div>
  );
}

type Sub = { name: (id: string) => string; fields: Field[]; body: (v: Record<string, string>) => Record<string, unknown> };

function Files({ name, fields, body }: Sub) {
  const { can, slug } = useOrg();
  const q = useList<{ items: Transfer[]; bytes_last_24h: number }>("/transfers", { refetch: 5000 });
  const { act, busy } = useAct();
  const [adding, setAdding] = useState(false);
  const [sel, setSel] = useState<Transfer | null>(null);
  const write = can("transfer:write");
  return (
    <Card title="Files" subtitle={`${bytes(q.data?.bytes_last_24h ?? 0)} in the last 24 hours`} actions={write && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>New transfer</Button>} bodyClass="p-0">
      <Loaded q={q} empty="No transfers yet">{(items) => (
        <table className="table-base"><thead><tr><th>From</th><th>To</th><th>Status</th><th>Size</th><th>Started</th><th /></tr></thead>
          <tbody>{items.map((t) => (
            <tr key={t.id}><td><button className="text-start text-ink-100 hover:underline" onClick={() => setSel(t)}>{t.source_path}</button><div className="text-[11px] text-ink-500">{name(t.source_connection_id)}</div></td><td>{t.target_path}<div className="text-[11px] text-ink-500">{name(t.target_connection_id)}</div></td>
              <td><StatusBadge status={t.status} />{t.error && <div className="max-w-xs truncate text-[11px] text-rose-300" title={t.error}>{t.error}</div>}</td><td className="tabular-nums">{t.status === "running" && t.progress ? `${bytes(t.progress.bytes)} of ${bytes(t.progress.total)}` : t.bytes != null ? bytes(t.bytes) : "—"}</td><td className="text-ink-400">{timeAgo(t.created_at)}</td>
              <td className="text-end">{write && t.status === "running" && <Button size="sm" variant="ghost" loading={busy === t.id} onClick={() => void act(t.id, (b) => api.post(`${b}/transfers/${t.id}/cancel`), "Cancelled")}>Cancel</Button>}</td></tr>
          ))}</tbody></table>
      )}</Loaded>
      {adding && <FormModal title="New transfer" submit="Start" done="Transfer started" onClose={() => setAdding(false)}
        fields={[...fields, { name: "overwrite", label: "Replace the file if it exists", type: "checkbox" }, { name: "expected_sha256", label: "Expected SHA-256", hint: "If you know it" }, { name: "reason", label: "Reason" }]}
        onSubmit={(v, b) => api.post(`${b}/transfers`, { ...body(v), source_path: v.source, target_path: v.target, overwrite: !!v.overwrite, expected_sha256: v.expected_sha256.trim(), reason: v.reason })} />}
      {sel && <Modal open onClose={() => setSel(null)} title="Transfer" subtitle={`${sel.source_path} to ${sel.target_path}`}><KV items={[["Status", <StatusBadge key="s" status={sel.status} />], ["Checked by", sel.verified_by ?? "not checked"], ["SHA-256", sel.sha256 ? <Hash key="h" value={sel.sha256} /> : "—"], ["Encrypted on the way", sel.source_encrypted == null ? "not known yet" : `${sel.source_encrypted ? "yes" : "no"} from the source, ${sel.target_encrypted ? "yes" : "no"} to the target`],
        ["Attempts", sel.attempts], ["Resumed from", sel.resumed_from ? bytes(sel.resumed_from) : "—"], ["Asked for by", who(sel.requested_by)], ["Reason", sel.reason || "—"], ["Ended", dateTime(sel.completed_at)], ["Evidence", sel.evidence_id ? <Link key="e" className="text-aether-300 underline" to={`/orgs/${slug}/evidence/${sel.evidence_id}`}>Open</Link> : "—"], ...(sel.error ? [["Error", sel.error] as [string, string]] : [])]} /></Modal>}
    </Card>
  );
}

function Trees({ name, fields, body }: Sub) {
  const { can } = useOrg();
  const q = useList<{ items: Tree[] }>("/tree-migrations", { refetch: 5000 });
  const [adding, setAdding] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  return (
    <Card title="Folder migrations" subtitle="Copy a whole folder, repeat it to pick up changes, compare both sides, then switch over with a second person's approval." actions={can("transfer:write") && <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>New migration</Button>} bodyClass="p-0">
      <Loaded q={q} empty="No folder migrations yet">{(items) => (
        <table className="table-base"><thead><tr><th>Migration</th><th>From</th><th>To</th><th>Status</th><th>Files</th></tr></thead>
          <tbody>{items.map((t) => <tr key={t.id}><td><button className="text-ink-100 hover:underline" onClick={() => setSel(t.id)}>{t.name}</button></td><td>{t.source_dir}<div className="text-[11px] text-ink-500">{name(t.source_connection_id)}</div></td><td>{t.target_dir}<div className="text-[11px] text-ink-500">{name(t.target_connection_id)}</div></td><td><StatusBadge status={t.status} /></td><td className="tabular-nums">{Object.values(t.files ?? {}).reduce((a, n) => a + n, 0)} · {bytes(t.bytes)}</td></tr>)}</tbody></table>
      )}</Loaded>
      {adding && <FormModal title="New folder migration" done="Migration created" onClose={() => setAdding(false)} fields={[{ name: "name", label: "Name", required: true }, ...fields]}
        onSubmit={async (v, b) => { const t = await api.post<Tree>(`${b}/tree-migrations`, { ...body(v), name: v.name, source_dir: v.source, target_dir: v.target }); setSel(t.id); }} />}
      {sel && <TreeDetail id={sel} onClose={() => setSel(null)} />}
    </Card>
  );
}

function TreeDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const { can } = useOrg();
  const q = useGet<Tree>(`/tree-migrations/${id}`, { refetch: 3000 });
  const bad = useGet<{ items: File[] }>(`/tree-migrations/${id}/files?state=failed`);
  const { act, busy } = useAct();
  const [text, setText] = useState("");
  const t = q.data;
  const write = can("transfer:write");
  const go = (step: string, body?: Record<string, unknown>, done?: string) => void act(step, (b) => api.post(`${b}/tree-migrations/${id}/${step}`, body), done);
  const working = !!t && (t.pending_jobs > 0 || ["inventorying", "copying", "verifying"].includes(t.status));
  return (
    <Modal open wide onClose={onClose} title={t?.name ?? "Folder migration"} subtitle={t && `${t.source_dir} to ${t.target_dir}`}>
      {q.error ? <ErrorBox error={q.error} /> : !t ? <Spinner /> : (
        <div className="space-y-4 text-[13px]">
          <div className="flex items-center gap-3"><StatusBadge status={t.status} />{t.pass > 0 && <span className="text-ink-400">pass {t.pass}</span>}{Object.entries(t.files ?? {}).map(([k, n]) => <Badge key={k} tone={k === "failed" ? "danger" : "neutral"}>{n} {k}</Badge>)}<span className="text-ink-400">{bytes(t.bytes)}</span></div>
          {t.error && <ErrorBox error={{ message: t.error }} />}
          {t.verification && <div><div className="label">Comparison of both sides</div><KV items={Object.entries(t.verification).filter(([, v]) => typeof v !== "object").map(([k, v]) => [k.replace(/_/g, " "), String(v)])} /></div>}
          {!!bad.data?.items.length && <div><div className="label">Files that failed</div><ul className="max-h-40 overflow-auto">{bad.data.items.map((f) => <li key={f.path}>{f.path}: <span className="text-rose-300">{f.error}</span></li>)}</ul></div>}
          {t.cutover_requested_by && <p className="text-ink-300">{who(t.cutover_requested_by)} asked to switch over: {t.cutover_reason}{t.decided_by && `. Decided by ${who(t.decided_by)}${t.decision_note ? `: ${t.decision_note}` : ""}`}</p>}
          {t.status === "cutover_pending" ? can("migration:approve") && (
            <div className="flex gap-2"><input aria-label="Note" className="input flex-1" placeholder="What you checked" value={text} onChange={(e) => setText(e.target.value)} /><Button variant="success" loading={busy !== ""} onClick={() => go("cutover/decision", { approve: true, note: text }, "Switched over")}>Approve</Button><Button variant="danger" onClick={() => go("cutover/decision", { approve: false, note: text }, "Turned down")}>Turn down</Button></div>
          ) : write && t.status !== "cut_over" && (
            <div className="flex flex-wrap gap-2"><Button loading={busy === "sync"} disabled={working} onClick={() => go("sync", undefined, "Copying changed files")}>{t.pass ? "Copy changes" : "Start copying"}</Button><Button loading={busy === "verify"} disabled={working || !t.pass} onClick={() => go("verify", undefined, "Comparing both sides")}>Compare both sides</Button>
              {t.status === "verified" && <form className="flex flex-1 gap-2" onSubmit={(e) => { e.preventDefault(); go("cutover", { reason: text }, "Asked for approval"); }}><input aria-label="Reason to switch over" className="input flex-1" required placeholder="Reason to switch over" value={text} onChange={(e) => setText(e.target.value)} /><Button type="submit" variant="primary" loading={busy === "cutover"}>Ask to switch over</Button></form>}</div>
          )}
        </div>
      )}
    </Modal>
  );
}

function LimitsCard() {
  const { can } = useOrg();
  const q = useGet<Limits>("/transfer-settings");
  const [edit, setEdit] = useState(false);
  const l = q.data;
  return (
    <Card title="Limits" actions={can("transfer:manage") && <Button size="sm" onClick={() => setEdit(true)}>Change</Button>}>
      {q.error ? <ErrorBox error={q.error} /> : !l ? <Spinner /> : <KV items={[["Per day", l.daily_bytes_limit ? bytes(l.daily_bytes_limit) : "no limit"], ["Speed", l.max_bandwidth_bps ? `${bytes(l.max_bandwidth_bps)} per second` : "no limit"], ["Encryption", l.require_encryption ? "always required" : "a transfer may ask to go without"], ["Last changed by", who(l.updated_by) || "nobody yet"]]} />}
      {edit && l && <FormModal title="Transfer limits" submit="Save" done="Limits saved" onClose={() => setEdit(false)} fields={[{ name: "gb", label: "GB per day", type: "number", initial: String(l.daily_bytes_limit / GB), hint: "0 means no limit" }, { name: "mb", label: "MB per second", type: "number", initial: String(l.max_bandwidth_bps / MB), hint: "0 means no limit" }, { name: "enc", label: "Always require encryption", type: "checkbox", initial: l.require_encryption ? "true" : "" }]}
        onSubmit={(v, b) => api.put(`${b}/transfer-settings`, { daily_bytes_limit: Math.round((num(v.gb) ?? 0) * GB), max_bandwidth_bps: Math.round((num(v.mb) ?? 0) * MB), require_encryption: !!v.enc })} />}
    </Card>
  );
}
