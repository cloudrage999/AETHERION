import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { DatabaseBackup, FlaskConical, Lock, Plus, RotateCcw, ShieldCheck, Timer } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import type { Backup, BackupCoverage, BackupPolicy, BackupPolicyReport, Connection, Page, RestoreRun } from "@/lib/types";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, Empty, ErrorBox, Mono, MoreButton, PageHeader, Spinner, Stat, StatusBadge, Tabs } from "@/components/ui";

type Tab = "backups" | "policies" | "report" | "coverage";

const size = (n?: number) => n == null ? "—" : n >= 1 << 30 ? `${(n / (1 << 30)).toFixed(1)} GiB` : n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MiB` : `${(n / 1024).toFixed(1)} KiB`;
const mins = (m?: number) => m == null ? "—" : m >= 1440 ? `${(m / 1440).toFixed(1)} d` : m >= 60 ? `${(m / 60).toFixed(1)} h` : `${m} min`;

export default function BackupsPage() {
  const { slug, base } = useOrg();
  const [tab, setTab] = useState<Tab>("backups");
  const report = useQuery({ queryKey: [slug, "backup-report"], queryFn: () => api.get<{ policies: BackupPolicyReport[]; by_status: Record<string, number> }>(`${base}/backup-report`) });
  const coverage = useQuery({ queryKey: [slug, "backup-coverage"], queryFn: () => api.get<{ connections: BackupCoverage[]; by_status: Record<string, number> }>(`${base}/backup-coverage`) });
  const rs = report.data?.by_status ?? {};
  const cs = coverage.data?.by_status ?? {};
  const atRisk = (rs.breached ?? 0) + (rs.at_risk ?? 0);
  return (
    <div className="space-y-6">
      <PageHeader icon={<DatabaseBackup className="size-5" />} title="Backups & Recovery"
        subtitle="Database-aware, encrypted backups. A backup counts as verified only after an isolated restore matched its manifest." />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label="Protected connections" value={`${cs.protected ?? 0}`} hint={`${cs.unverified ?? 0} unverified · ${cs.unprotected ?? 0} unprotected`} tone={(cs.unprotected ?? 0) > 0 ? "warning" : "success"} icon={<ShieldCheck className="size-4" />} />
        <Stat label="Policies at risk" value={`${atRisk}`} hint={`${rs.breached ?? 0} breaching RPO/RTO`} tone={(rs.breached ?? 0) > 0 ? "danger" : atRisk ? "warning" : "success"} icon={<Timer className="size-4" />} />
        <Stat label="Restore tests (30d)" value={`${(report.data?.policies ?? []).reduce((a, p) => a + p.verified_30d, 0)} verified`} hint={`${(report.data?.policies ?? []).reduce((a, p) => a + p.verification_failed_30d, 0)} failed`} tone="violet" icon={<FlaskConical className="size-4" />} />
        <Stat label="Encryption" value="AES-256-GCM" hint="per-tenant keys, chunked and tamper-evident" tone="info" icon={<Lock className="size-4" />} />
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "backups", label: "Backups" }, { id: "policies", label: "Policies" }, { id: "report", label: "RPO / RTO" }, { id: "coverage", label: "Coverage" }]} />
      {tab === "backups" && <Backups />}
      {tab === "policies" && <Policies />}
      {tab === "report" && <Report data={report.data?.policies} pending={report.isPending} />}
      {tab === "coverage" && <Coverage data={coverage.data?.connections} pending={coverage.isPending} />}
    </div>
  );
}

function Backups() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const [sel, setSel] = useState<string | null>(null);
  const q = usePaged<Page<Backup>>([slug, "backups"], `${base}/backups`, { refetch: 5000 });
  const verify = useMutation({ mutationFn: (id: string) => api.post(`${base}/backups/${id}/verify`), onSuccess: () => { toast.success("Restore test started"); void qc.invalidateQueries({ queryKey: [slug, "backups"] }); }, onError: (e) => toast.error((e as Error).message) });
  return (
    <div className="grid gap-6 xl:grid-cols-[1fr_440px]">
      <Card title="Backups" subtitle="Completed means the artifact is stored; verified means a restore test matched every table." bodyClass="p-0">
        {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? <Empty icon={<DatabaseBackup className="size-5" />} title="No backups yet">Create a policy, or run <Mono>aeth backups run</Mono>.</Empty> : (
          <table className="table-base">
            <thead><tr><th>Status</th><th>Connection</th><th>Schemas</th><th>Trigger</th><th className="text-end">Size</th><th>Started</th><th /></tr></thead>
            <tbody>{q.data.items.map((b) => (
              <tr key={b.id} className={sel === b.id ? "bg-white/[0.03]" : "cursor-pointer"} onClick={() => setSel(b.id)}>
                <td><StatusBadge status={b.status} /></td>
                <td className="text-ink-100">{b.connection}{b.policy && <div className="text-[11px] text-ink-500">{b.policy}</div>}</td>
                <td className="font-mono text-[12px]">{b.schemas.join(", ")}</td>
                <td>{b.trigger}</td>
                <td className="text-end tabular-nums">{size(b.size_bytes)}</td>
                <td title={dateTime(b.started_at)}>{timeAgo(b.started_at)}</td>
                <td>{can("backup:write") && ["completed", "verified", "verification_failed"].includes(b.status) && <Button size="sm" variant="ghost" icon={<FlaskConical className="size-3.5" />} onClick={(e) => { e.stopPropagation(); verify.mutate(b.id); }}>Test</Button>}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      <MoreButton q={q} /></Card>
      {sel ? <BackupDetail id={sel} /> : <Card title="Details"><Empty title="Select a backup" /></Card>}
    </div>
  );
}

function BackupDetail({ id }: { id: string }) {
  const { slug, base, can } = useOrg();
  const [open, setOpen] = useState(false);
  const q = useQuery({ queryKey: [slug, "backup", id], queryFn: () => api.get<{ backup: Backup }>(`${base}/backups/${id}`), refetchInterval: 5000 });
  if (q.isPending) return <Card title="Details"><Spinner /></Card>;
  if (q.error) return <Card title="Details"><ErrorBox error={q.error} /></Card>;
  const b = q.data.backup;
  const m = b.manifest;
  return (
    <Card title={<span className="flex items-center gap-2">Backup <StatusBadge status={b.status} /></span>} subtitle={<Mono>{b.id}</Mono>}
      actions={can("backup:restore") && ["completed", "verified", "verification_failed"].includes(b.status) ? <Button size="sm" icon={<RotateCcw className="size-3.5" />} onClick={() => setOpen(true)}>Restore</Button> : undefined}>
      <div className="space-y-4 text-[12.5px]">
        <dl className="grid grid-cols-[120px_1fr] gap-y-1.5 text-ink-300">
          <dt className="text-ink-500">Consistency</dt><dd>{b.consistency ? <Badge tone="violet" title={m?.consistency_note}>{b.consistency.replace("_", " ")}</Badge> : "—"}</dd>
          <dt className="text-ink-500">Encryption</dt><dd>{b.encryption} · {b.key_id}</dd>
          <dt className="text-ink-500">SHA-256</dt><dd className="truncate font-mono text-[11px]">{b.sha256 ?? "—"}</dd>
          <dt className="text-ink-500">Expires</dt><dd>{b.expires_at ? dateTime(b.expires_at) : "—"} ({b.retention_days} d retention)</dd>
          {m && <><dt className="text-ink-500">Server</dt><dd>{m.engine} {m.server_version} · {m.database}</dd></>}
          {b.error && <><dt className="text-ink-500">Error</dt><dd className="text-rose-300">{b.error}</dd></>}
        </dl>
        {m && (
          <div>
            <div className="mb-1.5 text-[11px] uppercase tracking-wider text-ink-500">Manifest v{m.format_version} · {Object.entries(m.objects).map(([k, v]) => `${v} ${k}`).join(" · ")}</div>
            <table className="table-base">
              <thead><tr><th>Table</th><th className="text-end">Rows</th><th>Checksum</th></tr></thead>
              <tbody>{m.tables.map((t) => <tr key={t.schema + t.name}><td className="font-mono text-[12px]">{t.schema}.{t.name}</td><td className="text-end tabular-nums">{t.rows}</td><td className="font-mono text-[11px] text-ink-500">{t.sha256.slice(0, 16)}…</td></tr>)}</tbody>
            </table>
          </div>
        )}
        <div>
          <div className="mb-1.5 text-[11px] uppercase tracking-wider text-ink-500">Restore runs</div>
          {(b.restores ?? []).length === 0 ? <div className="text-ink-500">None yet.</div> : <ul className="space-y-2">{b.restores!.map((r) => <RestoreItem key={r.id} r={r} />)}</ul>}
        </div>
        {m && m.limitations.length > 0 && (
          <details className="text-[11.5px] text-ink-400"><summary className="cursor-pointer text-ink-500">What this backup does not include</summary><ul className="mt-1 list-disc ps-4">{m.limitations.map((l) => <li key={l}>{l}</li>)}</ul></details>
        )}
      </div>
      <RestoreModal open={open} onClose={() => setOpen(false)} b={b} />
    </Card>
  );
}

function RestoreItem({ r }: { r: RestoreRun }) {
  return (
    <li className="rounded-md border border-white/[0.05] px-3 py-2">
      <div className="flex items-center gap-2">
        <Badge tone={r.purpose === "test" ? "violet" : "info"}>{r.purpose === "test" ? "restore test" : "restore"}</Badge>
        <StatusBadge status={r.status} />
        <span className="ms-auto text-[11px] text-ink-500">{r.duration_ms != null ? `${(r.duration_ms / 1000).toFixed(2)} s` : timeAgo(r.started_at)}</span>
      </div>
      <div className="mt-1 font-mono text-[11px] text-ink-500">{Object.entries(r.schema_map).map(([a, b]) => `${a} → ${b}`).join(", ")}</div>
      {r.comparison && <div className="mt-1 text-[11.5px] text-ink-400">{r.comparison.matched} tables matched{r.comparison.mismatched > 0 && <span className="text-rose-300"> · {r.comparison.mismatched} mismatched ({r.comparison.tables.filter((t) => !t.match).map((t) => `${t.restored_as}: ${t.problem}`).join("; ")})</span>}</div>}
      {r.error && <div className="mt-1 text-[11.5px] text-rose-300">{r.error}</div>}
    </li>
  );
}

function RestoreModal({ open, onClose, b }: { open: boolean; onClose: () => void; b: Backup }) {
  const { slug, base } = useOrg();
  const qc = useQueryClient();
  const [map, setMap] = useState<Record<string, string>>({});
  const [reason, setReason] = useState("");
  const [allow, setAllow] = useState(false);
  const restore = useMutation({
    mutationFn: () => api.post(`${base}/backups/${b.id}/restore`, { schemas: Object.fromEntries(Object.entries(map).filter(([, v]) => v)), reason, allow_unverified: allow }),
    onSuccess: () => { toast.success("Restore started"); onClose(); void qc.invalidateQueries({ queryKey: [slug, "backup", b.id] }); },
  });
  return (
    <Modal open={open} onClose={onClose} title="Restore into new schemas" footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!reason || !Object.values(map).some(Boolean)} loading={restore.isPending} onClick={() => restore.mutate()}>Restore</Button></>}>
      <div className="space-y-4">
        <p className="text-[12.5px] text-ink-400">Restores never write into an existing schema. Choose a new name for each schema you want back.</p>
        {b.schemas.map((s) => (
          <label key={s} className="grid grid-cols-[120px_1fr] items-center gap-3"><span className="font-mono text-[12.5px] text-ink-200">{s} →</span><input className="input font-mono" placeholder={`${s}_restored`} value={map[s] ?? ""} onChange={(e) => setMap({ ...map, [s]: e.target.value })} /></label>
        ))}
        <label className="block"><span className="label">Reason</span><input className="input" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Incident, drill or data recovery request" /></label>
        {b.status !== "verified" && <label className="flex items-center gap-2 text-[13px] text-amber-200"><input type="checkbox" checked={allow} onChange={(e) => setAllow(e.target.checked)} />This backup has not passed a restore test. Restore anyway.</label>}
        {restore.error && <ErrorBox error={restore.error} />}
      </div>
    </Modal>
  );
}

function Policies() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const q = useQuery({ queryKey: [slug, "backup-policies"], queryFn: () => api.get<Page<BackupPolicy>>(`${base}/backup-policies`) });
  const conns = useQuery({ queryKey: [slug, "connections"], queryFn: () => api.get<Page<Connection>>(`${base}/connections`), enabled: open });
  const [f, setF] = useState({ name: "", connection_id: "", schemas: "", interval_hours: 24, retention_days: 14, keep_last: 3, rpo_minutes: 1440, rto_minutes: 60, verify: true });
  const create = useMutation({
    mutationFn: () => api.post(`${base}/backup-policies`, { ...f, schemas: f.schemas.split(",").map((s) => s.trim()).filter(Boolean) }),
    onSuccess: () => { toast.success("Policy created; the first backup is due now"); setOpen(false); void qc.invalidateQueries({ queryKey: [slug, "backup-policies"] }); },
  });
  const run = useMutation({ mutationFn: (id: string) => api.post(`${base}/backup-policies/${id}/run`), onSuccess: () => { toast.success("Backup started"); void qc.invalidateQueries({ queryKey: [slug, "backups"] }); }, onError: (e) => toast.error((e as Error).message) });
  const toggle = useMutation({ mutationFn: (p: BackupPolicy) => api.patch(`${base}/backup-policies/${p.id}`, { enabled: !p.enabled }), onSuccess: () => void qc.invalidateQueries({ queryKey: [slug, "backup-policies"] }) });
  return (
    <Card title="Backup policies" subtitle="Schedule, retention (always keeping the newest N good backups), restore-test verification and recovery objectives."
      actions={can("backup:write") && <Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setOpen(true)}>New policy</Button>} bodyClass="p-0">
      {q.isPending ? <Spinner /> : (q.data?.items ?? []).length === 0 ? <Empty icon={<DatabaseBackup className="size-5" />} title="No policies" /> : (
        <table className="table-base">
          <thead><tr><th>Name</th><th>Connection</th><th>Schemas</th><th>Every</th><th>Retention</th><th>RPO / RTO</th><th>Next run</th><th /></tr></thead>
          <tbody>{q.data!.items.map((p) => (
            <tr key={p.id}>
              <td className="text-ink-100">{p.name}{!p.enabled && <Badge className="ms-2">disabled</Badge>}{!p.verify && <Badge tone="warning" className="ms-2">no restore tests</Badge>}</td>
              <td>{p.connection}</td>
              <td className="font-mono text-[12px]">{p.schemas.join(", ")}</td>
              <td>{p.interval_hours} h</td>
              <td>{p.retention_days} d · keep {p.keep_last}</td>
              <td>{mins(p.rpo_minutes)} / {mins(p.rto_minutes)}</td>
              <td title={dateTime(p.next_run_at)}>{p.enabled ? timeAgo(p.next_run_at) : "—"}</td>
              <td className="whitespace-nowrap">{can("backup:write") && <><Button size="sm" variant="ghost" onClick={() => run.mutate(p.id)}>Run now</Button><Button size="sm" variant="ghost" onClick={() => toggle.mutate(p)}>{p.enabled ? "Disable" : "Enable"}</Button></>}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
      <Modal open={open} onClose={() => setOpen(false)} title="New backup policy" footer={<><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" disabled={!f.name || !f.connection_id || !f.schemas} loading={create.isPending} onClick={() => create.mutate()}>Create</Button></>}>
        <div className="space-y-4">
          <label className="block"><span className="label">Name</span><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="orders-nightly" /></label>
          <div className="grid grid-cols-2 gap-3">
            <label className="block"><span className="label">Connection</span><select className="input" value={f.connection_id} onChange={(e) => setF({ ...f, connection_id: e.target.value })}><option value="">Choose…</option>{(conns.data?.items ?? []).filter((c) => c.provider === "postgresql").map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></label>
            <label className="block"><span className="label">Schemas</span><input className="input font-mono" value={f.schemas} onChange={(e) => setF({ ...f, schemas: e.target.value })} placeholder="public, billing" /></label>
          </div>
          <div className="grid grid-cols-3 gap-3">
            <label className="block"><span className="label">Every (hours)</span><input className="input" type="number" min={1} value={f.interval_hours} onChange={(e) => setF({ ...f, interval_hours: Number(e.target.value) })} /></label>
            <label className="block"><span className="label">Retention (days)</span><input className="input" type="number" min={1} value={f.retention_days} onChange={(e) => setF({ ...f, retention_days: Number(e.target.value) })} /></label>
            <label className="block"><span className="label">Always keep</span><input className="input" type="number" min={1} value={f.keep_last} onChange={(e) => setF({ ...f, keep_last: Number(e.target.value) })} /></label>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <label className="block"><span className="label">RPO target (minutes)</span><input className="input" type="number" min={1} value={f.rpo_minutes} onChange={(e) => setF({ ...f, rpo_minutes: Number(e.target.value) })} /></label>
            <label className="block"><span className="label">RTO target (minutes)</span><input className="input" type="number" min={1} value={f.rto_minutes} onChange={(e) => setF({ ...f, rto_minutes: Number(e.target.value) })} /></label>
          </div>
          <label className="flex items-center gap-2 text-[13px] text-ink-200"><input type="checkbox" checked={f.verify} onChange={(e) => setF({ ...f, verify: e.target.checked })} />Run an isolated restore test after every backup</label>
          {create.error && <ErrorBox error={create.error} />}
        </div>
      </Modal>
    </Card>
  );
}

const reportTone = { ok: "success", at_risk: "warning", breached: "danger", unverified: "warning", disabled: "neutral" } as const;

function Report({ data, pending }: { data?: BackupPolicyReport[]; pending: boolean }) {
  return (
    <Card title="Recovery objectives" subtitle="RPO exposure is the age of the newest good backup. RTO is the measured duration of the newest successful restore test; it excludes detection and decision time." bodyClass="p-0">
      {pending ? <Spinner /> : (data ?? []).length === 0 ? <Empty icon={<Timer className="size-5" />} title="No policies to report on" /> : (
        <table className="table-base">
          <thead><tr><th>Policy</th><th>Status</th><th>RPO exposure / target</th><th>Restore test / RTO</th><th>30 days</th><th>Notes</th></tr></thead>
          <tbody>{data!.map((p) => (
            <tr key={p.policy_id}>
              <td className="text-ink-100">{p.name}<div className="text-[11px] text-ink-500">{p.connection}</div></td>
              <td><Badge tone={reportTone[p.status as keyof typeof reportTone] ?? "neutral"} dot>{p.status.replace("_", " ")}</Badge></td>
              <td className={p.rpo_met === false ? "text-rose-300" : ""}>{mins(p.current_rpo_exposure_minutes)} / {mins(p.rpo_target_minutes)}</td>
              <td className={p.rto_met === false ? "text-rose-300" : ""}>{p.last_restore_test_ms != null ? `${(p.last_restore_test_ms / 1000).toFixed(1)} s` : "—"} / {mins(p.rto_target_minutes)}</td>
              <td className="text-[12px]">{p.backups_30d} backups · {p.verified_30d} verified{p.failed_30d + p.verification_failed_30d > 0 && <span className="text-rose-300"> · {p.failed_30d + p.verification_failed_30d} failed</span>}</td>
              <td className="max-w-[280px] text-[11.5px] text-ink-500">{p.notes.join(" ")}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}

const coverageTone = { protected: "success", unverified: "warning", unprotected: "danger", unsupported: "neutral" } as const;

function Coverage({ data, pending }: { data?: BackupCoverage[]; pending: boolean }) {
  return (
    <Card title="Coverage by connection" subtitle="What each datastore's backups capture, and what they don't." bodyClass="p-0">
      {pending ? <Spinner /> : (data ?? []).length === 0 ? <Empty title="No connections" /> : (
        <ul>{data!.map((c) => (
          <li key={c.connection_id} className="border-b border-white/[0.04] px-5 py-3">
            <div className="flex items-center gap-2">
              <span className="text-[13.5px] text-ink-100">{c.connection}</span><Badge>{c.provider}</Badge>
              <Badge tone={coverageTone[c.status as keyof typeof coverageTone] ?? "neutral"} dot>{c.status}</Badge>
              <span className="ms-auto text-[11.5px] text-ink-500">{c.enabled_policies} enabled {c.enabled_policies === 1 ? "policy" : "policies"}{c.last_verified_at && ` · verified ${timeAgo(c.last_verified_at)}`}</span>
            </div>
            {c.backup_support ? (
              <details className="mt-1 text-[11.5px] text-ink-400">
                <summary className="cursor-pointer">{c.backup_support.method} · {c.backup_support.consistency.replace("_", " ")} · {c.backup_support.scope}</summary>
                <ul className="mt-1 list-disc ps-4">{c.backup_support.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
                <div className="mt-1 text-ink-500">Details: <Mono>{c.backup_support.docs}</Mono></div>
              </details>
            ) : <div className="mt-1 text-[11.5px] text-ink-500">This provider does not take backups.</div>}
          </li>
        ))}</ul>
      )}
    </Card>
  );
}
