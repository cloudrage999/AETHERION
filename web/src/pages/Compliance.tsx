import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Anchor, FileCheck2, Gavel, Scale, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { StreamsCard } from "@/components/Authority";
import { FormModal } from "@/components/kit";
import { api, saveFile } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import { Badge, Button, Card, Empty, ErrorBox, Mono, MoreButton, PageHeader, Spinner, Stat, StatusBadge, Tabs } from "@/components/ui";

type Result = { control: string; title: string; category: string; status: string; detail: string; mappings: { framework: string; clause: string }[] };
type Summary = { pass: number; fail: number; not_applicable: number; unknown: number; score: number };
type Clause = { clause: string; title: string; status: string; controls: Record<string, string> };
type Framework = { id: string; name: string; version: string; clauses: Clause[]; counts: Record<string, number>; note: string };
type SignedAnchor = { id: string; seq: number; entry_hash: string; statement: Record<string, unknown>; key_id: string; signature: string; published_ref: string; created_by: string; created_at: string };
type AnchorCheck = { anchor_id: string; seq: number; status: string; signature_valid: boolean };
type Settings = { audit_days: number; evidence_days: number; legal_hold: boolean; hold_reason: string; configured: boolean; last_applied_at?: string };
type Assessment = { id: string; summary: Summary; evidence_id?: string; requested_by: string; created_at: string };

type Tab = "controls" | "frameworks" | "audit" | "assessments";

const statusLabel: Record<string, string> = { pass: "pass", fail: "fail", not_applicable: "n/a", unknown: "unknown" };
const tone = (s: string) => (s === "pass" ? "success" : s === "fail" ? "danger" : s === "unknown" ? "warning" : "neutral") as "success" | "danger" | "warning" | "neutral";

export default function CompliancePage() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const [tab, setTab] = useState<Tab>("controls");
  const posture = useQuery({ queryKey: [slug, "posture"], queryFn: () => api.get<{ summary: Summary; results: Result[] }>(`${base}/compliance/posture`) });
  const anchors = useQuery({ queryKey: [slug, "anchors"], queryFn: () => api.get<{ valid: boolean; chain: { entries: number; head_seq: number; pruned_through_seq?: number }; checked: number; anchors: AnchorCheck[] }>(`${base}/audit/anchors/verify`) });
  const assess = useMutation({ mutationFn: () => api.post(`${base}/compliance/assessments`), onSuccess: () => { toast.success("Assessment recorded with evidence"); void qc.invalidateQueries({ queryKey: [slug] }); }, onError: (e) => toast.error((e as Error).message) });
  const sm = posture.data?.summary;
  return (
    <div className="space-y-6">
      <PageHeader icon={<Scale className="size-5" />} title="Compliance"
        subtitle="Continuous control checks over recorded facts, signed audit anchors and exports, retention with legal hold, and framework mappings. Coverage is supporting evidence, not certification."
        actions={can("compliance:manage") && <Button icon={<FileCheck2 className="size-4" />} loading={assess.isPending} onClick={() => assess.mutate()}>Run assessment</Button>} />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label="Control score" value={sm ? `${sm.score}%` : "—"} hint={sm ? `${sm.pass} pass · ${sm.fail} fail · ${sm.not_applicable} n/a` : ""} tone={!sm ? "info" : sm.fail ? "warning" : "success"} icon={<ShieldCheck className="size-4" />} />
        <Stat label="Audit chain" value={anchors.data ? (anchors.data.valid ? "Verified" : "Broken") : "—"} hint={anchors.data ? `${anchors.data.chain.entries} entries${anchors.data.chain.pruned_through_seq ? ` · pruned through ${anchors.data.chain.pruned_through_seq}` : ""}` : ""} tone={anchors.data?.valid === false ? "danger" : "success"} icon={<Gavel className="size-4" />} />
        <Stat label="Signed anchors" value={`${anchors.data?.checked ?? 0}`} hint="publish statements outside AETHERION" tone="violet" icon={<Anchor className="size-4" />} />
        <Stat label="Frameworks mapped" value="7" hint="ISO 27001 · SOC 2 · NIST CSF · 800-53 · CIS · SLSA · SAMM" tone="info" icon={<Scale className="size-4" />} />
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "controls", label: "Controls" }, { id: "frameworks", label: "Frameworks" }, { id: "audit", label: "Audit & retention" }, { id: "assessments", label: "Assessments" }]} />
      {tab === "controls" && (
        <Card title="Controls" subtitle="Evaluated live against the platform's own records." bodyClass="p-0">
          {posture.isPending ? <Spinner /> : posture.error ? <ErrorBox error={posture.error} /> : (
            <table className="table-base">
              <thead><tr><th>Control</th><th>Status</th><th>Title</th><th>Detail</th><th>Mapped to</th></tr></thead>
              <tbody>{posture.data.results.map((r) => (
                <tr key={r.control}>
                  <td className="font-mono text-[12px]">{r.control}</td>
                  <td><Badge tone={tone(r.status)} dot>{statusLabel[r.status] ?? r.status}</Badge></td>
                  <td className="text-ink-100">{r.title}<div className="text-[11px] text-ink-500">{r.category}</div></td>
                  <td className="text-[12px] text-ink-300">{r.detail}</td>
                  <td className="text-[11px] text-ink-500">{r.mappings.map((m) => `${m.framework} ${m.clause}`).join(" · ")}</td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </Card>
      )}
      {tab === "frameworks" && <Frameworks />}
      {tab === "audit" && <div className="space-y-6"><AuditRetention anchors={anchors.data?.anchors} /><StreamsCard /></div>}
      {tab === "assessments" && <Assessments />}
    </div>
  );
}

function Frameworks() {
  const { slug, base } = useOrg();
  const q = useQuery({ queryKey: [slug, "frameworks"], queryFn: () => api.get<{ source: string; assessed_at?: string; frameworks: Framework[] }>(`${base}/compliance/frameworks`) });
  const [fw, setFw] = useState("iso27001");
  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const f = q.data.frameworks.find((x) => x.id === fw) ?? q.data.frameworks[0];
  return (
    <Card title={`${f.name} ${f.version}`} subtitle={`${f.note} Source: ${q.data.source === "assessment" ? `assessment ${q.data.assessed_at ? timeAgo(q.data.assessed_at) : ""}` : "live checks"}.`}
      actions={<select className="input w-56" value={fw} onChange={(e) => setFw(e.target.value)}>{q.data.frameworks.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</select>} bodyClass="p-0">
      <table className="table-base">
        <thead><tr><th>Requirement</th><th>Status</th><th>Title</th><th>Controls</th></tr></thead>
        <tbody>{f.clauses.map((c) => (
          <tr key={c.clause}>
            <td className="font-mono text-[12px]">{c.clause}</td>
            <td><Badge tone={tone(c.status)} dot>{statusLabel[c.status] ?? c.status}</Badge></td>
            <td className="text-ink-100">{c.title}</td>
            <td className="text-[11px]">{Object.entries(c.controls).map(([k, v]) => <Badge key={k} tone={tone(v)} className="me-1">{k}</Badge>)}</td>
          </tr>
        ))}</tbody>
      </table>
    </Card>
  );
}

function AuditRetention({ anchors }: { anchors?: AnchorCheck[] }) {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const settings = useQuery({ queryKey: [slug, "retention"], queryFn: () => api.get<{ settings: Settings }>(`${base}/compliance/retention`) });
  const signed = usePaged<{ items: SignedAnchor[] }>([slug, "anchors", "list"], `${base}/audit/anchors`);
  const [anchoring, setAnchoring] = useState(false);
  const check = new Map(anchors?.map((a) => [a.anchor_id, a]));
  const problems = anchors?.filter((a) => a.status !== "ok" && a.status !== "pruned") ?? [];
  const keep = (a: SignedAnchor) => saveFile(new Blob([JSON.stringify(a, null, 2)], { type: "application/json" }), `audit-anchor-${a.seq}.json`);
  const st = settings.data?.settings;
  return (
    <div className="grid gap-6 xl:grid-cols-2">
      <Card title="Signed anchors" subtitle="Each statement signs the verified chain head. Keep a copy outside AETHERION so tampering stays detectable."
        actions={can("compliance:manage") && <Button size="sm" icon={<Anchor className="size-3.5" />} onClick={() => setAnchoring(true)}>Anchor now</Button>} bodyClass="p-0">
        {problems.length > 0 && <p role="alert" className="border-b border-white/[0.05] px-4 py-3 text-[13px] text-rose-200">{problems.length} {problems.length === 1 ? "anchor does" : "anchors do"} not match the log: {problems.slice(0, 5).map((a) => `#${a.seq} ${a.status.replace("_", " ")}`).join(", ")}.</p>}
        {signed.isPending ? <Spinner /> : signed.error ? <div className="p-4"><ErrorBox error={signed.error} /></div> : !signed.data.items.length ? <Empty icon={<Anchor className="size-5" />} title="No anchors yet" /> : (
          <div className="overflow-x-auto"><table className="table-base">
            <thead><tr><th>Entry</th><th>Signed</th><th>State</th><th>Copy kept at</th><th /></tr></thead>
            <tbody>{signed.data.items.map((a) => { const c = check.get(a.id); return (
              <tr key={a.id}><td className="tabular-nums">{a.seq}</td><td title={dateTime(a.created_at)}>{timeAgo(a.created_at)}</td>
                <td>{c ? <StatusBadge status={c.status === "ok" && c.signature_valid ? "verified" : c.status} /> : <Badge>not listed by the check</Badge>}</td>
                <td className="break-all">{a.published_ref || "—"}</td><td className="text-end"><Button size="sm" variant="ghost" aria-label={`Download anchor ${a.seq}`} onClick={() => keep(a)}>Download</Button></td></tr>
            ); })}</tbody>
          </table></div>
        )}
        <MoreButton q={signed} />
        <div className="border-t border-white/[0.05] p-3 text-[12px] text-ink-400">{can("audit:read") && <><Link className="text-aether-300 hover:underline" to={`/orgs/${slug}/audit?export=1`}>Export the audit log</Link>, then verify</>}{!can("audit:read") && "An export can be verified"} anywhere with <Mono>aeth audit verify-export audit.jsonl</Mono>.</div>
        {anchoring && <FormModal title="Sign the audit log as it is now" submit="Sign" done="Chain head signed" onClose={() => setAnchoring(false)} subtitle="The whole chain is verified first. Afterwards, download the statement and keep it outside AETHERION."
          fields={[{ name: "published_ref", label: "Where will a copy be kept?", placeholder: "a ticket, a document or a transparency log", hint: "Optional. It is recorded with the anchor and cannot be changed later." }]}
          onSubmit={async (v) => { await api.post(`${base}/audit/anchors`, { published_ref: v.published_ref }); await qc.invalidateQueries({ queryKey: [slug, "anchors"] }); }} />}
      </Card>
      <Card title="Retention" subtitle="Audit history is pruned only behind an anchor and replaced by a checkpoint; referenced evidence is kept; a legal hold blocks deletion.">
        {settings.isPending ? <Spinner /> : !st ? null : (
          <div className="grid grid-cols-2 gap-4 text-[13px]">
            <div><div className="text-ink-500">Audit kept</div><div className="text-ink-100">{st.audit_days} days</div></div>
            <div><div className="text-ink-500">Evidence kept</div><div className="text-ink-100">{st.evidence_days} days</div></div>
            <div><div className="text-ink-500">Legal hold</div>{st.legal_hold ? <Badge tone="danger">on: {st.hold_reason}</Badge> : <Badge>off</Badge>}</div>
            <div><div className="text-ink-500">Last applied</div><div>{st.last_applied_at ? dateTime(st.last_applied_at) : "never"}</div></div>
            {!st.configured && <div className="col-span-2 text-amber-300">Not decided yet; defaults keep everything for seven years.</div>}
          </div>
        )}
      </Card>
    </div>
  );
}

function Assessments() {
  const { slug, base } = useOrg();
  const q = usePaged<{ items: Assessment[] }>([slug, "assessments"], `${base}/compliance/assessments`);
  return (
    <Card title="Assessments" subtitle="Point-in-time evidence collection; a control that newly fails raises an alert. A daily run happens automatically." bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : !q.data.items.length ? <Empty icon={<FileCheck2 className="size-5" />} title="No assessments yet" /> : (
        <table className="table-base">
          <thead><tr><th>When</th><th className="text-end">Score</th><th className="text-end">Pass</th><th className="text-end">Fail</th><th>By</th><th>Evidence</th></tr></thead>
          <tbody>{q.data.items.map((a) => (
            <tr key={a.id}><td title={dateTime(a.created_at)}>{timeAgo(a.created_at)}</td><td className="text-end tabular-nums">{a.summary.score}%</td>
              <td className="text-end tabular-nums">{a.summary.pass}</td><td className="text-end tabular-nums">{a.summary.fail}</td><td>{a.requested_by}</td>
              <td>{a.evidence_id && <Mono>{a.evidence_id.slice(0, 8)}</Mono>}</td></tr>
          ))}</tbody>
        </table>
      )}
    <MoreButton q={q} /></Card>
  );
}
