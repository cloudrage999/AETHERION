import { useMutation, useQuery } from "@tanstack/react-query";
import { GitPullRequestArrow, Plus } from "lucide-react";
import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { toast } from "sonner";
import { api, qs } from "@/lib/api";
import { newIdempotencyKey, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Change, Connection, Page, Provider, LedgerVerification } from "@/lib/types";
import { FreezeBanner } from "@/components/Freezes";
import { Modal } from "@/components/Modal";
import { cleanParams, ParamForm } from "@/components/ParamForm";
import { Badge, Button, Card, Empty, ErrorBox, Mono, PageHeader, RiskBadge, SimulatedBadge, Spinner, StatusBadge, Tabs } from "@/components/ui";

const filters = [
  { id: "", label: "All" },
  { id: "awaiting_approval", label: "Awaiting approval" },
  { id: "executing", label: "Executing" },
  { id: "succeeded", label: "Succeeded" },
  { id: "verification_failed", label: "Verification failed" },
  { id: "failed", label: "Failed" },
  { id: "policy_denied", label: "Denied" },
] as const;

export default function Changes() {
  const { slug, base, can } = useOrg();
  const navigate = useNavigate();
  const [sp, setSp] = useSearchParams();
  const status = sp.get("status") ?? "";
  const q = useQuery({
    queryKey: [slug, "changes", status],
    queryFn: () => api.get<Page<Change>>(`/orgs/${slug}/changes${qs({ status, limit: 200 })}`),
    refetchInterval: 15_000,
  });
  const ledger = useQuery({ queryKey: [slug, "change-ledger", "verify"], queryFn: () => api.get<LedgerVerification>(`/orgs/${slug}/change-ledger/verify`), refetchInterval: 60_000 });
  const open = sp.get("new") === "1";
  const setOpen = (v: boolean) => {
    const n = new URLSearchParams(sp);
    if (v) n.set("new", "1");
    else n.delete("new");
    setSp(n, { replace: true });
  };

  return (
    <div>
      <PageHeader
        icon={<GitPullRequestArrow className="size-5" />}
        title="Changes"
        subtitle="Intent → plan → impact → risk → policy → approval → execution → independent verification → evidence."
        actions={<>
          {ledger.data && <Badge tone={ledger.data.valid ? "success" : "danger"} dot title={ledger.data.valid ? `head ${ledger.data.head_hash.slice(0, 16)}…` : ledger.data.problem}>
            {ledger.data.valid ? `Ledger verified · ${ledger.data.entries} entries` : `Ledger broken at #${ledger.data.broken_at_seq}`}</Badge>}
          {can("change:create") && <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setOpen(true)}>Request change</Button>}
        </>}
      />
      <FreezeBanner />
      <div className="mb-4 overflow-x-auto">
        <Tabs
          tabs={filters.map((f) => ({ id: f.id, label: f.label }))}
          value={status as (typeof filters)[number]["id"]}
          onChange={(v) => {
            const n = new URLSearchParams(sp);
            if (v) n.set("status", v);
            else n.delete("status");
            setSp(n);
          }}
        />
      </div>
      <Card bodyClass="p-0">
        {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : q.data.items.length === 0 ? (
          <Empty icon={<GitPullRequestArrow className="size-5" />} title="No changes match">Try another filter or request a new change.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead><tr><th>Change</th><th>Target</th><th>Environment</th><th>Risk</th><th>Policy</th><th>Status</th><th>Requested</th></tr></thead>
              <tbody>
                {q.data.items.map((c) => (
                  <tr key={c.id} className="cursor-pointer" onClick={() => navigate(`${base}/changes/${c.id}`)}>
                    <td>
                      <div className="font-medium text-ink-100">{c.title || c.operation}</div>
                      <Mono className="text-[11px] text-ink-500">{c.operation}</Mono>
                    </td>
                    <td><div className="flex items-center gap-2 text-ink-300">{c.connection_name}{c.simulated && <SimulatedBadge />}</div></td>
                    <td><Badge tone={c.environment === "production" ? "danger" : "neutral"}>{c.environment}</Badge></td>
                    <td><RiskBadge level={c.risk_level} /></td>
                    <td>{c.policy ? <StatusBadge status={c.policy.effect} /> : <span className="text-ink-500">—</span>}</td>
                    <td><StatusBadge status={c.status} /></td>
                    <td className="text-xs text-ink-400"><div>{c.requester_email}</div><div>{timeAgo(c.created_at)}</div></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <NewChangeModal open={open} onClose={() => setOpen(false)} onCreated={(id) => navigate(`${base}/changes/${id}`)} />
    </div>
  );
}

const ENVIRONMENTS = ["development", "test", "staging", "production", "preview", "sandbox", "performance", "dr"];

export function NewChangeModal({ open, onClose, onCreated, preset }: { open: boolean; onClose: () => void; onCreated: (id: string) => void; preset?: { connection_id?: string; operation?: string; params?: Record<string, unknown> } }) {
  const { slug } = useOrg();
  const conns = useQuery({ queryKey: [slug, "connections"], queryFn: () => api.get<Page<Connection>>(`/orgs/${slug}/connections`), enabled: open });
  const provs = useQuery({ queryKey: ["providers"], queryFn: () => api.get<Page<Provider>>("/providers"), enabled: open, staleTime: 300_000 });
  const [connId, setConnId] = useState(preset?.connection_id ?? "");
  const [opName, setOpName] = useState(preset?.operation ?? "");
  const [params, setParams] = useState<Record<string, unknown>>(preset?.params ?? {});
  const [env, setEnv] = useState("development");
  const [title, setTitle] = useState("");
  const [key] = useState(newIdempotencyKey);

  const conn = conns.data?.items.find((c) => c.id === connId);
  const provider = provs.data?.items.find((p) => p.name === conn?.provider);
  const op = provider?.operations.find((o) => o.name === opName);
  const ops = useMemo(() => provider?.operations ?? [], [provider]);

  const create = useMutation({
    mutationFn: () => api.post<Change>(`/orgs/${slug}/changes`, { connection_id: connId, operation: opName, params: cleanParams(op?.params ?? [], params), environment: env, title }, key),
    onSuccess: (c) => {
      toast.success("Change requested", { description: "Planning in the execution plane…" });
      onClose();
      onCreated(c.id);
    },
  });

  return (
    <Modal
      open={open}
      onClose={onClose}
      wide
      title="Request a change"
      subtitle="Describe the intent. AETHERION plans it, computes blast radius and risk, and applies policy before anything executes."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!connId || !opName} loading={create.isPending} onClick={() => create.mutate()}>Plan change</Button>
        </>
      }
    >
      <div className="space-y-5">
        <div className="grid gap-4 sm:grid-cols-2">
          <label>
            <span className="label">Connection</span>
            <select className="input" value={connId} onChange={(e) => { setConnId(e.target.value); setOpName(""); setParams({}); }}>
              <option value="">Select a connection…</option>
              {conns.data?.items.map((c) => (
                <option key={c.id} value={c.id}>{c.name} ({c.provider})</option>
              ))}
            </select>
          </label>
          <label>
            <span className="label">Operation</span>
            <select className="input" value={opName} disabled={!provider} onChange={(e) => { setOpName(e.target.value); setParams({}); }}>
              <option value="">Select an operation…</option>
              {ops.map((o) => (
                <option key={o.name} value={o.name}>{o.title}{o.destructive ? " (destructive)" : ""}</option>
              ))}
            </select>
          </label>
        </div>
        {conn?.simulated && (
          <div className="flex items-center gap-2 rounded-lg border border-nebula-400/20 bg-nebula-400/[0.06] px-3 py-2 text-[12.5px] text-nebula-200">
            <SimulatedBadge /> This connection is simulated. The full pipeline runs, but no real system changes.
          </div>
        )}
        {op && (
          <div className="rounded-lg border border-white/[0.06] bg-ink-950/40 p-4">
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <span className="text-[13px] font-medium text-white">{op.title}</span>
              <RiskBadge level={op.base_risk} />
              {op.destructive && <Badge tone="danger">destructive</Badge>}
              {op.idempotent && <Badge>idempotent</Badge>}
              <Badge tone={op.plan_exact ? "success" : "warning"}>{op.plan_exact ? "exact plan" : "approximate plan"}</Badge>
            </div>
            <p className="mb-4 text-[12.5px] text-ink-400">{op.description} {op.rollback && <span className="text-ink-500">Rollback: {op.rollback}.</span>}</p>
            <ParamForm params={op.params} values={params} onChange={setParams} />
          </div>
        )}
        <div className="grid gap-4 sm:grid-cols-2">
          <label>
            <span className="label">Environment</span>
            <select className="input" value={env} onChange={(e) => setEnv(e.target.value)}>
              {ENVIRONMENTS.map((e) => <option key={e}>{e}</option>)}
            </select>
          </label>
          <label>
            <span className="label">Title</span>
            <input className="input" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Why this change? (shown in approvals and audit)" />
          </label>
        </div>
        {create.error && <ErrorBox error={create.error} />}
      </div>
    </Modal>
  );
}
