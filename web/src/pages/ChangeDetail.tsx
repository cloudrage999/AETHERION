import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, ArrowLeft, Ban, Check, Container, CheckCircle2, Circle, FileCheck2, Gavel, Loader2, ShieldAlert, ShieldCheck, Terminal, Workflow as WorkflowIcon, X, XCircle } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { dateTime, humanize, timeAgo } from "@/lib/format";
import { UndoChange } from "../components/UndoChange";
import { useOrg } from "@/lib/org";
import type { Change, ChangeStatus } from "@/lib/types";
import { ImpactView } from "@/components/ImpactView";
import { IntelligenceView } from "@/components/IntelligenceView";
import { FormModal } from "@/components/kit";
import { Badge, Button, Card, cx, ErrorBox, JsonView, KV, Mono, RiskBadge, SimulatedBadge, Spinner, StatusBadge, Tabs } from "@/components/ui";

const steps = [
  { id: "planning", label: "Plan" },
  { id: "policy", label: "Policy" },
  { id: "approval", label: "Approval" },
  { id: "executing", label: "Execute" },
  { id: "verifying", label: "Verify" },
  { id: "done", label: "Evidence" },
] as const;

const terminal: ChangeStatus[] = ["succeeded", "verification_failed", "inconclusive", "failed", "rejected", "cancelled", "policy_denied", "partially_applied"];

function stepState(c: Change): { idx: number; failedAt?: number } {
  const order: Record<string, number> = {
    planning: 0, policy_denied: 1, awaiting_approval: 2, rejected: 2, approved: 3, executing: 3, executed: 4, verifying: 4,
    succeeded: 6, verification_failed: 4, inconclusive: 4, failed: 3, cancelled: 2, partially_applied: 4,
  };
  const idx = order[c.status] ?? 0;
  const failed = ["policy_denied", "rejected", "verification_failed", "failed", "cancelled", "inconclusive", "partially_applied"].includes(c.status);
  if (c.status === "failed" && !c.plan) return { idx: 0, failedAt: 0 };
  return failed ? { idx, failedAt: idx } : { idx };
}

export default function ChangeDetail() {
  const { id = "" } = useParams();
  const { slug, base, can } = useOrg();
  const { me } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: [slug, "change", id],
    queryFn: () => api.get<Change>(`/orgs/${slug}/changes/${id}`),
    refetchInterval: (query) => (query.state.data && terminal.includes(query.state.data.status) ? false : 2000),
  });
  const [tab, setTab] = useState<"overview" | "plan" | "impact" | "intel" | "timeline" | "raw">("overview");
  const [early, setEarly] = useState(false);
  const [comment, setComment] = useState("");

  const act = useMutation({
    mutationFn: (action: "approve" | "reject" | "cancel") => api.post<Change>(`/orgs/${slug}/changes/${id}/${action}`, action === "cancel" ? {} : { comment }),
    onSuccess: (_, a) => {
      toast.success(a === "approve" ? "Approved" : a === "reject" ? "Rejected" : "Cancelled");
      setComment("");
      void qc.invalidateQueries({ queryKey: [slug, "change", id] });
      void qc.invalidateQueries({ queryKey: [slug, "changes"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });

  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const c = q.data;
  const st = stepState(c);
  const isRequester = me?.user.id === c.requested_by;
  const held = c.timeline?.at(-1)?.note.includes("new version of AETHERION") ?? false;
  const canDecide = c.status === "awaiting_approval" && can("change:approve");
  const canCancel = ["planning", "awaiting_approval", "approved", "executing"].includes(c.status) && can("change:cancel");

  return (
    <div className="space-y-6">
      <div>
        <Link to={`${base}/changes`} className="mb-3 inline-flex items-center gap-1.5 text-xs text-ink-400 hover:text-ink-200"><ArrowLeft className="size-3.5" /> Changes</Link>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-xl font-semibold tracking-tight text-white">{c.title || c.operation}</h1>
              <StatusBadge status={c.status} />
              {c.simulated && <SimulatedBadge />}
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12.5px] text-ink-400">
              <Mono>{c.operation}</Mono>
              <span>on {c.connection_name}</span>
              <Badge tone={c.environment === "production" ? "danger" : "neutral"}>{c.environment}</Badge>
              <RiskBadge level={c.risk_level} />
              {c.undoes && <Link className="text-aether-300 hover:underline" to={`${base}/changes/${c.undoes}`}>undoes another change</Link>}
              <span>by {c.requester_email} · {timeAgo(c.created_at)}</span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {c.environment_id && <Link to={`${base}/environments/${c.environment_id}`}><Button size="sm" icon={<Container className="size-3.5" />}>{c.origin === "environment_teardown" ? "Environment teardown" : "Environment"}</Button></Link>}
            {c.run_id && <Link to={`${base}/workflows/${c.run_id}`}><Button size="sm" icon={<WorkflowIcon className="size-3.5" />}>Workflow</Button></Link>}
            {c.evidence_id && <Link to={`${base}/evidence/${c.evidence_id}`}><Button size="sm" icon={<FileCheck2 className="size-3.5" />}>Evidence</Button></Link>}
            {terminal.includes(c.status) && !["not_started", "not_executed"].includes(c.execution) && can("change:create") && <UndoChange change={c} slug={slug} base={base} />}
            {canCancel && <Button size="sm" variant="danger" icon={<Ban className="size-3.5" />} loading={act.isPending && act.variables === "cancel"} onClick={() => act.mutate("cancel")} title={c.status === "executing" ? "If a worker already runs the step it cannot be stopped; the change will end as partially applied" : undefined}>{c.status === "executing" ? "Request cancel" : "Cancel"}</Button>}
          </div>
        </div>
      </div>

      <Stepper idx={st.idx} failedAt={st.failedAt} live={!terminal.includes(c.status)} />

      {terminal.includes(c.status) && (c.execution === "unknown" || (c.execution === "not_executed" && c.status === "failed")) && (
        <p className="panel p-4 text-[13px] text-ink-200">
          {c.execution === "unknown"
            ? "The worker never reported back from the apply step. This result comes from checking the target afterwards."
            : "Nothing was executed: the change ended before the target was touched."}
        </p>
      )}

      {c.status === "approved" && c.scheduled_for && (
        <div className="panel flex flex-wrap items-center gap-4 p-4 text-[13px] text-ink-200">
          <CalendarClock className="size-5 text-aether-300" />
          <span className="flex-1">{held ? <>Approved. A new version of AETHERION is being installed. The change starts by itself when that is over, and policy and plan are checked again then.</> : <>Approved. It waits for the next maintenance window of {c.environment}, which opens {dateTime(c.scheduled_for)}. Policy and plan are checked again then.</>}</span>
          {can("change:approve") && !isRequester && !held && <Button size="sm" onClick={() => setEarly(true)}>Start now</Button>}
        </div>
      )}
      {early && <FormModal title="Start outside the window" subtitle="Only an admin or owner can. The reason is kept with the change." submit="Start now" done="Started" onClose={() => setEarly(false)}
        fields={[{ name: "reason", label: "Why can it not wait?", required: true }]} onSubmit={async (v) => { await api.post(`/orgs/${slug}/changes/${id}/start-now`, v); void q.refetch(); }} />}

      {canDecide && (
        <div className="panel border-amber-400/25 bg-amber-400/[0.04] p-4">
          <div className="flex flex-wrap items-start gap-4">
            <Gavel className="mt-0.5 size-5 text-amber-300" />
            <div className="min-w-[240px] flex-1">
              <div className="font-medium text-white">Your decision is needed</div>
              <p className="text-[12.5px] text-ink-300">
                Policy requires {c.policy?.min_approvals ?? 1} approval{(c.policy?.min_approvals ?? 1) > 1 ? "s" : ""}
                {c.policy?.required_roles?.length ? ` from ${c.policy.required_roles.join(", ")}` : ""}. Review the plan, blast radius and risk below.
              </p>
              {c.replans > 0 && <p className="mt-1 text-[12.5px] text-amber-200">The plan changed since this change was first planned ({c.replans}×). Earlier approvals do not count, so review the plan again.</p>}
              {c.plan_expires_at && <p className="mt-1 text-[12.5px] text-ink-400">This plan can be approved until {dateTime(c.plan_expires_at)}.</p>}
              {isRequester && <p className="mt-1 text-[12.5px] text-amber-200">Separation of duties: you requested this change, so you cannot approve it.</p>}
              <input className="input mt-3" value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Comment (recorded in audit and evidence)" />
            </div>
            <div className="flex gap-2 self-end">
              <Button variant="danger" icon={<X className="size-4" />} loading={act.isPending && act.variables === "reject"} onClick={() => act.mutate("reject")}>Reject</Button>
              <Button variant="success" icon={<Check className="size-4" />} disabled={isRequester} loading={act.isPending && act.variables === "approve"} onClick={() => act.mutate("approve")}>Approve</Button>
            </div>
          </div>
        </div>
      )}

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "overview", label: "Overview" },
          { id: "plan", label: "Plan" },
          { id: "impact", label: "Blast radius", count: c.impact?.impacted?.length },
          { id: "intel", label: "Intelligence" },
          { id: "timeline", label: "Timeline", count: c.timeline?.length },
          { id: "raw", label: "Raw" },
        ]}
      />

      {tab === "overview" && (
        <div className="grid gap-6 xl:grid-cols-3">
          <div className="space-y-6 xl:col-span-2">
            <Card title="Verification" subtitle="Executed is not success: an independent verifier re-observes the target.">
              {c.verification ? (
                <div className="space-y-3">
                  <div className="flex items-center gap-2">
                    <StatusBadge status={c.verification.outcome} />
                    {c.verification.verified_at && <span className="text-xs text-ink-400">{dateTime(c.verification.verified_at)}</span>}
                  </div>
                  <ul className="space-y-1.5">
                    {c.verification.checks?.map((k, i) => (
                      <li key={i} className="flex items-start gap-2.5 rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2">
                        {k.passed ? <CheckCircle2 className="mt-0.5 size-4 text-emerald-400" /> : <XCircle className="mt-0.5 size-4 text-rose-400" />}
                        <div>
                          <div className="text-[13px] text-ink-100">{k.name}</div>
                          <Mono className="text-[11.5px] text-ink-400">{k.detail}</Mono>
                        </div>
                      </li>
                    ))}
                  </ul>
                  {c.verification.apply_output?.length ? <Console lines={c.verification.apply_output} title="Apply output" /> : null}
                  {c.verification.error && <ErrorBox error={{ message: c.verification.error }} />}
                </div>
              ) : (
                <p className="text-[13px] text-ink-400">{terminal.includes(c.status) ? "Not reached." : "Pending execution."}</p>
              )}
            </Card>
            <Card title="Policy decision" subtitle={c.policy ? `${c.policy.engine} · ${c.policy.policy_version}` : undefined}>
              {c.policy ? (
                <div className="space-y-3">
                  <div className="flex items-center gap-2">
                    {c.policy.effect === "deny" ? <ShieldAlert className="size-4 text-rose-300" /> : <ShieldCheck className="size-4 text-emerald-300" />}
                    <StatusBadge status={c.policy.effect} />
                    {c.policy.min_approvals > 0 && <Badge tone="warning">{c.policy.min_approvals} approval(s) required</Badge>}
                  </div>
                  <ul className="space-y-1.5">
                    {c.policy.reasons.map((r) => (
                      <li key={r.rule} className="flex flex-wrap items-center gap-2.5 rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2 text-[13px]">
                        <Mono className="text-[11px] text-aether-300">{r.rule}</Mono>
                        <StatusBadge status={r.effect} />
                        <span className="text-ink-200">{r.message}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : <p className="text-[13px] text-ink-400">Evaluated after planning.</p>}
            </Card>
            {c.approvals?.length ? (
              <Card title="Approvals">
                <ul className="space-y-2">
                  {c.approvals.map((a, i) => (
                    <li key={i} className="flex items-center gap-3 text-[13px]">
                      <StatusBadge status={a.invalidated_at ? "superseded" : a.decision} />
                      <span className="text-ink-100">{a.email}{a.on_behalf_of && ` for ${a.on_behalf_of}`}</span>
                      {a.comment && <span className="text-ink-400">“{a.comment}”</span>}
                      {a.invalidated_at && <span className="text-xs text-ink-500">given for an earlier plan, no longer counts</span>}
                      <span className="ms-auto text-xs text-ink-500">{dateTime(a.decided_at)}</span>
                    </li>
                  ))}
                </ul>
              </Card>
            ) : null}
          </div>
          <div className="space-y-6">
            <Card title="Risk" subtitle={c.risk ? `${c.risk.rules_version} · ${humanize(c.risk.output_level)}` : undefined}>
              {c.risk ? (
                <div className="space-y-3">
                  <RiskBadge level={c.risk.level} />
                  <ul className="space-y-2">
                    {c.risk.factors.map((f, i) => (
                      <li key={i} className="text-[12.5px]">
                        <div className="flex items-center justify-between"><Mono className="text-ink-200">{f.factor}</Mono>{f.effect > 0 && <Badge tone="warning">+{f.effect}</Badge>}</div>
                        <div className="text-ink-400">{f.detail}</div>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : <p className="text-[13px] text-ink-400">Computed during planning.</p>}
            </Card>
            <Card title="Details">
              <KV items={[
                ["Change ID", <Mono>{c.id}</Mono>],
                ["Provider", c.provider],
                ["Connection", c.connection_name],
                ["Target", c.target_entity_id ? <Link className="text-aether-300 hover:underline" to={`${base}/inventory/${c.target_entity_id}`}>{c.plan?.target_ref ?? c.target_entity_id}</Link> : "—"],
                ["Outcome", c.outcome ?? "—"],
                ["Updated", dateTime(c.updated_at)],
              ]} />
              <div className="mt-4"><span className="label">Parameters</span><JsonView value={c.params} /></div>
            </Card>
          </div>
        </div>
      )}

      {tab === "plan" && (
        <Card title="Execution plan" subtitle={c.plan ? (c.plan.exact ? "Exact plan: the provider can state precisely what will change." : "Approximate plan: some effects cannot be known in advance.") : undefined}>
          {c.plan ? (
            <div className="space-y-4">
              <div className="flex gap-2">
                <Badge tone={c.plan.exact ? "success" : "warning"}>{c.plan.exact ? "exact" : "approximate"}</Badge>
                {c.plan.noop && <Badge>no-op</Badge>}
              </div>
              <table className="table-base">
                <thead><tr><th>Action</th><th>Type</th><th>Resource</th><th>Detail</th></tr></thead>
                <tbody>
                  {c.plan.changes.map((x, i) => (
                    <tr key={i}>
                      <td><Badge tone={x.action === "delete" ? "danger" : x.action === "create" ? "success" : "info"}>{x.action}</Badge></td>
                      <td><Mono>{x.type}</Mono></td>
                      <td><Mono className="text-ink-400">{x.provider_ref}</Mono></td>
                      <td className="text-ink-200">{x.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {c.plan.statements?.length ? <Console title="Statements" lines={c.plan.statements} /> : null}
              {c.plan.warnings?.length ? <ul className="text-[12.5px] text-amber-300">{c.plan.warnings.map((w) => <li key={w}>⚠ {w}</li>)}</ul> : null}
              <div><span className="label">Facts</span><JsonView value={c.plan.facts} /></div>
            </div>
          ) : <PendingNote status={c.status} />}
        </Card>
      )}

      {tab === "impact" && (
        <Card title="Blast radius" subtitle="Graph-derived impact with confidence, evidence, assumptions and unknowns">
          {c.impact ? <ImpactView impact={c.impact} base={base} /> : <PendingNote status={c.status} />}
        </Card>
      )}

      {tab === "intel" && (
        <Card title="Change Intelligence" subtitle="Compatibility, security impact, cost and capacity, downtime and recovery, each with its evidence and unknowns">
          {c.intelligence ? <IntelligenceView intel={c.intelligence} /> : <PendingNote status={c.status} />}
        </Card>
      )}

      {tab === "timeline" && (
        <Card title="State transitions">
          <ol className="relative ms-2 border-s border-white/10">
            {c.timeline?.map((e, i) => (
              <li key={i} className="mb-5 ms-5">
                <span className="absolute -start-[5px] mt-1.5 size-2.5 rounded-full bg-gradient-to-br from-aether-300 to-nebula-400 ring-4 ring-ink-900" />
                <div className="flex flex-wrap items-center gap-2 text-[13px]">
                  {e.from && <><StatusBadge status={e.from} /><span className="text-ink-500">→</span></>}
                  <StatusBadge status={e.to} />
                  <span className="text-xs text-ink-400">by <Mono>{e.actor}</Mono></span>
                  <span className="ms-auto text-xs text-ink-500">{dateTime(e.at)}</span>
                </div>
                {e.note && <p className="mt-1 text-[12.5px] text-ink-300">{e.note}</p>}
              </li>
            ))}
          </ol>
        </Card>
      )}

      {tab === "raw" && <Card title="Change record"><JsonView value={c} /></Card>}
    </div>
  );
}

function Stepper({ idx, failedAt, live }: { idx: number; failedAt?: number; live: boolean }) {
  return (
    <div className="panel overflow-x-auto px-5 py-4">
      <ol className="flex min-w-[640px] items-center">
        {steps.map((s, i) => {
          const done = i < idx && failedAt === undefined ? true : i < (failedAt ?? idx);
          const failed = failedAt === i;
          const current = i === idx && failedAt === undefined && live;
          return (
            <li key={s.id} className="flex flex-1 items-center last:flex-none">
              <div className="flex items-center gap-2.5">
                <span className={cx(
                  "grid size-7 place-items-center rounded-full ring-1 transition",
                  failed ? "bg-rose-400/15 text-rose-300 ring-rose-400/40" : done || (i === idx && !live && failedAt === undefined) ? "bg-emerald-400/15 text-emerald-300 ring-emerald-400/40" : current ? "bg-aether-400/15 text-aether-300 ring-aether-400/50" : "bg-white/[0.03] text-ink-500 ring-white/10",
                )}>
                  {failed ? <X className="size-3.5" /> : done || (i === idx && !live && failedAt === undefined) ? <Check className="size-3.5" /> : current ? <Loader2 className="size-3.5 animate-spin" /> : <Circle className="size-2.5" />}
                </span>
                <span className={cx("text-[12.5px] font-medium", failed ? "text-rose-300" : done ? "text-ink-100" : current ? "text-aether-200" : "text-ink-500")}>{s.label}</span>
              </div>
              {i < steps.length - 1 && <div className={cx("mx-3 h-px flex-1", done ? "bg-gradient-to-r from-emerald-400/50 to-emerald-400/20" : "bg-white/10")} />}
            </li>
          );
        })}
      </ol>
    </div>
  );
}

function Console({ title, lines }: { title: string; lines: string[] }) {
  return (
    <div className="overflow-hidden rounded-lg border border-white/[0.06] bg-ink-950">
      <div className="flex items-center gap-2 border-b border-white/[0.06] px-3 py-1.5 text-[11px] text-ink-400"><Terminal className="size-3.5" />{title}</div>
      <pre className="overflow-x-auto p-3 text-[12px] leading-relaxed text-emerald-200/90">{lines.join("\n")}</pre>
    </div>
  );
}

function PendingNote({ status }: { status: string }) {
  return <p className="flex items-center gap-2 text-[13px] text-ink-400">{status === "planning" && <Loader2 className="size-3.5 animate-spin" />}{status === "planning" ? "Planning in the execution plane…" : "Not available for this change."}</p>;
}
