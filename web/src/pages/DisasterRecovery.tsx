import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { LifeBuoy, Play, Timer, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import { Badge, Button, Card, Empty, ErrorBox, Mono, PageHeader, Spinner, Stat } from "@/components/ui";

type DrillRef = { id: string; status: string; started_at: string; finished_at?: string; evidence_id?: string };
type Plan = { id: string; name: string; description: string; policy_ids: string[]; rpo_minutes: number; rto_minutes: number; runbook_id?: string; drill_interval_days: number; last_drill?: DrillRef; last_passed_at?: string; next_drill_due: string; drill_overdue: boolean };
type Item = { id: string; policy: string; status: string; rpo_achieved_minutes?: number; rto_achieved_seconds?: number; rpo_met?: boolean; rto_met?: boolean; detail: string };
type Drill = DrillRef & { items: Item[]; results?: { passed: boolean; failures: string[]; runbook_version_used?: number } };

const tone = (s?: string) => (s === "passed" || s === "succeeded" ? "success" : s === "failed" ? "danger" : s === "running" ? "info" : "neutral") as "success" | "danger" | "info" | "neutral";
const met = (v?: boolean) => (v === undefined ? <span className="text-ink-500">—</span> : <Badge tone={v ? "success" : "danger"}>{v ? "met" : "missed"}</Badge>);

function DrillView({ id }: { id: string }) {
  const { slug, base } = useOrg();
  const q = useQuery({ queryKey: [slug, "dr-drill", id], queryFn: () => api.get<{ drill: Drill }>(`${base}/dr/drills/${id}`), refetchInterval: (x) => (x.state.data?.drill.status === "running" ? 2000 : false) });
  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const d = q.data.drill;
  return (
    <Card title={<span>Drill <Mono>{d.id.slice(0, 8)}</Mono> <Badge tone={tone(d.status)} dot>{d.status}</Badge></span>} subtitle={`Started ${dateTime(d.started_at)}${d.evidence_id ? ` · evidence ${d.evidence_id.slice(0, 8)}` : ""}${d.results?.runbook_version_used ? ` · runbook v${d.results.runbook_version_used}` : ""}`} bodyClass="p-0">
      <table className="table-base">
        <thead><tr><th>Policy</th><th>Status</th><th>Recovery point</th><th>RPO</th><th>Recovery time</th><th>RTO</th><th>Detail</th></tr></thead>
        <tbody>{d.items.map((it) => (
          <tr key={it.id}>
            <td className="text-ink-100">{it.policy}</td>
            <td><Badge tone={tone(it.status)} dot>{it.status}</Badge></td>
            <td className="tabular-nums">{it.rpo_achieved_minutes !== undefined ? `${it.rpo_achieved_minutes.toFixed(1)} min` : "—"}</td>
            <td>{met(it.rpo_met)}</td>
            <td className="tabular-nums">{it.rto_achieved_seconds !== undefined ? `${it.rto_achieved_seconds.toFixed(1)} s` : "—"}</td>
            <td>{met(it.rto_met)}</td>
            <td className="text-[12px] text-ink-300">{it.detail}</td>
          </tr>
        ))}</tbody>
      </table>
    </Card>
  );
}

export default function DisasterRecoveryPage() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const [drill, setDrill] = useState<string | null>(null);
  const plans = useQuery({ queryKey: [slug, "dr-plans"], queryFn: () => api.get<{ items: Plan[] }>(`${base}/dr/plans`) });
  const start = useMutation({
    mutationFn: (id: string) => api.post<{ drill: Drill }>(`${base}/dr/plans/${id}/drills`),
    onSuccess: (r) => { setDrill(r.drill.id); toast.success("Drill started: restoring into isolated schemas"); void qc.invalidateQueries({ queryKey: [slug, "dr-plans"] }); },
    onError: (e) => toast.error((e as Error).message),
  });
  const items = plans.data?.items ?? [];
  const overdue = items.filter((p) => p.drill_overdue).length;
  const failing = items.filter((p) => p.last_drill?.status === "failed").length;
  return (
    <div className="space-y-6">
      <PageHeader icon={<LifeBuoy className="size-5" />} title="Disaster Recovery"
        subtitle="Plans group backup policies with RPO and RTO targets. Drills restore the newest backups into isolated schemas, never over live data, and measure what was actually achieved." />
      <div className="grid gap-4 sm:grid-cols-3">
        <Stat label="DR plans" value={`${items.length}`} hint="with recovery targets" tone="info" icon={<LifeBuoy className="size-4" />} />
        <Stat label="Last drill failed" value={`${failing}`} hint="plans whose latest drill failed" tone={failing ? "danger" : "success"} icon={<TriangleAlert className="size-4" />} />
        <Stat label="Drills overdue" value={`${overdue}`} hint="no passing drill within the interval" tone={overdue ? "warning" : "success"} icon={<Timer className="size-4" />} />
      </div>
      <Card title="Plans" bodyClass="p-0">
        {plans.isPending ? <Spinner /> : plans.error ? <ErrorBox error={plans.error} /> : items.length === 0 ? <Empty title="No DR plans yet">Create one with <Mono>aeth dr create</Mono> from your backup policies.</Empty> : (
          <table className="table-base">
            <thead><tr><th>Plan</th><th>Targets</th><th>Last drill</th><th>Next due</th><th /></tr></thead>
            <tbody>{items.map((p) => (
              <tr key={p.id}>
                <td className="text-ink-100">{p.name}<div className="text-[11px] text-ink-500">{p.policy_ids.length} backup polic{p.policy_ids.length === 1 ? "y" : "ies"}{p.runbook_id ? " · recovery runbook" : ""}</div></td>
                <td className="tabular-nums text-[12px]">RPO {p.rpo_minutes} min · RTO {p.rto_minutes} min</td>
                <td>{p.last_drill ? <button className="text-left" onClick={() => setDrill(p.last_drill!.id)}><Badge tone={tone(p.last_drill.status)} dot>{p.last_drill.status}</Badge> <span className="text-[11px] text-ink-500">{timeAgo(p.last_drill.started_at)}</span></button> : <span className="text-ink-500">never</span>}</td>
                <td>{p.drill_overdue ? <Badge tone="warning">overdue</Badge> : <span className="text-[12px] text-ink-300">{dateTime(p.next_drill_due)}</span>}</td>
                <td className="text-right">{can("backup:write") && <Button size="sm" variant="secondary" icon={<Play className="size-3.5" />} loading={start.isPending && start.variables === p.id} disabled={p.last_drill?.status === "running"} onClick={() => start.mutate(p.id)}>Run drill</Button>}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>
      {drill && <DrillView id={drill} />}
    </div>
  );
}
