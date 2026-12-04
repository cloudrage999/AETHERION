import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Workflow } from "lucide-react";
import { Link, useNavigate, useParams } from "react-router";
import { api } from "@/lib/api";
import { dateTime, shortId, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Page, Run } from "@/lib/types";
import { Badge, Card, Empty, ErrorBox, JsonView, KV, Mono, PageHeader, Spinner, StatusBadge } from "@/components/ui";

function duration(a: string, b?: string) {
  if (!b) return "running";
  const ms = new Date(b).getTime() - new Date(a).getTime();
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

export default function Workflows() {
  const { id } = useParams();
  return id ? <RunDetail id={id} /> : <RunList />;
}

function RunList() {
  const { slug, base } = useOrg();
  const navigate = useNavigate();
  const q = useQuery({ queryKey: [slug, "workflows"], queryFn: () => api.get<Page<Run>>(`/orgs/${slug}/workflows?limit=200`), refetchInterval: 10_000 });
  return (
    <div>
      <PageHeader icon={<Workflow className="size-5" />} title="Workflows" subtitle="Durable runs on PostgreSQL: leased jobs, crash-safe resume, classified retries with jittered backoff." />
      <Card bodyClass="p-0">
        {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : q.data.items.length === 0 ? <Empty icon={<Workflow className="size-5" />} title="No workflow runs yet" /> : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead><tr><th>Run</th><th>Kind</th><th>Subject</th><th>Status</th><th>Correlation</th><th>Duration</th><th>Started</th></tr></thead>
              <tbody>
                {q.data.items.map((r) => (
                  <tr key={r.id} className="cursor-pointer" onClick={() => navigate(`${base}/workflows/${r.id}`)}>
                    <td><Mono>…{shortId(r.id)}</Mono></td>
                    <td><Badge tone="info">{r.kind}</Badge></td>
                    <td className="max-w-[260px] truncate"><Mono className="text-ink-400">{r.subject}</Mono></td>
                    <td><StatusBadge status={r.status} /></td>
                    <td className="max-w-[220px] truncate"><Mono className="text-[11px] text-ink-500">{r.correlation_id}</Mono></td>
                    <td className="tabular-nums text-ink-300">{duration(r.created_at, r.finished_at)}</td>
                    <td className="text-xs text-ink-400">{timeAgo(r.created_at)} · {r.started_by}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

function RunDetail({ id }: { id: string }) {
  const { slug, base } = useOrg();
  const q = useQuery({ queryKey: [slug, "workflows", id], queryFn: () => api.get<Run>(`/orgs/${slug}/workflows/${id}`), refetchInterval: (s) => (s.state.data?.finished_at ? false : 2000) });
  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const r = q.data;
  const changeId = r.correlation_id.startsWith("change:") ? r.correlation_id.slice(7) : null;
  return (
    <div className="space-y-6">
      <div>
        <Link to={`${base}/workflows`} className="mb-3 inline-flex items-center gap-1.5 text-xs text-ink-400 hover:text-ink-200"><ArrowLeft className="size-3.5" /> Workflows</Link>
        <div className="flex flex-wrap items-center gap-2"><h1 className="text-xl font-semibold text-white">{r.kind} run</h1><StatusBadge status={r.status} /></div>
        <Mono className="text-ink-500">{r.id}</Mono>
      </div>
      <div className="grid gap-6 xl:grid-cols-3">
        <Card title="Run">
          <KV items={[
            ["Kind", `${r.kind} (definition v${r.definition_version})`],
            ["Subject", <Mono className="break-all">{r.subject}</Mono>],
            ["Correlation", changeId ? <Link className="text-aether-300 hover:underline" to={`${base}/changes/${changeId}`}>{r.correlation_id}</Link> : <Mono>{r.correlation_id}</Mono>],
            ["Started by", r.started_by],
            ["Created", dateTime(r.created_at)],
            ["Finished", dateTime(r.finished_at)],
            ["Duration", duration(r.created_at, r.finished_at)],
            ...(r.error ? [["Error", <span className="text-rose-300">{r.error}</span>] as [string, React.ReactNode]] : []),
          ]} />
        </Card>
        <div className="space-y-4 xl:col-span-2">
          {(r.jobs ?? []).map((j, i) => (
            <Card key={j.id} title={<span className="flex items-center gap-2"><span className="text-ink-500">#{i + 1}</span> <Mono className="text-ink-100">{j.kind}</Mono></span>} actions={<><Badge>{j.pool}</Badge><StatusBadge status={j.status} /></>}>
              <div className="mb-3 flex flex-wrap gap-x-5 gap-y-1 text-[12px] text-ink-400">
                {j.attempt !== undefined && <span>attempt {String(j.attempt)}{j.max_attempts ? ` / ${String(j.max_attempts)}` : ""}</span>}
                {typeof j.lease_owner === "string" && j.lease_owner && <span>worker <Mono>{j.lease_owner}</Mono></span>}
                {typeof j.error_class === "string" && j.error_class && <Badge tone="danger">{j.error_class}</Badge>}
              </div>
              {typeof j.error === "string" && j.error && <div className="mb-3"><ErrorBox error={{ message: j.error }} /></div>}
              <div className="grid gap-4 lg:grid-cols-2">
                <div><span className="label">Input</span><JsonView value={j.input} /></div>
                <div><span className="label">Result</span><JsonView value={j.result ?? null} /></div>
              </div>
            </Card>
          ))}
        </div>
      </div>
    </div>
  );
}
