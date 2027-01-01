import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Download, ScrollText, ShieldCheck, ShieldX } from "lucide-react";
import { Fragment, useState } from "react";
import { useSearchParams } from "react-router";
import { api, qs } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { AuditRecord, AuditVerify, Page } from "@/lib/types";
import { AuditExport } from "@/components/AuditExport";
import { Badge, Button, Card, Empty, ErrorBox, Hash, JsonView, Mono, PageHeader, Spinner, StatusBadge } from "@/components/ui";

export default function Audit() {
  const { slug } = useOrg();
  const [action, setAction] = useState("");
  const [sp, setSp] = useSearchParams();
  const [open, setOpen] = useState<number | null>(null);
  const verify = useQuery({ queryKey: [slug, "audit", "verify"], queryFn: () => api.get<AuditVerify>(`/orgs/${slug}/audit/verify`), enabled: false });
  const list = useInfiniteQuery({
    queryKey: [slug, "audit", "list", action],
    initialPageParam: 0,
    queryFn: ({ pageParam }) => api.get<Page<AuditRecord>>(`/orgs/${slug}/audit${qs({ limit: 100, before: pageParam || undefined, action })}`),
    getNextPageParam: (last) => (last.items.length === 100 ? last.items[last.items.length - 1].seq : undefined),
  });
  const rows = list.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        icon={<ScrollText className="size-5" />}
        title="Audit Log"
        subtitle="Append-only and hash-chained per organization. Every entry commits to the previous one, so tampering is detectable."
        actions={<div className="flex gap-2"><Button icon={<Download className="size-4" />} onClick={() => setSp({ export: "1" }, { replace: true })}>Export</Button><Button variant="primary" icon={<ShieldCheck className="size-4" />} loading={verify.isFetching} onClick={() => verify.refetch()}>Verify chain</Button></div>}
      />
      {sp.get("export") && <AuditExport newest={rows[0]?.seq} onClose={() => setSp({}, { replace: true })} />}
      {verify.data && (
        <div className={`panel flex flex-wrap items-center gap-4 p-4 ${verify.data.valid ? "border-emerald-400/25" : "border-rose-400/30"}`}>
          {verify.data.valid ? <ShieldCheck className="size-6 text-emerald-300" /> : <ShieldX className="size-6 text-rose-300" />}
          <div className="flex-1">
            <div className="font-medium text-white">{verify.data.valid ? `Chain intact across ${verify.data.entries.toLocaleString()} entries` : `Chain broken at #${verify.data.broken_at}`}</div>
            <div className="text-[12.5px] text-ink-400">{verify.data.reason ?? "Every entry hash was recomputed from its payload hash and predecessor."}</div>
          </div>
          <div className="text-end text-xs text-ink-400">head #{verify.data.head_seq}<br /><Hash value={verify.data.head_hash} n={20} /></div>
        </div>
      )}
      {verify.error && <ErrorBox error={verify.error} />}
      <Card bodyClass="p-0" title="Entries" actions={<input className="input h-8 w-56 text-xs" value={action} onChange={(e) => setAction(e.target.value)} placeholder="Filter by action, e.g. change.approved" />}>
        {list.isPending ? <Spinner /> : list.error ? <div className="p-4"><ErrorBox error={list.error} /></div> : rows.length === 0 ? <Empty title="No entries" /> : (
          <div className="overflow-x-auto" tabIndex={0} aria-label="Audit records">
            <table className="table-base">
              <thead><tr><th className="w-8" /><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>Entry hash</th></tr></thead>
              <tbody>
                {rows.map((r) => (
                  <Fragment key={r.seq}>
                    <tr className="cursor-pointer" onClick={() => setOpen(open === r.seq ? null : r.seq)}>
                      <td>{open === r.seq ? <ChevronDown className="size-3.5 text-ink-400" /> : <ChevronRight className="size-3.5 text-ink-500" />}</td>
                      <td className="tabular-nums text-ink-400">{r.seq}</td>
                      <td className="whitespace-nowrap text-xs text-ink-300">{dateTime(r.ts)}</td>
                      <td><span className="flex items-center gap-1.5"><Badge>{r.actor_kind}</Badge><Mono className="text-ink-200">{r.actor}</Mono></span></td>
                      <td><Mono className="text-aether-300">{r.action}</Mono></td>
                      <td className="max-w-[240px] truncate"><Mono className="text-ink-400">{r.target}</Mono></td>
                      <td><StatusBadge status={r.outcome} /></td>
                      <td><Mono className="text-[11px] text-ink-500">{r.entry_hash.slice(0, 12)}…</Mono></td>
                    </tr>
                    {open === r.seq && (
                      <tr>
                        <td colSpan={8} className="bg-ink-950/40">
                          <div className="grid gap-4 py-2 lg:grid-cols-[1fr_340px]">
                            <JsonView value={r.payload} />
                            <div className="space-y-2 text-xs">
                              <div><span className="label">Payload hash</span><Hash value={r.payload_hash} n={24} /></div>
                              <div><span className="label">Previous hash</span><Hash value={r.prev_hash} n={24} /></div>
                              <div><span className="label">Entry hash</span><Hash value={r.entry_hash} n={24} /></div>
                              {r.request_id && <div><span className="label">Request</span><Mono>{r.request_id}</Mono></div>}
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
            {list.hasNextPage && <div className="p-3 text-center"><Button size="sm" loading={list.isFetchingNextPage} onClick={() => list.fetchNextPage()}>Load more</Button></div>}
          </div>
        )}
      </Card>
    </div>
  );
}
