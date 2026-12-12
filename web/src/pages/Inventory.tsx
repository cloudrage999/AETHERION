import { useQuery } from "@tanstack/react-query";
import { Boxes, ChevronLeft, ChevronRight, Search } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { api, qs } from "@/lib/api";
import { entityStyle } from "@/lib/entityStyle";
import { humanize, timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Entity, Page, Summary } from "@/lib/types";
import { Badge, Button, Card, cx, Empty, ErrorBox, Mono, PageHeader, SimulatedBadge, Spinner, StatusBadge } from "@/components/ui";

const PAGE = 50;

export default function Inventory() {
  const { slug, base } = useOrg();
  const navigate = useNavigate();
  const [sp, setSp] = useSearchParams();
  const type = sp.get("type") ?? "";
  const lifecycle = sp.get("lifecycle") ?? "";
  const offset = Number(sp.get("offset") ?? 0);
  const [q, setQ] = useState(sp.get("q") ?? "");

  useEffect(() => {
    const t = setTimeout(() => {
      const n = new URLSearchParams(sp);
      if (q) n.set("q", q);
      else n.delete("q");
      if ((sp.get("q") ?? "") !== q) {
        n.delete("offset");
        setSp(n, { replace: true });
      }
    }, 250);
    return () => clearTimeout(t);
  }, [q, sp, setSp]);

  const set = (k: string, v: string) => {
    const n = new URLSearchParams(sp);
    if (v) n.set(k, v);
    else n.delete(k);
    if (k !== "offset") n.delete("offset");
    setSp(n);
  };

  const summary = useQuery({ queryKey: [slug, "summary"], queryFn: () => api.get<Summary>(`/orgs/${slug}/summary`) });
  const list = useQuery({
    queryKey: [slug, "entities", type, lifecycle, sp.get("q"), offset],
    queryFn: () => api.get<Page<Entity>>(`/orgs/${slug}/entities${qs({ type, lifecycle, q: sp.get("q"), limit: PAGE, offset })}`),
    placeholderData: (p) => p,
  });

  return (
    <div>
      <PageHeader icon={<Boxes className="size-5" />} title="Inventory" subtitle="Every entity observed by discovery, with provenance, lifecycle and history." />
      <div className="grid gap-6 lg:grid-cols-[220px_1fr]">
        <aside className="space-y-1">
          <div className="label px-2">Types</div>
          <FacetButton active={!type} onClick={() => set("type", "")} label="All" count={summary.data?.totals.entities} />
          {summary.data?.entity_types.map((t) => {
            const st = entityStyle(t.type);
            return <FacetButton key={t.type} active={type === t.type} onClick={() => set("type", t.type)} label={t.type} count={t.count} icon={<st.icon className="size-3.5" style={{ color: st.color }} />} />;
          })}
          <div className="label mt-5 px-2">Lifecycle</div>
          {["", "active", "missing"].map((l) => <FacetButton key={l} active={lifecycle === l} onClick={() => set("lifecycle", l)} label={l ? humanize(l) : "Any"} />)}
        </aside>
        <Card bodyClass="p-0">
          <div className="flex items-center gap-3 border-b border-white/[0.05] p-3">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-ink-500" />
              <input className="input ps-9" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search by name or provider reference…" />
            </div>
            {list.data && <span className="whitespace-nowrap text-xs text-ink-400">{list.data.total?.toLocaleString()} entities</span>}
          </div>
          {list.isPending ? <Spinner /> : list.error ? <div className="p-4"><ErrorBox error={list.error} /></div> : list.data.items.length === 0 ? (
            <Empty icon={<Boxes className="size-5" />} title="No entities">Nothing matches these filters.</Empty>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="table-base">
                  <thead><tr><th>Name</th><th>Type</th><th>Provider reference</th><th>Mode</th><th>Lifecycle</th><th>Last seen</th></tr></thead>
                  <tbody>
                    {list.data.items.map((e) => {
                      const st = entityStyle(e.type);
                      return (
                        <tr key={e.id} className="cursor-pointer" onClick={() => navigate(`${base}/inventory/${e.id}`)}>
                          <td>
                            <div className="flex items-center gap-2.5">
                              <span className="grid size-7 place-items-center rounded-lg" style={{ background: `${st.color}1a` }}><st.icon className="size-3.5" style={{ color: st.color }} /></span>
                              <span className="font-medium text-ink-100">{e.name}</span>
                              {e.simulated && <SimulatedBadge />}
                            </div>
                          </td>
                          <td><Mono>{e.type}</Mono></td>
                          <td className="max-w-[320px] truncate"><Mono className="text-ink-400">{e.provider_ref}</Mono></td>
                          <td><Badge>{e.management_mode}</Badge></td>
                          <td><StatusBadge status={e.lifecycle_state} /></td>
                          <td className="text-xs text-ink-400">{timeAgo(e.last_seen)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div className="flex items-center justify-end gap-2 p-3">
                <span className="text-xs text-ink-500">{offset + 1}–{offset + list.data.items.length} of {list.data.total}</span>
                <Button size="sm" variant="ghost" aria-label="Previous page" disabled={offset === 0} onClick={() => set("offset", String(Math.max(0, offset - PAGE)))} icon={<ChevronLeft className="size-3.5" />} />
                <Button size="sm" variant="ghost" aria-label="Next page" disabled={offset + PAGE >= (list.data.total ?? 0)} onClick={() => set("offset", String(offset + PAGE))} icon={<ChevronRight className="size-3.5" />} />
              </div>
            </>
          )}
        </Card>
      </div>
    </div>
  );
}

function FacetButton({ active, onClick, label, count, icon }: { active: boolean; onClick: () => void; label: string; count?: number; icon?: React.ReactNode }) {
  return (
    <button onClick={onClick} className={cx("flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-start text-[12.5px] transition", active ? "bg-white/[0.07] text-white" : "text-ink-300 hover:bg-white/[0.04]")}>
      {icon}
      <span className="flex-1 truncate font-mono text-[12px]">{label}</span>
      {count !== undefined && <span className="tabular-nums text-[11px] text-ink-500">{count}</span>}
    </button>
  );
}
