import { AlertTriangle, Info } from "lucide-react";
import { Link } from "react-router";
import { entityStyle } from "@/lib/entityStyle";
import { dateTime, humanize } from "@/lib/format";
import type { Impact } from "@/lib/types";
import { Badge, ConfidenceBar, Empty, SimulatedBadge } from "./ui";

/** Renders a NEXUS blast-radius result with its evidence, assumptions and unknowns. */
export function ImpactView({ impact, base }: { impact: Impact; base: string }) {
  const byDepth = new Map<number, Impact["impacted"]>();
  for (const n of impact.impacted ?? []) byDepth.set(n.depth, [...(byDepth.get(n.depth) ?? []), n]);
  const ts = entityStyle(impact.target.type);
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="info">{humanize(impact.level)}</Badge>
        <Badge>{impact.impacted?.length ?? 0} impacted</Badge>
        <Badge>max depth {impact.max_depth}</Badge>
        {impact.low_confidence > 0 && <Badge tone="warning">{impact.low_confidence} low-confidence paths</Badge>}
        {impact.freshness?.max_age_seconds != null && <Badge tone={impact.freshness.max_age_seconds > 86400 ? "warning" : "neutral"}>data age {Math.round(impact.freshness.max_age_seconds / 60)}m</Badge>}
      </div>

      <div className="relative ps-4">
        <div className="absolute bottom-2 start-[22px] top-6 w-px bg-gradient-to-b from-aether-400/50 via-nebula-400/30 to-transparent" />
        <div className="relative mb-3 flex items-center gap-3">
          <span className="grid size-7 place-items-center rounded-lg bg-aether-400/15 ring-1 ring-aether-400/40"><ts.icon className="size-3.5" style={{ color: ts.color }} /></span>
          <Link to={`${base}/inventory/${impact.target.id}`} className="font-medium text-white hover:underline">{impact.target.name}</Link>
          <span className="font-mono text-[11px] text-ink-500">{impact.target.type}</span>
          <Badge tone="info">target</Badge>
        </div>
        {[...byDepth.entries()].sort((a, b) => a[0] - b[0]).map(([depth, nodes]) => (
          <div key={depth} className="mb-3 ms-9">
            <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-ink-500">Hop {depth}</div>
            <ul className="space-y-1.5">
              {nodes.map((n) => {
                const st = entityStyle(n.type);
                return (
                  <li key={n.id} className="flex flex-wrap items-center gap-3 rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2">
                    <st.icon className="size-3.5" style={{ color: st.color }} />
                    <Link to={`${base}/inventory/${n.id}`} className="text-[13px] text-ink-100 hover:underline">{n.name}</Link>
                    <span className="font-mono text-[11px] text-ink-500">{n.type}</span>
                    <span className="text-[11px] text-ink-500">via {n.via}</span>
                    {n.methods?.map((m) => <Badge key={m} tone={m === "inferred" ? "warning" : "neutral"}>{humanize(m)}</Badge>)}
                    {n.simulated && <SimulatedBadge />}
                    <span className="ms-auto"><ConfidenceBar value={n.confidence} /></span>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
        {!impact.impacted?.length && <Empty title="Nothing downstream">No dependents found in the graph. That only covers what discovery has observed.</Empty>}
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <Notes title="Evidence" icon={<Info className="size-3.5" />} items={impact.evidence} />
        <Notes title="Assumptions" icon={<Info className="size-3.5" />} items={impact.assumptions} />
        {impact.unknowns?.length ? <Notes title="Unknowns" icon={<AlertTriangle className="size-3.5 text-amber-300" />} items={impact.unknowns} /> : null}
      </div>
      <div className="text-[11px] text-ink-500">Computed {dateTime(impact.computed_at)}</div>
    </div>
  );
}

function Notes({ title, items, icon }: { title: string; items?: string[] | null; icon: React.ReactNode }) {
  if (!items?.length) return null;
  return (
    <div className="rounded-lg border border-white/[0.05] bg-ink-950/40 p-3">
      <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink-400">{icon}{title}</div>
      <ul className="space-y-1 text-[12.5px] text-ink-300">
        {items.map((x, i) => <li key={i} className="flex gap-2"><span className="text-ink-600">•</span>{x}</li>)}
      </ul>
    </div>
  );
}
