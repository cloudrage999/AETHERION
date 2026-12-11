import { AlertTriangle, CircleHelp, Info } from "lucide-react";
import { humanize } from "@/lib/format";
import type { Intelligence, IntelSection } from "@/lib/types";
import { Badge } from "./ui";

const sevTone = { high: "danger", medium: "warning", low: "info", info: "neutral" } as const;

function Section({ title, s, extra }: { title: string; s: IntelSection; extra?: React.ReactNode }) {
  return (
    <section className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-4">
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold text-white">{title}</h3>
        <Badge tone="info">{humanize(s.level)}</Badge>
        <span className="text-[13px] text-ink-300">{s.summary}</span>
      </div>
      {extra}
      <ul className="mt-2 space-y-1">
        {s.findings.map((f, i) => (
          <li key={i} className="flex items-start gap-2 text-[13px] text-ink-200">
            <Badge tone={sevTone[f.severity as keyof typeof sevTone] ?? "neutral"}>{f.severity}</Badge>
            <span>{f.message}</span>
          </li>
        ))}
      </ul>
      {s.evidence.length > 0 && (
        <ul className="mt-2 space-y-0.5 text-[12px] text-ink-400">
          {s.evidence.map((e, i) => <li key={i} className="flex gap-1.5"><Info className="mt-0.5 size-3 shrink-0" />{e}</li>)}
        </ul>
      )}
      {s.assumptions.length > 0 && (
        <ul className="mt-2 space-y-0.5 text-[12px] text-ink-500">
          {s.assumptions.map((a, i) => <li key={i} className="flex gap-1.5"><AlertTriangle className="mt-0.5 size-3 shrink-0" />Assumes {a}</li>)}
        </ul>
      )}
      {s.unknowns.length > 0 && (
        <ul className="mt-2 space-y-0.5 text-[12px] text-amber-300/90">
          {s.unknowns.map((u, i) => <li key={i} className="flex gap-1.5"><CircleHelp className="mt-0.5 size-3 shrink-0" />{u.question} <span className="text-ink-500">({u.resolved_by})</span></li>)}
        </ul>
      )}
    </section>
  );
}

const money = (v: number, c?: string) => `${v >= 0 ? "+" : ""}${v.toFixed(2)} ${c ?? ""}`.trim();

/** Renders the Change Intelligence report: every section keeps its level, evidence, assumptions and unknowns. */
export function IntelligenceView({ intel }: { intel: Intelligence }) {
  const d = intel.downtime;
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Section title="Downtime" s={d} extra={
        <div className="flex flex-wrap gap-2 text-[12px]">
          <Badge tone={d.expected === "none" ? "success" : d.expected === "partial" || d.expected === "brief" ? "warning" : d.expected === "unknown" ? "neutral" : "danger"}>{humanize(d.expected)}</Badge>
          {d.historical_samples > 0 && <Badge>{d.historical_samples} earlier runs, p50 {d.apply_p50_seconds}s, p90 {d.apply_p90_seconds}s</Badge>}
        </div>} />
      <Section title="Recovery" s={intel.recovery} extra={
        <div className="flex flex-wrap gap-2 text-[12px]"><Badge tone={intel.recovery.feasibility === "not_recoverable" ? "danger" : intel.recovery.feasibility === "unknown" ? "warning" : "success"}>{humanize(intel.recovery.feasibility)}</Badge></div>} />
      <Section title="Cost and capacity" s={intel.cost} extra={
        <div className="flex flex-wrap gap-2 text-[12px]">
          {intel.cost.monthly_current != null && <Badge>now {intel.cost.monthly_current.toFixed(2)} {intel.cost.currency}/month</Badge>}
          {intel.cost.monthly_delta != null && <Badge tone={intel.cost.monthly_delta > 0 ? "warning" : "success"}>{money(intel.cost.monthly_delta, intel.cost.currency)}/month</Badge>}
          {intel.cost.capacity_change && <Badge>{intel.cost.capacity_change}</Badge>}
        </div>} />
      <Section title="Security impact" s={intel.security} />
      <Section title="Compatibility" s={intel.compatibility} />
      <p className="text-[11px] text-ink-500 lg:col-span-2">Rules {intel.rules_version}. These analyses inform the review; policy makes the decision.</p>
    </div>
  );
}
