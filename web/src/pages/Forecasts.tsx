import { useQuery } from "@tanstack/react-query";
import { Gauge, HardDrive, LineChart, Target, TrendingUp } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import { Badge, Card, Empty, ErrorBox, Mono, PageHeader, Spinner, Stat, Tabs } from "@/components/ui";

type Track = { scored: number; mape?: number; inside_range_pct?: number; last_predicted?: number; last_actual?: number; last_at: string; last_made_at: string };
type Assessment = { track_record?: Track; status: string; current?: number; utilization_pct?: number; p95_utilization_pct?: number; threshold_at?: string; threshold_earliest?: string; threshold_latest?: string; growth_per_day?: number; model?: string; backtest_mape?: number; samples: number; limitations: string[] };
type Item = { id: string; name: string; series: string; unit: string; limit: number; threshold_pct: number; assessment?: Assessment };
type Rightsize = { item_id: string; name: string; limit: number; p95_utilization_pct: number; suggested_limit: number; estimated_monthly_saving?: number; reason: string; confidence: string };
type CostFc = { track_record?: Track; currency: string; model?: string; backtest_mape?: number; history_days: number; months: { month: string; expected: number; low: number; high: number }[]; limitations: string[] };
type Calib = { model_version: string; kind: string; evaluated: number; pending: number; range_coverage_pct?: number; mape?: number; verdict: string };
type Series = { id: string; name: string; unit: string; samples: number; last_value?: number; last_at?: string; query?: string };

type Tab = "capacity" | "rightsizing" | "cost" | "series" | "calibration";
const statusTone = (s: string) => (s === "exhausted" || s === "critical" ? "danger" : s === "warning" ? "warning" : s === "ok" ? "success" : "neutral") as "danger" | "warning" | "success" | "neutral";
const day = (s?: string) => (s ? new Date(s).toLocaleDateString() : "—");
const n = (v?: number, d = 1) => (v === undefined || v === null ? "—" : v.toFixed(d));

// Past shows how earlier forecasts of the same thing turned out.
function Past({ track }: { track?: Track }) {
  if (!track) return <span className="text-ink-500">none checked yet</span>;
  return (
    <span title={`Newest: ${n(track.last_predicted, 2)} predicted for ${day(track.last_at)} on ${day(track.last_made_at)}; ${n(track.last_actual, 2)} measured`}>
      {track.mape !== undefined ? `off by ${n(track.mape)}% on average` : "error not computable (measured 0)"}
      <span className="block text-ink-500">{track.scored} checked, {n(track.inside_range_pct, 0)}% inside the range</span>
    </span>
  );
}

export default function ForecastsPage() {
  const { slug, base } = useOrg();
  const [tab, setTab] = useState<Tab>("capacity");
  const cap = useQuery({ queryKey: [slug, "or-cap"], queryFn: () => api.get<{ items: Item[] }>(`${base}/capacity`) });
  const rs = useQuery({ queryKey: [slug, "or-rs"], enabled: tab === "rightsizing", queryFn: () => api.get<{ items: Rightsize[] }>(`${base}/capacity/rightsizing`) });
  const cost = useQuery({ queryKey: [slug, "or-cost"], enabled: tab === "cost", queryFn: () => api.get<{ items: CostFc[] }>(`${base}/forecasts/cost?months=3`) });
  const cal = useQuery({ queryKey: [slug, "or-cal"], queryFn: () => api.get<{ items: Calib[] }>(`${base}/forecasts/calibration`) });
  const series = useQuery({ queryKey: [slug, "or-series"], enabled: tab === "series", queryFn: () => api.get<{ items: Series[] }>(`${base}/metrics/series`) });
  const items = cap.data?.items ?? [];
  const at = (s: string) => items.filter((i) => i.assessment?.status === s).length;
  const evaluated = (cal.data?.items ?? []).reduce((a, c) => a + c.evaluated, 0);
  return (
    <div className="space-y-6">
      <PageHeader icon={<LineChart className="size-5" />} title="Forecasts"
        subtitle="Capacity exhaustion, rightsizing, cost growth and deployment risk from your own metrics and outcomes. Every forecast shows a 90% range, the model that made it and its limits, and is scored against what actually happened." />
      <div className="grid gap-4 sm:grid-cols-4">
        <Stat label="Critical or exhausted" value={`${at("critical") + at("exhausted")}`} hint="under 7 days left" tone="danger" icon={<HardDrive className="size-4" />} />
        <Stat label="Warning" value={`${at("warning")}`} hint="under 30 days left" tone="warning" icon={<TrendingUp className="size-4" />} />
        <Stat label="Tracked items" value={`${items.length}`} hint={`${at("insufficient_data")} need more data`} tone="info" icon={<Gauge className="size-4" />} />
        <Stat label="Forecasts scored" value={`${evaluated}`} hint="against actuals" tone="violet" icon={<Target className="size-4" />} />
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "capacity", label: "Capacity" }, { id: "rightsizing", label: "Rightsizing" }, { id: "cost", label: "Cost" }, { id: "series", label: "Series" }, { id: "calibration", label: "Calibration" }]} />
      {tab === "capacity" && (
        <Card title="Capacity" subtitle="When each resource crosses its threshold: earliest, expected and latest date from the 90% range." bodyClass="p-0">
          {cap.isPending ? <Spinner /> : cap.error ? <ErrorBox error={cap.error} /> : items.length === 0 ? <Empty title="Nothing tracked yet">Track a resource with <Mono>aeth capacity add NAME SERIES_ID LIMIT</Mono>.</Empty> : (
            <table className="table-base"><thead><tr><th>Item</th><th>Status</th><th>Used</th><th>Threshold reached</th><th>Growth / day</th><th>Model</th><th>Past forecasts</th></tr></thead>
              <tbody>{items.map((i) => {
                const a = i.assessment;
                return (
                  <tr key={i.id}>
                    <td className="text-ink-100">{i.name}<div className="text-[11px] text-ink-500">{i.series} · limit {i.limit} {i.unit} at {i.threshold_pct}%</div></td>
                    <td><Badge tone={statusTone(a?.status ?? "")} dot>{(a?.status ?? "unknown").replace("_", " ")}</Badge></td>
                    <td><div className="flex items-center gap-2"><div className="h-1.5 w-24 rounded-full bg-white/10"><div className="h-1.5 rounded-full bg-sky-400" style={{ width: `${Math.min(100, a?.utilization_pct ?? 0)}%` }} /></div><span className="tabular-nums text-[12px]">{n(a?.utilization_pct)}%</span></div></td>
                    <td className="text-[12px]">{a?.threshold_at ? <><span className="text-ink-100">{day(a.threshold_at)}</span><div className="text-ink-500">{day(a.threshold_earliest)} to {day(a.threshold_latest)}</div></> : "not on current trend"}</td>
                    <td className="tabular-nums text-[12px]">{n(a?.growth_per_day, 2)} {i.unit}</td>
                    <td className="text-[12px]">{a?.model ?? "—"}{a?.backtest_mape !== undefined && <div className="text-ink-500">holdout error {n(a.backtest_mape)}%</div>}</td>
                    <td className="text-[12px]"><Past track={a?.track_record} /></td>
                  </tr>
                );
              })}</tbody></table>
          )}
        </Card>
      )}
      {tab === "rightsizing" && (
        <Card title="Rightsizing" subtitle="Items whose 30-day p95 utilization is under 40% and not trending up. Suggestions keep 30% headroom over p95." bodyClass="p-0">
          {rs.isPending ? <Spinner /> : rs.error ? <ErrorBox error={rs.error} /> : rs.data.items.length === 0 ? <Empty title="Nothing to rightsize" /> : (
            <table className="table-base"><thead><tr><th>Item</th><th>Limit</th><th>p95</th><th>Suggested</th><th>Saving / month</th><th>Confidence</th></tr></thead>
              <tbody>{rs.data.items.map((r) => (
                <tr key={r.item_id}><td className="text-ink-100">{r.name}<div className="text-[11px] text-ink-500">{r.reason}</div></td><td className="tabular-nums">{r.limit}</td><td className="tabular-nums">{n(r.p95_utilization_pct)}%</td>
                  <td className="tabular-nums">{n(r.suggested_limit)}</td><td className="tabular-nums">{r.estimated_monthly_saving !== undefined ? n(r.estimated_monthly_saving, 2) : "—"}</td><td className="text-[12px]">{r.confidence}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "cost" && (
        <Card title="Cost forecast" subtitle="Monthly totals predicted from daily actual costs of the last 120 days." bodyClass="p-0">
          {cost.isPending ? <Spinner /> : cost.error ? <ErrorBox error={cost.error} /> : cost.data.items.length === 0 ? <Empty title="No cost history">Import actual costs on the Costs page first.</Empty> : (
            <table className="table-base"><thead><tr><th>Currency</th><th>Month</th><th>Low</th><th>Expected</th><th>High</th><th>Model</th><th>Past forecasts (daily cost)</th></tr></thead>
              <tbody>{cost.data.items.flatMap((c) => c.months.map((m) => (
                <tr key={c.currency + m.month}><td>{c.currency}</td><td>{m.month}</td><td className="tabular-nums">{n(m.low, 2)}</td><td className="tabular-nums text-ink-100">{n(m.expected, 2)}</td><td className="tabular-nums">{n(m.high, 2)}</td>
                  <td className="text-[12px]">{c.model}{c.backtest_mape !== undefined && <span className="text-ink-500"> · holdout error {n(c.backtest_mape)}%</span>}</td>
                  <td className="text-[12px]"><Past track={c.track_record} /></td></tr>
              )))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "series" && (
        <Card title="Metric series" subtitle="Pulled from Prometheus or VictoriaMetrics, or pushed with aeth metrics push." bodyClass="p-0">
          {series.isPending ? <Spinner /> : series.error ? <ErrorBox error={series.error} /> : series.data.items.length === 0 ? <Empty title="No series yet" /> : (
            <table className="table-base"><thead><tr><th>Name</th><th>Query</th><th>Samples</th><th>Last value</th><th>Updated</th></tr></thead>
              <tbody>{series.data.items.map((s) => (
                <tr key={s.id}><td className="text-ink-100">{s.name}</td><td>{s.query ? <Mono>{s.query}</Mono> : <span className="text-[12px] text-ink-500">pushed</span>}</td><td className="tabular-nums">{s.samples}</td>
                  <td className="tabular-nums">{s.last_value !== undefined ? `${n(s.last_value, 2)} ${s.unit}` : "—"}</td><td className="text-[12px] text-ink-500">{s.last_at ? timeAgo(s.last_at) : "—"}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
      {tab === "calibration" && (
        <Card title="Calibration" subtitle="How recorded forecasts turned out. A well-calibrated 90% range holds about 90% of actuals." bodyClass="p-0">
          {cal.isPending ? <Spinner /> : cal.error ? <ErrorBox error={cal.error} /> : cal.data.items.length === 0 ? <Empty title="No forecasts recorded yet" /> : (
            <table className="table-base"><thead><tr><th>Kind</th><th>Model</th><th>Scored</th><th>Pending</th><th>Inside range</th><th>Error (MAPE)</th><th>Verdict</th></tr></thead>
              <tbody>{cal.data.items.map((c) => (
                <tr key={c.kind + c.model_version}><td>{c.kind}</td><td><Mono>{c.model_version}</Mono></td><td className="tabular-nums">{c.evaluated}</td><td className="tabular-nums">{c.pending}</td>
                  <td className="tabular-nums">{c.range_coverage_pct !== undefined ? `${n(c.range_coverage_pct)}%` : "—"}</td><td className="tabular-nums">{c.mape !== undefined ? `${n(c.mape)}%` : "—"}</td><td className="text-[12px]">{c.verdict}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      )}
    </div>
  );
}
