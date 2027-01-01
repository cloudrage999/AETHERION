import { ChevronRight, GitCommitHorizontal, Search, Waypoints } from "lucide-react";
import { Fragment, useDeferredValue, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { qs } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useOrg } from "@/lib/org";
import { splitKey, steps, type DataGraph, type Movement } from "@/lib/lineage";
import { useGet } from "@/components/kit";
import { Badge, Button, Card, cx, Empty, ErrorBox, Mono, PageHeader, SimulatedBadge, Spinner, StatusBadge, Tabs } from "@/components/ui";

export default function LineagePage() {
  const { can } = useOrg();
  const [tab, setTab] = useState<"data" | "code">("data");
  return (
    <div className="space-y-6">
      <PageHeader icon={<Waypoints className="size-5" />} title="Lineage" subtitle="Where data comes from and what is made from it, and which release a commit ended up in." />
      {can("delivery:read") && <Tabs value={tab} onChange={setTab} tabs={[{ id: "data", label: "Data" }, { id: "code", label: "Code to production" }]} />}
      {tab === "data" ? <DataLineage /> : <CodeLineage />}
    </div>
  );
}

const SHOWN = 1000; // the server's limit for one answer

function DataLineage() {
  const [sp, setSp] = useSearchParams();
  const ns = sp.get("ns") ?? "", name = sp.get("name") ?? "";
  const [text, setText] = useState("");
  const q = useDeferredValue(text.trim());
  const found = useGet<{ datasets: string[] }>(`/lineage/datasets${qs({ q })}`);
  const pick = (key: string) => { const d = splitKey(key); setSp({ ns: d.ns, name: d.name }); };
  const sets = found.data?.datasets;
  return (
    <div className="grid items-start gap-6 xl:grid-cols-[340px_1fr]">
      <Card title="Datasets" subtitle="Tables, files and objects" bodyClass="p-0">
        <div className="border-b border-white/[0.05] p-3"><label className="relative block"><Search className="pointer-events-none absolute start-3 top-1/2 size-3.5 -translate-y-1/2 text-ink-500" /><input className="input ps-9" aria-label="Find a dataset" placeholder="Find a dataset" value={text} onChange={(e) => setText(e.target.value)} /></label></div>
        {found.error ? <div className="p-4"><ErrorBox error={found.error} /></div> : !sets ? <Spinner /> : !sets.length ? (
          <Empty title={q ? "No dataset matches" : "No lineage yet"}>{!q && <>Pipelines report it by sending OpenLineage events to <Mono>/lineage/events</Mono>. Migrations and transfers made here appear by themselves.</>}</Empty>
        ) : (
          <ul className="max-h-[60vh] overflow-auto p-1.5" aria-label="Datasets">{sets.slice(0, 200).map((k) => {
            const d = splitKey(k), on = d.ns === ns && d.name === name;
            return <li key={k}><button onClick={() => pick(k)} aria-current={on || undefined} className={cx("w-full rounded-md px-2.5 py-1.5 text-start", on ? "bg-white/[0.08]" : "hover:bg-white/[0.04]")}><span className="block break-all text-[13px] text-ink-100">{d.name}</span><span className="block truncate font-mono text-[11px] text-ink-400">{d.ns}</span></button></li>;
          })}</ul>
        )}
        {sets && sets.length > 200 && <p className="border-t border-white/[0.05] p-3 text-xs text-ink-400">200 of {sets.length >= SHOWN ? `at least ${SHOWN.toLocaleString()}` : sets.length} shown. Type part of a name to narrow it down.</p>}
      </Card>
      {ns && name ? <Flow key={`${ns}|${name}`} ns={ns} name={name} onPick={pick} /> : <Card><Empty icon={<Waypoints className="size-5" />} title="Choose a dataset">You see what it is made from and what depends on it.</Empty></Card>}
    </div>
  );
}

const DIRECTIONS = [["both", "Both ways"], ["upstream", "What it is made from"], ["downstream", "What depends on it"]];

function Flow({ ns, name, onPick }: { ns: string; name: string; onPick: (key: string) => void }) {
  const [direction, setDirection] = useState("both");
  const [depth, setDepth] = useState(3);
  const q = useGet<DataGraph>(`/lineage/graph${qs({ namespace: ns, name, direction, depth })}`);
  const g = q.data;
  return (
    <div className="min-w-0 space-y-6">
      <Card title={<span className="break-all">{name}</span>} subtitle={<span className="break-all font-mono">{ns}</span>}
        actions={<div className="flex gap-2">
          <select className="input h-8 text-xs" aria-label="Direction" value={direction} onChange={(e) => setDirection(e.target.value)}>{DIRECTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
          <select className="input h-8 text-xs" aria-label="Steps" value={depth} onChange={(e) => setDepth(Number(e.target.value))}>{[1, 2, 3, 5, 10].map((n) => <option key={n} value={n}>{n === 1 ? "1 step" : `${n} steps`}</option>)}</select></div>}>
        {q.error ? <ErrorBox error={q.error} /> : !g ? <Spinner /> : !g.edges.length ? <Empty title="Nothing in this direction">No recorded job reads or writes it here.</Empty> : (
          <div className="overflow-x-auto pb-2" tabIndex={0} role="region" aria-label="Data flow"><div className="flex min-w-max items-stretch gap-2" dir="ltr">
            {steps(g).map((s, i) => (
              <Fragment key={s.step}>
                {i > 0 && <ChevronRight className="size-4 shrink-0 self-center text-ink-500" aria-hidden />}
                <div className="w-60 shrink-0 space-y-2"><div className="text-[11px] text-ink-400">{s.step === 0 ? "This dataset" : `${Math.abs(s.step)} ${Math.abs(s.step) === 1 ? "step" : "steps"} ${s.step < 0 ? "before" : "after"}`}</div>
                  {s.nodes.slice(0, 50).map((n) => { const d = splitKey(n); return (
                    <button key={n} disabled={s.step === 0} onClick={() => onPick(n)} className={cx("block w-full rounded-lg border px-3 py-2 text-start", s.step === 0 ? "border-aether-400/50 bg-aether-400/[0.06]" : "border-white/10 bg-ink-950/40 hover:border-white/25")}><span className="block break-all text-[12.5px] text-ink-100">{d.name}</span><span className="block truncate font-mono text-[11px] text-ink-400">{d.ns}</span></button>
                  ); })}
                  {s.nodes.length > 50 && <p className="text-xs text-ink-400">and {s.nodes.length - 50} more, listed below</p>}</div>
              </Fragment>
            ))}</div></div>
        )}
        {g?.truncated && <p role="status" className="mt-3 text-[13px] text-amber-200">There is more than one answer can hold. Choose fewer steps or one direction to see all of it.</p>}
      </Card>
      {g && g.edges.length > 0 && <Movements edges={g.edges} />}
    </div>
  );
}

const label = (k: string) => splitKey(k).name;
const SOURCE: Record<string, string> = { openlineage: "pipeline", migration: "migration", transfer: "transfer" };

const RESULT: Record<string, string> = { COMPLETE: "completed", FAIL: "failed", ABORT: "cancelled" };

/** What is known about encryption on the way: what the connection asks for and what was measured. */
function transport(t?: Record<string, unknown>): string {
  if (!t) return "not reported";
  const side = (s: string) => {
    const m = t[`${s}_measured`] as { encrypted?: boolean } | undefined;
    return m && typeof m.encrypted === "boolean" ? (m.encrypted ? "encrypted" : "not encrypted") : (t[`${s}_configured`] as string | undefined) ?? "unknown";
  };
  const [a, b] = [side("source"), side("target")];
  return a === b ? a : `from: ${a}, to: ${b}`;
}

function Movements({ edges }: { edges: Movement[] }) {
  const { base } = useOrg();
  const [open, setOpen] = useState<number | null>(null);
  const [n, setN] = useState(100);
  return (
    <Card title="Jobs that move it" bodyClass="p-0" subtitle="Encryption on the way is known only for migrations and transfers made here.">
      <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Jobs"><table className="table-base min-w-[860px]"><thead><tr><th>Job</th><th>From</th><th>To</th><th>Last result</th><th>Encryption on the way</th><th>Columns</th></tr></thead>
        <tbody>{edges.slice(0, n).map((e, i) => (
          <Fragment key={i}>
            <tr><td><Badge>{SOURCE[e.source] ?? e.source}</Badge><div className="mt-1 break-all text-ink-100">{e.source === "openlineage" ? e.job : <Link className="text-aether-300 hover:underline" to={`${base}/${e.source === "migration" ? "migrations" : "transfers"}`}>{e.job.replace(/^aetherion:/, "")}</Link>}</div></td>
              <td className="break-all">{label(e.from)}</td><td className="break-all">{label(e.to)}</td>
              <td><StatusBadge status={RESULT[e.state] ?? e.state} /><div className="text-xs text-ink-400">{dateTime(e.at)}</div></td><td>{transport(e.transport)}</td>
              <td>{e.columns?.length ? <Button size="sm" variant="ghost" className="whitespace-nowrap" aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}>{e.columns.length} {e.columns.length === 1 ? "column" : "columns"}</Button> : "—"}</td></tr>
            {open === i && <tr><td colSpan={6} className="bg-ink-950/40"><ul className="columns-1 gap-8 py-2 text-[12.5px] md:columns-2">{e.columns!.map((c, j) => <li key={j} className="break-inside-avoid"><Mono>{c.input}</Mono> to <Mono>{c.output}</Mono>{c.transform && <span className="text-ink-400"> ({c.transform})</span>}</li>)}</ul></td></tr>}
          </Fragment>
        ))}</tbody></table></div>
      {edges.length > n && <div className="p-3 text-center"><Button size="sm" onClick={() => setN(n + 200)}>Show more</Button></div>}
    </Card>
  );
}

type Run = { id: string; external_id: string; number?: number; commit_sha: string; ref: string; status: string; started_at?: string };
type Code = {
  commits: string[]; runs: Run[]; artifacts: { id: string; name: string; digest: string }[]; releases: { id: string; version: string; status: string; created_at: string }[];
  deployments: { id: string; version: string; stage: string; status: string; created_at: string }[]; runtime: { id: string; type: string; name: string; simulated: boolean }[]; gaps: string[];
};

function CodeLineage() {
  const [text, setText] = useState("");
  const [asked, setAsked] = useState<{ commit?: string; artifact?: string } | null>(null);
  const { base } = useOrg();
  const q = useGet<Code>(`/lineage${qs(asked ?? {})}`, { enabled: !!asked });
  const d = q.data;
  // A digest or an artifact id names an artifact; anything else is a commit.
  const ask = (v: string) => setAsked(/^sha256:/i.test(v) || /^[0-9a-f]{64}$/i.test(v) || /^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(v) ? { artifact: v } : { commit: v });
  const stages: [string, { key: string; main: React.ReactNode; sub?: React.ReactNode }[]][] = d ? [
    ["Commit", d.commits.map((c) => ({ key: c, main: <Mono>{c.slice(0, 12)}</Mono> }))],
    ["Pipeline run", d.runs.map((r) => ({ key: r.id, main: <>{r.ref} #{r.number ?? r.external_id}</>, sub: <StatusBadge status={r.status} /> }))],
    ["Artifact", d.artifacts.map((a) => ({ key: a.id, main: a.name, sub: <Mono className="break-all">{a.digest.slice(0, 19)}…</Mono> }))],
    ["Release", d.releases.map((r) => ({ key: r.id, main: r.version, sub: <StatusBadge status={r.status} /> }))],
    ["Deployment", d.deployments.map((x) => ({ key: x.id, main: `${x.version} to ${x.stage}`, sub: <StatusBadge status={x.status} /> }))],
    ["Running now", d.runtime.map((x) => ({ key: x.id, main: <Link className="text-aether-300 hover:underline" to={`${base}/inventory/${x.id}`}>{x.name}</Link>, sub: <>{x.type} {x.simulated && <SimulatedBadge />}</> }))],
  ] : [];
  return (
    <Card title="Follow a commit or an artifact" subtitle="From the commit through its pipeline run, artifacts and releases to what runs now. Missing links are named, not guessed.">
      <form className="mb-5 flex items-end gap-2" onSubmit={(e) => { e.preventDefault(); ask(text.trim()); }}>
        <label className="block flex-1"><span className="label">Commit, artifact digest or artifact ID</span><input className="input font-mono" required minLength={7} value={text} onChange={(e) => setText(e.target.value)} placeholder="9fceb02" /></label>
        <Button type="submit" variant="primary" icon={<GitCommitHorizontal className="size-4" />}>Follow</Button>
      </form>
      {!asked ? null : q.error ? <ErrorBox error={q.error} /> : !d ? <Spinner /> : <>
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-6">{stages.map(([title, items]) => (
          <section key={title} aria-label={title}><h3 className="label">{title}</h3><ul className="space-y-2">{items.length ? items.map((x) => <li key={x.key} className="rounded-lg border border-white/10 bg-ink-950/40 px-3 py-2 text-[13px] text-ink-100">{x.main}{x.sub && <div className="mt-1 text-xs text-ink-400">{x.sub}</div>}</li>) : <li className="text-[13px] text-ink-400">none recorded</li>}</ul></section>
        ))}</div>
        {d.gaps.length > 0 && <div className="mt-5 text-[13px] text-amber-200"><div className="font-medium">What is not recorded</div><ul className="list-disc ps-5">{d.gaps.map((x) => <li key={x}>{x}</li>)}</ul></div>}
      </>}
    </Card>
  );
}
