import { useQuery } from "@tanstack/react-query";
import { BookOpenCheck, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "@/lib/api";
import type { Catalog } from "@/lib/types";
import { Badge, Card, cx, ErrorBox, Mono, PageHeader, Spinner } from "@/components/ui";

const statusTone = { planned: "neutral", prototype: "info", beta: "warning", ga: "success", deprecated: "neutral", not_applicable: "neutral" } as const;
const STATUSES = ["planned", "prototype", "beta", "ga", "deprecated", "not_applicable"];

// What a capability's tests run against, strongest first. Computed from the tests, never typed.
const TESTED: { level: string; label: string; tone: "success" | "info" | "warning" | "neutral" | "danger" }[] = [
  { level: "real", label: "Real system", tone: "success" },
  { level: "platform", label: "Running platform", tone: "info" },
  { level: "simulated", label: "Stand-in only", tone: "warning" },
  { level: "unit", label: "Logic alone", tone: "neutral" },
  { level: "none", label: "No test", tone: "danger" },
];
const testedOf = (v?: { level: string; systems?: string[] }) => TESTED.find((t) => t.level === v?.level);

export default function CatalogPage() {
  const q = useQuery({ queryKey: ["catalog"], queryFn: () => api.get<Catalog>("/catalog"), staleTime: 300_000 });
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("");
  const [tested, setTested] = useState("");
  const [phase, setPhase] = useState("");
  const [domain, setDomain] = useState("");

  const filtered = useMemo(() => {
    if (!q.data) return [];
    const s = search.toLowerCase();
    return q.data.domains
      .filter((d) => !domain || d.code === domain)
      .map((d) => ({
        ...d,
        capabilities: d.capabilities.filter((c) => (!status || c.status === status) && (!tested || c.verification?.level === tested) && (!phase || String(c.phase) === phase) && (!s || c.id.toLowerCase().includes(s) || c.title.toLowerCase().includes(s))),
      }))
      .filter((d) => d.capabilities.length);
  }, [q.data, search, status, tested, phase, domain]);

  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const st = q.data.stats;
  const shown = filtered.reduce((n, d) => n + d.capabilities.length, 0);
  const started = st.total - (st.by_status.planned ?? 0) - (st.by_status.deprecated ?? 0) - (st.by_status.not_applicable ?? 0);

  return (
    <div className="space-y-6">
      <PageHeader icon={<BookOpenCheck className="size-5" />} title="Capability Catalog" subtitle="Every capability from the product vision, with an honest maturity status. Nothing is ever deleted; a capability may only be deferred with a reason." />
      <div className="panel p-5">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="text-3xl font-semibold tabular-nums text-white">{st.total}</div>
            <div className="text-xs text-ink-400">capabilities across {q.data.domains.length} domains · {started} started</div>
          </div>
          <div className="flex flex-wrap gap-2">
            {STATUSES.map((s) => (
              <button key={s} onClick={() => setStatus(status === s ? "" : s)} className={cx("rounded-lg border px-3 py-1.5 text-start transition", status === s ? "border-aether-400/50 bg-aether-400/[0.08]" : "border-white/[0.07] hover:border-white/20")}>
                <div className="text-lg font-semibold tabular-nums text-white">{st.by_status[s] ?? 0}</div>
                <div className="text-[10px] uppercase tracking-wider text-ink-400">{s.replace("_", " ")}</div>
              </button>
            ))}
          </div>
        </div>
        <div className="mt-5 flex h-2 overflow-hidden rounded-full bg-white/[0.04]" role="img" aria-label="Capabilities by status">
          {STATUSES.map((s) => {
            const n = st.by_status[s] ?? 0;
            const color = { planned: "bg-ink-500", prototype: "bg-aether-400", beta: "bg-amber-400", ga: "bg-emerald-400", deprecated: "bg-ink-600", not_applicable: "bg-ink-700" }[s];
            return n ? <div key={s} title={`${s}: ${n}`} className={cx(color, "border-e-2 border-ink-900 last:border-0")} style={{ width: `${(n / st.total) * 100}%` }} /> : null;
          })}
        </div>
        <div className="mt-5 border-t border-white/[0.06] pt-4">
          <div className="text-xs text-ink-400">What the tests behind the started capabilities run against. A test against a real system runs only where that system is present, so this shows the test exists, not that every build ran it.</div>
          <div className="mt-3 flex flex-wrap gap-2">
            {TESTED.map((t) => (
              <button key={t.level} aria-pressed={tested === t.level} onClick={() => setTested(tested === t.level ? "" : t.level)} className={cx("rounded-lg border px-3 py-1.5 text-start text-xs transition", tested === t.level ? "border-aether-400/50 bg-aether-400/[0.08]" : "border-white/[0.07] hover:border-white/20")}>
                <span className="me-2 font-semibold tabular-nums text-white">{st.by_verification[t.level] ?? 0}</span><span className="text-ink-300">{t.label}</span>
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative min-w-[260px] flex-1">
          <Search className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-ink-500" />
          <input className="input ps-9" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search capability ID or title…" />
        </div>
        <select aria-label="Domain" className="input w-56" value={domain} onChange={(e) => setDomain(e.target.value)}>
          <option value="">All domains</option>
          {q.data.domains.map((d) => <option key={d.code} value={d.code}>{d.code} · {d.name}</option>)}
        </select>
        <select aria-label="Phase" className="input w-36" value={phase} onChange={(e) => setPhase(e.target.value)}>
          <option value="">All phases</option>
          {Object.keys(st.by_phase).sort((a, b) => +a - +b).map((p) => <option key={p} value={p}>Phase {p}</option>)}
        </select>
        <span className="text-xs text-ink-400">{shown} shown</span>
      </div>

      <div className="space-y-4">
        {filtered.map((d) => (
          <Card key={d.code} title={<span><Mono className="me-2 text-aether-300">{d.code}</Mono>{d.name}</span>} subtitle={d.source} actions={<Badge>{d.capabilities.length}</Badge>} bodyClass="p-0">
            <ul className="divide-y divide-white/[0.04]">
              {d.capabilities.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center gap-3 px-4 py-2.5">
                  <Mono className="w-[110px] text-[11.5px] text-ink-400">{c.id}</Mono>
                  <span className="min-w-[200px] flex-1 text-[13px] text-ink-100">{c.title}</span>
                  <Badge tone={statusTone[c.status as keyof typeof statusTone] ?? "neutral"}>{c.status}</Badge>
                  {c.verification ? <Badge tone={testedOf(c.verification)?.tone ?? "neutral"}>{c.verification.systems?.length ? `tested on ${c.verification.systems.slice(0, 3).join(", ")}${c.verification.systems.length > 3 ? ` +${c.verification.systems.length - 3}` : ""}` : testedOf(c.verification)?.label}</Badge> : null}
                  <Badge>P{c.phase}</Badge>
                  <Badge tone={c.mode === "native" ? "info" : "neutral"}>{c.mode}</Badge>
                  {c.evidence?.length ? <span className="w-full ps-[122px] font-mono text-[11px] text-ink-500">evidence: {c.evidence.join(", ")}</span> : null}
                </li>
              ))}
            </ul>
          </Card>
        ))}
      </div>
    </div>
  );
}
