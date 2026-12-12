import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Puzzle } from "lucide-react";
import { api } from "@/lib/api";
import { humanize } from "@/lib/format";
import type { Page, Provider } from "@/lib/types";
import { Badge, Card, ErrorBox, Mono, PageHeader, RiskBadge, SimulatedBadge, Spinner } from "@/components/ui";

export default function Providers() {
  const q = useQuery({ queryKey: ["providers"], queryFn: () => api.get<Page<Provider>>("/providers") });
  return (
    <div>
      <PageHeader icon={<Puzzle className="size-5" />} title="Providers" subtitle="Every provider implements the same contract: Describe, ValidateConfig, Health, Discover, Plan, Apply, Verify. Support levels are stated honestly." />
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : (
        <div className="space-y-6">
          {q.data.items.map((p) => (
            <Card
              key={p.name}
              title={<span className="flex items-center gap-2 text-[15px]">{p.display_name} {p.simulated && <SimulatedBadge />}</span>}
              subtitle={`${p.publisher} · v${p.version} · contract ${p.contract_version} · ${p.license} · tested: ${p.tested_versions.join(", ")}`}
              actions={<><Badge tone="info">{p.category}</Badge><Badge tone={p.discover === "supported" ? "success" : "warning"}>discover: {p.discover}</Badge></>}
            >
              <div className="grid gap-6 lg:grid-cols-3">
                <div className="lg:col-span-2">
                  <div className="label">Operations</div>
                  <div className="space-y-2">
                    {(p.operations ?? []).map((o) => (
                      <div key={o.name} className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-ink-100">{o.title}</span>
                          <Mono className="text-[11px] text-ink-500">{o.name}</Mono>
                          <span className="ms-auto flex flex-wrap gap-1.5">
                            <Badge tone={o.support === "supported" ? "success" : "warning"}>{humanize(o.support)}</Badge>
                            <RiskBadge level={o.base_risk} />
                            {o.destructive && <Badge tone="danger">destructive</Badge>}
                            {o.idempotent && <Badge>idempotent</Badge>}
                            <Badge tone={o.plan_exact ? "success" : "warning"}>{o.plan_exact ? "exact plan" : "approx. plan"}</Badge>
                          </span>
                        </div>
                        <p className="mt-1.5 text-[12.5px] text-ink-400">{o.description}</p>
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {(o.params ?? []).map((x) => <Mono key={x.name} className="rounded bg-white/[0.04] px-1.5 py-0.5 text-[11px]">{x.name}{x.required ? "*" : ""}: {x.type}</Mono>)}
                        </div>
                        {o.rollback && <p className="mt-2 text-[11.5px] text-ink-500">Rollback: {o.rollback}</p>}
                      </div>
                    ))}
                  </div>
                </div>
                <div className="space-y-5">
                  <div>
                    <div className="label">Configuration</div>
                    <ul className="space-y-1 text-[12.5px]">
                      {(p.config ?? []).map((c) => <li key={c.name}><Mono className="text-ink-200">{c.name}</Mono>{c.required && <span className="text-aether-400">*</span>} <span className="text-ink-500">{c.description}</span></li>)}
                    </ul>
                  </div>
                  <div><div className="label">Credentials</div><p className="text-[12.5px] text-ink-300">{p.secret_hint}</p></div>
                  {(p.limitations?.length ?? 0) > 0 && (
                    <div>
                      <div className="label">Limitations</div>
                      <ul className="space-y-1.5 text-[12.5px] text-amber-200/90">
                        {(p.limitations ?? []).map((l) => <li key={l} className="flex gap-2"><AlertTriangle className="mt-0.5 size-3.5 shrink-0" />{l}</li>)}
                      </ul>
                    </div>
                  )}
                  {(p.catalog_ids?.length ?? 0) > 0 && <div><div className="label">Catalog</div><div className="flex flex-wrap gap-1">{(p.catalog_ids ?? []).map((c) => <Badge key={c}>{c}</Badge>)}</div></div>}
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
