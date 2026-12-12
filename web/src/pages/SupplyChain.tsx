import { useQuery } from "@tanstack/react-query";
import { BadgeCheck, Bug, FileSignature, PackageSearch, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useOrg } from "@/lib/org";
import { Badge, Card, Empty, ErrorBox, Mono, PageHeader, Spinner, Stat, Tabs } from "@/components/ui";

type Artifact = { id: string; name: string; digest: string; kind: string; created_at: string; sbom?: { format: string; spec_version: string; components: number; created_at: string } };
type Check = { name: string; status: string; detail: string };
type Decision = { allowed: boolean; checks: Check[]; vulnerabilities: Record<string, number>; licenses: Record<string, number> };
type Finding = { advisory_id: string; aliases: string[]; summary: string; severity: string; component: string; version: string; fixed_version?: string; excepted: boolean; excepted_until?: string };
type License = { component: string; version: string; license: string; verdict: string };
type Attestation = { id: string; predicate_type: string; source: string; verified: boolean; detail: string; created_at: string };
type Signature = { id: string; key_id: string; valid: boolean; key_revoked: boolean; created_at: string };

type Tab = "checks" | "vulns" | "licenses" | "trust";
const checkTone = (s: string) => (s === "pass" ? "success" : s === "fail" ? "danger" : s === "warn" ? "warning" : "neutral") as "success" | "danger" | "warning" | "neutral";
const sevTone = (s: string) => (s === "critical" || s === "high" ? "danger" : s === "medium" ? "warning" : "neutral") as "danger" | "warning" | "neutral";

function ArtifactDetail({ a }: { a: Artifact }) {
  const { slug, base } = useOrg();
  const [tab, setTab] = useState<Tab>("checks");
  const dec = useQuery({ queryKey: [slug, "sc-verify", a.id], queryFn: () => api.get<{ decision: Decision }>(`${base}/artifacts/${a.id}/verify`) });
  const vulns = useQuery({ queryKey: [slug, "sc-vulns", a.id], enabled: tab === "vulns" && !!a.sbom, queryFn: () => api.get<{ items: Finding[] }>(`${base}/artifacts/${a.id}/vulnerabilities`) });
  const lic = useQuery({ queryKey: [slug, "sc-lic", a.id], enabled: tab === "licenses" && !!a.sbom, queryFn: () => api.get<{ items: License[] }>(`${base}/artifacts/${a.id}/licenses`) });
  const trust = useQuery({ queryKey: [slug, "sc-art", a.id], enabled: tab === "trust", queryFn: () => api.get<{ signatures: Signature[]; attestations: Attestation[] }>(`${base}/artifacts/${a.id}`) });
  const d = dec.data?.decision;
  return (
    <Card title={<span>{a.name} {d && <Badge tone={d.allowed ? "success" : "danger"} dot>{d.allowed ? "admitted" : "blocked"}</Badge>}</span>} subtitle={<Mono>{a.digest}</Mono>}>
      <div className="space-y-4">
        <Tabs value={tab} onChange={setTab} tabs={[{ id: "checks", label: "Admission" }, { id: "vulns", label: "Vulnerabilities" }, { id: "licenses", label: "Licenses" }, { id: "trust", label: "Signatures & attestations" }]} />
        {tab === "checks" && (dec.isPending ? <Spinner /> : dec.error ? <ErrorBox error={dec.error} /> : (
          <table className="table-base"><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead>
            <tbody>{d!.checks.map((c) => <tr key={c.name}><td className="text-ink-100">{c.name}</td><td><Badge tone={checkTone(c.status)} dot>{c.status}</Badge></td><td className="text-[12px] text-ink-300">{c.detail}</td></tr>)}</tbody></table>
        ))}
        {tab === "vulns" && (!a.sbom ? <Empty title="No SBOM uploaded">Upload one with <Mono>aeth artifact sbom</Mono>.</Empty> : vulns.isPending ? <Spinner /> : vulns.error ? <ErrorBox error={vulns.error} /> : vulns.data.items.length === 0 ? <Empty title="No known vulnerabilities">Matched against imported OSV advisories.</Empty> : (
          <table className="table-base"><thead><tr><th>Severity</th><th>Advisory</th><th>Component</th><th>Fixed in</th><th>Exception</th></tr></thead>
            <tbody>{vulns.data.items.map((f) => (
              <tr key={f.advisory_id + f.component + f.version}>
                <td><Badge tone={sevTone(f.severity)}>{f.severity}</Badge></td>
                <td><Mono>{f.advisory_id}</Mono><div className="text-[11px] text-ink-500">{[...f.aliases, f.summary].filter(Boolean).join(" · ")}</div></td>
                <td className="text-[12px]">{f.component} <span className="text-ink-500">{f.version}</span></td>
                <td className="text-[12px]">{f.fixed_version ?? "—"}</td>
                <td className="text-[12px]">{f.excepted ? <Badge tone="neutral">until {timeAgo(f.excepted_until!)}</Badge> : "—"}</td>
              </tr>
            ))}</tbody></table>
        ))}
        {tab === "licenses" && (!a.sbom ? <Empty title="No SBOM uploaded" /> : lic.isPending ? <Spinner /> : lic.error ? <ErrorBox error={lic.error} /> : (
          <table className="table-base"><thead><tr><th>Component</th><th>License</th><th>Verdict</th></tr></thead>
            <tbody>{lic.data.items.map((l) => <tr key={l.component + l.version}><td className="text-[12px]">{l.component} <span className="text-ink-500">{l.version}</span></td><td className="text-[12px]">{l.license || "—"}</td><td><Badge tone={l.verdict === "allowed" ? "success" : l.verdict === "denied" ? "danger" : "warning"}>{l.verdict}</Badge></td></tr>)}</tbody></table>
        ))}
        {tab === "trust" && (trust.isPending ? <Spinner /> : trust.error ? <ErrorBox error={trust.error} /> : (
          <table className="table-base"><thead><tr><th>Kind</th><th>Detail</th><th>Verified</th><th>When</th></tr></thead>
            <tbody>
              {trust.data.signatures.map((x) => <tr key={x.id}><td>signature</td><td><Mono>{x.key_id}</Mono></td><td><Badge tone={x.valid && !x.key_revoked ? "success" : "danger"}>{x.valid && !x.key_revoked ? "valid" : x.key_revoked ? "key revoked" : "invalid"}</Badge></td><td className="text-[12px]">{timeAgo(x.created_at)}</td></tr>)}
              {trust.data.attestations.map((x) => <tr key={x.id}><td>attestation ({x.source})</td><td className="text-[12px]">{x.predicate_type}<div className="text-[11px] text-ink-500">{x.detail}</div></td><td><Badge tone={x.verified ? "success" : "warning"}>{x.verified ? "verified" : "unverified"}</Badge></td><td className="text-[12px]">{timeAgo(x.created_at)}</td></tr>)}
            </tbody></table>
        ))}
      </div>
    </Card>
  );
}

export default function SupplyChainPage() {
  const { slug, base } = useOrg();
  const [sel, setSel] = useState<string | null>(null);
  const arts = useQuery({ queryKey: [slug, "sc-artifacts"], queryFn: () => api.get<{ items: Artifact[] }>(`${base}/artifacts`) });
  const advs = useQuery({ queryKey: [slug, "sc-advisories"], queryFn: () => api.get<{ items: unknown[] }>(`${base}/advisories?limit=500`) });
  const items = arts.data?.items ?? [];
  const selected = items.find((a) => a.id === sel) ?? items[0];
  return (
    <div className="space-y-6">
      <PageHeader icon={<PackageSearch className="size-5" />} title="Supply Chain"
        subtitle="Artifacts by digest with SBOMs, vulnerability matching against imported OSV advisories, organization-key signatures, in-toto attestations and license policy, combined into one admission decision." />
      <div className="grid gap-4 sm:grid-cols-3">
        <Stat label="Artifacts" value={`${items.length}`} hint={`${items.filter((a) => a.sbom).length} with an SBOM`} tone="info" icon={<PackageSearch className="size-4" />} />
        <Stat label="Advisories imported" value={`${advs.data?.items.length ?? 0}${(advs.data?.items.length ?? 0) >= 500 ? "+" : ""}`} hint="OSV format, works air-gapped" tone="violet" icon={<Bug className="size-4" />} />
        <Stat label="Signing" value="Org key" hint="ed25519 · cosign payload · DSSE" tone="success" icon={<FileSignature className="size-4" />} />
      </div>
      <div className="grid gap-6 xl:grid-cols-[360px_1fr]">
        <Card title="Artifacts" bodyClass="p-0">
          {arts.isPending ? <Spinner /> : arts.error ? <ErrorBox error={arts.error} /> : items.length === 0 ? <Empty title="No artifacts yet">Register one with <Mono>aeth artifact register</Mono>.</Empty> : (
            <ul className="divide-y divide-white/[0.04]">{items.map((a) => (
              <li key={a.id}><button onClick={() => setSel(a.id)} className={`w-full px-4 py-3 text-start hover:bg-white/[0.03] ${selected?.id === a.id ? "bg-white/[0.04]" : ""}`}>
                <div className="flex items-center gap-2 text-ink-100">{a.sbom ? <BadgeCheck className="size-3.5 text-emerald-400" /> : <ShieldAlert className="size-3.5 text-amber-400" />}<span className="truncate">{a.name}</span></div>
                <div className="truncate font-mono text-[11px] text-ink-500">{a.digest}</div>
              </button></li>
            ))}</ul>
          )}
        </Card>
        {selected ? <ArtifactDetail key={selected.id} a={selected} /> : <div />}
      </div>
    </div>
  );
}
