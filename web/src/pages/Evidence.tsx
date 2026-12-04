import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Download, FileCheck2, ShieldCheck, ShieldQuestion, ShieldX } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { download, api } from "@/lib/api";
import { bytes, dateTime, timeAgo } from "@/lib/format";
import { verifyBundleText, type ItemCheck } from "@/lib/integrity";
import { useOrg } from "@/lib/org";
import type { EvidenceDetail, EvidenceRecord, Page } from "@/lib/types";
import { Badge, Button, Card, Empty, ErrorBox, Hash, JsonView, KV, Mono, PageHeader, Spinner } from "@/components/ui";

export default function Evidence() {
  const { id } = useParams();
  return id ? <EvidenceView id={id} /> : <EvidenceList />;
}

function EvidenceList() {
  const { slug, base } = useOrg();
  const navigate = useNavigate();
  const q = useQuery({ queryKey: [slug, "evidence"], queryFn: () => api.get<Page<EvidenceRecord>>(`/orgs/${slug}/evidence?limit=200`) });
  return (
    <div>
      <PageHeader icon={<FileCheck2 className="size-5" />} title="Evidence" subtitle="Content-addressed bundles produced by discovery and changes. Each item is hashed so a bundle can be verified offline." />
      <Card bodyClass="p-0">
        {q.isPending ? <Spinner /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : q.data.items.length === 0 ? <Empty icon={<FileCheck2 className="size-5" />} title="No evidence yet" /> : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead><tr><th>Kind</th><th>Subject</th><th>SHA-256</th><th>Size</th><th>Created</th></tr></thead>
              <tbody>
                {q.data.items.map((e) => (
                  <tr key={e.id} className="cursor-pointer" onClick={() => navigate(`${base}/evidence/${e.id}`)}>
                    <td><Badge tone={e.kind === "change" ? "violet" : "info"}>{e.kind}</Badge></td>
                    <td className="max-w-[320px] truncate"><Mono>{e.subject}</Mono></td>
                    <td><Mono className="text-ink-400">{e.blob_sha256.slice(0, 16)}…</Mono></td>
                    <td className="tabular-nums text-ink-300">{bytes(e.size_bytes)}</td>
                    <td className="text-xs text-ink-400">{timeAgo(e.created_at)}</td>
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

function EvidenceView({ id }: { id: string }) {
  const { slug, base } = useOrg();
  const q = useQuery({ queryKey: [slug, "evidence", id], queryFn: () => api.get<EvidenceDetail>(`/orgs/${slug}/evidence/${id}`) });
  const [local, setLocal] = useState<{ ok: boolean; items: ItemCheck[]; bundleSha256: string } | null>(null);
  const [checking, setChecking] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  const verifyLocally = async () => {
    setChecking(true);
    setErr(null);
    try {
      const blob = await download(`/orgs/${slug}/evidence/${id}/download`);
      setLocal(await verifyBundleText(await blob.text()));
    } catch (e) {
      setErr(e);
    } finally {
      setChecking(false);
    }
  };
  const save = async () => {
    const blob = await download(`/orgs/${slug}/evidence/${id}/download`);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `evidence-${id}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  };

  if (q.isPending) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const { bundle: b, record: r, integrity } = q.data;
  const changeId = b.subject.startsWith("change:") ? b.subject.slice(7) : null;

  return (
    <div className="space-y-6">
      <div>
        <Link to={`${base}/evidence`} className="mb-3 inline-flex items-center gap-1.5 text-xs text-ink-400 hover:text-ink-200"><ArrowLeft className="size-3.5" /> Evidence</Link>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2"><h1 className="text-xl font-semibold text-white">{b.kind} evidence</h1><Badge>{b.format}</Badge></div>
            <Mono className="text-ink-500">{b.subject}</Mono>
          </div>
          <div className="flex gap-2">
            <Button icon={<ShieldCheck className="size-4" />} loading={checking} onClick={verifyLocally}>Verify in browser</Button>
            <Button icon={<Download className="size-4" />} onClick={save}>Download</Button>
          </div>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <IntegrityCard title="Server verification" ok={integrity.valid && integrity.blob_sha256_verified} detail={integrity.valid ? "Blob hash and every item hash match." : `Failed items: ${integrity.items_failed.join(", ")}`} />
        {local ? (
          <IntegrityCard title="Independent browser verification" ok={local.ok} detail={local.ok ? `Recomputed ${local.items.length} item hashes with Web Crypto. Bundle sha256 ${local.bundleSha256 === r.blob_sha256 ? "matches" : "differs from"} the record.` : "One or more item hashes did not match."} />
        ) : (
          <div className="panel flex items-center gap-4 p-4">
            <div className="grid size-11 place-items-center rounded-xl bg-white/[0.04] text-ink-400 ring-1 ring-white/10"><ShieldQuestion className="size-5" /></div>
            <div><div className="font-medium text-white">Independent browser verification</div><div className="text-[12.5px] text-ink-400">Download the raw bundle and recompute every hash locally, without trusting the server's answer.</div></div>
          </div>
        )}
      </div>
      {err != null && <ErrorBox error={err} />}

      <div className="grid gap-6 xl:grid-cols-3">
        <Card title="Record">
          <KV items={[
            ["Evidence ID", <Mono>{r.id}</Mono>],
            ["Bundle SHA-256", <Hash value={r.blob_sha256} n={16} />],
            ["Size", bytes(r.size_bytes)],
            ["Created", dateTime(b.created_at)],
            ["Subject", changeId ? <Link className="text-aether-300 hover:underline" to={`${base}/changes/${changeId}`}>{b.subject}</Link> : <Mono className="break-all">{b.subject}</Mono>],
          ]} />
          {b.summary && <div className="mt-4"><span className="label">Summary</span><JsonView value={b.summary} /></div>}
        </Card>
        <div className="space-y-4 xl:col-span-2">
          {b.items.map((it) => {
            const lc = local?.items.find((x) => x.name === it.name);
            return (
              <Card key={it.name} title={<Mono className="text-ink-100">{it.name}</Mono>} actions={
                <>
                  <Hash value={it.sha256} />
                  {lc && <Badge tone={lc.ok ? "success" : "danger"}>{lc.ok ? "hash verified" : "hash mismatch"}</Badge>}
                </>
              }>
                <JsonView value={it.body} />
              </Card>
            );
          })}
        </div>
      </div>
    </div>
  );
}

function IntegrityCard({ title, ok, detail }: { title: string; ok: boolean; detail: string }) {
  return (
    <div className={`panel flex items-center gap-4 p-4 ${ok ? "border-emerald-400/20" : "border-rose-400/30"}`}>
      <div className={`grid size-11 place-items-center rounded-xl ring-1 ${ok ? "bg-emerald-400/10 text-emerald-300 ring-emerald-400/30" : "bg-rose-400/10 text-rose-300 ring-rose-400/30"}`}>{ok ? <ShieldCheck className="size-5" /> : <ShieldX className="size-5" />}</div>
      <div><div className="font-medium text-white">{title}: {ok ? "valid" : "INVALID"}</div><div className="text-[12.5px] text-ink-400">{detail}</div></div>
    </div>
  );
}
