import { Download, ShieldCheck, TriangleAlert } from "lucide-react";
import { useState, type FormEvent } from "react";
import { download, qs, saveFile } from "@/lib/api";
import { sha256Hex } from "@/lib/integrity";
import { useOrg } from "@/lib/org";
import { Modal } from "./Modal";
import { Button, CopyButton, ErrorBox, KV, Mono } from "./ui";

type Manifest = { first_seq: number; last_seq: number; count: number; entries_sha256: string; key_id: string };
const MOST = 100_000; // entries the server puts in one file

/** Downloads part of the audit log as a signed file and checks that it arrived whole. */
export function AuditExport({ newest, onClose }: { newest?: number; onClose: () => void }) {
  const { slug, base } = useOrg();
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [got, setGot] = useState<{ m: Manifest; file: string; whole: boolean } | null>(null);
  const run = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(null); setGot(null);
    try {
      const blob = await download(`${base}/audit/export${qs({ from_seq: from, to_seq: to })}`);
      // The last line is the signed manifest; it holds the digest of every line before it.
      const text = await blob.text();
      const cut = text.trimEnd().lastIndexOf("\n") + 1;
      const m = JSON.parse(text.slice(cut)) as Manifest;
      const file = `audit-${slug}-${m.count ? `${m.first_seq}-${m.last_seq}` : "empty"}.jsonl`;
      const whole = (await sha256Hex(text.slice(0, cut))) === m.entries_sha256;
      if (whole && m.count) saveFile(blob, file);
      setGot({ m, file, whole });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const more = got?.whole && got.m.count === MOST && (!to || got.m.last_seq < Number(to));
  return (
    <Modal open onClose={onClose} title="Export the audit log" subtitle="One entry per line, with a signed statement at the end, so that anyone can check it without access to AETHERION.">
      <form className="space-y-4" onSubmit={(e) => void run(e)}>
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="block"><span className="label">First entry</span><input className="input" type="number" min={1} value={from} onChange={(e) => setFrom(e.target.value)} placeholder="the oldest kept" /></label>
          <label className="block"><span className="label">Last entry</span><input className="input" type="number" min={from || 1} value={to} onChange={(e) => setTo(e.target.value)} placeholder={newest ? `the newest, now ${newest}` : "the newest"} /></label>
        </div>
        <p className="text-xs text-ink-400">Numbers are those in the # column. One file holds up to {MOST.toLocaleString()} entries. The export itself is recorded in the log.</p>
        {error ? <ErrorBox error={error} /> : null}
        {got && (got.whole ? !got.m.count ? <p role="status" className="text-[13px] text-amber-200">There are no entries in this range, so no file was saved.</p> : (
          <div role="status" className="space-y-3 rounded-lg border border-emerald-400/25 p-3 text-[13px]">
            <div className="flex items-center gap-2 text-emerald-300"><ShieldCheck className="size-4" />Saved {got.m.count.toLocaleString()} {got.m.count === 1 ? "entry" : "entries"}, complete</div>
            <KV items={[["File", <Mono key="f" className="break-all">{got.file}</Mono>], ["Entries", `${got.m.first_seq} to ${got.m.last_seq}`], ["Signed with", <Mono key="k" className="break-all">{got.m.key_id}</Mono>]]} />
            <div className="text-ink-300">Check hashes, links and signature with<span className="mt-1 flex items-center gap-1"><Mono className="break-all">aeth audit verify-export {got.file}</Mono><CopyButton value={`aeth audit verify-export ${got.file}`} /></span></div>
            {more && <div className="text-amber-200">There is more. <button type="button" className="underline" onClick={() => { setFrom(String(got.m.last_seq + 1)); setGot(null); }}>Continue after entry {got.m.last_seq}</button></div>}
          </div>
        ) : <div role="alert" className="flex items-center gap-2 text-[13px] text-rose-200"><TriangleAlert className="size-4" />The file did not arrive whole and was not saved. Try again.</div>)}
        <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={onClose}>Close</Button><Button type="submit" variant="primary" icon={<Download className="size-4" />} loading={busy}>Export</Button></div>
      </form>
    </Modal>
  );
}
