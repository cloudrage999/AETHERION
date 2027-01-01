import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Undo2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { toast } from "sonner";
import { api } from "../lib/api";
import type { Change, ChangeUndo } from "../lib/types";
import { Modal } from "./Modal";
import { Button, KV, Mono, StatusBadge } from "./ui";

/** The Undo button of a finished change. It shows what would be done, then opens that as a new change. */
export function UndoChange({ change, slug, base }: { change: Change; slug: string; base: string }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [sure, setSure] = useState(false);
  const q = useQuery({
    queryKey: [slug, "change", change.id, "undo"],
    queryFn: () => api.get<ChangeUndo>(`/orgs/${slug}/changes/${change.id}/undo`),
    enabled: open,
  });
  const run = useMutation({
    mutationFn: () => api.post<Change>(`/orgs/${slug}/changes/${change.id}/undo`, { even_if_changed: sure }),
    onSuccess: (c) => {
      toast.success("Undo requested");
      setOpen(false);
      void qc.invalidateQueries({ queryKey: [slug, "changes"] });
      void qc.invalidateQueries({ queryKey: [slug, "change", change.id] });
      navigate(`${base}/changes/${c.id}`);
    },
    onError: (e: Error) => { toast.error(e.message); void q.refetch(); },
  });
  const u = q.data;
  return (
    <>
      <Button size="sm" icon={<Undo2 className="size-3.5" />} onClick={() => { setSure(false); setOpen(true); }}>Undo</Button>
      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Undo this change"
        subtitle="The undo is a change of its own: it is planned, checked by policy and verified."
        footer={<>
          <Button variant="ghost" onClick={() => setOpen(false)}>Close</Button>
          {u?.available && <Button variant={u.destructive ? "danger" : "primary"} loading={run.isPending} disabled={!!u.later?.length && !sure} onClick={() => run.mutate()}>Request undo</Button>}
        </>}
      >
        {q.isPending && <p className="text-[13px] text-ink-400">Loading…</p>}
        {q.error && <p role="alert" className="text-[13px] text-rose-300">{q.error.message}</p>}
        {u && !u.available && (
          <div className="space-y-2 text-[13px] text-ink-200">
            <p>{u.reason}</p>
            {u.by_hand && <p>By hand: {u.by_hand}</p>}
            {u.change_id && <p><Link className="text-aether-300 hover:underline" to={`${base}/changes/${u.change_id}`}>Open that change</Link></p>}
          </div>
        )}
        {u?.available && (
          <div className="space-y-4 text-[13px] text-ink-200">
            <KV items={[["Operation", <span key="o">{u.title} <Mono>{u.operation}</Mono></span>],
              ...Object.entries(u.params ?? {}).map(([k, v]): [string, React.ReactNode] => [k, <Mono key={k} className="break-all">{text(v)}</Mono>])]} />
            {u.destructive && <p className="text-amber-200">This deletes what the change created, with anything stored in it since.</p>}
            {u.later?.length ? (
              <div className="space-y-2">
                <p>The same target was changed again since. Undoing this also takes that away:</p>
                <ul className="space-y-1">
                  {u.later.map((l) => <li key={l.id} className="flex items-center gap-2"><Link className="text-aether-300 hover:underline" to={`${base}/changes/${l.id}`}>{l.title}</Link><StatusBadge status={l.status} /></li>)}
                </ul>
                <label className="flex items-center gap-2"><input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} /> Undo it anyway</label>
              </div>
            ) : null}
          </div>
        )}
      </Modal>
    </>
  );
}

function text(v: unknown): string {
  const s = typeof v === "string" ? v : JSON.stringify(v);
  return s.length > 400 ? `${s.slice(0, 400)}…` : s;
}
