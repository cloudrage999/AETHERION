import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState, type FormEvent, type ReactNode } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import { Modal } from "./Modal";
import { Button, Empty, ErrorBox, MoreButton, Spinner } from "./ui";

/** Reads an organization path. Every read made through here is refreshed after an action of useAct. */
export function useGet<T>(path: string, o: { enabled?: boolean; refetch?: number } = {}) {
  const { slug, base } = useOrg();
  return useQuery({ queryKey: [slug, "get", path], queryFn: () => api.get<T>(base + path), enabled: o.enabled, refetchInterval: o.refetch });
}

/** useGet for a long list, page by page; show a MoreButton under it. */
export function useList<R extends { items: { id: string }[] }>(path: string, o: { enabled?: boolean; refetch?: number } = {}) {
  const { slug, base } = useOrg();
  return usePaged<R>([slug, "get", path], base + path, o);
}

/** Runs one action at a time, reports how it ended, and refreshes what the page shows. */
export function useAct() {
  const { slug, base } = useOrg();
  const qc = useQueryClient();
  const [busy, setBusy] = useState("");
  async function act<T>(name: string, run: (base: string) => Promise<T>, done?: string): Promise<T | undefined> {
    if (busy) return undefined;
    setBusy(name);
    try {
      const r = await run(base);
      if (done) toast.success(done);
      return r;
    } catch (e) {
      toast.error((e as Error).message);
      return undefined;
    } finally {
      setBusy("");
      void qc.invalidateQueries({ queryKey: [slug, "get"] });
    }
  }
  return { act, busy };
}

type Member = { user_id: string; email: string; display_name: string };
/** Names for member ids; an id that is not a member stays visible as it is. */
export function useMembers() {
  const q = useGet<{ items: Member[] }>("/members");
  const items = q.data?.items ?? [];
  return {
    options: items.map((m) => ({ value: m.user_id, label: m.display_name || m.email })),
    name: (id?: string | null) => { const m = items.find((x) => x.user_id === id); return m ? m.display_name || m.email : id ?? "—"; },
  };
}

/** An actor as people know them: "user:ana@example.com" reads as the address. */
export const who = (actor?: string) => (actor ?? "—").replace(/^user:/, "");

export type Option = { value: string; label: string };
export type Field = {
  name: string; label: string; hint?: ReactNode; required?: boolean; initial?: string; options?: Option[]; placeholder?: string;
  type?: "text" | "textarea" | "select" | "number" | "date" | "datetime-local" | "checkbox" | "password" | "checks"; rows?: number;
};
export type Values = Record<string, string>;

/** "checks" fields hold the ticked values joined with a comma. */
export const list = (v?: string) => (v ?? "").split(/[,\n]/).map((x) => x.trim()).filter(Boolean);
export const num = (v?: string) => (v === undefined || v === "" ? undefined : Number(v));
/** A value the API should not see when it is empty. */
export const opt = (v?: string) => v || undefined;

export function FieldInput({ f, value, onChange }: { f: Field; value: string; onChange: (v: string) => void }) {
  const id = useId();
  const common = { id, required: f.required, className: "input w-full", value, placeholder: f.placeholder };
  if (f.type === "checkbox") return (
    <label className="flex items-start gap-2 text-[13px] text-ink-200"><input type="checkbox" className="mt-0.5" checked={value === "true"} onChange={(e) => onChange(e.target.checked ? "true" : "")} />
      <span>{f.label}{f.hint && <span className="block text-xs text-ink-500">{f.hint}</span>}</span></label>
  );
  if (f.type === "checks") {
    const on = list(value);
    return (
      <fieldset><legend className="label">{f.label}</legend>
        <div className="max-h-40 space-y-1 overflow-auto rounded-lg border border-white/10 p-2">{f.options?.length ? f.options.map((o) => (
          <label key={o.value} className="flex items-center gap-2 text-[13px] text-ink-200"><input type="checkbox" checked={on.includes(o.value)}
            onChange={(e) => onChange((e.target.checked ? [...on, o.value] : on.filter((x) => x !== o.value)).join(","))} />{o.label}</label>
        )) : <span className="text-xs text-ink-500">Nothing to choose from.</span>}</div>
        {f.hint && <p className="mt-1 text-xs text-ink-500">{f.hint}</p>}
      </fieldset>
    );
  }
  return (
    <div>
      <label className="label" htmlFor={id}>{f.label}</label>
      {f.type === "textarea" ? <textarea {...common} rows={f.rows ?? 4} onChange={(e) => onChange(e.target.value)} />
        : f.type === "select" ? <select {...common} onChange={(e) => onChange(e.target.value)}>{!f.required || !value ? <option value="">{f.placeholder ?? (f.required ? "Choose…" : "None")}</option> : null}{f.options?.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>
          : <input {...common} type={f.type ?? "text"} step={f.type === "number" ? "any" : undefined} autoComplete={f.type === "password" ? "new-password" : "off"} onChange={(e) => onChange(e.target.value)} />}
      {f.hint && <p className="mt-1 text-xs text-ink-500">{f.hint}</p>}
    </div>
  );
}

/** A dialog with a form. It closes when `onSubmit` succeeds and shows the server's reason when it does not. */
export function FormModal({ title, subtitle, fields, submit = "Create", onSubmit, onClose, done, children }: {
  title: string; subtitle?: ReactNode; fields: Field[] | ((v: Values) => Field[]); submit?: string; done?: string;
  onSubmit: (v: Values, base: string) => Promise<unknown>; onClose: () => void; children?: ReactNode;
}) {
  const { slug, base } = useOrg();
  const qc = useQueryClient();
  const [changed, setChanged] = useState<Values>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const shown = typeof fields === "function" ? fields(changed) : fields;
  const values: Values = Object.fromEntries(shown.map((f) => [f.name, changed[f.name] ?? f.initial ?? ""]));
  const go = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await onSubmit(values, base);
      if (done) toast.success(done);
      void qc.invalidateQueries({ queryKey: [slug, "get"] });
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={onClose} title={title} subtitle={subtitle}>
      <form className="space-y-4" onSubmit={(e) => void go(e)}>
        {shown.map((f) => <FieldInput key={f.name} f={f} value={values[f.name]} onChange={(v) => setChanged((c) => ({ ...c, [f.name]: v }))} />)}
        {children}
        {error ? <ErrorBox error={error} /> : null}
        <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={onClose}>Cancel</Button><Button type="submit" variant="primary" loading={busy}>{submit}</Button></div>
      </form>
    </Modal>
  );
}

/** Loading, failure and nothing-there states of a read, in one place. */
type More = Parameters<typeof MoreButton>[0]["q"];

/** A list answer: its error, its spinner, its empty state, its entries and the button for more. */
export function Loaded<T>({ q, empty, icon, hint, children }: { q: { isPending: boolean; error: unknown; data?: { items: T[] } | undefined } & Partial<More>; empty: string; icon?: ReactNode; hint?: ReactNode; children: (items: T[]) => ReactNode }) {
  if (q.error) return <div className="p-4"><ErrorBox error={q.error} /></div>;
  if (q.isPending || !q.data) return <Spinner />;
  if (!q.data.items.length) return <Empty icon={icon} title={empty}>{hint}</Empty>;
  return <>{children(q.data.items)}{q.fetchNextPage && <MoreButton q={q as More} />}</>;
}
