import { useMutation } from "@tanstack/react-query";
import { CheckCircle2, PlugZap, XCircle } from "lucide-react";
import { useRef } from "react";
import { api } from "@/lib/api";
import type { Run } from "@/lib/types";
import { Button } from "./ui";

/** Stores a typed credential once, so that testing and then saving does not leave two copies. */
export function useStoredSecret(slug: string) {
  const last = useRef<{ value: string; ref: string } | null>(null);
  return async (label: string, value: string) => {
    if (last.current?.value !== value) {
      const name = `${label.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${Date.now().toString(36)}`;
      last.current = { value, ref: (await api.post<{ ref: string }>(`/orgs/${slug}/secrets`, { name, value })).ref };
    }
    return last.current.ref;
  };
}

/** Lets a worker reach the system and sign in with what is in the form. Nothing is saved or read. */
export function ConnectionTest({ slug, input, disabled }: { slug: string; input: () => Promise<Record<string, unknown>>; disabled?: boolean }) {
  const test = useMutation({
    mutationFn: async () => {
      const { run_id } = await api.post<{ run_id: string }>(`/orgs/${slug}/connections/test`, await input());
      for (let i = 0; i < 60; i++) {
        await new Promise((r) => setTimeout(r, 1000));
        const run = await api.get<Run>(`/orgs/${slug}/workflows/${run_id}`);
        if (run.status === "succeeded") return;
        if (run.status !== "running") throw new Error(run.error || "The test did not finish.");
      }
      throw new Error("No worker has picked this up within a minute. Check that a worker is running.");
    },
  });
  return (
    <div className="flex flex-wrap items-center gap-3">
      <Button size="sm" icon={<PlugZap className="size-3.5" />} loading={test.isPending} disabled={disabled} onClick={() => test.mutate()}>Test connection</Button>
      <span role="status" className="min-w-0 flex-1 text-[12.5px]">
        {test.isPending && <span className="text-ink-400">A worker is trying it…</span>}
        {test.isSuccess && <span className="flex items-center gap-1.5 text-emerald-300"><CheckCircle2 className="size-4 shrink-0" /> Reached it and signed in</span>}
        {test.error && <span className="flex items-start gap-1.5 text-rose-300"><XCircle className="mt-0.5 size-4 shrink-0" /> <span className="break-words">{test.error.message}</span></span>}
      </span>
    </div>
  );
}
