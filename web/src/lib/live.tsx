import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { subscribeEvents } from "./sse";
import type { AetherEvent } from "./types";
import { humanize } from "./format";

interface Live { state: "live" | "connecting" | "offline"; events: AetherEvent[] }
const Ctx = createContext<Live>({ state: "offline", events: [] });

/** Subscribes to the org event stream and keeps cached queries fresh. */
export function LiveProvider({ org, children }: { org: string; children: ReactNode }) {
  const qc = useQueryClient();
  const [state, setState] = useState<Live["state"]>("connecting");
  const [events, setEvents] = useState<AetherEvent[]>([]);

  useEffect(() => {
    if (!org) return;
    return subscribeEvents(
      org,
      (e) => {
        setEvents((prev) => [e, ...prev].slice(0, 100));
        const p = e.payload ?? {};
        if (e.type.startsWith("change.")) {
          void qc.invalidateQueries({ queryKey: [org, "changes"] });
          if (p.change_id) void qc.invalidateQueries({ queryKey: [org, "change", p.change_id] });
          if (e.type === "change.status_changed") {
            const to = String(p.to ?? "");
            if (to === "succeeded") toast.success("Change verified", { description: String(p.note ?? "") });
            else if (["failed", "verification_failed", "policy_denied"].includes(to)) toast.error(`Change ${humanize(to).toLowerCase()}`, { description: String(p.note ?? "") });
            else if (to === "awaiting_approval") toast.warning("Change awaiting approval");
          }
        }
        if (e.type.startsWith("discovery.")) {
          void qc.invalidateQueries({ queryKey: [org, "entities"] });
          void qc.invalidateQueries({ queryKey: [org, "graph"] });
          void qc.invalidateQueries({ queryKey: [org, "connections"] });
          if (e.type === "discovery.completed") toast.success("Discovery completed", { description: `${p.entities_observed ?? 0} entities observed` });
          if (e.type === "discovery.failed") toast.error("Discovery failed", { description: String(p.error ?? "") });
        }
        if (e.type.startsWith("environment.") || e.type.startsWith("change.")) {
          void qc.invalidateQueries({ queryKey: [org, "environments"] });
          if (p.environment_id) void qc.invalidateQueries({ queryKey: [org, "environment", p.environment_id] });
          if (e.type === "environment.status_changed") {
            const to = String(p.to ?? "");
            if (to === "ready") toast.success("Environment ready", { description: "Every resource was applied and verified." });
            else if (to === "torn_down") toast.success("Environment torn down", { description: "Teardown verified." });
            else if (to === "failed" || to === "teardown_failed") toast.error(`Environment ${humanize(to).toLowerCase()}`);
          }
        }
        if (e.type.startsWith("blueprint.")) void qc.invalidateQueries({ queryKey: [org, "blueprints"] });
        void qc.invalidateQueries({ queryKey: [org, "summary"] });
        void qc.invalidateQueries({ queryKey: [org, "workflows"] });
        void qc.invalidateQueries({ queryKey: [org, "audit"] });
        void qc.invalidateQueries({ queryKey: [org, "evidence"] });
      },
      setState,
    );
  }, [org, qc]);

  return <Ctx.Provider value={{ state, events }}>{children}</Ctx.Provider>;
}

export const useLive = () => useContext(Ctx);
