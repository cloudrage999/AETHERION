import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Box, CornerDownLeft, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router";
import { api, qs } from "@/lib/api";
import { useOrg } from "@/lib/org";
import type { Entity, Page } from "@/lib/types";
import { cx } from "./ui";

const pages = [
  ["Command Center", ""], ["Changes", "changes"], ["New change", "changes?new=1"], ["Workflows", "workflows"],
  ["Resource Graph", "graph"], ["Inventory", "inventory"], ["Connections", "connections"], ["Add connection", "connections?new=1"],
  ["Evidence", "evidence"], ["Audit Log", "audit"], ["Providers", "providers"], ["Capability Catalog", "catalog"], ["Settings", "settings"],
  ["Work and tickets", "work"], ["On-call and runbooks", "on-call"], ["Change policies", "policies"], ["Transfers", "transfers"], ["Failover", "failover"], ["Workspaces", "workspaces"], ["AI gateway", "ai"],
  ["Lineage", "lineage"], ["Edge agents", "edge-agents"], ["Single sign-on settings", "settings?tab=signin"], ["Export the audit log", "audit?export=1"], ["Needs attention", "attention"], ["Delivery", "delivery"], ["Code quality", "quality"], ["Remote access", "remote"], ["Forecasts", "forecasts"], ["Engineering memory", "memory"], ["Developer portal", "developer"], ["Startup workspace", "startup"],
  ["Costs and budgets", "costs"], ["Backups and recovery", "backups"], ["Disaster recovery", "disaster-recovery"], ["Data migrations", "migrations"], ["Incidents and reliability", "incidents"], ["Compliance", "compliance"], ["Supply chain", "supply-chain"], ["Extension pages", "extensions"], ["Provider workspace", "provider-workspace"],
  ["Blueprints", "blueprints"], ["New blueprint", "blueprints?new=1"], ["Environments", "environments"], ["Resources", "resources"], ["Governance", "governance"], ["Drift", "governance"], ["Onboard resource", "resources?new=1"], ["New environment", "environments?new=1"],
] as const;

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { slug, base } = useOrg();
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQ("");
      setSel(0);
      setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open]);

  const ents = useQuery({
    queryKey: [slug, "entities", "palette", q],
    queryFn: ({ signal }) => api.get<Page<Entity>>(`/orgs/${slug}/entities${qs({ q, limit: 8 })}`, signal),
    enabled: open && q.length > 0,
    staleTime: 10_000,
  });

  const results = useMemo(() => {
    const lq = q.toLowerCase();
    const p = pages.filter(([l]) => l.toLowerCase().includes(lq)).map(([label, to]) => ({ kind: "page" as const, label, to: to ? `${base}/${to}` : base, sub: "Go to" }));
    const e = (ents.data?.items ?? []).map((x) => ({ kind: "entity" as const, label: x.name, to: `${base}/inventory/${x.id}`, sub: x.type }));
    return [...e, ...p].slice(0, 14);
  }, [q, ents.data, base]);

  if (!open) return null;
  const go = (to: string) => {
    onClose();
    navigate(to);
  };
  return createPortal(
    <div className="fixed inset-0 z-50 flex items-start justify-center p-4 pt-[14vh]">
      <div className="fixed inset-0 bg-ink-950/70 backdrop-blur-sm" onClick={onClose} />
      <div className="panel relative w-full max-w-xl animate-fade-in overflow-hidden bg-ink-900/95">
        <div className="flex items-center gap-3 border-b border-white/[0.06] px-4">
          <Search className="size-4 text-ink-400" />
          <input
            ref={inputRef}
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setSel(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "Escape") onClose();
              if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(s + 1, results.length - 1)); }
              if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(s - 1, 0)); }
              if (e.key === "Enter" && results[sel]) go(results[sel].to);
            }}
            placeholder="Search entities or jump to a page…"
            className="h-12 flex-1 bg-transparent text-[14px] text-white placeholder:text-ink-500 focus:outline-none"
          />
          <kbd className="kbd">esc</kbd>
        </div>
        <ul className="max-h-[50vh] overflow-y-auto p-1.5">
          {results.length === 0 && <li className="px-3 py-6 text-center text-[13px] text-ink-500">No matches</li>}
          {results.map((r, i) => (
            <li key={r.to + i}>
              <button
                onMouseEnter={() => setSel(i)}
                onClick={() => go(r.to)}
                className={cx("flex w-full items-center gap-3 rounded-lg px-3 py-2 text-start", i === sel ? "bg-white/[0.07]" : "")}
              >
                {r.kind === "entity" ? <Box className="size-4 text-aether-300" /> : <ArrowRight className="size-4 text-ink-400" />}
                <span className="flex-1 text-[13px] text-ink-100">{r.label}</span>
                <span className="font-mono text-[11px] text-ink-500">{r.sub}</span>
                {i === sel && <CornerDownLeft className="size-3.5 text-ink-400" />}
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>,
    document.body,
  );
}
