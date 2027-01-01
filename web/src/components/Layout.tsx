import {
  BellRing, Activity, Bot, FolderSync, Gavel, KanbanSquare, Laptop, PhoneCall, ShieldAlert, ArrowRightLeft, Scale, Siren, BookOpenCheck, Boxes, ChevronDown, Container, DatabaseBackup, LifeBuoy, PackageSearch, Rocket, ScanSearch, TerminalSquare, LineChart, Lightbulb, BookMarked, Code2, FileCheck2, GitPullRequestArrow, LayoutDashboard, LogOut,
  Building2, Network, Package, Plug, Puzzle, ScrollText, Search, Server, Settings, ShieldCheck, Wallet, Waypoints, Workflow, RadioTower,
} from "lucide-react";
import { useEffect, useState } from "react";
import { NavLink, Navigate, Outlet, useNavigate } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { ExtraBanner } from "./Authority";
import { LanguageSwitch, useI18n } from "@/lib/i18n";
import { LiveProvider, useLive } from "@/lib/live";
import { useOrg } from "@/lib/org";
import type { Meta, Attention } from "@/lib/types";
import { CommandPalette } from "./CommandPalette";
import { Logo } from "./Logo";
import { NotificationBell } from "./NotificationBell";
import { cx } from "./ui";
import { visibleNav } from "./navFilter";

const nav = [
  { section: "Operate", items: [
    { to: "", label: "Command Center", icon: LayoutDashboard, end: true , perm: "org:read" },
    { to: "attention", label: "Needs attention", icon: BellRing, badge: "approvals" as const , perm: "org:read" },
    { to: "changes", label: "Changes", icon: GitPullRequestArrow , perm: "change:read" },
    { to: "work", label: "Work", icon: KanbanSquare, perm: "work:read" },
    { to: "startup", label: "Startup workspace", icon: Lightbulb , perm: "project:read" },
    { to: "environments", label: "Environments", icon: Container , perm: "environment:read" },
    { to: "delivery", label: "Delivery", icon: Rocket , perm: "delivery:read" },
    { to: "quality", label: "Code quality", icon: ScanSearch , perm: "quality:read" },
    { to: "remote", label: "Remote access", icon: TerminalSquare , perm: "remote:read" },
    { to: "forecasts", label: "Forecasts", icon: LineChart , perm: "ops:read" },
    { to: "memory", label: "Engineering memory", icon: BookMarked , perm: "memory:read" },
    { to: "developer", label: "Developer portal", icon: Code2 , perm: "devportal:read" },
    { to: "workspaces", label: "Workspaces", icon: Laptop, perm: "devportal:read" },
    { to: "ai", label: "AI gateway", icon: Bot, perm: "ai:read" },
    { to: "workflows", label: "Workflows", icon: Workflow , perm: "workflow:read" },
  ] },
  { section: "Build", items: [
    { to: "blueprints", label: "Blueprints", icon: Package , perm: "blueprint:read" },
    { to: "resources", label: "Resources", icon: Server , perm: "resource:read" },
    { to: "provider-workspace", label: "Provider workspace", icon: Building2 , perm: "resource:read" },
    { to: "costs", label: "Costs & Budgets", icon: Wallet , perm: "cost:read" },
    { to: "backups", label: "Backups & Recovery", icon: DatabaseBackup , perm: "backup:read" },
    { to: "disaster-recovery", label: "Disaster Recovery", icon: LifeBuoy , perm: "backup:read" },
    { to: "failover", label: "Failover", icon: ShieldAlert, perm: "backup:read" },
    { to: "migrations", label: "Data Migrations", icon: ArrowRightLeft , perm: "migration:read" },
    { to: "transfers", label: "Transfers", icon: FolderSync, perm: "transfer:read" },
    { to: "incidents", label: "Incidents & Reliability", icon: Siren , perm: "ops:read" },
    { to: "on-call", label: "On-call & Runbooks", icon: PhoneCall, perm: "ops:read" },
    { to: "compliance", label: "Compliance", icon: Scale , perm: "compliance:read" },
    { to: "supply-chain", label: "Supply Chain", icon: PackageSearch , perm: "supplychain:read" },
  ] },
  { section: "Understand", items: [
    { to: "graph", label: "Resource Graph", icon: Network , perm: "inventory:read" },
    { to: "inventory", label: "Inventory", icon: Boxes , perm: "inventory:read" },
    { to: "lineage", label: "Lineage", icon: Waypoints, perm: "data:read" },
    { to: "connections", label: "Connections", icon: Plug , perm: "connection:read" },
    { to: "governance", label: "Governance", icon: ShieldCheck , perm: "inventory:read" },
    { to: "policies", label: "Change policies", icon: Gavel, perm: "policy:simulate" },
  ] },
  { section: "Trust", items: [
    { to: "evidence", label: "Evidence", icon: FileCheck2 , perm: "evidence:read" },
    { to: "audit", label: "Audit Log", icon: ScrollText , perm: "audit:read" },
  ] },
  { section: "Platform", items: [
    { to: "providers", label: "Providers", icon: Puzzle , perm: "org:read" },
    { to: "edge-agents", label: "Edge agents", icon: RadioTower, perm: "org:admin" },
    { to: "extensions", label: "Extension pages", icon: Puzzle , perm: "ext:read" },
    { to: "catalog", label: "Capability Catalog", icon: BookOpenCheck , perm: "org:read" },
    { to: "settings", label: "Settings", icon: Settings , perm: "org:read" },
  ] },
];

export function Layout() {
  const { slug, org, base } = useOrg();
  const { me } = useAuth();
  if (me && !org) {
    const first = me.orgs[0];
    return first ? <Navigate to={`/orgs/${first.slug}`} replace /> : <div className="p-10 text-ink-300">You are not a member of any organization.</div>;
  }
  return (
    <LiveProvider org={slug}>
      <Shell base={base} />
    </LiveProvider>
  );
}

function Shell({ base }: { base: string }) {
  const { slug, org } = useOrg();
  const { me, logout, can } = useAuth();
  const { t, num } = useI18n();
  const navigate = useNavigate();
  const [palette, setPalette] = useState(false);
  const meta = useQuery({ queryKey: ["meta"], queryFn: () => api.get<Meta>("/meta"), staleTime: 300_000 });
  const attention = useQuery({ queryKey: [slug, "attention"], queryFn: () => api.get<Attention>(`/orgs/${slug}/attention`), refetchInterval: 30_000 });
  const approvals = attention.data?.decide ?? 0;

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((v) => !v);
      }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);

  return (
    <div className="aurora flex min-h-dvh">
      <aside className="sticky top-0 hidden h-dvh w-60 shrink-0 flex-col border-e border-white/[0.05] bg-ink-950/60 backdrop-blur-xl lg:flex">
        <div className="flex h-14 items-center gap-2.5 px-4">
          <Logo className="size-7" />
          <div className="leading-tight">
            <div className="text-[13px] font-semibold tracking-[0.18em] text-white">AETHERION</div>
            <div className="text-[10px] uppercase tracking-wider text-ink-500">{meta.data?.stage ?? "control plane"}</div>
          </div>
        </div>
        <OrgSwitcher />
        <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
          {visibleNav(nav, (p) => can(org?.id, p)).map((s) => (
            <div key={s.section}>
              <div className="mb-1.5 px-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-500">{t(s.section)}</div>
              <ul className="space-y-0.5">
                {s.items.map((it) => (
                  <li key={it.to}>
                    <NavLink
                      to={it.to ? `${base}/${it.to}` : base}
                      end={"end" in it ? it.end : false}
                      className={({ isActive }) =>
                        cx(
                          "group relative flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-[13px] transition",
                          isActive ? "bg-white/[0.07] text-white" : "text-ink-300 hover:bg-white/[0.04] hover:text-ink-100",
                        )
                      }
                    >
                      {({ isActive }) => (
                        <>
                          {isActive && <span className="absolute inset-y-1.5 start-0 w-0.5 rounded-full bg-gradient-to-b from-aether-300 to-nebula-400" />}
                          <it.icon className={cx("size-4", isActive ? "text-aether-300" : "text-ink-400 group-hover:text-ink-200")} />
                          <span className="flex-1">{t(it.label)}</span>
                          {"badge" in it && approvals > 0 && (
                            <span className="rounded-full bg-amber-400/15 px-1.5 text-[10px] font-semibold tabular-nums text-amber-300 ring-1 ring-amber-400/30">{num(approvals)}</span>
                          )}
                        </>
                      )}
                    </NavLink>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        <div className="border-t border-white/[0.05] p-3">
          <div className="flex items-center gap-2.5 rounded-lg px-2 py-1.5">
            <div className="grid size-7 place-items-center rounded-full bg-gradient-to-br from-aether-400 to-nebula-500 text-[11px] font-bold text-ink-950">
              {(me?.user.display_name || me?.user.email || "?").slice(0, 1).toUpperCase()}
            </div>
            <div className="min-w-0 flex-1 leading-tight">
              <div className="truncate text-[12px] font-medium text-ink-100">{me?.user.display_name || me?.user.email}</div>
              <div className="truncate text-[11px] text-ink-500">{org?.role}</div>
            </div>
            <button
              title={t("Sign out")}
              aria-label={t("Sign out")}
              className="rounded-md p-1.5 text-ink-400 hover:bg-white/10 hover:text-white"
              onClick={async () => {
                await logout();
                navigate("/login");
              }}
            >
              <LogOut className="size-4" />
            </button>
          </div>
          <div className="mt-2 px-2 font-mono text-[10px] text-ink-600">
            v{meta.data?.version} · {meta.data?.cell_id}
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-white/[0.05] bg-ink-950/60 px-4 backdrop-blur-xl lg:px-8">
          <div className="flex items-center gap-2 lg:hidden">
            <Logo className="size-6" />
            <span className="text-xs font-semibold tracking-[0.18em]">AETHERION</span>
          </div>
          <button
            onClick={() => setPalette(true)}
            className="ms-auto flex h-8 w-full max-w-sm items-center gap-2 rounded-lg border border-white/[0.07] bg-white/[0.03] px-3 text-start text-[12.5px] text-ink-400 transition hover:border-white/15 lg:ms-0"
          >
            <Search className="size-3.5" />
            <span className="flex-1">{t("Search entities, jump to…")}</span>
            <kbd className="kbd">⌘K</kbd>
          </button>
          <div className="ms-auto flex items-center gap-3">
            {meta.data && !meta.data.ai_enabled && (
              <span className="hidden text-[11px] text-ink-500 md:inline" title="AI is optional and disabled; every feature works without it">{t("AI off")}</span>
            )}
            <LanguageSwitch />
            <NotificationBell />
            <LiveIndicator />
          </div>
        </header>
        <main className="grid-bg flex-1 px-4 py-6 lg:px-8">
          <div className="mx-auto max-w-[1440px]">
            <ExtraBanner />
            <Outlet />
          </div>
        </main>
      </div>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
    </div>
  );
}

function LiveIndicator() {
  const { state, events } = useLive();
  const { t } = useI18n();
  const color = state === "live" ? "bg-emerald-400" : state === "connecting" ? "bg-amber-400" : "bg-rose-400";
  return (
    <div className="flex items-center gap-2 rounded-full border border-white/[0.07] bg-white/[0.03] px-2.5 py-1 text-[11px] text-ink-300" title={`${events.length} events this session`}>
      <span className="relative flex size-2">
        {state === "live" && <span className={cx("absolute inline-flex size-full animate-ping rounded-full opacity-60", color)} />}
        <span className={cx("relative inline-flex size-2 rounded-full", color)} />
      </span>
      <Activity className="size-3 text-ink-400" />
      {t(state === "live" ? "Live" : state === "connecting" ? "Connecting" : "Offline")}
    </div>
  );
}

function OrgSwitcher() {
  const { me } = useAuth();
  const { org } = useOrg();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  return (
    <div className="relative px-3">
      <button
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-2 rounded-lg border border-white/[0.07] bg-white/[0.03] px-2.5 py-2 text-start hover:border-white/15"
      >
        <div className="grid size-6 place-items-center rounded-md bg-gradient-to-br from-nebula-400/30 to-aether-400/30 text-[11px] font-bold text-white">
          {org?.name.slice(0, 1)}
        </div>
        <div className="min-w-0 flex-1 leading-tight">
          <div className="truncate text-[12.5px] font-medium text-ink-100">{org?.name}</div>
          <div className="truncate font-mono text-[10px] text-ink-500">{org?.slug} · {org?.cell_id}</div>
        </div>
        <ChevronDown className="size-3.5 text-ink-400" />
      </button>
      {open && (
        <div className="panel absolute inset-x-3 top-full z-40 mt-1 bg-ink-850 p-1">
          {me?.orgs.map((o) => (
            <button
              key={o.id}
              onClick={() => {
                setOpen(false);
                navigate(`/orgs/${o.slug}`);
              }}
              className={cx("flex w-full items-center justify-between rounded-md px-2 py-1.5 text-start text-[12.5px] hover:bg-white/[0.06]", o.id === org?.id && "text-aether-300")}
            >
              {o.name}
              <span className="text-[10px] text-ink-500">{o.role}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
