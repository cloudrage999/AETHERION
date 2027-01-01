import { clsx } from "clsx";
import { Check, Copy, FlaskConical, Loader2 } from "lucide-react";
import { useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { humanize } from "@/lib/format";

export const cx = clsx;

type Variant = "primary" | "secondary" | "ghost" | "danger" | "success";
export function Button({
  variant = "secondary", size = "md", loading, icon, className, children, ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: "sm" | "md"; loading?: boolean; icon?: ReactNode }) {
  return (
    <button
      {...rest}
      disabled={rest.disabled || loading}
      className={cx(
        "inline-flex select-none items-center justify-center gap-2 rounded-lg font-medium transition-all disabled:cursor-not-allowed disabled:opacity-50",
        size === "sm" ? "h-7 px-2.5 text-xs" : "h-9 px-3.5 text-[13px]",
        variant === "primary" && "bg-gradient-to-b from-aether-400 to-aether-500 text-ink-950 shadow-[0_0_0_1px_rgb(34_211_238/0.4),0_8px_24px_-8px_rgb(34_211_238/0.6)] hover:brightness-110",
        variant === "secondary" && "border border-white/10 bg-white/[0.04] text-ink-100 hover:border-white/20 hover:bg-white/[0.08]",
        variant === "ghost" && "text-ink-300 hover:bg-white/[0.06] hover:text-ink-100",
        variant === "danger" && "border border-rose-500/30 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20",
        variant === "success" && "border border-emerald-500/30 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25",
        className,
      )}
    >
      {loading ? <Loader2 className="size-3.5 animate-spin" /> : icon}
      {children}
    </button>
  );
}

type Tone = "neutral" | "info" | "success" | "warning" | "danger" | "violet";
const toneCls: Record<Tone, string> = {
  neutral: "bg-white/[0.05] text-ink-300 ring-white/10",
  info: "bg-aether-400/10 text-aether-300 ring-aether-400/25",
  success: "bg-emerald-400/10 text-emerald-300 ring-emerald-400/25",
  warning: "bg-amber-400/10 text-amber-300 ring-amber-400/25",
  danger: "bg-rose-400/10 text-rose-300 ring-rose-400/25",
  violet: "bg-nebula-400/10 text-nebula-300 ring-nebula-400/25",
};
export function Badge({ tone = "neutral", children, dot, className, title }: { tone?: Tone; children: ReactNode; dot?: boolean; className?: string; title?: string }) {
  return (
    <span title={title} className={cx("inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset", toneCls[tone], className)}>
      {dot && <span className="size-1.5 rounded-full bg-current" />}
      {children}
    </span>
  );
}

const statusTone: Record<string, Tone> = {
  succeeded: "success", verified: "success", connected: "success", active: "success", success: "success", allow: "success", completed: "success",
  awaiting_approval: "warning", require_approval: "warning", inconclusive: "warning", missing: "warning", pending: "neutral", queued: "neutral",
  planning: "info", approved: "info", executing: "info", executed: "info", verifying: "info", running: "info", leased: "info", discovering: "info",
  failed: "danger", verification_failed: "danger", policy_denied: "danger", deny: "danger", rejected: "danger", error: "danger", denied: "danger", dead: "danger",
  cancelled: "neutral",
  partially_applied: "warning",
  ready: "success", applied: "success", torn_down: "neutral", published: "success", draft: "warning", retired: "neutral",
  available: "success", fully_allocated: "warning", unhealthy: "danger", reclaiming: "warning", reclaimed: "neutral", requested: "warning", expired: "neutral", passed: "success",
  provisioning: "info", upgrading: "info", in_progress: "info", superseded: "neutral", applying: "info", tearing_down: "info", teardown_failed: "danger", skipped: "neutral", retained: "warning",
  triggered: "danger", acknowledged: "warning", mitigated: "info", resolved: "success", closed: "neutral", firing: "danger", suppressed: "neutral", healthy: "success", degraded: "warning", down: "danger", fast_burn: "danger", burning: "warning", exhausted: "danger", ok: "success", no_data: "neutral", in_review: "warning", done: "success", open: "warning",
};
const liveStatuses = new Set(["planning", "executing", "executed", "verifying", "running", "leased", "discovering", "provisioning", "upgrading", "in_progress", "applying", "tearing_down"]);
export function StatusBadge({ status }: { status?: string | null }) {
  const s = status ?? "unknown";
  return (
    <Badge tone={statusTone[s] ?? "neutral"} dot>
      <span className={cx(liveStatuses.has(s) && "animate-pulse")}>{humanize(s)}</span>
    </Badge>
  );
}

const riskTone: Record<string, Tone> = { low: "success", medium: "warning", high: "danger", critical: "danger" };
export function RiskBadge({ level }: { level?: string | null }) {
  if (!level) return <span className="text-ink-500">—</span>;
  return <Badge tone={riskTone[level] ?? "neutral"}>{level} risk</Badge>;
}

export function SimulatedBadge({ className }: { className?: string }) {
  return (
    <Badge tone="violet" className={className} title="Simulated provider: no real system is discovered or changed">
      <FlaskConical className="size-3" /> Simulated
    </Badge>
  );
}

export function Card({ title, actions, children, className, bodyClass, subtitle }: { title?: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClass?: string }) {
  return (
    <section className={cx("panel animate-fade-in", className)}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 border-b border-white/[0.05] px-4 py-3">
          <div className="min-w-0">
            <h3 className="truncate text-[13px] font-semibold text-ink-100">{title}</h3>
            {subtitle && <p className="mt-0.5 truncate text-xs text-ink-400">{subtitle}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={cx(bodyClass ?? "p-4")}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, actions, icon }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="flex items-center gap-3">
        {icon && <div className="grid size-10 place-items-center rounded-xl border border-white/10 bg-gradient-to-br from-aether-400/15 to-nebula-400/15 text-aether-300">{icon}</div>}
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-white">{title}</h1>
          {subtitle && <p className="mt-0.5 text-[13px] text-ink-400">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Stat({ label, value, hint, icon, tone = "info", to }: { label: string; value: ReactNode; hint?: ReactNode; icon?: ReactNode; tone?: "info" | "violet" | "success" | "warning" | "danger"; to?: string }) {
  const glow = { info: "from-aether-400/20", violet: "from-nebula-400/20", success: "from-emerald-400/20", warning: "from-amber-400/20", danger: "from-rose-400/20" }[tone];
  const inner = (
    <div className={cx("panel panel-hover relative overflow-hidden p-4", to && "cursor-pointer")}>
      <div className={cx("pointer-events-none absolute -end-8 -top-8 size-28 rounded-full bg-gradient-to-br to-transparent blur-2xl", glow)} />
      <div className="flex items-center justify-between">
        <span className="text-[11px] font-medium uppercase tracking-wider text-ink-400">{label}</span>
        <span className="text-ink-400">{icon}</span>
      </div>
      <div className="mt-2 text-2xl font-semibold tabular-nums tracking-tight text-white">{value}</div>
      {hint && <div className="mt-1 text-xs text-ink-400">{hint}</div>}
    </div>
  );
  return to ? <a href={to}>{inner}</a> : inner;
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-10 text-ink-400">
      <Loader2 className="size-4 animate-spin" /> {label ?? "Loading…"}
    </div>
  );
}

export function Empty({ icon, title, children }: { icon?: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
      {icon && <div className="mb-1 grid size-11 place-items-center rounded-xl border border-white/10 bg-white/[0.03] text-ink-400">{icon}</div>}
      <div className="font-medium text-ink-200">{title}</div>
      {children && <div className="max-w-md text-[13px] text-ink-400">{children}</div>}
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  const e = error as { message?: string; code?: string; requestId?: string };
  return (
    <div role="alert" className="rounded-lg border border-rose-500/25 bg-rose-500/[0.07] px-3 py-2.5 text-[13px] text-rose-200">
      <div className="font-medium">{e?.message ?? "Something went wrong"}</div>
      {(e?.code || e?.requestId) && (
        <div className="mt-0.5 font-mono text-[11px] text-rose-300/70">
          {e.code} {e.requestId && `· request ${e.requestId}`}
        </div>
      )}
    </div>
  );
}

export function CopyButton({ value, className }: { value: string; className?: string }) {
  const [ok, setOk] = useState(false);
  return (
    <button
      type="button"
      title="Copy"
      className={cx("inline-flex size-6 items-center justify-center rounded text-ink-400 hover:bg-white/10 hover:text-ink-100", className)}
      onClick={() => {
        void navigator.clipboard.writeText(value);
        setOk(true);
        setTimeout(() => setOk(false), 1200);
      }}
    >
      {ok ? <Check className="size-3.5 text-emerald-400" /> : <Copy className="size-3.5" />}
    </button>
  );
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <code className={cx("font-mono text-[12px] text-ink-300", className)}>{children}</code>;
}

export function Hash({ value, n = 12 }: { value: string; n?: number }) {
  return (
    <span className="inline-flex items-center gap-1">
      <span title={value}><Mono>{value.slice(0, n)}…</Mono></span>
      <CopyButton value={value} />
    </span>
  );
}

export function JsonView({ value, className }: { value: unknown; className?: string }) {
  const text = JSON.stringify(value, null, 2);
  return (
    <div className={cx("group relative", className)}>
      <pre className="max-h-[420px] overflow-auto rounded-lg border border-white/[0.06] bg-ink-950/70 p-3 text-[12px] leading-relaxed text-ink-200">{highlight(text)}</pre>
      <CopyButton value={text} className="absolute end-2 top-2 opacity-0 group-hover:opacity-100" />
    </div>
  );
}

function highlight(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  const re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let k = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    if (m[1] && m[2]) out.push(<span key={k++} className="text-aether-300">{m[1]}</span>, m[2]);
    else if (m[1]) out.push(<span key={k++} className="text-emerald-300">{m[1]}</span>);
    else if (m[3]) out.push(<span key={k++} className="text-nebula-300">{m[3]}</span>);
    else if (m[4]) out.push(<span key={k++} className="text-amber-300">{m[4]}</span>);
    last = re.lastIndex;
  }
  out.push(text.slice(last));
  return out;
}

export function KV({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(110px,max-content)_1fr] gap-x-6 gap-y-2.5">
      {items.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-[12px] text-ink-400">{k}</dt>
          <dd className="min-w-0 break-words text-[13px] text-ink-100">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { id: T; label: ReactNode; count?: number }[]; value: T; onChange: (v: T) => void }) {
  return (
    <div className="flex gap-1 rounded-lg border border-white/[0.06] bg-ink-950/50 p-1">
      {tabs.map((t) => (
        <button
          key={t.id}
          onClick={() => onChange(t.id)}
          className={cx(
            "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition",
            value === t.id ? "bg-white/[0.08] text-white shadow-sm" : "text-ink-400 hover:text-ink-200",
          )}
        >
          {t.label}
          {t.count !== undefined && <span className="rounded bg-white/10 px-1 text-[10px] tabular-nums text-ink-300">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function ConfidenceBar({ value }: { value: number }) {
  const color = value >= 0.85 ? "bg-emerald-400" : value >= 0.6 ? "bg-amber-400" : "bg-rose-400";
  return (
    <span className="inline-flex items-center gap-2" title={`confidence ${(value * 100).toFixed(0)}%`}>
      <span className="h-1.5 w-14 overflow-hidden rounded-full bg-white/10">
        <span className={cx("block h-full rounded-full", color)} style={{ width: `${Math.max(4, value * 100)}%` }} />
      </span>
      <span className="font-mono text-[11px] tabular-nums text-ink-400">{(value * 100).toFixed(0)}%</span>
    </span>
  );
}

/** Loads the next page of a list, and is not there when everything is loaded. */
export function MoreButton({ q }: { q: { hasNextPage: boolean; isFetchingNextPage: boolean; fetchNextPage: () => unknown } }) {
  if (!q.hasNextPage) return null;
  return <div className="p-3 text-center"><Button size="sm" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>Load older</Button></div>;
}
