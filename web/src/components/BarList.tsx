import { cx } from "./ui";

/**
 * Horizontal magnitude bars for one series (no legend needed: the card title
 * names it). Single hue, thin marks with 4px rounded data ends, value labels in
 * text ink, and a native tooltip per row as the hover layer.
 */
export function BarList({ rows, format = (n) => n.toLocaleString(), onSelect }: { rows: { label: string; value: number; extra?: React.ReactNode; icon?: React.ReactNode }[]; format?: (n: number) => string; onSelect?: (label: string) => void }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="space-y-2.5" role="table" aria-label="bar list">
      {rows.map((r) => (
        <li key={r.label} role="row" title={`${r.label}: ${format(r.value)}`}>
          <button type="button" disabled={!onSelect} onClick={() => onSelect?.(r.label)} className={cx("group w-full text-left", onSelect && "cursor-pointer")}>
            <div className="mb-1 flex items-center justify-between gap-3 text-[12.5px]">
              <span className="flex min-w-0 items-center gap-2 truncate text-ink-200 group-hover:text-white">
                {r.icon}
                <span className="truncate font-mono text-[12px]">{r.label}</span>
              </span>
              <span className="flex shrink-0 items-center gap-3 tabular-nums text-ink-300">
                {r.extra}
                {format(r.value)}
              </span>
            </div>
            <div className="h-1.5 rounded-full bg-white/[0.05]">
              <div className="h-full rounded-[4px] bg-aether-400/80 transition-all group-hover:bg-aether-300" style={{ width: `${(r.value / max) * 100}%` }} />
            </div>
          </button>
        </li>
      ))}
    </ul>
  );
}
