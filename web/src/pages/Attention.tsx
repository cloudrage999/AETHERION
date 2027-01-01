import { useQuery } from "@tanstack/react-query";
import { BellRing, CheckCircle2 } from "lucide-react";
import { Link } from "react-router";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { useOrg } from "@/lib/org";
import type { Attention, AttentionGroup } from "@/lib/types";
import { Badge, Card, Empty, ErrorBox, PageHeader, Spinner } from "@/components/ui";

const kinds = [
  { id: "decide", label: "Your decisions", tone: "warning" },
  { id: "fix", label: "Failed or uncertain", tone: "danger" },
  { id: "waiting", label: "Waiting for others", tone: "neutral" },
] as const;

function useAttention() {
  const { slug } = useOrg();
  return useQuery({ queryKey: [slug, "attention"], queryFn: () => api.get<Attention>(`/orgs/${slug}/attention`), refetchInterval: 30_000 });
}

function Items({ groups, max }: { groups: AttentionGroup[]; max?: number }) {
  const { base } = useOrg();
  return (
    <ul className="divide-y divide-white/[0.04]">
      {groups.map((g) => {
        const shown = max ? g.items.slice(0, max) : g.items;
        return (
          <li key={g.kind + g.source} className="px-5 py-3">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-500">{g.label} · {g.total}</div>
            <ul className="mt-1">
              {shown.map((i) => (
                <li key={i.id}>
                  <Link to={`${base}/${i.link}`} className="-mx-2 flex items-baseline gap-3 rounded-md px-2 py-1 hover:bg-white/[0.04]">
                    <span className="min-w-0 flex-1">
                      <span className="text-[13px] font-medium text-ink-100">{i.title}</span>
                      {i.detail && <span className="ms-2 break-words text-[12px] text-ink-400">{i.detail}</span>}
                    </span>
                    <span className="shrink-0 text-[11px] text-ink-500">{timeAgo(i.since)}</span>
                  </Link>
                </li>
              ))}
            </ul>
            {g.total > shown.length && <div className="mt-1 text-[11.5px] text-ink-500">and {g.total - shown.length} more</div>}
          </li>
        );
      })}
    </ul>
  );
}

/** The command center's short version: decisions and failures, the oldest two of each kind. */
export function AttentionCard() {
  const { base } = useOrg();
  const { t } = useI18n();
  const q = useAttention();
  if (q.error) return <ErrorBox error={q.error} />;
  const groups = q.data?.groups.filter((g) => g.kind !== "waiting") ?? [];
  if (!q.data || groups.length === 0) return null;
  return (
    <Card title={<span className="inline-flex items-center gap-2"><BellRing className="size-4 text-amber-300" />{t("Needs attention")}</span>}
      actions={<Link to={`${base}/attention`} className="text-xs text-aether-300 hover:underline">{t("View all")}</Link>} bodyClass="p-0">
      <Items groups={groups} max={2} />
    </Card>
  );
}

export default function AttentionPage() {
  const { t, num } = useI18n();
  const q = useAttention();
  return (
    <div className="space-y-6">
      <PageHeader icon={<BellRing className="size-5" />} title={t("Needs attention")} subtitle={t("What waits for you, what went wrong, and what others still have to decide.")} />
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : q.data.groups.length === 0 ? (
        <Card><Empty icon={<CheckCircle2 className="size-5" />} title={t("Nothing needs your attention")} /></Card>
      ) : kinds.map((k) => {
        const groups = q.data.groups.filter((g) => g.kind === k.id);
        return groups.length > 0 && (
          <Card key={k.id} title={t(k.label)} actions={<Badge tone={k.tone}>{num(q.data[k.id])}</Badge>} bodyClass="p-0"><Items groups={groups} /></Card>
        );
      })}
    </div>
  );
}
