import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, CheckCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import type { ActivityItem, AppNotification } from "@/lib/types";
import { cx, MoreButton } from "./ui";

/** Personal inbox plus the organisation activity feed (CAP-ADM-003). */
export function NotificationBell() {
  const { slug, base } = useOrg();
  const qc = useQueryClient();
  const nav = useNavigate();
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<"inbox" | "activity">("inbox");
  const ref = useRef<HTMLDivElement>(null);
  const inbox = usePaged<{ items: AppNotification[]; unread: number }>([slug, "notifications"], `${base}/notifications`, { refetch: 30_000, enabled: !!slug, size: 30 });
  const feed = useQuery({
    queryKey: [slug, "activity"],
    queryFn: () => api.get<{ items: ActivityItem[] }>(`${base}/activity?limit=30`),
    enabled: open && tab === "activity",
  });
  const readAll = useMutation({
    mutationFn: () => api.post(`${base}/notifications/read-all`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: [slug, "notifications"] }),
  });
  const readOne = useMutation({
    mutationFn: (id: string) => api.post(`${base}/notifications/${id}/read`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: [slug, "notifications"] }),
  });
  useEffect(() => {
    const h = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", h);
    return () => document.removeEventListener("mousedown", h);
  }, []);
  const unread = inbox.data?.unread ?? 0;
  return (
    <div ref={ref} className="relative">
      <button aria-label={unread ? `Notifications: ${unread > 99 ? "99+" : unread} unread` : "Notifications"} onClick={() => setOpen(!open)}
        className="relative grid size-8 place-items-center rounded-lg border border-white/[0.07] bg-white/[0.03] text-ink-300 transition hover:border-white/15 hover:text-ink-100">
        <Bell className="size-4" />
        {unread > 0 && <span className="absolute -end-1 -top-1 grid h-4 min-w-4 place-items-center rounded-full bg-violet-500 px-1 text-[10px] font-semibold text-white">{unread > 99 ? "99+" : unread}</span>}
      </button>
      {open && (
        <div className="absolute end-0 top-10 z-40 w-[380px] overflow-hidden rounded-xl border border-white/10 bg-ink-900/95 shadow-2xl backdrop-blur-xl">
          <div className="flex items-center gap-1 border-b border-white/[0.06] px-2 py-1.5">
            {(["inbox", "activity"] as const).map((t) => (
              <button key={t} onClick={() => setTab(t)} className={cx("rounded-md px-2.5 py-1 text-[12px] capitalize", tab === t ? "bg-white/[0.08] text-ink-100" : "text-ink-400 hover:text-ink-200")}>{t === "inbox" ? `Inbox${unread ? ` · ${unread}` : ""}` : "Activity"}</button>
            ))}
            {tab === "inbox" && unread > 0 && (
              <button onClick={() => readAll.mutate()} className="ms-auto flex items-center gap-1 rounded-md px-2 py-1 text-[11.5px] text-ink-400 hover:text-ink-100"><CheckCheck className="size-3.5" />Mark all read</button>
            )}
          </div>
          <div className="max-h-[420px] overflow-y-auto">
            {tab === "inbox" ? (
              (inbox.data?.items ?? []).length === 0 ? <p className="p-6 text-center text-[12.5px] text-ink-500">Nothing yet. Approvals, finished changes and environment events land here.</p> :
              inbox.data!.items.map((n) => (
                <button key={n.id} onClick={() => { if (!n.read_at) readOne.mutate(n.id); setOpen(false); nav(`/orgs/${slug}/${n.link}`); }}
                  className="flex w-full gap-2.5 border-b border-white/[0.04] px-3 py-2.5 text-start hover:bg-white/[0.03]">
                  <span className={cx("mt-1.5 size-1.5 shrink-0 rounded-full", n.read_at ? "bg-transparent" : "bg-violet-400")} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[12.5px] text-ink-100">{n.title}</span>
                    {n.body && <span className="block truncate text-[11.5px] text-ink-500">{n.body}</span>}
                    <span className="block text-[10.5px] text-ink-600">{timeAgo(n.created_at)}</span>
                  </span>
                </button>
              )).concat(<MoreButton key="more" q={inbox} />)
            ) : (
              (feed.data?.items ?? []).map((a) => (
                <div key={a.seq} className="border-b border-white/[0.04] px-3 py-2">
                  <div className="flex items-center gap-2 text-[12px]"><span className="font-mono text-violet-300">{a.action}</span><span className="ms-auto text-[10.5px] text-ink-600">{timeAgo(a.at)}</span></div>
                  <div className="truncate text-[11.5px] text-ink-500">{a.actor} · {a.target}</div>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
