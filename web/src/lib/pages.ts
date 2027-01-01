import { useInfiniteQuery } from "@tanstack/react-query";
import { api, qs } from "./api";
import { useOrg } from "./org";
import type { Page } from "./types";

const SIZE = 100;

/** Reads a newest-first list page by page; `items` holds everything loaded so far. */
export function usePages<T extends { id: string }>(path: string, params: Record<string, string> = {}, refetchInterval?: number) {
  const { slug } = useOrg();
  const q = useInfiniteQuery({
    queryKey: [slug, path, "pages", params],
    queryFn: ({ pageParam }) => api.get<Page<T>>(`/orgs/${slug}/${path}${qs({ ...params, limit: SIZE, before: pageParam })}`),
    initialPageParam: "",
    getNextPageParam: (last) => (last.items.length < SIZE ? undefined : last.items[last.items.length - 1].id),
    refetchInterval,
  });
  return { ...q, items: q.data?.pages.flatMap((p) => p.items) ?? [] };
}

/** Like useQuery for a list answer, but read page by page: `data.items` holds everything loaded so
 * far, and the rest of `data` comes from the first page. Show a MoreButton under the list. */
export function usePaged<R extends { items: { id: string }[] }>(key: unknown[], path: string, o: { enabled?: boolean; refetch?: number; size?: number } = {}) {
  const size = o.size ?? SIZE;
  return useInfiniteQuery({
    queryKey: [...key, "paged"],
    queryFn: ({ pageParam }) => api.get<R>(`${path}${path.includes("?") ? "&" : "?"}limit=${size}${pageParam && `&before=${encodeURIComponent(pageParam)}`}`),
    initialPageParam: "",
    getNextPageParam: (last) => (last.items.length < size ? undefined : last.items[last.items.length - 1].id),
    select: (d): R => ({ ...d.pages[0], items: d.pages.flatMap((p) => p.items) }),
    enabled: o.enabled,
    refetchInterval: o.refetch,
  });
}

/** How many entries a paged list shows, with a plus sign while there are more to load. */
export const loaded = (q: { data?: { items: unknown[] }; hasNextPage: boolean }) => `${q.data?.items.length ?? 0}${q.hasNextPage ? "+" : ""}`;
