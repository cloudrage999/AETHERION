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
