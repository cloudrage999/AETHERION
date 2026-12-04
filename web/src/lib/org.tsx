import { useParams } from "react-router";
import { useAuth } from "./auth";
import type { Org } from "./types";

/** Current organisation from the :org route segment. */
export function useOrg(): { slug: string; org: Org | undefined; base: string; can: (perm: string) => boolean } {
  const { org: slug = "" } = useParams();
  const { me, can } = useAuth();
  const org = me?.orgs.find((o) => o.slug === slug);
  return { slug, org, base: `/orgs/${encodeURIComponent(slug)}`, can: (p) => can(org?.id, p) };
}
