// Role-aware navigation (CAP-CMD-002): a section or item is shown only when the caller holds
// the permission its page needs, so people do not land on pages that would answer 403.
export type NavItem = { to: string; perm?: string };
export type NavSection<T extends NavItem> = { section: string; items: T[] };

export function visibleNav<T extends NavItem>(nav: NavSection<T>[], can: (perm: string) => boolean): NavSection<T>[] {
  return nav
    .map((s) => ({ ...s, items: s.items.filter((it) => !it.perm || can(it.perm)) }))
    .filter((s) => s.items.length > 0);
}
