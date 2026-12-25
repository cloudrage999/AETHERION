import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { login } from "./helpers";

// CAP-UXW-005: automated WCAG 2.2 A/AA checks (axe-core) on the console's main views.
const pages = ["", "inventory", "graph", "connections", "changes", "migrations", "governance", "costs", "evidence", "audit", "environments", "resources", "catalog", "providers", "settings"];

test("console views have no WCAG 2.2 A/AA violations", async ({ page }) => {
  test.setTimeout(300_000);
  await login(page);
  const report: string[] = [];
  for (const p of pages) {
    await page.goto(`/orgs/acme/${p}`);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.locator(".animate-spin")).toHaveCount(0, { timeout: 20_000 });
    // Live notifications from other tests' changes can slide over the page mid-scan; they are
    // checked on their own, not as part of each view.
    await page.addStyleTag({ content: "[data-sonner-toaster]{display:none!important}" });
    const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    for (const v of r.violations) report.push(`/${p}: ${v.id} (${v.impact}) x${v.nodes.length}: ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(" | ")}`);
  }
  // The login page too.
  await page.context().clearCookies();
  await page.evaluate(() => { localStorage.clear(); sessionStorage.clear(); });
  await page.goto("/login");
  await expect(page.getByRole("button", { name: /sign in/i })).toBeVisible();
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  for (const v of r.violations) report.push(`/login: ${v.id} (${v.impact}) x${v.nodes.length}: ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(" | ")}`);
  expect(report, report.join("\n")).toEqual([]);
});
