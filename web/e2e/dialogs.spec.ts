import { expect, test } from "@playwright/test";
import { login, watchErrors } from "./helpers";

const pages = ["", "attention", "changes", "inventory", "governance", "costs", "backups", "migrations", "incidents", "compliance", "disaster-recovery",
  "supply-chain", "delivery", "startup", "quality", "remote", "forecasts", "memory", "developer", "connections", "blueprints", "environments", "resources",
  "extensions", "settings", "workflows", "evidence", "audit", "providers", "catalog", "graph",
  "work", "on-call", "policies", "transfers", "failover", "workspaces", "ai"];

// Every form that a page offers opens without breaking the page. Nothing is submitted.
test("the forms of every page open", async ({ page }) => {
  test.setTimeout(240_000);
  const errors = watchErrors(page);
  await login(page);
  let opened = 0;
  for (const path of pages) {
    await page.goto(`/orgs/acme/${path}`);
    await expect(page.getByRole("heading", { level: 1 }), path).toBeVisible();
    await expect(page.locator(".animate-spin")).toHaveCount(0, { timeout: 20_000 });
    const openers = page.locator("main").getByRole("button", { name: /^(Add|New|Create|Request|Onboard|Register|Invite|Start a|Record|Define|Set up|Plan a)\b/i });
    for (let i = 0, n = await openers.count(); i < n; i++) {
      const b = openers.nth(i);
      if (!(await b.isVisible()) || !(await b.isEnabled()) || (await b.getAttribute("type")) === "submit") continue;
      const label = `${path}: ${await b.innerText()}`;
      await b.click();
      const dialog = page.getByRole("dialog");
      if (await dialog.first().waitFor({ timeout: 1_500 }).then(() => true, () => false)) {
        await expect(dialog.locator(".animate-spin"), label).toHaveCount(0, { timeout: 20_000 });
        opened++;
        await page.keyboard.press("Escape");
        await expect(dialog, label).toHaveCount(0);
      }
      expect(errors, label).toEqual([]);
    }
  }
  expect(opened).toBeGreaterThan(5);
});

test("a new connection can be tested before it is added", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await page.goto("/orgs/acme/connections");
  await page.getByRole("button", { name: "Add connection" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: /simulated/i }).first().click();
  await dialog.getByRole("button", { name: "Continue" }).click();
  await dialog.getByLabel("Name", { exact: true }).fill(`tested ${Date.now()}`);
  await dialog.getByRole("button", { name: "Continue" }).click();
  await dialog.getByRole("button", { name: "Test connection" }).click();
  await expect(dialog.getByText("Reached it and signed in")).toBeVisible({ timeout: 30_000 });
  await dialog.getByRole("button", { name: "Create connection" }).click();
  await expect(dialog).toHaveCount(0);
  expect(errors).toEqual([]);
});
