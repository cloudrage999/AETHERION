import { expect, test } from "@playwright/test";
import { login, watchErrors } from "./helpers";

// CAP-CMD-001: the Command Center shows platform, inventory and change health from live data.
test("command center shows live platform, inventory and change health", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Command Center");
  // The demo connection is discovered by the real worker; the counters follow.
  const entities = page.locator("a", { hasText: "Entities" }).first();
  await expect(async () => {
    await page.reload();
    const n = parseInt((await entities.innerText()).replace(/\D+/g, " ").trim().split(" ")[0] || "0", 10);
    expect(n).toBeGreaterThan(0);
  }).toPass({ timeout: 60_000 });
  for (const label of ["Relationships", "Connections", "Awaiting approval", "Verified changes", "Unsuccessful"]) {
    await expect(page.locator("a", { hasText: label }).first()).toBeVisible();
  }
  await expect(page.getByText("Recent changes")).toBeVisible();
  // Each counter links to its view.
  await entities.click();
  await expect(page).toHaveURL(/\/inventory/);
  expect(errors).toEqual([]);
});

// CAP-UXW-001: every view of the enterprise workspace loads without errors.
const views: [string, RegExp][] = [
  ["", /Command Center/], ["inventory", /Inventory/i], ["graph", /graph/i], ["connections", /Connections/i],
  ["changes", /Changes/i], ["attention", /Needs attention/i], ["migrations", /Migration/i], ["governance", /Governance/i], ["costs", /Cost/i],
  ["evidence", /Evidence/i], ["audit", /Audit/i], ["compliance", /Compliance/i], ["environments", /Environments/i],
  ["blueprints", /Blueprints/i], ["resources", /Resources/i], ["catalog", /Catalog/i], ["providers", /Providers/i], ["settings", /Settings/i],
];

test("enterprise workspace views load without errors", async ({ page }) => {
  test.setTimeout(240_000);
  const errors = watchErrors(page);
  await login(page);
  for (const [path, heading] of views) {
    await page.goto(`/orgs/acme/${path}`);
    await expect(page.getByRole("heading", { level: 1 }), path).toContainText(heading);
    // The console holds a live event stream open, so "network idle" never comes: wait for
    // loading spinners to clear instead.
    await expect(page.locator(".animate-spin")).toHaveCount(0, { timeout: 20_000 });
    await expect(page.getByRole("alert"), `error shown on /${path}`).toHaveCount(0);
  }
  expect(errors).toEqual([]);
});

// CAP-INF-016: topology (graph) and inventory views of discovered infrastructure.
test("topology and inventory views show discovered infrastructure", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await page.goto("/orgs/acme/inventory");
  await expect(page.locator("table tbody tr").first()).toBeVisible({ timeout: 60_000 });
  const rows = await page.locator("table tbody tr").count();
  expect(rows).toBeGreaterThan(1);
  await page.goto("/orgs/acme/graph");
  await expect(page.locator(".react-flow__node").first()).toBeVisible({ timeout: 30_000 });
  expect(await page.locator(".react-flow__node").count()).toBeGreaterThan(1);
  expect(await page.locator(".react-flow__edge").count()).toBeGreaterThan(0);
  // Selecting a node opens its entity.
  await page.locator(".react-flow__node").first().click();
  expect(errors).toEqual([]);
});

// CAP-RPF-001: the three-step resource onboarding wizard creates a resource with its rights.
test("resource onboarding wizard", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await page.goto("/orgs/acme/resources");
  await page.getByRole("button", { name: "Onboard resource" }).click();
  const dlg = page.getByRole("dialog");
  for (const step of ["What", "Who provides it", "Who holds which rights"]) {
    await expect(dlg.locator("div.mb-2", { hasText: step }).first()).toBeVisible();
  }
  const onboard = dlg.getByRole("button", { name: "Onboard" });
  await expect(onboard).toBeDisabled(); // nothing is assumed
  await dlg.getByLabel("Name", { exact: true }).fill("lab-cluster");
  await dlg.getByLabel("Owner (party)", { exact: true }).fill("Acme Research");
  await dlg.getByLabel("IP", { exact: true }).fill("customer");
  await dlg.getByLabel("Data", { exact: true }).fill("customer");
  await expect(onboard).toBeDisabled();
  await dlg.getByLabel("Infrastructure", { exact: true }).fill("Acme Research");
  await onboard.click();
  await expect(page).toHaveURL(/\/resources\/[0-9a-f-]{36}/);
  await expect(page.getByText("lab-cluster").first()).toBeVisible();
  await expect(page.getByText("Acme Research").first()).toBeVisible();
  expect(errors).toEqual([]);
});
