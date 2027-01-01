import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { login, watchErrors } from "./helpers";

// An update of the installation itself: planned, approved, started with a reason, and cancelled.
// The next version is not really installed here; internal/api/updates_e2e_test.go covers that part.
test("controlled update: checks, approval, a reason to start anyway, and the record", async ({ page }) => {
  const errors = watchErrors(page);
  const dialog = page.getByRole("dialog");
  await login(page);
  await page.goto("/orgs/acme/settings?tab=secrets");
  await page.getByRole("button", { name: "Plan an update" }).click();
  await dialog.getByLabel("New version").fill("v99.0.0");
  await dialog.getByLabel("Why").fill("browser test");
  await dialog.getByRole("button", { name: "Ask for approval" }).click();
  const open = page.getByRole("region", { name: "Open update" });
  await expect(open).toContainText("waits for approval");
  await expect(open.getByRole("list", { name: "Before the start" })).toContainText("no backup");

  await open.getByRole("button", { name: "Name the backup" }).click();
  await dialog.getByLabel("manifest.json").fill("not json");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog.getByRole("alert")).toContainText("not valid JSON");
  await dialog.getByLabel("manifest.json").fill(JSON.stringify({ format: "aetherion.backup/v1", created_at: new Date().toISOString().replace(/\.\d+Z/, "Z"), migrations: "0001_kernel", files: { "db.dump": "aa", "blobs.tar": "bb" } }));
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toHaveCount(0);

  await open.getByRole("button", { name: "Approve" }).click();
  await expect(open).toContainText("there is no second administrator");
  await page.addStyleTag({ content: "[data-sonner-toaster]{display:none!important}" });
  const axe = await new AxeBuilder({ page }).include("section[aria-label='Open update']").withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  expect(axe.violations.map((v) => v.id)).toEqual([]);

  // The backup belongs to another database, so a reason is needed.
  await open.getByRole("button", { name: "Start anyway…" }).click();
  await dialog.getByLabel("Why start although not everything is ready?").fill("only a test");
  await dialog.getByRole("button", { name: "Start", exact: true }).click();
  await expect(open.getByRole("status")).toContainText("Install v99.0.0 now");

  await open.getByRole("button", { name: "Cancel update" }).click();
  await expect(dialog).toContainText("does not bring the old version back");
  await dialog.getByLabel("Why?").fill("test is over");
  await dialog.getByRole("button", { name: "Cancel update" }).click();
  await expect(open).toHaveCount(0);
  await page.getByText(/to v99\.0\.0/).click();
  await expect(page.getByText("Started although not everything was ready: only a test")).toBeVisible();
  expect(errors).toEqual([]);
});
