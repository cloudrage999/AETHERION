import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { login, watchErrors } from "./helpers";

// CAP-UXW-004: Persian localization with a right-to-left layout.
test("Persian switches the console to right-to-left", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/login");
  await page.getByRole("combobox", { name: "Language" }).selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.locator("html")).toHaveAttribute("lang", "fa");
  await expect(page.getByRole("button", { name: "ورود", exact: true })).toBeVisible();
  // The choice persists across sign-in.
  await page.getByPlaceholder("you@company.com").fill("admin@aetherion.local");
  await page.getByPlaceholder("••••••••••••").fill("ui-e2e-admin-password");
  await page.getByRole("button", { name: "ورود", exact: true }).click();
  await expect(page).toHaveURL(/\/orgs\/acme/);
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("مرکز فرماندهی");
  await expect(page.locator("aside").getByRole("link", { name: "موجودی", exact: true })).toBeVisible();

  // Mirrored layout: the sidebar sits on the right, nothing overflows horizontally.
  const vw = page.viewportSize()!.width;
  const aside = await page.locator("aside").boundingBox();
  expect(aside!.x).toBeGreaterThan(vw / 2);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
  // Persian digits in counters, Vazirmatn for text.
  await expect(page.locator("a", { hasText: "موجودیت‌ها" }).first()).toContainText(/[۰-۹]/);
  expect(await page.evaluate(() => getComputedStyle(document.body).fontFamily)).toContain("Vazirmatn");
  // The Persian console passes the same WCAG 2.2 A/AA checks.
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).slice(0, 3).join(" | ")}`)).toEqual([]);
  // The resource graph keeps its left-to-right geometry.
  await page.goto("/orgs/acme/graph");
  await expect(page.locator(".react-flow").first()).toHaveAttribute("dir", "ltr");

  // Back to English.
  await page.getByRole("combobox", { name: "زبان" }).selectOption("en");
  await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
  await expect(page.locator("aside").getByRole("link", { name: "Inventory", exact: true })).toBeVisible();
  expect(errors).toEqual([]);
});
