import { expect, type Page } from "@playwright/test";

export const admin = { email: "admin@aetherion.local", password: "ui-e2e-admin-password" };

// Every test fails on an uncaught page error or a console error.
export function watchErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()} ${m.location().url}`); });
  return errors;
}

export async function login(page: Page) {
  await page.goto("/login");
  await page.getByPlaceholder("you@company.com").fill(admin.email);
  await page.getByPlaceholder("••••••••••••").fill(admin.password);
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page).toHaveURL(/\/orgs\/acme/);
}
