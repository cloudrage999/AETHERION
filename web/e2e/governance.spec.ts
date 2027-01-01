import { expect, test, type Page } from "@playwright/test";
import { login, watchErrors } from "./helpers";

// Maintenance windows, stand-ins, emergency access, a draft policy on past changes, and audit streams.

const tag = Date.now().toString(36);
const go = (page: Page, path: string) => page.goto(`/orgs/acme/${path}`);
const dialog = (page: Page) => page.getByRole("dialog");
const call = (page: Page, method: string, path: string, body?: unknown, token?: string) => page.evaluate(async ([m, p, b, t]) => {
  const r = await fetch(`/api/v1${p}`, { method: m as string, headers: { Authorization: `Bearer ${t ?? sessionStorage.getItem("aether.token") ?? localStorage.getItem("aether.token")}`, "Content-Type": "application/json" }, body: b ? JSON.stringify(b) : undefined });
  return { status: r.status, body: await r.json() };
}, [method, path, body, token] as const);

async function member(page: Page, name: string, role: string) {
  const email = `${name}-${tag}@example.test`;
  expect((await call(page, "POST", "/orgs/acme/members", { email, display_name: `${name} ${tag}`, role, password: "long-password-1" })).status).toBe(201);
  return (await call(page, "POST", "/auth/login", { email, password: "long-password-1" })).body.token as string;
}

test("maintenance windows: an approved change waits and is started early", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  const operator = await member(page, "window", "operator");
  await go(page, "governance");
  await page.getByRole("button", { name: "New window" }).click();
  await dialog(page).getByLabel("Name").fill(`Night ${tag}`);
  await dialog(page).getByLabel("production").uncheck();
  await dialog(page).getByLabel("sandbox").check();
  // Two days from now, so it is closed whenever this runs.
  const day = new Date(Date.now() + 2 * 86_400_000).getUTCDay();
  await dialog(page).getByLabel("Sunday").uncheck();
  await dialog(page).getByLabel(["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"][day]).check();
  await dialog(page).getByLabel("Start (HH:MM)").fill("12:00");
  await dialog(page).getByLabel("Time zone").fill("UTC");
  await dialog(page).getByLabel("Length in minutes").fill("60");
  await dialog(page).getByRole("button", { name: "Add window" }).click();
  await expect(dialog(page)).toHaveCount(0);
  const row = page.getByRole("row", { name: new RegExp(`Night ${tag}`) });
  await expect(row).toContainText("waiting");

  const conns = (await call(page, "GET", "/orgs/acme/connections")).body.items as { id: string; provider: string }[];
  const sim = conns.find((c) => c.provider === "simulated")!;
  const made = await call(page, "POST", "/orgs/acme/changes", { connection_id: sim.id, operation: "simulated.scale_deployment", environment: "sandbox", params: { deployment: "checkout", replicas: 6 } }, operator);
  expect(made.status).toBe(201);
  await go(page, `changes/${made.body.id}`);
  await expect(page.getByText("It waits for the next maintenance window of sandbox")).toBeVisible({ timeout: 20_000 });
  await page.getByRole("button", { name: "Start now" }).click();
  await dialog(page).getByLabel("Why can it not wait?").fill("The sandbox is stuck");
  await dialog(page).getByRole("button", { name: "Start now" }).click();
  await expect(page.getByText("It waits for the next maintenance window")).toHaveCount(0);

  await go(page, "governance");
  await row.getByRole("button", { name: "End" }).click();
  await dialog(page).getByLabel("Why does it end?").fill("Test is over");
  await dialog(page).getByRole("button", { name: "End window" }).click();
  await expect(row).toContainText("ended");
  expect(errors).toEqual([]);
});

test("stand-ins and emergency access", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  const dev = await member(page, "oncall", "developer");
  await go(page, "governance");
  await page.getByRole("button", { name: "Name my stand-in" }).click();
  await dialog(page).getByLabel("Who").selectOption({ label: `oncall ${tag}` });
  const until = new Date(Date.now() + 86_400_000);
  await dialog(page).getByLabel("Until").fill(new Date(until.getTime() - until.getTimezoneOffset() * 60_000).toISOString().slice(0, 16));
  await dialog(page).getByLabel("Reason").fill("On holiday");
  await dialog(page).getByRole("button", { name: "Name stand-in" }).click();
  await expect(dialog(page)).toHaveCount(0);
  const standIn = page.getByRole("row", { name: new RegExp(`oncall-${tag}.*active`) });
  await expect(standIn).toBeVisible();
  await standIn.getByRole("button", { name: "End" }).click();
  await expect(standIn).toHaveCount(0);

  const asked = await call(page, "POST", "/orgs/acme/emergency-access", { reason: "The queue is stuck, restarting it", role: "operator", minutes: 15 }, dev);
  expect(asked.body.state).toBe("pending");
  await page.reload();
  const use = page.getByRole("row", { name: /The queue is stuck/ }).filter({ hasText: `oncall-${tag}` });
  await use.getByRole("button", { name: "Grant" }).click();
  await expect(use).toContainText("active");
  await use.getByRole("button", { name: "What was done" }).click();
  await expect(dialog(page).getByRole("table")).toBeVisible();
  await page.keyboard.press("Escape");
  await use.getByRole("button", { name: "End" }).click();
  await expect(use).toContainText("over");
  expect(errors).toEqual([]);
});

test("a draft policy is tried on past changes", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await go(page, "policies");
  await page.getByRole("button", { name: "New policy" }).click();
  await dialog(page).getByRole("button", { name: "Try on past changes" }).click();
  await expect(dialog(page).getByRole("region", { name: "On past changes" })).toContainText("this draft would have denied");
  expect(errors).toEqual([]);
});

test("the audit log is sent to another system", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await go(page, "compliance");
  await page.getByRole("tab", { name: "Audit & retention" }).or(page.getByRole("button", { name: "Audit & retention" })).click();
  await page.getByRole("button", { name: "Add destination" }).click();
  await dialog(page).getByLabel("Name").fill(`siem-${tag}`);
  await dialog(page).getByLabel("Address").fill("https://collector.invalid/in");
  await dialog(page).getByRole("button", { name: "Add destination" }).click();
  await expect(dialog(page)).toHaveCount(0);
  const row = page.getByRole("row", { name: new RegExp(`siem-${tag}`) });
  await expect(row).toContainText("not signed");
  await expect(row).toContainText("failing", { timeout: 40_000 });
  await row.getByRole("button", { name: "Remove" }).click();
  await expect(row).toHaveCount(0);
  expect(errors).toEqual([]);
});
