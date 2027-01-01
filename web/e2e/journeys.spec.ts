import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, test, type Browser, type Page } from "@playwright/test";
import { login, watchErrors } from "./helpers";

// What people do with AETHERION from start to end, each in their own browser and through the
// console alone. The system that is changed is a real PostgreSQL, and the tests look into it.
// The pages one by one are covered by the other files here.

const tag = Date.now().toString(36);
const target = new URL(process.env.AETHER_UI_ADMIN_URL ?? "postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable");
const password = "a-long-enough-password";
const dialog = (page: Page) => page.getByRole("dialog");

/** Asks the target itself, past AETHERION. */
const inTarget = (sql: string) => execFileSync("psql", ["-XAtq", target.href, "-c", sql], { encoding: "utf8" }).trim();
const schemaExists = (name: string) => inTarget(`SELECT count(*) FROM pg_namespace WHERE nspname='${name}'`) === "1";

/** Calls the API as the signed-in person. */
const call = (page: Page, method: string, path: string, body?: unknown) => page.evaluate(async ([m, p, b]) => {
  const r = await fetch(`/api/v1${p}`, { method: m as string, headers: { Authorization: `Bearer ${sessionStorage.getItem("aether.token") ?? localStorage.getItem("aether.token")}`, "Content-Type": "application/json" }, body: b ? JSON.stringify(b) : undefined });
  return { status: r.status, body: await r.json().catch(() => null) };
}, [method, path, body] as const);

async function signIn(page: Page, email: string, pass: string) {
  await page.goto("/login");
  await page.getByPlaceholder("you@company.com").fill(email);
  await page.getByPlaceholder("••••••••••••").fill(pass);
  await page.getByRole("button", { name: /sign in/i }).click();
}

/** An owner adds somebody on the settings page; the new person signs in with a browser of their own. */
async function colleague(owner: Page, browser: Browser, role: string, name = role) {
  const email = `${name}-${tag}@example.test`;
  await owner.goto("/orgs/acme/settings");
  await owner.getByRole("button", { name: "Add member" }).click();
  await dialog(owner).getByLabel("Email").fill(email);
  await dialog(owner).getByLabel("Display name").fill(`The ${name}`);
  await dialog(owner).getByLabel("Role").selectOption(role);
  await dialog(owner).getByLabel(/Initial password/).fill(password);
  await dialog(owner).getByRole("button", { name: "Add", exact: true }).click();
  await expect(dialog(owner)).toHaveCount(0);
  await expect(owner.getByRole("row", { name: new RegExp(email) })).toBeVisible();
  const page = await (await browser.newContext()).newPage();
  const errors = watchErrors(page);
  await signIn(page, email, password);
  await expect(page).toHaveURL(/\/orgs\/acme/);
  return { page, email, errors };
}

/** Requests "create schema" on the PostgreSQL connection and returns when the change is planned. */
async function requestSchema(page: Page, connection: string, schema: string, environment: string) {
  await page.goto("/orgs/acme/changes");
  await page.getByRole("button", { name: "Request change" }).first().click();
  await dialog(page).getByLabel("Connection").selectOption({ label: `${connection} (postgresql)` });
  await dialog(page).getByLabel("Operation").selectOption({ label: "Create schema" });
  await dialog(page).getByLabel(/^database/).fill(target.pathname.slice(1));
  await dialog(page).getByLabel(/^schema/).fill(schema);
  await dialog(page).getByLabel("Environment").selectOption(environment);
  await dialog(page).getByLabel("Title").fill(`Schema ${schema}`);
  await dialog(page).getByRole("button", { name: "Plan change" }).click();
  await expect(page).toHaveURL(/\/changes\/[0-9a-f-]{36}/);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(`Schema ${schema}`);
  return page.url();
}

test("a change to production: one person asks, another decides, and the result is proven", async ({ page, browser }) => {
  test.setTimeout(240_000);
  const errors = watchErrors(page);
  const connection = `orders-${tag}`, wanted = `wanted_${tag}`, unwanted = `unwanted_${tag}`;
  await login(page);

  // The owner connects a real database, and discovery finds what is in it.
  inTarget(`CREATE SCHEMA found_${tag}`);
  await page.goto("/orgs/acme/connections");
  await page.getByRole("button", { name: "Add connection" }).first().click();
  await dialog(page).getByRole("button", { name: /^PostgreSQL/ }).first().click();
  await dialog(page).getByRole("button", { name: "Continue" }).click();
  await dialog(page).getByLabel("Name", { exact: true }).fill(connection);
  await dialog(page).getByLabel(/^host/).fill(target.hostname);
  await dialog(page).getByLabel(/^port/).fill(target.port || "5432");
  await dialog(page).getByLabel(/^user/).fill(target.username);
  await dialog(page).getByLabel(/^sslmode/).selectOption("disable");
  await dialog(page).getByLabel(/^discover_all_databases/).uncheck();
  await dialog(page).getByRole("button", { name: "Continue" }).click();
  await dialog(page).getByRole("button", { name: "Store new secret" }).click();
  await dialog(page).getByLabel("Secret value").fill(target.password);
  await dialog(page).getByRole("button", { name: "Create connection" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(async () => {
    await page.goto(`/orgs/acme/inventory?q=found_${tag}`);
    await expect(page.locator("main").getByText(`found_${tag}`).first()).toBeVisible({ timeout: 3_000 });
  }).toPass({ timeout: 60_000 });

  const dev = await colleague(page, browser, "developer");
  const boss = await colleague(page, browser, "approver");

  // Nothing happens to production before somebody else agreed.
  const change = await requestSchema(dev.page, connection, wanted, "production");
  await expect(dev.page.getByText("Awaiting approval").first()).toBeVisible({ timeout: 60_000 });
  await expect(dev.page.getByRole("button", { name: "Approve" })).toHaveCount(0);
  expect(schemaExists(wanted)).toBe(false);

  await boss.page.goto(change);
  await boss.page.getByRole("button", { name: "Plan", exact: true }).click();
  await expect(boss.page.getByText(new RegExp(`CREATE SCHEMA.*${wanted}`)).first()).toBeVisible();
  await boss.page.getByPlaceholder(/Comment/).fill("Agreed in the planning meeting");
  await boss.page.getByRole("button", { name: "Approve" }).click();
  await boss.page.getByRole("button", { name: "Overview" }).click();
  await expect(boss.page.getByText("Agreed in the planning meeting")).toBeVisible();

  // The requester sees it succeed without touching the page, and the database has it.
  await expect(dev.page.getByRole("button", { name: "Evidence" })).toBeVisible({ timeout: 60_000 });
  await expect(dev.page.getByRole("main").getByText("Succeeded").first()).toBeVisible();
  expect(schemaExists(wanted)).toBe(true);

  // The evidence holds, recomputed in the browser.
  await dev.page.getByRole("button", { name: "Evidence" }).click();
  await dev.page.getByRole("button", { name: "Verify in browser" }).click();
  await expect(dev.page.getByText(/Recomputed \d+ item hashes/)).toBeVisible();
  await expect(dev.page.getByText("hash mismatch")).toHaveCount(0);

  // A refused change never reaches the database.
  const refused = await requestSchema(dev.page, connection, unwanted, "production");
  await expect(dev.page.getByText("Awaiting approval").first()).toBeVisible({ timeout: 60_000 });
  await boss.page.goto(refused);
  await boss.page.getByPlaceholder(/Comment/).fill("Not this quarter");
  await boss.page.getByRole("button", { name: "Reject" }).click();
  await expect(dev.page.getByText("Not this quarter")).toBeVisible({ timeout: 15_000 });
  await expect(dev.page.getByText("Rejected").first()).toBeVisible();
  expect(schemaExists(unwanted)).toBe(false);

  // What was done can be undone, with the same care.
  await dev.page.goto(change);
  await dev.page.getByRole("button", { name: "Undo" }).click();
  await dialog(dev.page).getByRole("button", { name: "Request undo" }).click();
  await expect(dev.page).not.toHaveURL(change);
  await expect(dev.page.getByText("Awaiting approval").first()).toBeVisible({ timeout: 60_000 });
  // Dropping a schema destroys: the policy asks for an owner or admin, and an approver is not enough.
  await boss.page.goto(dev.page.url());
  await boss.page.getByRole("button", { name: "Approve" }).click();
  await expect(boss.page.getByText(/owner/).filter({ hasText: /approv/i }).last()).toBeVisible();
  await boss.page.waitForTimeout(2_000);
  expect(schemaExists(wanted)).toBe(true);
  boss.errors.splice(0); // the browser itself reports the refusal
  await page.goto(dev.page.url());
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByRole("button", { name: "Evidence" })).toBeVisible({ timeout: 60_000 });
  expect(schemaExists(wanted)).toBe(false);

  // The audit log names both people, and nobody altered it.
  await page.goto("/orgs/acme/audit");
  await page.getByPlaceholder(/Filter by action/).fill("change.approve");
  await expect(page.getByRole("row", { name: new RegExp(`user:${boss.email}`) }).first()).toBeVisible();
  await page.getByRole("button", { name: "Verify chain" }).click();
  await expect(page.getByText(/Chain intact across/)).toBeVisible();
  inTarget(`DROP SCHEMA found_${tag}`);
  expect([...errors, ...dev.errors, ...boss.errors]).toEqual([]);
});

test("an environment is made from a blueprint and taken down again", async ({ page }) => {
  test.setTimeout(180_000);
  const errors = watchErrors(page);
  await login(page);
  await page.goto("/orgs/acme/environments");
  await page.getByRole("button", { name: "New environment" }).first().click();
  const blueprints = dialog(page).getByLabel("Blueprint");
  await blueprints.selectOption({ label: await blueprints.locator("option", { hasText: "Checkout load test" }).first().innerText() });
  await dialog(page).getByLabel(/^Name/).fill(`env-${tag}`);
  await dialog(page).getByRole("combobox").filter({ hasText: "Select a connection" }).selectOption({ index: 1 });
  await dialog(page).getByRole("button", { name: "Provision" }).click();
  await expect(page).toHaveURL(/\/environments\/[0-9a-f-]{36}/);
  await expect(page.getByRole("button", { name: "Promote" })).toBeVisible({ timeout: 90_000 }); // only when ready
  await page.getByRole("button", { name: "Tear down" }).click();
  await dialog(page).getByRole("button", { name: "Tear down" }).click();
  await expect(page.getByText(/Torn down|Destroyed/i).first()).toBeVisible({ timeout: 60_000 });
  expect(errors).toEqual([]);
});

test("an incident runs from the alarm to its closed record", async ({ page }) => {
  const errors = watchErrors(page);
  const title = `Checkout is slow ${tag}`;
  await login(page);
  const made = await call(page, "POST", "/orgs/acme/incidents", { title, severity: "sev3" });
  expect(made.status).toBe(201);
  await page.goto("/orgs/acme/incidents");
  await page.getByText(title).click();
  await page.getByRole("button", { name: "Acknowledge" }).click();
  await expect(page.getByRole("button", { name: "Acknowledge" })).toHaveCount(0);
  await page.getByPlaceholder("Add a note to the timeline").fill("The cache was cold after the restart");
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.getByText("The cache was cold after the restart")).toBeVisible();
  await page.getByRole("button", { name: "Resolve" }).click();
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await expect(page.getByText("Closed; evidence recorded", { exact: true })).toBeVisible();
  await expect(page.getByText(/^Evidence [0-9a-f-]{36}$/)).toBeVisible();
  expect(errors).toEqual([]);
});

test("a person changes their password and signs out everywhere", async ({ page, browser }) => {
  await login(page);
  const a = await colleague(page, browser, "viewer", "traveller");
  const other = await (await browser.newContext()).newPage();
  await signIn(other, a.email, password);
  await expect(other).toHaveURL(/\/orgs\/acme/);

  const next = password + "-2";
  await a.page.goto("/orgs/acme/settings");
  await a.page.getByRole("button", { name: "Sign-in and sessions" }).click();
  await a.page.getByLabel("Current password", { exact: true }).first().fill(password);
  await a.page.getByLabel("New password", { exact: true }).fill(next);
  await a.page.getByLabel("New password again").fill(next);
  await a.page.getByRole("button", { name: "Change password" }).click();
  await expect(a.page.getByText(/Password changed\. Other sessions signed out: 1/)).toBeVisible();

  // The other browser is out at its next step; this one stays.
  await other.goto("/orgs/acme/changes");
  await expect(other).toHaveURL(/\/login/);
  await signIn(other, a.email, password);
  await expect(other.getByText("invalid email or password")).toBeVisible();

  await a.page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(a.page).toHaveURL(/\/login/);
  await a.page.goBack();
  await expect(a.page).toHaveURL(/\/login/); // the back button shows nothing
  await signIn(a.page, a.email, next);
  await expect(a.page).toHaveURL(/\/orgs\/acme/);
  expect(a.errors).toEqual([]);

  // Somebody who is no member any more is told so.
  const members = await call(page, "GET", "/orgs/acme/members");
  const id = members.body.items.find((m: { email: string }) => m.email === a.email).user_id;
  expect((await call(page, "DELETE", `/orgs/acme/members/${id}`)).status).toBeLessThan(300);
  await signIn(other, a.email, next);
  await expect(other.getByText("You are not in an organization yet")).toBeVisible();
});

/** The console's own list of pages. */
const routes = [...readFileSync(new URL("../src/router.tsx", import.meta.url), "utf8").matchAll(/path: "([a-z][\w-]*(?:\/:id)?)"/g)].map((m) => m[1]);

/** What is wrong with a page that has loaded. */
async function faults(page: Page, path: string, errors: string[]) {
  await expect(page.locator(".animate-spin")).toHaveCount(0, { timeout: 20_000 });
  await expect.soft(page.getByRole("heading", { level: 1 }), `/${path}`).toBeVisible();
  const text = await page.locator("main").innerText();
  return [
    ...(text.match(/\b(NaN|undefined|null|Invalid Date|Infinity|\[object Object\])\b.*/g) ?? []).map((m) => `/${path} shows "${m}"`),
    ...(await page.getByRole("alert").allInnerTexts()).map((a) => `/${path} shows the error "${a}"`),
    ...errors.splice(0).map((e) => `/${path}: ${e}`),
  ];
}

// An organization on its first day, when every list is empty, and addresses that lead nowhere.
test("every page works in a new organization", async ({ page }) => {
  test.setTimeout(240_000);
  expect(routes.length).toBeGreaterThan(40);
  const errors = watchErrors(page);
  await login(page);
  const slug = `first-day-${tag}`;
  expect((await call(page, "POST", "/orgs", { slug, name: "First day" })).status).toBe(201);
  const bad: string[] = [];
  for (const path of ["", ...routes]) {
    await page.goto(`/orgs/${slug}/${path.replace(":id", randomUUID())}`);
    if (path.endsWith("/:id")) {
      // "Not found", or the page of an empty list; never a broken page.
      await expect.soft(page.locator("main").getByText(/not found|no longer|^No /i).first(), `/${path} says that there is nothing`).toBeVisible();
      errors.splice(0); // the browser itself reports the 404
    } else bad.push(...await faults(page, path, errors));
  }
  expect(bad, bad.join("\n")).toEqual([]);
});

// A page must not ask for what the person may not have: it would fail in front of them, and every
// visit would be recorded in the audit log as a denied attempt.
test("every page works for somebody who may only look", async ({ page, browser }) => {
  test.setTimeout(240_000);
  await login(page);
  const v = await colleague(page, browser, "viewer", "onlooker");
  const bad: string[] = [];
  for (const path of ["", ...routes.filter((r) => !r.endsWith("/:id"))]) {
    await v.page.goto(`/orgs/acme/${path}`);
    if (["audit", "compliance", "evidence"].includes(path)) { // not theirs at all, and the page says so
      await expect.soft(v.page.getByText(`role viewer lacks ${path}:read`).first(), `/${path}`).toBeVisible();
      v.errors.splice(0);
      continue;
    }
    bad.push(...await faults(v.page, path, v.errors));
  }
  expect(bad, bad.join("\n")).toEqual([]);
});
