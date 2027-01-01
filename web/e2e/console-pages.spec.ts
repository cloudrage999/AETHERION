import { readFileSync } from "node:fs";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { admin, login, watchErrors } from "./helpers";

// Single sign-on settings, edge agents, lineage, and the signed audit export.

const tag = Date.now().toString(36);
const go = (page: Page, path: string) => page.goto(`/orgs/acme/${path}`);
const dialog = (page: Page) => page.getByRole("dialog");
const call = (page: Page, method: string, path: string, body?: unknown, token?: string) => page.evaluate(async ([m, p, b, t]) => {
  const r = await fetch(`/api/v1${p}`, { method: m as string, headers: { Authorization: `Bearer ${t ?? sessionStorage.getItem("aether.token") ?? localStorage.getItem("aether.token")}`, "Content-Type": "application/json" }, body: b ? JSON.stringify(b) : undefined });
  return { status: r.status, body: await r.json() };
}, [method, path, body, token] as const);
// "Nothing is set up" is a 404, and browsers log every failed request.
const real = (errors: string[]) => errors.filter((e) => !/status of 40[04]/.test(e));
async function accessible(page: Page) {
  await page.addStyleTag({ content: "[data-sonner-toaster]{display:none!important}" });
  await page.evaluate(() => Promise.all(document.getAnimations().filter((a) => a.effect?.getComputedTiming().iterations !== Infinity).map((a) => a.finished.catch(() => undefined))));
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(r.violations.map((v) => `${v.id}: ${v.nodes[0].target.join(" ")}`)).toEqual([]);
}

test("single sign-on: set up, change without losing the secret, and provisioning tokens", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await go(page, "settings?tab=signin");
  await expect(page.getByText("Not set up")).toHaveCount(3);
  await page.getByRole("button", { name: "Set up" }).first().click();
  await dialog(page).getByLabel("Issuer address").fill("https://idp.invalid/realms/acme");
  await dialog(page).getByLabel("Client ID").fill("aetherion");
  await dialog(page).getByLabel("Client secret").fill(`secret-${tag}`);
  await dialog(page).getByLabel("Groups and their roles").fill("cn=ops,ou=groups = operator\n/devs = owner");
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(dialog(page).getByRole("alert")).toContainText("owner");
  await dialog(page).getByLabel("Groups and their roles").fill("cn=ops,ou=groups = operator\n/devs = developer");
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByText("cn=ops,ou=groups")).toBeVisible();
  const before = (await call(page, "GET", "/orgs/acme/sso")).body.sso;
  expect(before.group_roles).toEqual({ "cn=ops,ou=groups": "operator", "/devs": "developer" });
  expect(JSON.stringify(before)).not.toContain(`secret-${tag}`);

  await page.getByRole("button", { name: "Change" }).first().click();
  await dialog(page).getByLabel("Allowed email domains").fill("example.com");
  await dialog(page).getByLabel("People can sign in this way").uncheck();
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByText("off", { exact: true })).toBeVisible();
  const { updated_at: _a, ...after } = (await call(page, "GET", "/orgs/acme/sso")).body.sso;
  const { updated_at: _b, ...was } = before;
  expect(after).toEqual({ ...was, allowed_domains: ["example.com"], enabled: false });

  await page.getByRole("button", { name: "New provisioning token" }).click();
  await dialog(page).getByLabel("Name").fill(`okta-${tag}`);
  await dialog(page).getByRole("button", { name: "Create" }).click();
  await expect(dialog(page)).toContainText("aesc_");
  await dialog(page).getByRole("button", { name: "Done" }).click();
  const row = page.getByRole("row", { name: new RegExp(`okta-${tag}`) });
  await row.getByRole("button", { name: "Revoke" }).click();
  await expect(row).toContainText("revoked");
  await accessible(page);
  expect(real(errors)).toEqual([]);
});

test("the directory form, and an administrator who is not the owner only reads", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await go(page, "settings?tab=signin");
  const card = page.locator("section,div.panel").filter({ has: page.getByText("Company directory (LDAP)") }).last();
  await card.getByRole("button", { name: /Set up|Change/ }).click();
  await dialog(page).getByLabel("Server address").fill("ldap://ldap.invalid");
  await dialog(page).getByLabel("Service account DN").fill("cn=reader,dc=example,dc=com");
  await dialog(page).getByLabel("Service account password").fill("reader-password");
  await dialog(page).getByLabel("Where people are").fill("ou=people,dc=example,dc=com");
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(dialog(page).getByRole("alert")).toContainText("unencrypted");
  await dialog(page).getByLabel("Encrypt with StartTLS").check();
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await card.getByRole("button", { name: "Check a person" }).click();
  await dialog(page).getByLabel("User name or email").fill("alice");
  await dialog(page).getByRole("button", { name: "Look up" }).click();
  await expect(dialog(page).getByRole("alert")).toBeVisible({ timeout: 40_000 });
  await page.keyboard.press("Escape");
  await call(page, "PUT", "/orgs/acme/ldap", { ...(await call(page, "GET", "/orgs/acme/ldap")).body.ldap, enabled: false });

  const email = `admin2-${tag}@example.test`;
  expect((await call(page, "POST", "/orgs/acme/members", { email, display_name: "Second", role: "admin", password: "long-password-1" })).status).toBe(201);
  const token = (await call(page, "POST", "/auth/login", { email, password: "long-password-1" })).body.token as string;
  await page.evaluate((t) => { localStorage.clear(); sessionStorage.setItem("aether.token", t); }, token);
  await go(page, "settings?tab=signin");
  await expect(page.getByText("Only an owner can change the sign-in providers")).toBeVisible();
  await expect(card.getByRole("button", { name: "Check a person" })).toBeVisible();
  await expect(card.getByRole("button", { name: "Change" })).toHaveCount(0);
  expect(errors.filter((e) => !/status of (40[04]|502)/.test(e))).toEqual([]);
});

test("the sign-in page offers each way and explains one that is not set up", async ({ page }) => {
  await page.goto("/login");
  await page.getByRole("button", { name: "Single sign-on" }).click();
  await page.getByLabel("Organization").fill("nowhere");
  await page.getByLabel("How do you sign in?").selectOption("saml");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("How do you sign in?").selectOption("ldap");
  await page.getByLabel("User name").fill("alice");
  await page.getByLabel("Password").fill("wrong-password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await accessible(page);
  // No directory runs here: the answer of a good sign-in is played back with a real session.
  const { token } = (await call(page, "POST", "/auth/login", admin)).body;
  await page.route("**/api/v1/auth/ldap/acme/login", (r) => r.fulfill({ json: { token } }));
  await page.getByLabel("Organization").fill("acme");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(/\/orgs\/acme/);
});

test("edge agents: a token for a site, and a connection that only its agents reach", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  const sim = ((await call(page, "GET", "/orgs/acme/connections")).body.items as { provider: string; config: unknown }[]).find((c) => c.provider === "simulated")!;
  const made = await call(page, "POST", "/orgs/acme/connections", { provider: "simulated", name: `plant ${tag}`, config: sim.config });
  expect(made.status).toBe(201);
  await go(page, "edge-agents");
  await page.getByRole("button", { name: "Add agent" }).click();
  await dialog(page).getByLabel("Name of the agent").fill(`edge-${tag}`);
  await dialog(page).getByLabel("Site", { exact: true }).fill("Plant 7");
  await dialog(page).getByRole("button", { name: "Create token" }).click();
  await expect(dialog(page).getByRole("alert")).toContainText("lowercase");
  await dialog(page).getByLabel("Site", { exact: true }).fill("plant-7");
  await dialog(page).getByRole("button", { name: "Create token" }).click();
  await expect(dialog(page)).toContainText(/AETHER_WORKER_ENROLL_TOKEN=aew_/);
  await dialog(page).getByRole("button", { name: "Done" }).click();
  const row = page.getByRole("row", { name: new RegExp(`plant ${tag}`) });
  await row.getByRole("button", { name: "Change" }).click();
  await dialog(page).getByLabel("Site").fill("plant-7");
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(row).toContainText("agents of plant-7");
  await expect(page.getByText("No agent of plant-7 is connected")).toBeVisible();
  await accessible(page);
  await row.getByRole("button", { name: "Change" }).click();
  await dialog(page).getByLabel("Site").fill("");
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(row).toContainText("normal workers");
  expect(real(errors)).toEqual([]);
});

test("lineage: from a source to what depends on it, and a commit nobody built", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  const ds = (name: string, facets?: unknown) => ({ namespace: "postgres://db:5432", name: `${name}_${tag}`, facets });
  const send = (job: string, input: string, output: string, type = "COMPLETE", ago = 60) => call(page, "POST", "/orgs/acme/lineage/events", {
    eventType: type, eventTime: new Date(Date.now() - ago * 1000).toISOString(), run: { runId: `${job}-${type}-${tag}` }, job: { namespace: "airflow", name: job }, inputs: [ds(input)],
    outputs: [ds(output, { columnLineage: { fields: { total: { inputFields: [{ namespace: "postgres://db:5432", name: `${input}_${tag}`, field: "amount" }], transformationDescription: "SUM" } } } })],
  });
  expect((await send("load", "orders", "sales")).status).toBe(200);
  expect((await send("report", "sales", "revenue")).status).toBe(200);
  expect((await send("report", "sales", "revenue", "FAIL", 10)).status).toBe(200);
  await go(page, "lineage");
  await page.getByLabel("Find a dataset").fill(`sales_${tag}`);
  await page.getByRole("list", { name: "Datasets" }).getByRole("button").click();
  const flow = page.getByRole("region", { name: "Data flow" });
  await expect(flow).toContainText("1 step before");
  await expect(flow).toContainText(`revenue_${tag}`);
  const job = page.getByRole("row", { name: /airflow\/report/ });
  await expect(job).toContainText(/failed/i);
  await job.getByRole("button", { name: "1 column" }).click();
  await expect(page.getByText("(SUM)")).toBeVisible();
  await accessible(page);
  await page.getByLabel("Direction").selectOption("upstream");
  await expect(flow).not.toContainText(`revenue_${tag}`);
  await flow.getByRole("button", { name: new RegExp(`orders_${tag}`) }).click();
  await expect(page).toHaveURL(new RegExp(`orders_${tag}`));

  await page.getByRole("button", { name: "Code to production" }).click();
  await page.getByLabel("Commit, artifact digest or artifact ID").fill("9fceb02deadbeef");
  await page.getByRole("button", { name: "Follow" }).click();
  await expect(page.getByText("no pipeline run is recorded for this commit")).toBeVisible();
  expect(real(errors)).toEqual([]);
});

test("the audit log is exported as a signed file, and an anchor is kept elsewhere", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await go(page, "audit");
  await page.getByRole("button", { name: "Export" }).click();
  await dialog(page).getByLabel("First entry").fill("2");
  await dialog(page).getByLabel("Last entry").fill("4");
  const saved = page.waitForEvent("download");
  await dialog(page).getByRole("button", { name: "Export" }).click();
  const file = await saved;
  expect(file.suggestedFilename()).toBe("audit-acme-2-4.jsonl");
  const lines = readFileSync(await file.path(), "utf8").trim().split("\n").map((l) => JSON.parse(l));
  expect(lines.map((l) => l.seq ?? l.type)).toEqual([2, 3, 4, "manifest"]);
  await expect(dialog(page).getByRole("status")).toContainText("Saved 3 entries, complete");
  await accessible(page);
  await dialog(page).getByLabel("First entry").fill("900000000");
  await dialog(page).getByLabel("Last entry").fill("");
  await dialog(page).getByRole("button", { name: "Export" }).click();
  await expect(dialog(page).getByRole("status")).toContainText("no entries");

  await go(page, "compliance");
  await page.getByRole("button", { name: "Audit & retention" }).click();
  await page.getByRole("button", { name: "Anchor now" }).click();
  await dialog(page).getByLabel("Where will a copy be kept?").fill(`ticket ${tag}`);
  await dialog(page).getByRole("button", { name: "Sign" }).click();
  await expect(dialog(page)).toHaveCount(0);
  const row = page.getByRole("row", { name: new RegExp(`ticket ${tag}`) });
  await expect(row).toContainText(/verified/i);
  const copy = page.waitForEvent("download");
  await row.getByRole("button", { name: /Download anchor/ }).click();
  expect(JSON.parse(readFileSync(await (await copy).path(), "utf8")).signature).toBeTruthy();
  expect(real(errors)).toEqual([]);
});
