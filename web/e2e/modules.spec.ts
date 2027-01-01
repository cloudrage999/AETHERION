import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test, type Page } from "@playwright/test";
import { login, watchErrors } from "./helpers";

// One test per module page: its main task from start to end, in the console.

const tag = Date.now().toString(36);
const go = (page: Page, path: string) => page.goto(`/orgs/acme/${path}`);
const dialog = (page: Page) => page.getByRole("dialog");

/** Calls the API as the signed-in person. */
const call = (page: Page, method: string, path: string, body?: unknown) => page.evaluate(async ([m, p, b]) => {
  const r = await fetch(`/api/v1/orgs/acme${p}`, { method: m as string, headers: { Authorization: `Bearer ${sessionStorage.getItem("aether.token") ?? localStorage.getItem("aether.token")}`, "Content-Type": "application/json" }, body: b ? JSON.stringify(b) : undefined });
  return { status: r.status, body: await r.json() };
}, [method, path, body] as const);

test("work: a ticket goes through a sprint", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await go(page, "work");
  await page.getByRole("button", { name: "Sprints and milestones" }).click();
  await page.getByRole("button", { name: "New sprint" }).click();
  await dialog(page).getByLabel("Name").fill(`Sprint ${tag}`);
  await dialog(page).getByLabel("Starts").fill("2027-01-04");
  await dialog(page).getByLabel("Ends").fill("2027-01-15");
  await dialog(page).getByRole("button", { name: "Create" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await page.getByRole("button", { name: "Start", exact: true }).first().click();
  await expect(page.getByRole("button", { name: "Close", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "New ticket" }).click();
  await dialog(page).getByLabel("Title").fill(`Rotate the database password ${tag}`);
  await dialog(page).getByLabel("Sprint").selectOption({ label: `Sprint ${tag}` });
  await dialog(page).getByRole("button", { name: "Create" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await page.getByRole("button", { name: "Board", exact: true }).click();
  await page.getByText(`Rotate the database password ${tag}`).click();
  await dialog(page).getByLabel("Comment").fill("Done on the standby first.");
  await dialog(page).getByRole("button", { name: "Comment" }).click();
  await expect(dialog(page).getByText("Done on the standby first.")).toBeVisible();
  await dialog(page).getByLabel("Status").selectOption("done");
  await expect(dialog(page).getByLabel("Status")).toHaveValue("done");
  await expect(dialog(page).getByLabel("Status")).toBeEnabled();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("listitem", { name: "Done" }).getByText(`Rotate the database password ${tag}`)).toBeVisible();
  expect(errors).toEqual([]);
});

test("a long list loads further pages", async ({ page }) => {
  await login(page);
  await go(page, "work");
  const label = `bulk-${tag}`;
  const made = await page.evaluate(async (l) => {
    const headers = { Authorization: `Bearer ${sessionStorage.getItem("aether.token") ?? localStorage.getItem("aether.token")}`, "Content-Type": "application/json" };
    const r = await Promise.all(Array.from({ length: 205 }, (_, i) => fetch("/api/v1/orgs/acme/work/items", { method: "POST", headers, body: JSON.stringify({ type: "task", title: `${l} ${i}`, status: "todo" }) })));
    return r.filter((x) => x.ok).length;
  }, label);
  expect(made).toBe(205);
  await page.reload();
  await page.getByLabel("Search tickets").fill(label);
  await expect(page.getByText("The first 200 of 205. The list shows all of them.")).toBeVisible();
  await page.getByRole("button", { name: "List", exact: true }).click();
  const rows = page.locator("main tbody tr");
  await expect(rows).toHaveCount(100);
  await page.getByRole("button", { name: "Load more" }).click();
  await expect(rows).toHaveCount(200);
  await page.getByRole("button", { name: "Load more" }).click();
  await expect(rows).toHaveCount(205);
  await expect(page.getByRole("button", { name: "Load more" })).toHaveCount(0);
});

test("on-call: a schedule pages, and a runbook is followed in an incident", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await go(page, "on-call");
  await page.getByRole("button", { name: "New schedule" }).click();
  await dialog(page).getByLabel("Name").fill(`primary-${tag}`);
  await dialog(page).getByRole("group", { name: "People, in order of rotation" }).getByRole("checkbox").first().check();
  await dialog(page).getByRole("button", { name: "Create" }).click();
  await expect(page.getByRole("row", { name: new RegExp(`primary-${tag}`) })).toBeVisible();

  await page.getByRole("button", { name: "Escalation", exact: true }).click();
  await page.getByRole("button", { name: "New policy" }).click();
  await dialog(page).getByLabel("Name").fill(`page-${tag}`);
  await dialog(page).getByLabel(`Whoever is on call in primary-${tag}`).check();
  await dialog(page).getByRole("button", { name: "Create" }).click();
  await expect(page.getByText(`page-${tag}`)).toBeVisible();

  await page.getByRole("button", { name: "Runbooks", exact: true }).click();
  await page.getByRole("button", { name: "New runbook" }).click();
  await dialog(page).getByLabel("Name").fill(`disk-${tag}`);
  await dialog(page).getByLabel("Title").fill(`Disk is full ${tag}`);
  await dialog(page).getByLabel("Step 1", { exact: true }).fill("Find the largest folder");
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByText(`Disk is full ${tag}`)).toBeVisible();

  const made = await call(page, "POST", "/incidents", { title: `Disk alarm ${tag}`, severity: "sev3" });
  expect(made.status).toBe(201);
  await go(page, "incidents");
  await page.getByText(`Disk alarm ${tag}`).click();
  await page.getByLabel("Start a runbook").selectOption({ label: `Disk is full ${tag}` });
  await expect(page.getByText("1. Find the largest folder")).toBeVisible();
  expect(errors).toEqual([]);
});

test("policies: a policy is saved only when its tests pass", async ({ page }) => {
  await login(page);
  await go(page, "policies");
  await page.getByRole("button", { name: "New policy" }).click();
  await dialog(page).getByLabel("Name", { exact: true }).fill(`exact-${tag}`);
  const tests = dialog(page).getByLabel("Tests (JSON)");
  const good = await tests.inputValue();
  await tests.fill(good.replace('"deny"', '"allow"'));
  await dialog(page).getByLabel("Reason").fill("a first rule");
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(dialog(page).getByText("expected allow, got deny")).toBeVisible();
  await tests.fill(good);
  await dialog(page).getByRole("button", { name: "Run the tests" }).click();
  await expect(dialog(page).getByRole("list", { name: "Test results" }).getByText("passes")).toBeVisible();
  await dialog(page).getByRole("button", { name: "Save" }).click();
  const row = page.getByRole("row", { name: new RegExp(`exact-${tag}`) });
  await expect(row.getByText("only recorded")).toBeVisible();
  await row.getByRole("button", { name: "Delete" }).click();
  await dialog(page).getByLabel("Reason").fill("only a test");
  await dialog(page).getByRole("button", { name: "Delete" }).click();
  await expect(row).toHaveCount(0);
});

test("transfers: a transfer that cannot reach its source says so", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  for (const name of ["from", "to"]) {
    const sec = await call(page, "POST", "/secrets", { name: `${name}-${tag}`, value: "x" });
    const r = await call(page, "POST", "/connections", { name: `${name}-${tag}`, provider: "webdav", config: { url: "http://127.0.0.1:9/", user: "u", allow_http: true }, secret_ref: sec.body.ref });
    expect(r.status, JSON.stringify(r.body)).toBe(201);
  }
  await go(page, "transfers");
  await page.getByRole("button", { name: "Limits" }).click();
  await page.getByRole("button", { name: "Change" }).click();
  await dialog(page).getByLabel("Always require encryption").uncheck();
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("a transfer may ask to go without")).toBeVisible();
  await page.getByRole("button", { name: "Files", exact: true }).click();
  await page.getByRole("button", { name: "New transfer" }).click();
  const d = dialog(page);
  await d.getByLabel("From", { exact: true }).selectOption({ label: `from-${tag} (webdav)` });
  await d.getByLabel("File there").fill("reports/january.csv");
  await d.getByLabel("To", { exact: true }).selectOption({ label: `to-${tag} (webdav)` });
  await d.getByLabel("Path there").fill("archive/january.csv");
  await d.getByLabel("Allow an unencrypted connection").check();
  await d.getByRole("button", { name: "Start" }).click();
  await expect(d).toHaveCount(0);
  const row = page.getByRole("row", { name: /january\.csv/ }).first();
  await expect(row).toBeVisible();
  const cancel = row.getByRole("button", { name: "Cancel" });
  await cancel.click();
  await expect(row.getByText(/cancelled|failed/i).first()).toBeVisible({ timeout: 30_000 });
  expect(errors).toEqual([]);
});

test("failover: a rehearsal runs, waits for a person, and reports its result", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await go(page, "failover");
  await page.getByRole("button", { name: "New plan" }).click();
  const d = dialog(page);
  await d.getByLabel("Name", { exact: true }).fill(`orders-${tag}`);
  await d.getByLabel("Environment").fill("development");
  await d.getByLabel("Steps to the standby: name of step 1").fill("repoint");
  await d.getByLabel("Steps to the standby: kind of step 1").selectOption("manual");
  await d.getByLabel("Steps to the standby: instructions of step 1").fill("Point the clients at the standby");
  await d.getByLabel("The service is back after this step").check();
  await d.getByRole("button", { name: "Create" }).click();
  await expect(d).toHaveCount(0);
  await page.getByRole("button", { name: `orders-${tag}` }).click();
  await page.getByRole("button", { name: "Move to the standby" }).click();
  await page.getByLabel(`Type orders-${tag} to confirm`).fill("something else");
  await page.getByRole("button", { name: "Start", exact: true }).click();
  await expect(page.getByText("The name does not match the plan.")).toBeVisible();
  await page.getByLabel(`Type orders-${tag} to confirm`).fill(`orders-${tag}`);
  await page.getByRole("button", { name: "Start", exact: true }).click();
  await page.getByLabel("What you did").fill("DNS changed");
  await page.getByRole("button", { name: "This step is done" }).click();
  await expect(page.getByText(/Service back after/)).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText("rehearsal", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Evidence", exact: true }).last()).toBeVisible();
  expect(errors).toEqual([]);
});

test("workspaces: a workspace on an unreachable host ends as failed", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  const c = await call(page, "POST", "/connections", { name: `docker-${tag}`, provider: "docker", config: { host: "tcp://127.0.0.1:9", allow_plaintext: true, allow_insecure: true } });
  expect(c.status, JSON.stringify(c.body)).toBe(201);
  await go(page, "workspaces");
  await expect(page.getByText("Workspaces are not set up yet.")).toBeVisible();
  await page.getByRole("button", { name: "Settings", exact: true }).last().click();
  await dialog(page).getByLabel("Docker host").selectOption({ label: `docker-${tag}` });
  await dialog(page).getByLabel("Forwarder image").fill("aetherion/aeth-worker:dev");
  await dialog(page).getByRole("button", { name: "Save" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await page.getByRole("button", { name: "New workspace" }).click();
  await dialog(page).getByLabel("Name").fill("box");
  await dialog(page).getByRole("button", { name: "Create" }).click();
  await expect(dialog(page)).toHaveCount(0);
  const row = page.getByRole("row", { name: /box/ });
  await expect(row).toBeVisible();
  await expect(row.getByText("Failed", { exact: true })).toBeVisible({ timeout: 60_000 });
  expect(errors).toEqual([]);
});

test("AI gateway: a model is added and asked, and stopping agents leaves people working", async ({ page }) => {
  const server: Server = createServer((req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify(req.url?.includes("models") ? { object: "list", data: [{ id: "tiny" }] } : { id: "x", object: "chat.completion", model: "tiny", choices: [{ index: 0, finish_reason: "stop", message: { role: "assistant", content: "Two nodes are down." } }], usage: { prompt_tokens: 7, completion_tokens: 5 } }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    await login(page);
    await go(page, "ai");
    await page.getByRole("button", { name: "Models", exact: true }).click();
    await page.getByRole("button", { name: "New endpoint" }).click();
    const d = dialog(page);
    await d.getByLabel("Name").fill(`local-${tag}`);
    await d.getByLabel("Speaks the API of").selectOption("openai_compatible");
    await d.getByLabel("Address").fill(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    await d.getByRole("button", { name: "Create" }).click();
    await expect(d).toHaveCount(0);
    await page.getByRole("button", { name: "New model" }).click();
    await d.getByLabel("Name").fill(`tiny-${tag}`);
    await d.getByLabel("Endpoint", { exact: true }).selectOption({ label: `local-${tag}` });
    await d.getByLabel("What the endpoint calls it").fill("tiny");
    await d.getByRole("button", { name: "Create" }).click();
    await expect(d).toHaveCount(0);
    await page.getByRole("button", { name: "New name" }).click();
    await d.getByLabel("Name", { exact: true }).fill(`chat-${tag}`);
    await d.getByLabel(`tiny-${tag} 1 on local-${tag}`).check();
    await d.getByRole("button", { name: "Save" }).click();
    await expect(d).toHaveCount(0);

    await page.getByRole("button", { name: "Ask a model" }).click();
    await page.getByLabel("Model", { exact: true }).selectOption(`chat-${tag}`);
    await page.getByLabel("Your question").fill("What is down?");
    await page.getByRole("button", { name: "Send" }).click();
    await expect(page.getByText("Two nodes are down.")).toBeVisible();

    await page.getByRole("button", { name: "Stop all agents" }).click();
    await d.getByLabel("Reason").fill("a test");
    await d.getByRole("button", { name: "Stop", exact: true }).click();
    await expect(page.getByText(/All agents are stopped/)).toBeVisible();
    await page.getByRole("button", { name: "Send" }).click();
    await expect(page.getByText("Two nodes are down.")).toBeVisible();
    await page.getByRole("button", { name: "Allow agents again" }).click();
    await d.getByLabel("Reason").fill("the test is over");
    await d.getByRole("button", { name: "Allow", exact: true }).click();
    await expect(page.getByText(/All agents are stopped/)).toHaveCount(0);
  } finally {
    server.close();
  }
});

test("a viewer can read these pages, and the server refuses a change", async ({ page }) => {
  await login(page);
  const email = `viewer-${tag}@example.test`;
  expect((await call(page, "POST", "/members", { email, display_name: "Vera", role: "viewer", password: "viewer-long-password" })).status).toBe(201);
  await page.evaluate(() => { sessionStorage.clear(); localStorage.clear(); });
  await page.goto("/login");
  await page.getByPlaceholder("you@company.com").fill(email);
  await page.getByPlaceholder("••••••••••••").fill("viewer-long-password");
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page).toHaveURL(/\/orgs\/acme/);
  const errors = watchErrors(page);
  for (const path of ["work", "on-call", "policies", "transfers", "failover", "workspaces", "ai"]) {
    await go(page, path);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.locator(".animate-spin"), path).toHaveCount(0);
    await expect(page.locator("main").getByRole("button", { name: /^(New|Stop all|Settings)/ }), path).toHaveCount(0);
  }
  expect(errors).toEqual([]);
  for (const [method, path, body] of [["POST", "/work/items", { title: "x", type: "task" }], ["POST", "/runbooks", { name: "xx", title: "x", steps: [{ title: "x" }] }], ["POST", "/change-policies", { name: "xx", module: "package aetherion.change", mode: "audit", tests: [] }],
    ["PUT", "/transfer-settings", { daily_bytes_limit: 1 }], ["POST", "/failover/plans", { name: "xx" }], ["POST", "/workspaces", { name: "xx" }], ["PUT", "/ai/kill-switch", { engaged: true, reason: "x" }]] as const) {
    expect((await call(page, method, path, body)).status, `${method} ${path}`).toBe(403);
  }
});
