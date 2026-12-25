import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { admin, login, watchErrors } from "./helpers";

// CAP-UXW-003: the provider and investor workspace shows a party's resources with capacity,
// allocations, a commitment and the ownership record, from data created through the API.
test("provider workspace shows capacity, commitments and ownership", async ({ page, request }) => {
  const errors = watchErrors(page);
  const tok = (await (await request.post("/api/v1/auth/login", { data: admin })).json()).token as string;
  const h = { Authorization: `Bearer ${tok}` };
  const o = "/api/v1/orgs/acme";
  const conn = (await (await request.post(`${o}/connections`, { headers: h, data: { name: "ui-provider-sim", provider: "simulated" } })).json()).connection.id;
  const res = await request.post(`${o}/resources`, { headers: h, data: { connection_id: conn, name: "UI GPU pool", kind: "infrastructure", owner_party: "Northwind Hosting",
    owner_contact: "ops@northwind.example", rights: { ip: "Acme", data: "Acme", infrastructure: "Northwind Hosting" }, max_allocations: 4 } });
  expect(res.status()).toBe(201);
  const rid = (await res.json()).id;
  const day = (d: number) => new Date(Date.now() + d * 86400000).toISOString().slice(0, 10);
  expect((await request.post(`${o}/resource-commitments`, { headers: h, data: { resource_id: rid, party: "Northwind Hosting", kind: "capacity", quantity: 2,
    starts_on: day(-1), ends_on: day(30), reference: "MSA-UI-1" } })).status()).toBe(201);

  await login(page);
  await page.goto("/orgs/acme/provider-workspace");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Provider & investor workspace");
  await page.getByRole("button", { name: /Northwind Hosting/ }).click();
  await expect(page.getByText("UI GPU pool")).toBeVisible();
  await expect(page.getByText("MSA-UI-1")).toBeVisible();
  await expect(page.getByText("2 allocations by Northwind Hosting")).toBeVisible();
  await expect(page.getByText("onboard").first()).toBeVisible();
  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(axe.violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
  await page.goto("/orgs/acme/extensions");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Extension pages");
  expect(errors).toEqual([]);
});
