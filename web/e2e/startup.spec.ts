import { expect, test } from "@playwright/test";
import { login, watchErrors } from "./helpers";

// CAP-UXW-002 with CAP-S2P-001..004: record an idea, answer the discovery questions (with
// follow-ups), see the derived requirements, draft and approve the specification, accept a proposal.
test("startup workspace takes an idea through discovery, specification and architecture to launch", async ({ page }) => {
  test.setTimeout(120_000);
  const errors = watchErrors(page);
  await login(page);
  await page.goto("/orgs/acme/startup");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Startup workspace");
  await page.getByRole("button", { name: "New idea" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Short name (lowercase, dashes)").fill("book-swap");
  await dialog.getByLabel("Title").fill("Book Swap");
  await dialog.getByLabel("Problem").fill("Students pay too much for course books.");
  await dialog.getByLabel("Audience").fill("University students");
  await dialog.getByLabel("Monthly budget").fill("150");
  await dialog.getByRole("button", { name: "Record idea" }).click();
  await expect(page.getByText("Students pay too much for course books.")).toBeVisible();

  const q = (key: string) => page.locator(`[data-question="${key}"]`);
  await q("workload").getByRole("button", { name: "web" }).click();
  await page.getByLabel("List the features users must have at launch.").fill("list a book, search books near me");
  await q("features").getByRole("button", { name: "Save" }).click();
  await q("users_expected").getByRole("button", { name: "100 10k" }).click();
  await q("availability").getByRole("button", { name: "99.5" }).click();
  await page.getByLabel("Which languages does the team already know?").fill("python");
  await q("team_languages").getByRole("button", { name: "Save" }).click();
  await q("auth").getByRole("button", { name: "password" }).click();
  await q("payments").getByRole("button", { name: "No" }).click();
  await q("personal_data").getByRole("button", { name: "Yes" }).click();
  // The follow-ups appear.
  await page.getByLabel("Where must personal data stay (region or country)?").fill("European Union");
  await q("data_residency").getByRole("button", { name: "Save" }).click();
  await page.getByLabel("How long may personal data be kept (days)?").fill("365");
  await q("retention_days").getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Every required question is answered.")).toBeVisible();
  await expect(page.getByText("Personal data stays in European Union")).toBeVisible();
  await expect(page.getByText("Users can list a book")).toBeVisible();

  await page.getByRole("button", { name: "Draft specification" }).click();
  await expect(page.getByRole("heading", { name: "Specification v1" })).toBeVisible();
  await expect(page.locator("pre")).toContainText("## Functional requirements");

  // A second person approves the specification (the author cannot).
  const api = "/api/v1";
  const tok = async (email: string, password: string) =>
    (await (await page.request.post(`${api}/auth/login`, { data: { email, password } })).json()).token as string;
  const adminTok = await tok("admin@aetherion.local", "ui-e2e-admin-password");
  await page.request.post(`${api}/orgs/acme/members`, { headers: { Authorization: `Bearer ${adminTok}` },
    data: { email: "reviewer@aetherion.local", display_name: "Reviewer", role: "admin", password: "reviewer-long-password" } });
  const revTok = await tok("reviewer@aetherion.local", "reviewer-long-password");
  const ideas = await (await page.request.get(`${api}/orgs/acme/product-ideas`, { headers: { Authorization: `Bearer ${adminTok}` } })).json();
  const idea = ideas.items.find((i: { name: string }) => i.name === "book-swap");
  const specs = await (await page.request.get(`${api}/orgs/acme/product-ideas/${idea.id}/specs`, { headers: { Authorization: `Bearer ${adminTok}` } })).json();
  const ok = await page.request.post(`${api}/orgs/acme/product-ideas/${idea.id}/specs/${specs.items[0].id}/approve`, { headers: { Authorization: `Bearer ${revTok}` } });
  expect(ok.status()).toBe(200);

  // Proposals appear; accepting the recommended one creates the service and shows the launch view.
  await page.reload();
  await expect(page.getByRole("heading", { name: "Architecture proposals" })).toBeVisible();
  await expect(page.getByText("Single node, smallest footprint")).toBeVisible();
  await page.getByRole("button", { name: "Accept" }).first().click();
  await expect(page.getByRole("heading", { name: "Launch" })).toBeVisible();
  await expect(page.getByText(/^Next: /)).toBeVisible();
  expect(errors).toEqual([]);
});
