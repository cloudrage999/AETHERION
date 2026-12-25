import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { admin, login, watchErrors } from "./helpers";

// CAP-UXW-006: the optional 3D view draws the same graph as the 2D one, loads three.js only
// on demand, takes selection by click, and leaves the page accessible.
test("graph has an optional 3D view of the digital twin", async ({ page, request }) => {
  const errors = watchErrors(page);
  const tok = (await (await request.post("/api/v1/auth/login", { data: admin })).json()).token as string;
  const h = { Authorization: `Bearer ${tok}` };
  const o = "/api/v1/orgs/acme";
  await request.post(`${o}/connections`, { headers: h, data: { name: "ui-3d-sim", provider: "simulated", discover: true } });
  await expect.poll(async () => ((await (await request.get(`${o}/graph`, { headers: h })).json()).nodes ?? []).length, { timeout: 30_000 }).toBeGreaterThan(3);

  const threeLoaded: string[] = [];
  page.on("request", (r) => { if (/\/assets\/three-/.test(r.url())) threeLoaded.push(r.url()); });
  await login(page);
  await page.goto("/orgs/acme/graph");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Resource Graph");
  await expect(page.locator(".react-flow__node").first()).toBeVisible();
  expect(threeLoaded).toEqual([]); // the 2D view never loads three.js

  await page.getByRole("button", { name: "3D" }).click();
  const view = page.getByTestId("graph-3d");
  await expect(view).toBeVisible();
  await expect(view).toHaveAttribute("aria-label", /3D view of \d+ entities/);
  expect(threeLoaded.length).toBe(1);
  const canvas = view.locator("canvas");
  await expect(canvas).toBeVisible();
  // Something was drawn: the canvas is not a single colour.
  await expect.poll(async () => canvas.evaluate((c: HTMLCanvasElement) => {
    const g = document.createElement("canvas");
    g.width = 64; g.height = 64;
    const x = g.getContext("2d")!;
    x.drawImage(c, 0, 0, 64, 64);
    const d = x.getImageData(0, 0, 64, 64).data;
    const seen = new Set<number>();
    for (let i = 0; i < d.length; i += 4) seen.add((d[i] << 16) | (d[i + 1] << 8) | d[i + 2]);
    return seen.size;
  }), { timeout: 10_000 }).toBeGreaterThan(5);

  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(axe.violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
  await page.getByRole("button", { name: "2D" }).click();
  await expect(page.locator(".react-flow__node").first()).toBeVisible();
  expect(errors).toEqual([]);
});
