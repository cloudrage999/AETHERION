import { defineConfig, devices } from "@playwright/test";

// Browser tests for the console. They run against a real aetherd + worker started by
// scripts/ui-e2e-server.sh on a throwaway database with the demo seed.
// AETHER_UI_BROWSER=firefox or webkit (Safari's engine) runs them in another browser.
const browser = { firefox: devices["Desktop Firefox"], webkit: devices["Desktop Safari"] }[process.env.AETHER_UI_BROWSER ?? ""] ?? devices["Desktop Chrome"];
const port = process.env.AETHER_UI_PORT ?? "18431";
export default defineConfig({
  testDir: "e2e",
  timeout: 90_000,
  expect: { timeout: 15_000 },
  workers: 1,
  fullyParallel: false,
  reporter: [["list"]],
  use: { baseURL: `http://127.0.0.1:${port}`, trace: "retain-on-failure", ...browser },
  webServer: { command: "../scripts/ui-e2e-server.sh", url: `http://127.0.0.1:${port}/readyz`, timeout: 240_000, reuseExistingServer: false, stdout: "ignore", stderr: "pipe" },
});
