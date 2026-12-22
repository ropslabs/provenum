// Browser tests of the web UI against a real server and a real container as
// the target. They are started by test/integration/webui_test.go (make
// integration), which sets the PROVENUM_E2E_* variables; they cannot run
// alone. Chromium only (npx playwright install chromium).
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  testMatch: "*.spec.mjs",
  // One server, one target, tests in order: each builds on the one before.
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 180_000,
  expect: { timeout: 30_000 },
  reporter: [["list"]],
  use: { baseURL: process.env.PROVENUM_E2E_URL, trace: "off", video: "off", screenshot: "off" },
  projects: [{ name: "chromium", use: { browserName: "chromium" } }],
});
