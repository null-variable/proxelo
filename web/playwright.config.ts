import { defineConfig } from "@playwright/test";

// Console end-to-end tests against a control plane started by
// e2e/global-setup.ts with a fresh data directory; PROXELO_BIN is the
// proxelo binary with this console embedded.
export default defineConfig({
  testDir: "e2e",
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 30_000,
  reporter: process.env.CI ? [["list"], ["github"]] : "list",
  use: {
    baseURL: "http://127.0.0.1:19543",
    trace: "retain-on-failure",
  },
});
