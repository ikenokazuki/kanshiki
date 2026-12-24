import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  testMatch: "*.e2e.ts",
  workers: 1,
  timeout: 90_000,
  reporter: "list",
  outputDir: process.env["RESULTS"] ?? "../test-results/e2e",
  webServer: { command: "node server.mjs", url: "http://127.0.0.1:4173/" },
  use: { baseURL: "http://127.0.0.1:4173" },
  projects: (["chromium", "firefox", "webkit"] as const).map((browserName) => ({ name: browserName, use: { browserName } })),
});
