// SPDX-License-Identifier: GPL-3.0-only

import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 90_000,
  expect: {
    timeout: 15_000,
  },
  reporter: [["list"]],
  outputDir: "/tmp/pw-test-results",
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://web:8080",
    acceptDownloads: true,
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "chromium-core",
      testMatch: /(fleet-host-detail|governance-patching|operations-telemetry-a11y)\.spec\.ts|accessibility\.e2e\.ts/,
      use: {
        ...devices["Desktop Chrome"],
        launchOptions: {
          args: ["--no-sandbox", "--disable-dev-shm-usage"],
        },
      },
    },
    {
      name: "chromium-auth-stig",
      dependencies: ["chromium-core"],
      testMatch: /auth-mfa-stig\.spec\.ts/,
      use: {
        ...devices["Desktop Chrome"],
        launchOptions: {
          args: ["--no-sandbox", "--disable-dev-shm-usage"],
        },
      },
    },
  ],
});
