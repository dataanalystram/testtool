import { defineConfig, devices } from "@playwright/test";

/**
 * UX-pattern e2e against the DEV server with dev-only MSW mocks (VITE_AXIOM_MOCKS=1) on 127.0.0.1:3001.
 * Synthetic data and a mock session only; every screen shows the MOCK DATA banner. The REAL e2e suite
 * (playwright.config.ts) runs against the production build, real Keycloak and the real axiom-api.
 */
export default defineConfig({
  testDir: "./e2e-mocks",
  outputDir: "test-results/mocks-run",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  reporter: [["list"], ["json", { outputFile: "test-results/mocks/results.json" }], ["html", { open: "never", outputFolder: "playwright-report-mocks" }]],
  use: { baseURL: "http://127.0.0.1:3001", trace: "retain-on-failure", screenshot: "only-on-failure" },
  projects: [
    { name: "mock-desktop-light", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 }, colorScheme: "light" } },
    { name: "mock-desktop-dark", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 }, colorScheme: "dark" } },
    { name: "mock-mobile-light", use: { ...devices["Pixel 7"], colorScheme: "light" } },
    { name: "mock-mobile-dark", use: { ...devices["Pixel 7"], colorScheme: "dark" } },
  ],
  webServer: {
    command: "npm run dev:mocks:e2e",
    url: "http://127.0.0.1:3001",
    reuseExistingServer: false,
    timeout: 90_000,
  },
});
