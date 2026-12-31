import { expect, test, type Page } from "@playwright/test";
import { E2E_TENANT, expectAccessible, signIn, snap, watchPage } from "./helpers";

const MODULE_PATHS: Array<[string, string]> = [
  ["/", "Executive Overview"], ["/outcomes", "Outcomes"], ["/ontology/studio", "Ontology Studio"], ["/ontology/graph", "Knowledge Graph"],
  ["/ontology/entities", "Entity Explorer"], ["/data/catalog", "Data Catalog"], ["/data/glossary", "Business Glossary"],
  ["/data/lineage", "Data Lineage"], ["/data/sources", "Data Sources"], ["/data/connectors", "Connectors"], ["/data/quality", "Data Quality"],
  ["/intelligence/financial", "Financial Intelligence"], ["/intelligence/risk", "Risk Intelligence"], ["/agents/studio", "Agent Studio"],
  ["/agents", "Agents"], ["/automation/workflows", "Workflows"], ["/automation/approvals", "Approvals"],
  ["/delivery/implementations", "Implementations"], ["/delivery/migrations", "Migrations"], ["/trust/evidence", "Evidence"],
  ["/trust/audit", "Audit Logs"], ["/trust/security", "Security"], ["/trust/compliance", "Compliance"],
  ["/platform/admin", "Administration"], ["/platform/byoc", "BYOC Deployment Management"],
];

test("signed-out landing page is accessible and has no inline-script CSP violations", async ({ page }, info) => {
  const problems = watchPage(page);
  await page.goto("/");
  await expect(page.getByTestId("sign-in")).toBeVisible();
  await expectAccessible(page, "login");
  await snap(page, info, "01-login");
  expect(problems).toEqual([]);
});

test("real Keycloak login (code + PKCE) → shell bound to token tenant; no tokens in web storage", async ({ page }, info) => {
  const problems = watchPage(page);
  await signIn(page);
  await expect(page.getByRole("heading", { level: 1, name: "Executive Overview" })).toBeVisible();
  await expect(page.getByTestId("tenant-switcher")).toContainText(E2E_TENANT);
  await expect(page.getByTestId("mock-banner")).toHaveCount(0);
  const stored = await page.evaluate(() => JSON.stringify({ l: { ...localStorage }, s: { ...sessionStorage } }));
  expect(stored).not.toMatch(/eyJ[A-Za-z0-9_-]{10,}\./); // no JWTs persisted
  await expectAccessible(page, "executive overview");
  await snap(page, info, "02-overview");

  await clientNav(page, "/platform/admin");
  await expect(page.getByTestId("session-tenant")).toHaveText(E2E_TENANT);
  await snap(page, info, "03-administration-session");

  // Tokens live only in memory: a reload signs the app out; Keycloak SSO then re-establishes it without a password.
  await page.reload();
  await expect(page.getByTestId("sign-in")).toBeVisible();
  await page.getByTestId("sign-in").click();
  await expect(page.getByRole("heading", { level: 1, name: "Administration" })).toBeVisible();
  await expect(page.locator("#password")).toHaveCount(0);
  expect(problems).toEqual([]);
});

test("every module route renders an honest state and passes axe", async ({ page }, info) => {
  test.setTimeout(240_000);
  const problems = watchPage(page);
  await signIn(page);
  for (const [path, title] of MODULE_PATHS) {
    await clientNav(page, path);
    await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();
    await expect(page.getByTestId("backend-pending")).toBeVisible();
    await expectAccessible(page, path);
  }
  await snap(page, info, "04-module-pending-byoc");
  expect(problems).toEqual([]);
});

test("command palette, theme toggle and navigation are keyboard/touch operable", async ({ page }, info) => {
  const problems = watchPage(page);
  await signIn(page);
  await page.getByTestId("open-palette").click();
  const input = page.getByRole("combobox", { name: "Search actions and modules" });
  await expect(input).toBeFocused();
  await input.fill("lineage");
  await snap(page, info, "05-command-palette");
  await expectAccessible(page, "command palette");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: "Data Lineage" })).toBeVisible();

  await page.getByTestId("theme-toggle").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", /dark|light/);
  const theme = await page.locator("html").getAttribute("data-theme");
  await expectAccessible(page, `theme ${theme}`);
  await snap(page, info, `06-theme-${theme}`);

  const menu = page.getByRole("button", { name: "Open navigation" });
  if (await menu.isVisible()) {
    await menu.click();
    await expect(page.getByRole("navigation", { name: "Modules" })).toBeVisible();
    await snap(page, info, "07-mobile-nav-open");
    await page.getByRole("navigation", { name: "Modules" }).getByRole("link", { name: "Approvals" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Approvals" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Open navigation" })).toHaveAttribute("aria-expanded", "false");
  }
  expect(problems).toEqual([]);
});

/** Client-side navigation keeps the in-memory session (tokens are not persisted across reloads). */
async function clientNav(page: Page, path: string): Promise<void> {
  await page.evaluate((p) => {
    window.history.pushState({}, "", p);
    window.dispatchEvent(new PopStateEvent("popstate"));
  }, path);
}
