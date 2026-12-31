import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, type TestInfo } from "@playwright/test";
import { mkdirSync } from "node:fs";

export const E2E_USER = process.env.AXIOM_E2E_USERNAME ?? "";
export const E2E_PASSWORD = process.env.AXIOM_E2E_PASSWORD ?? "";
export const E2E_TENANT = process.env.AXIOM_E2E_TENANT ?? "";

/** Fail loudly (never skip) when CI did not provision the Keycloak test user. */
export function requireIdentity(): void {
  if (!E2E_USER || !E2E_PASSWORD || !E2E_TENANT) {
    throw new Error("AXIOM_E2E_USERNAME/PASSWORD/TENANT not set: Keycloak test user was not provisioned (real IdP required).");
  }
}

/** Collects CSP violations and uncaught page errors; assert empty at the end of each test. */
const watched = new WeakMap<Page, string[]>();

export function watchPage(page: Page): string[] {
  const problems: string[] = [];
  watched.set(page, problems);
  page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy|Refused to/i.test(m.text())) problems.push(`csp: ${m.text()}`);
  });
  return problems;
}

export async function signIn(page: Page): Promise<void> {
  requireIdentity();
  await page.goto("/");
  await page.getByTestId("sign-in").click();
  // Keycloak's hosted login form (real IdP, Authorization Code + PKCE).
  await page.locator("#username").fill(E2E_USER);
  await page.locator("#password").fill(E2E_PASSWORD);
  await page.locator("#kc-login").click();
  await expect(page.getByRole("navigation", { name: "Breadcrumb" })).toBeVisible();
}

export async function expectAccessible(page: Page, context: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  const summary = results.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.length} node(s) — ${v.help}`);
  expect(summary, `axe violations on ${context}`).toEqual([]);
}

export async function snap(page: Page, info: TestInfo, name: string): Promise<void> {
  const dir = `test-results/screens/${info.project.name}`;
  mkdirSync(dir, { recursive: true });
  const path = `${dir}/${name}.png`;
  // Playwright's WebKit screenshot path injects its own <style> (caret/scrollbar handling), which WebKit
  // correctly blocks under style-src 'self'. Those test-harness violations are dropped; any style-src
  // violation raised by the app itself outside a screenshot still fails the test.
  const problems = watched.get(page);
  const before = problems?.length ?? 0;
  await page.screenshot({ path, fullPage: true, caret: "initial" });
  if (problems) {
    await page.waitForTimeout(150);
    const during = problems.splice(before);
    problems.push(...during.filter((p) => !/Refused to apply a stylesheet/.test(p)));
  }
  await info.attach(name, { path, contentType: "image/png" });
}
