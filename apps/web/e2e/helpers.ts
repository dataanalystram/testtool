import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, type TestInfo } from "@playwright/test";
import { mkdirSync } from "node:fs";

export const E2E_USER = process.env.AXIOM_E2E_USERNAME ?? "";
export const E2E_PASSWORD = process.env.AXIOM_E2E_PASSWORD ?? "";
export const E2E_TENANT = process.env.AXIOM_E2E_TENANT ?? "";

/** Synthetic CI users (frontend.yml): analyst holds the "finance" marking; restricted does not; admin may draft/publish/seed. */
export type E2EUser = "analyst" | "admin" | "restricted";
const CREDS: Record<E2EUser, [string, string]> = {
  analyst: [E2E_USER, E2E_PASSWORD],
  admin: [process.env.AXIOM_E2E_ADMIN_USERNAME ?? "", process.env.AXIOM_E2E_ADMIN_PASSWORD ?? ""],
  restricted: [process.env.AXIOM_E2E_RESTRICTED_USERNAME ?? "", process.env.AXIOM_E2E_RESTRICTED_PASSWORD ?? ""],
};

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

export async function signIn(page: Page, who: E2EUser = "analyst"): Promise<void> {
  requireIdentity();
  const [user, password] = CREDS[who];
  if (!user || !password) throw new Error(`Keycloak test user '${who}' was not provisioned (real IdP required).`);
  await page.goto("/");
  await page.getByTestId("sign-in").click();
  // Keycloak's hosted login form (real IdP, Authorization Code + PKCE).
  await page.locator("#username").fill(user);
  await page.locator("#password").fill(password);
  await page.locator("#kc-login").click();
  await expect(page.getByRole("navigation", { name: "Breadcrumb" })).toBeVisible();
}

export async function expectAccessible(page: Page, context: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  // Name the offending nodes so a failure is fixable from the CI log alone.
  const summary = results.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.length} node(s) — ${v.help} [${v.nodes.map((n) => n.target.join(" ")).join(" | ")}]`);
  expect(summary, `axe violations on ${context}`).toEqual([]);
}

/**
 * No sideways scroll on the page. On failure the message names the elements that stick out past the
 * viewport (and are not clipped by a scrolling ancestor), so a phone overflow is fixable from the CI log.
 */
export async function expectNoSideScroll(page: Page, context: string): Promise<void> {
  const r = await page.evaluate(() => {
    const de = document.documentElement;
    const cw = de.clientWidth;
    // Fixed chrome follows the layout viewport (which an overflow widens), so it is a symptom, never the cause.
    const inFixed = (el: Element): boolean => {
      for (let a: Element | null = el; a && a !== document.body; a = a.parentElement) if (getComputedStyle(a).position === "fixed") return true;
      return false;
    };
    const clipBy = (el: Element): string => {
      for (let a = el.parentElement; a && a !== document.body; a = a.parentElement) {
        if (getComputedStyle(a).overflowX !== "visible") return typeof a.className === "string" ? a.className.split(/\s+/)[0] ?? a.tagName : a.tagName;
      }
      return "";
    };
    const rows: Array<{ right: number; clipped: boolean; text: string }> = [];
    for (const el of Array.from(document.body.querySelectorAll("*"))) {
      const b = el.getBoundingClientRect();
      if (b.width === 0 || b.right <= cw + 0.5) continue;
      const fixed = inFixed(el);
      const kidOut = Array.from(el.children).some((k) => k.getBoundingClientRect().right > cw + 0.5);
      const cls = typeof el.className === "string" && el.className ? "." + el.className.trim().split(/\s+/).join(".") : "";
      const tid = el.getAttribute("data-testid");
      const clip = clipBy(el);
      rows.push({
        right: b.right,
        clipped: clip !== "" || fixed,
        text: `${el.tagName.toLowerCase()}${cls}${tid ? `[data-testid=${tid}]` : ""} right=${Math.round(b.right)} width=${Math.round(b.width)} pos=${getComputedStyle(el).position}${kidOut ? "" : " leaf"}${clip ? ` clipped-by=${clip}` : ""}${fixed ? " in-fixed" : ""}`,
      });
    }
    // Unclipped elements first: content inside a scrolling wrap is never the cause.
    rows.sort((x, y) => Number(x.clipped) - Number(y.clipped) || y.right - x.right);
    return { overflow: de.scrollWidth - cw, cw, sw: de.scrollWidth, bw: document.body.scrollWidth, out: rows.slice(0, 12).map((x) => x.text) };
  });
  expect(r.overflow, `sideways scroll on ${context} (viewport ${r.cw}px, html ${r.sw}px, body ${r.bw}px): ${r.out.join(" | ") || "no element outside the viewport"}`).toBeLessThanOrEqual(0);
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
  // Full-page capture with the sticky header/sidebar made static and the page at the top, so chrome is
  // drawn once at the top instead of at the scroll offset mid-page.
  await page.evaluate(() => {
    window.scrollTo(0, 0);
    document.documentElement.dataset.capture = "true";
  });
  try {
    await page.screenshot({ path, fullPage: true, caret: "initial" });
  } finally {
    await page.evaluate(() => {
      delete document.documentElement.dataset.capture;
    });
  }
  if (problems) {
    await page.waitForTimeout(150);
    const during = problems.splice(before);
    problems.push(...during.filter((p) => !/Refused to apply a stylesheet/.test(p)));
  }
  await info.attach(name, { path, contentType: "image/png" });
}

/** Client-side navigation keeps the in-memory session (tokens are not persisted across reloads). */
export async function clientNav(page: Page, path: string): Promise<void> {
  await page.evaluate((p) => {
    window.history.pushState({}, "", p);
    window.dispatchEvent(new PopStateEvent("popstate"));
  }, path);
}

/** The bearer token the app sends to the API, captured from its own request (kept in test memory only). */
export function captureBearer(page: Page): () => string {
  let token = "";
  page.on("request", (r) => {
    const a = r.headers()["authorization"];
    if (r.url().includes("/api/v1/") && a?.startsWith("Bearer ")) token = a.slice(7);
  });
  return () => token;
}

export async function setTheme(page: Page, theme: "light" | "dark"): Promise<void> {
  for (let i = 0; i < 3 && (await page.locator("html").getAttribute("data-theme")) !== theme; i++) await page.getByTestId("theme-toggle").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
}

/**
 * Viewport screenshot (what the user sees on that device, not a full-page stitch). The sticky header stays
 * where the user sees it: when `target` is given, it is scrolled into view and then nudged down by the
 * sticky header's height so the header never covers it. Copied to test-results/screens/<project>/.
 */
export async function shot(page: Page, info: TestInfo, name: string, target?: import("@playwright/test").Locator): Promise<void> {
  const dir = `test-results/screens/${info.project.name}`;
  mkdirSync(dir, { recursive: true });
  const path = `${dir}/${name}.png`;
  const problems = watched.get(page);
  const before = problems?.length ?? 0;
  if (target) {
    await target.first().scrollIntoViewIfNeeded();
    await page.evaluate(() => {
      const h = document.querySelector(".ax-topbar")?.getBoundingClientRect().height ?? 0;
      window.scrollBy(0, -Math.ceil(h + 8));
    });
  } else {
    await page.evaluate(() => window.scrollTo(0, 0));
  }
  await page.waitForTimeout(100);
  await page.screenshot({ path, fullPage: false, caret: "initial" });
  if (problems) {
    await page.waitForTimeout(150);
    const during = problems.splice(before);
    problems.push(...during.filter((p) => !/Refused to apply a stylesheet/.test(p)));
  }
  await info.attach(name, { path, contentType: "image/png" });
}
