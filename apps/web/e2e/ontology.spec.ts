import { expect, test, type Page, type Response } from "@playwright/test";
import { captureBearer, clientNav, expectAccessible, setTheme, signIn, snap, watchPage } from "./helpers";

/**
 * M1 ontology UI against the REAL axiom-api (local profile, synthetic dataset) and REAL Keycloak.
 * Three synthetic users in one tenant: admin (seed, draft, publish), analyst (holds the "finance"
 * marking) and restricted (no marking). Invoices carry the "finance" marking in the demo ontology.
 */
test.describe.configure({ mode: "serial" });

const API = "/api/v1";
/** The customer (not the organisation of the same name): option text is "<title><type label>". */
// Display names drop the "(synthetic)" suffix (design system §7); the data still carries it.
const CUSTOMER_N = /Customer November(?: \(synthetic\))?\s*Customer\b/;
let invoiceId = "";

/** Collect JSON bodies of the app's own API responses (what the browser actually received). */
function recordApi(page: Page): Array<{ url: string; status: number; body: unknown }> {
  const out: Array<{ url: string; status: number; body: unknown }> = [];
  page.on("response", async (r: Response) => {
    if (!r.url().includes(`${API}/`) || r.request().method() !== "GET") return;
    try {
      out.push({ url: r.url(), status: r.status(), body: await r.json() });
    } catch {
      /* non-JSON */
    }
  });
  return out;
}

/** Expand all, then wait until no expansion runs and every visible node has been expanded (or the cap stopped it). */
async function expandAllAndSettle(page: Page) {
  await page.getByTestId("expand-all").click();
  const kg = page.getByTestId("knowledge-graph");
  await expect(kg).toHaveAttribute("data-busy", "false", { timeout: 60_000 });
  await expect.poll(async () => (await page.getByTestId("expand-capped").count()) > 0 || (await kg.getAttribute("data-frontier")) === "0", { timeout: 60_000 }).toBe(true);
}

async function apiBody<T>(api: Array<{ url: string; body: unknown }>, part: string): Promise<T> {
  await expect.poll(() => api.some((a) => a.url.includes(part))).toBe(true);
  return api.find((a) => a.url.includes(part))?.body as T;
}

/**
 * Type into a picker, wait until its list is the server's answer for exactly that query (debounce done,
 * no fetch in flight), then click the visible option and confirm it was picked. No sleeps: the earlier
 * race clicked a default-list option while the list was being replaced (WebKit tap landed on nothing).
 */
async function pickFocus(page: Page, testId: string, query: string, option: RegExp) {
  const picker = page.getByTestId(testId);
  await picker.getByRole("searchbox").fill(query);
  await expect(picker).toHaveAttribute("data-query", query);
  await expect(picker).toHaveAttribute("data-settled", "true");
  const opt = picker.getByTestId(`${testId}-option`).filter({ hasText: option }).first();
  await expect(opt).toBeVisible();
  await opt.click();
  await expect(opt).toHaveAttribute("aria-pressed", "true");
}

/** Node labels are drawn at >= 11 CSS px on screen at the current (fit) zoom. */
async function expectReadableLabels(page: Page) {
  await expect.poll(async () => Number(await page.getByTestId("cytoscape-graph").getAttribute("data-label-px"))).toBeGreaterThanOrEqual(11);
}

test("admin loads the synthetic dataset from Ontology Studio (local profile route)", async ({ page }, info) => {
  const problems = watchPage(page);
  await signIn(page, "admin");
  await clientNav(page, "/ontology/studio");
  await expect(page.getByTestId("ontology-studio")).toBeVisible();
  await page.getByTestId("seed-demo").click();
  await expect(page.getByTestId("seed-done")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("table", { name: /Object types/ })).toContainText("customer");
  await expect(page.getByRole("table", { name: /Object types/ })).toContainText("invoice");
  await expect(page.getByTestId("access-lens")).toContainText("finance");
  await expectAccessible(page, "ontology studio (admin)");
  await snap(page, info, "ont-01-studio-admin-light");
  expect(problems).toEqual([]);
});

test("admin: invalid draft is rejected inline; a valid draft shows impact and publishes", async ({ page }, info) => {
  const problems = watchPage(page);
  await signIn(page, "admin");
  await clientNav(page, "/ontology/studio");
  await page.getByTestId("draft-start").click();
  const json = page.getByTestId("draft-json");
  await expect(json).toHaveValue(/"object_types"/);
  const valid = await json.inputValue();
  await json.fill(JSON.stringify({ object_types: [{ api_name: "Not A Valid Name", properties: [] }], link_types: [] }));
  await page.getByTestId("draft-save").click();
  await expect(page.getByTestId("draft-issues").or(page.getByTestId("api-problem"))).toBeVisible();
  await json.fill(valid);
  await page.getByTestId("draft-save").click();
  await expect(page.getByTestId("draft-impact")).toBeVisible();
  await expect(page.getByTestId("impact-breaking")).toHaveText("none");
  await expectAccessible(page, "draft impact");
  await snap(page, info, "ont-02-studio-draft-impact");
  await page.getByTestId("publish-start").click();
  await page.getByTestId("publish-confirm").click();
  await expect(page.getByTestId("publish-done")).toBeVisible();
  expect(problems).toEqual([]);
});

test("analyst: explorer search over visible values, preview split, source evidence", async ({ page }, info) => {
  const problems = watchPage(page);
  const bearer = captureBearer(page);
  await signIn(page, "analyst");
  await clientNav(page, "/ontology/entities");
  await expect(page.getByTestId("entity-explorer")).toBeVisible();
  await page.getByTestId("explorer-search").fill("INV-n-1");
  await expect(page.getByTestId("result-row").first()).toContainText("INV-n-1");
  await expect(page.getByTestId("results-total")).toHaveText(/^[1-9]\d* visible$/);
  await page.getByTestId("result-row").first().click();
  const preview = page.getByTestId("object-preview");
  await expect(preview).toBeVisible();
  invoiceId = (await preview.getAttribute("data-object-id")) ?? "";
  expect(invoiceId).toMatch(/^[0-9a-f-]{36}$/);

  // Back to the list (on phones the preview replaces it), filtered to the customer type.
  await clientNav(page, "/ontology/entities?type=customer");
  await page.getByTestId("explorer-search").fill("Customer November");
  await page.getByTestId("result-row").filter({ hasText: CUSTOMER_N }).first().click();
  await expect(page.getByTestId("object-properties")).toContainText("health_score");
  await expectAccessible(page, "entity explorer preview");
  await snap(page, info, "ont-03-explorer-preview-light");
  await setTheme(page, "dark");
  await expectAccessible(page, "entity explorer preview dark");
  await snap(page, info, "ont-03-explorer-preview-dark");
  await setTheme(page, "light");

  await page.getByTestId("evidence-link").first().click();
  await expect(page.getByTestId("evidence-view")).toBeVisible();
  await expect(page.getByTestId("evidence-source-id")).not.toHaveText("");
  await expectAccessible(page, "evidence");
  await snap(page, info, "ont-04-evidence");

  // API: the analyst (finance marking) sees invoices.
  const r = await page.request.get(`${API}/objects?type=invoice`, { headers: { authorization: `Bearer ${bearer()}` } });
  expect(r.status()).toBe(200);
  expect(((await r.json()) as { total_visible: number }).total_visible).toBeGreaterThan(0);
  expect(problems).toEqual([]);
});

test("analyst: knowledge graph opens one hop, expands, caps expand-all, shows link details (light + dark)", async ({ page }, info) => {
  test.setTimeout(120_000);
  const problems = watchPage(page);
  await signIn(page, "analyst");
  await clientNav(page, "/ontology/graph");
  await pickFocus(page, "graph-focus-picker", "Customer November", CUSTOMER_N);
  await expect(page.getByTestId("cytoscape-graph")).toBeVisible();
  await expect(page.getByTestId("graph-stats")).toContainText("objects");
  const before = await page.getByTestId("node-row").count();
  expect(before).toBeGreaterThan(1);
  // Expand the contract with the table control (keyboard-reachable path to `+`).
  // Keyboard activation (the accessible path to the graph; also immune to touch-layout pointer interception).
  await page.getByTestId("node-row").filter({ hasText: "C-n-2026" }).first().press("Enter");
  await page.getByTestId("expand-node").click();
  await expect.poll(() => page.getByTestId("node-row").count()).toBeGreaterThan(before);
  await expandAllAndSettle(page);
  const rows = await page.getByTestId("node-row").count();
  expect(rows).toBeLessThanOrEqual(60 + 50);
  await page.getByTestId("edge-row").filter({ hasText: "Ticket affects" }).first().press("Enter");
  const details = page.getByTestId("edge-details");
  await expect(details).toContainText("Ticket affects");
  // Link details speak words, not storage keys.
  await expect(details).toContainText("Recorded");
  await expect(details).toContainText("Rule");
  await expect(details).not.toContainText("recorded_at");
  await expect(details).not.toContainText("ticket_affects");
  await expect(page.getByTestId("graph-side")).toContainText("Inferred");
  // A busy graph labels only the selected link on the canvas (no overlapping labels around the focus).
  await expect(page.getByTestId("edge-label-mode")).toHaveAttribute("data-mode", "selected");
  await expect(page.getByTestId("cytoscape-graph")).toHaveAttribute("data-labelled-edges", "1");
  // No sideways scroll on any width, phones included.
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  await expectReadableLabels(page);
  // Run axe from a fixed scroll position: after the edge row takes focus the page can stop with a node
  // row half under the sticky 44px top bar, and axe target-size counts only the unobscured area.
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(500);
  await expectAccessible(page, "knowledge graph");
  await snap(page, info, "ont-05-graph-light");
  await setTheme(page, "dark");
  await page.waitForTimeout(500);
  await expectAccessible(page, "knowledge graph dark");
  await snap(page, info, "ont-05-graph-dark");
  await setTheme(page, "light");
  expect(problems).toEqual([]);
});

test("analyst: path finder connects a customer to a contributing project", async ({ page }, info) => {
  const problems = watchPage(page);
  await signIn(page, "analyst");
  await clientNav(page, "/ontology/path");
  await pickFocus(page, "path-from", "Customer November", CUSTOMER_N);
  await pickFocus(page, "path-to", "data migration", /data migration/);
  await expect(page.getByTestId("path-result")).toBeVisible();
  await expect(page.getByTestId("path-result")).toContainText("Customer N data migration");
  await expectAccessible(page, "path finder");
  await snap(page, info, "ont-06-path");
  expect(problems).toEqual([]);
});

test("analyst: Financial exposure answers the five questions with fact/inferred/predicted labels", async ({ page }, info) => {
  const problems = watchPage(page);
  const api = recordApi(page);
  await signIn(page, "analyst");
  await clientNav(page, "/intelligence/financial");
  await expect(page.getByTestId("exposure-view")).toBeVisible();
  const row = page.getByRole("row").filter({ has: page.getByTestId("exposure-customer").filter({ hasText: "Customer November" }) });
  await expect(row).toBeVisible();
  await expect(row.getByTestId("exposure-overdue")).not.toHaveText("—");
  for (const n of [1, 2, 3, 4, 5]) await expect(page.locator(`#q${n}`)).toBeVisible();
  await expect(page.locator('[data-assertion="fact"]').first()).toBeVisible();
  await expect(page.locator('[data-assertion="inferred"]').first()).toBeVisible();
  await expect(page.getByTestId("exposure-predictions").locator('[data-assertion="predicted"]').first()).toBeVisible();
  await expect(page.getByTestId("exposure-hidden-types")).toHaveText("none");
  const body = await apiBody<{ not_visible_types: string[] }>(api, "/usecases/customer-exposure");
  expect(body.not_visible_types).toEqual([]);
  await expectAccessible(page, "financial exposure");
  await snap(page, info, "ont-07-exposure-analyst-light");
  await setTheme(page, "dark");
  await expectAccessible(page, "financial exposure dark");
  await snap(page, info, "ont-07-exposure-analyst-dark");
  await setTheme(page, "light");
  expect(problems).toEqual([]);
});

test("restricted user: graph, search, counts and exposure never reveal marked objects (UI + API)", async ({ page }, info) => {
  test.setTimeout(150_000);
  const problems = watchPage(page);
  const api = recordApi(page);
  const bearer = captureBearer(page);
  await signIn(page, "restricted");

  // Studio: read-only, and the lens names the hidden type without any instance count.
  await clientNav(page, "/ontology/studio");
  await expect(page.getByTestId("studio-readonly")).toBeVisible();
  await expect(page.getByTestId("draft-editor")).toHaveCount(0);
  await expect(page.getByTestId("seed-demo")).toHaveCount(0);
  await expect(page.getByTestId("lens-hidden-types")).toContainText("Invoice");
  await expect(page.getByTestId("lens-markings")).toHaveText("none");

  // Explorer: invoice values are not searchable; invoice type has no count.
  await clientNav(page, "/ontology/entities");
  await expect(page.getByTestId("hidden-type-list")).toContainText("Invoice");
  await page.getByTestId("explorer-search").fill("INV-");
  await expect(page.getByTestId("results-total")).toHaveText("0 visible");
  await expect(page.getByTestId("result-row")).toHaveCount(0);
  await expect(page.getByTestId("lens-count-invoice")).toHaveCount(0);
  await expectAccessible(page, "explorer restricted");
  await snap(page, info, "ont-08-explorer-restricted");

  // Graph around the same customer, fully expanded: no invoice is ever drawn or listed.
  await clientNav(page, "/ontology/graph");
  await pickFocus(page, "graph-focus-picker", "Customer November", CUSTOMER_N);
  await expect(page.getByTestId("cytoscape-graph")).toBeVisible();
  await expandAllAndSettle(page);
  await expect(page.getByRole("table", { name: /Objects in the graph/ })).not.toContainText("INV-");
  await expect(page.getByRole("table", { name: /Links in the graph/ })).not.toContainText("Invoice for");
  await expect(page.getByRole("table", { name: /Links in the graph/ })).not.toContainText("invoice_for");
  await snap(page, info, "ont-09-graph-restricted");

  // Exposure: no overdue amounts (fact R1 needs invoices), hidden type disclosed, nothing estimated.
  await clientNav(page, "/intelligence/financial");
  await expect(page.getByTestId("exposure-hidden-types")).toContainText("Invoice");
  const row = page.getByRole("row").filter({ has: page.getByTestId("exposure-customer").filter({ hasText: "Customer November" }) });
  await expect(row.getByTestId("exposure-overdue")).toHaveText("—");
  await expectAccessible(page, "exposure restricted");
  await snap(page, info, "ont-10-exposure-restricted");

  // API: what the browser received never contains an invoice object or link.
  await apiBody(api, "/usecases/customer-exposure");
  const text = JSON.stringify(api.map((a) => a.body));
  expect(text).not.toMatch(/"object_type":"invoice"/);
  expect(text).not.toMatch(/"link_type":"invoice_for"/);
  expect(text).not.toContain("INV-n-1");
  const counts = await apiBody<{ counts_visible: Record<string, number> }>(api, "/objects/counts");
  expect(counts.counts_visible.invoice ?? 0).toBe(0);
  expect(counts.counts_visible.customer ?? 0).toBeGreaterThan(0);
  const exposure = await apiBody<{ not_visible_types: string[]; exposed_customers: Array<{ overdue_by_currency: Record<string, number> }> }>(api, "/usecases/customer-exposure");
  expect(exposure.not_visible_types).toContain("invoice");
  expect(exposure.exposed_customers.every((c) => Object.keys(c.overdue_by_currency).length === 0)).toBe(true);

  // API direct with the restricted user's own token: hidden == missing; writes are refused.
  const auth = { authorization: `Bearer ${bearer()}` };
  const typed = await page.request.get(`${API}/objects?type=invoice`, { headers: auth });
  expect(typed.status()).toBe(200);
  expect(((await typed.json()) as { total_visible: number }).total_visible).toBe(0);
  expect(invoiceId).not.toBe("");
  for (const p of [`/objects/${invoiceId}`, `/objects/${invoiceId}/graph`, `/objects/${invoiceId}/events`]) {
    expect((await page.request.get(`${API}${p}`, { headers: auth })).status(), p).toBe(404);
  }
  const draft = await page.request.post(`${API}/ontology/drafts`, { headers: { ...auth, "content-type": "application/json" }, data: { object_types: [], link_types: [] } });
  expect(draft.status()).toBe(403);
  expect(problems).toEqual([]);
});
