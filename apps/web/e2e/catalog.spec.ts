import { expect, test, type Page, type Response } from "@playwright/test";
import { captureBearer, clientNav, expectAccessible, setTheme, signIn, snap, watchPage } from "./helpers";

/**
 * M3 catalog UI against the REAL axiom-api and REAL Keycloak. The e2e api-host seeds a synthetic catalog
 * (apps/web/e2e/api-host/src/catalog_seed.rs) through the public catalog-store-pg API. erp.invoices carries
 * the "finance" marking; finance.receivables and bi.revenue_overview derive from it through lineage and
 * inherit the marking. The analyst holds /axiom-markings/finance (Keycloak group); the restricted user does not.
 */
test.describe.configure({ mode: "serial" });

const API = "/api/v1";
const HIDDEN = ["erp.invoices", "finance.receivables", "bi.revenue_overview"];
let invoicesId = "";
let pipelineId = "";

function recordApi(page: Page): Array<{ url: string; status: number; body: unknown }> {
  const out: Array<{ url: string; status: number; body: unknown }> = [];
  page.on("response", async (r: Response) => {
    if (!r.url().includes(`${API}/catalog`) || r.request().method() !== "GET") return;
    try {
      out.push({ url: r.url(), status: r.status(), body: await r.json() });
    } catch {
      /* non-JSON */
    }
  });
  return out;
}

/** Type a catalog search and wait until the result count reflects exactly that query. */
async function catalogSearch(page: Page, q: string) {
  await page.getByTestId("catalog-search").fill(q);
  await expect(page.getByTestId("catalog-count")).toHaveAttribute("data-settled", "true");
}

async function openAsset(page: Page, qn: string) {
  const row = page.getByTestId("asset-row").and(page.locator(`[data-qn="${qn}"]`));
  await expect(row).toBeVisible();
  await row.click();
  await expect(page.getByTestId("asset-detail")).toHaveAttribute("data-asset", qn);
}

async function lineageFor(page: Page, query: string, qn: string) {
  const picker = page.getByTestId("lineage-focus-picker");
  await picker.getByRole("searchbox").fill(query);
  await expect(picker).toHaveAttribute("data-query", query);
  await expect(picker).toHaveAttribute("data-settled", "true");
  const opt = picker.getByTestId("lineage-focus-picker-option").filter({ hasText: qn }).first();
  await expect(opt).toBeVisible();
  await opt.click();
  await expect(opt).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByTestId("lineage-graph")).toBeVisible();
}

async function expandAllLineage(page: Page) {
  await page.getByTestId("lineage-expand-all").click();
  const g = page.getByTestId("lineage-graph");
  await expect(g).toHaveAttribute("data-busy", "false", { timeout: 60_000 });
  await expect.poll(async () => (await page.getByTestId("lineage-capped").count()) > 0 || (await g.getAttribute("data-frontier")) === "0", { timeout: 60_000 }).toBe(true);
}

function lineageRow(page: Page, qn: string) {
  return page.getByTestId("lineage-node-row").and(page.locator(`[data-qn="${qn}"]`));
}

test("analyst: catalog search, asset detail with owners/terms/certification, marked asset visible", async ({ page }, info) => {
  const problems = watchPage(page);
  const api = recordApi(page);
  await signIn(page, "analyst");
  await clientNav(page, "/data/catalog");
  await expect(page.getByTestId("catalog-view")).toBeVisible();
  await catalogSearch(page, "pipeline");
  await openAsset(page, "sales.pipeline_summary");
  const d = page.getByTestId("asset-detail");
  await expect(page.locator('[data-testid="cert-badge"][data-cert="certified"]').first()).toBeVisible();
  await expect(d).toContainText("e2e-synthetic-data-steward");
  await expect(d.getByTestId("asset-term").filter({ hasText: "Pipeline" })).toBeVisible();
  await expectAccessible(page, "catalog (analyst)");
  await snap(page, info, "cat-01-catalog-analyst-light");
  await catalogSearch(page, "invoices");
  await openAsset(page, "erp.invoices");
  await expect(page.getByTestId("asset-detail")).toContainText("finance");
  const items = api.flatMap((a) => (a.url.includes("/catalog/assets?") ? ((a.body as { items?: Array<{ id: string; qualified_name: string }> }).items ?? []) : []));
  invoicesId = items.find((i) => i.qualified_name === "erp.invoices")?.id ?? "";
  pipelineId = items.find((i) => i.qualified_name === "sales.pipeline_summary")?.id ?? "";
  expect(invoicesId).not.toBe("");
  expect(pipelineId).not.toBe("");
  await setTheme(page, "dark");
  await expectAccessible(page, "catalog dark");
  await snap(page, info, "cat-02-catalog-analyst-dark");
  await setTheme(page, "light");
  expect(problems).toEqual([]);
});

test("analyst: lineage opens one hop up and down, expands to the marked source", async ({ page }, info) => {
  const problems = watchPage(page);
  await signIn(page, "analyst");
  await clientNav(page, "/data/lineage");
  await lineageFor(page, "pipeline", "sales.pipeline_summary");
  for (const qn of ["crm.accounts", "crm.opportunities", "bi.pipeline_dashboard", "bi.revenue_overview"]) await expect(lineageRow(page, qn)).toBeVisible();
  await expect(lineageRow(page, "erp.invoices")).toHaveCount(0); // two hops away: not opened yet
  await expandAllLineage(page);
  await expect(lineageRow(page, "finance.receivables")).toBeVisible();
  await expect(lineageRow(page, "erp.invoices")).toBeVisible();
  await page.getByTestId("lineage-edge-row").filter({ hasText: "filter unpaid invoices" }).first().press("Enter");
  await expect(page.getByTestId("lineage-edge-details")).toContainText("filter unpaid invoices");
  await expect.poll(async () => Number(await page.getByTestId("cytoscape-graph").getAttribute("data-label-px"))).toBeGreaterThanOrEqual(11);
  await expectAccessible(page, "lineage (analyst)");
  await snap(page, info, "cat-03-lineage-analyst-light");
  await setTheme(page, "dark");
  await expectAccessible(page, "lineage dark");
  await snap(page, info, "cat-04-lineage-analyst-dark");
  await setTheme(page, "light");
  expect(problems).toEqual([]);
});

test("analyst: glossary from an asset term; access request created then cancelled", async ({ page }, info) => {
  const problems = watchPage(page);
  await signIn(page, "analyst");
  await clientNav(page, "/data/catalog");
  await catalogSearch(page, "receivables");
  await openAsset(page, "finance.receivables");
  await page.getByTestId("asset-term").filter({ hasText: "Receivable" }).click();
  await expect(page.getByTestId("glossary-view")).toBeVisible();
  await expect(page.getByTestId("term-detail")).toContainText("Invoiced amount not yet paid");
  await expect(page.getByTestId("term-relations")).toContainText("Account");
  await expect(page.locator('[data-testid="term-asset"][data-qn="erp.invoices"]')).toBeVisible();
  await expectAccessible(page, "glossary (analyst)");
  await snap(page, info, "cat-05-glossary-analyst");

  await clientNav(page, "/data/catalog");
  await catalogSearch(page, "pipeline");
  await openAsset(page, "sales.pipeline_summary");
  const reason = `Quarterly pipeline review (${info.project.name})`;
  await page.getByTestId("request-reason").fill(reason);
  await page.getByTestId("request-access").click();
  await expect(page.getByTestId("request-created")).toContainText("pending");
  await clientNav(page, "/data/access-requests");
  const row = page.getByRole("row").filter({ hasText: reason });
  await expect(row.getByTestId("request-status")).toHaveAttribute("data-status", "pending");
  await expectAccessible(page, "access requests");
  await snap(page, info, "cat-06-access-requests");
  await row.getByTestId("request-cancel").click();
  await expect(row.getByTestId("request-status")).toHaveAttribute("data-status", "cancelled");
  expect(problems).toEqual([]);
});

test("restricted user: marked assets never appear in catalog search, counts, lineage or glossary (UI + API)", async ({ page }, info) => {
  test.setTimeout(150_000);
  const problems = watchPage(page);
  const api = recordApi(page);
  const bearer = captureBearer(page);
  await signIn(page, "restricted");

  await clientNav(page, "/data/catalog");
  await catalogSearch(page, "invoices");
  await expect(page.getByTestId("catalog-count")).toHaveAttribute("data-count", "0");
  await catalogSearch(page, "");
  for (const qn of HIDDEN) await expect(page.locator(`[data-testid="asset-row"][data-qn="${qn}"]`)).toHaveCount(0);
  await expect(page.locator('[data-testid="asset-row"][data-qn="sales.pipeline_summary"]')).toBeVisible();
  await expectAccessible(page, "catalog (restricted)");
  await snap(page, info, "cat-07-catalog-restricted");

  await clientNav(page, "/data/lineage");
  await lineageFor(page, "pipeline", "sales.pipeline_summary");
  await expandAllLineage(page);
  await expect(lineageRow(page, "crm.accounts")).toBeVisible();
  await expect(lineageRow(page, "bi.pipeline_dashboard")).toBeVisible();
  for (const qn of HIDDEN) await expect(lineageRow(page, qn)).toHaveCount(0);
  await expect(page.getByRole("table", { name: /Lineage edges/ })).not.toContainText("filter unpaid invoices");
  await expectAccessible(page, "lineage (restricted)");
  await snap(page, info, "cat-08-lineage-restricted");

  // Glossary: the Receivable term exists, but none of its linked (marked) assets is listed or counted.
  await clientNav(page, "/data/catalog");
  await catalogSearch(page, "accounts");
  await openAsset(page, "crm.accounts");
  await page.getByTestId("asset-term").filter({ hasText: "Account" }).click();
  await page.getByTestId("glossary-term").filter({ hasText: "Receivable" }).click();
  await expect(page.getByTestId("term-detail")).toContainText("Invoiced amount not yet paid");
  await expect(page.getByRole("table", { name: /0 linked assets visible to you/ })).toBeVisible();
  await snap(page, info, "cat-09-glossary-restricted");

  // What the browser received never names a hidden asset.
  const text = JSON.stringify(api.map((a) => a.body));
  for (const qn of HIDDEN) expect(text).not.toContain(qn);

  // API with the restricted user's own token: hidden == missing.
  const auth = { authorization: `Bearer ${bearer()}` };
  const s = await page.request.get(`${API}/catalog/assets?q=invoices`, { headers: auth });
  expect(s.status()).toBe(200);
  expect(((await s.json()) as { items: unknown[] }).items).toHaveLength(0);
  expect(invoicesId).not.toBe("");
  for (const p of [`/catalog/assets/${invoicesId}`, `/catalog/assets/${invoicesId}/lineage`]) {
    expect((await page.request.get(`${API}${p}`, { headers: auth })).status(), p).toBe(404);
  }
  const lin = await page.request.get(`${API}/catalog/assets/${pipelineId}/lineage?depth=5`, { headers: auth });
  expect(lin.status()).toBe(200);
  const lt = JSON.stringify(await lin.json());
  for (const qn of HIDDEN) expect(lt).not.toContain(qn);
  expect(lt).not.toContain(invoicesId);
  const req = await page.request.post(`${API}/catalog/assets/${invoicesId}/access-requests`, { headers: { ...auth, "content-type": "application/json" }, data: { reason: "probe" } });
  expect(req.status()).toBe(404);
  expect(problems).toEqual([]);
});
