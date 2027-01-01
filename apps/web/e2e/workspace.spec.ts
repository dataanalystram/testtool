import { expect, test, type APIRequestContext, type Page, type Response } from "@playwright/test";
import { captureBearer, clientNav, expectAccessible, setTheme, shot, signIn, watchPage } from "./helpers";

/**
 * Home feed, Agents / Approvals, Financial / Risk Intelligence and Outcomes against the REAL axiom-api
 * (M4 /intelligence, M5 /agents, M6 /outcomes + /feed) and REAL Keycloak. The api-host seeds the synthetic
 * dataset, the agent policy and one agent draft requested by the e2e admin (e2e/api-host/src/agents_seed.rs);
 * the outcome, its metric and its contract are created here over HTTP by the admin. No CI session has MFA,
 * so approvals are refused by the server and the UI shows that refusal. Runs after ontology/shell specs.
 */
test.describe.configure({ mode: "serial" });

const API = "/api/v1";
const OUTCOME = "reduce_overdue_eur_ui";
const CONTRACT = "overdue_recovery_fee_ui";

function day(offset: number): string {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + offset);
  return d.toISOString().slice(0, 10);
}

const METRIC_YAML = `format: axiom.metric/v1
name: overdue_by_segment
display_name: Overdue invoices by customer segment (synthetic)
source: invoice
filter: paid = false AND days_overdue > 0
dimensions:
  - name: currency
    expr: currency
  - name: segment
    expr: contract.customer.segment
measures:
  - name: overdue_amount
    expr: SUM(amount)
  - name: invoices
    expr: COUNT()
`;

function recordApi(page: Page): Array<{ url: string; status: number; body: unknown }> {
  const out: Array<{ url: string; status: number; body: unknown }> = [];
  page.on("response", async (r: Response) => {
    if (!r.url().includes(`${API}/`)) return;
    try {
      out.push({ url: r.url(), status: r.status(), body: await r.json() });
    } catch {
      /* non-JSON */
    }
  });
  return out;
}

async function call(req: APIRequestContext, token: string, method: "GET" | "POST" | "PUT" | "DELETE", path: string, body?: unknown, contentType = "application/json") {
  const headers: Record<string, string> = { authorization: `Bearer ${token}`, "x-axiom-api-version": "1" };
  if (body !== undefined) headers["content-type"] = contentType;
  const r = await req.fetch(`${API}${path}`, { method, headers, data: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body) });
  let json: unknown = null;
  try {
    json = await r.json();
  } catch {
    json = null;
  }
  return { status: r.status(), body: json as Record<string, unknown> };
}

async function tokenFor(page: Page, who: "analyst" | "admin" | "restricted"): Promise<() => string> {
  const bearer = captureBearer(page);
  await signIn(page, who);
  await expect.poll(() => bearer().length > 0, { timeout: 15_000 }).toBe(true);
  return bearer;
}

/** Idempotent outcome seed (metric, outcome, one measurement, one attested action, one contract) as the admin. */
async function seedOutcome(page: Page, token: string) {
  const req = page.request;
  if ((await call(req, token, "GET", "/intelligence/metrics/overdue_by_segment")).status !== 200) {
    const m = await call(req, token, "POST", "/intelligence/metrics", METRIC_YAML, "application/yaml");
    expect(m.status, JSON.stringify(m.body)).toBe(201);
  }
  if ((await call(req, token, "GET", `/outcomes/${OUTCOME}`)).status !== 200) {
    const o = await call(req, token, "POST", "/outcomes", {
      format: "axiom.outcome/v1",
      name: OUTCOME,
      title: "Reduce overdue EUR invoices (synthetic)",
      category: "financial_risk",
      kpi: { metric: "overdue_by_segment", metric_version: 1, measure: "overdue_amount", dimensions: { currency: "EUR", segment: "enterprise" }, empty_as_zero: true },
      direction: "decrease",
      unit: "EUR_minor",
      baseline: { value: "4800000", as_of: day(-1) },
      target: { value: "0", by: day(90) },
      measurement: { start: day(-1), end: day(90) },
      owner: "finance-ops (synthetic)",
      risk_class: "medium",
      value_assumption: { per_unit: "0.001", currency: "EUR", rationale: "1% of the recovered amount (assumption)" },
      markings: ["finance"],
    });
    expect(o.status, JSON.stringify(o.body)).toBe(201);
    const ms = await call(req, token, "POST", `/outcomes/${OUTCOME}/measure`, {});
    expect(ms.status, JSON.stringify(ms.body)).toBe(201);
    const act = await call(req, token, "POST", "/outcomes/actions", {
      schema: "axiom.action_taken/v1",
      event_id: crypto.randomUUID(),
      idempotency_key: `ui-e2e-${Date.now()}`,
      action_type: "open_exposure_review",
      source: "human",
      executed_by: "collections team (synthetic)",
      status: "completed",
      occurred_at: new Date().toISOString(),
      outcome: OUTCOME,
      markings: ["finance"],
    });
    expect([200, 201], JSON.stringify(act.body)).toContain(act.status);
  }
  const cs = await call(req, token, "GET", "/outcomes/contracts");
  const have = ((cs.body.contracts as Array<{ name: string }> | undefined) ?? []).some((c) => c.name === CONTRACT);
  if (!have) {
    const c = await call(req, token, "POST", "/outcomes/contracts", {
      format: "axiom.outcome_contract/v1",
      name: CONTRACT,
      title: "Overdue recovery success fee (synthetic)",
      outcome: OUTCOME,
      outcome_version: 1,
      currency: "EUR",
      success_fee: { rate: "0.02", kpi_unit_value: "0.01" },
      cap: "5000",
      basis: "measured_improvement",
      billing_period: { start: day(-1), end: day(90) },
    });
    expect(c.status, JSON.stringify(c.body)).toBe(201);
  }
}

async function themes(page: Page, name: string, info: Parameters<typeof shot>[1], target?: Parameters<typeof shot>[3]) {
  await setTheme(page, "light");
  await expectAccessible(page, `${name} light`);
  await shot(page, info, `${name}-light`, target);
  await setTheme(page, "dark");
  await expectAccessible(page, `${name} dark`);
  await shot(page, info, `${name}-dark`, target);
  await setTheme(page, "light");
}

test("analyst: Home triage feed on GET /api/v1/feed — server Signal/Noise rule, done persists, failure rolls back", async ({ page }, info) => {
  test.setTimeout(120_000);
  const problems = watchPage(page);
  const bearer = await tokenFor(page, "analyst");
  await expect(page.getByTestId("triage")).toBeVisible();
  await expect(page.getByTestId("mock-banner")).toHaveCount(0);
  // Pick the tab that has open items (the feed is shared by the three device projects on one database).
  const signal = Number(await page.locator("#tab-signal .ax-tab__count").innerText());
  if (signal === 0) await page.locator("#tab-noise").click();
  const rows = page.getByTestId("feed-row");
  await expect(rows.first()).toBeVisible();
  await themes(page, "j5-01-home-feed", info);

  // Open the first item: the reading pane names the server rule and the markings.
  await rows.first().locator(".ax-row__main").click();
  const detail = page.getByTestId("feed-detail");
  await expect(detail).toBeVisible();
  await expect(detail.getByTestId("feed-rule")).toHaveText(/^(risk_high|risk_medium_fact_based|risk_medium_inferred|risk_low|opportunity|outcome_breached|outcome_at_risk)$/);
  await shot(page, info, "j5-02-home-detail-light", detail);

  // Done: optimistic removal, persisted by the API.
  const id = (await detail.getAttribute("data-id")) ?? "";
  expect(id).toMatch(/^(ins|out)_/);
  await detail.getByRole("button", { name: /^Done/ }).click();
  await expect(page.locator(`[data-testid="feed-row"][data-id="${id}"]`)).toHaveCount(0);
  await expect
    .poll(async () => {
      const f = await call(page.request, bearer(), "GET", "/feed");
      return ((f.body.items as Array<{ id: string; status: string }>) ?? []).find((i) => i.id === id)?.status;
    })
    .toBe("done");

  // A failing write is rolled back: the row comes back and the server's problem is shown. The reading pane
  // already shows the next item (selection moved on), on phones too.
  const next = (await page.getByTestId("feed-detail").getAttribute("data-id").catch(() => null)) ?? "";
  if (next) {
    await page.route("**/api/v1/feed/*/done", (r) =>
      r.fulfill({ status: 503, contentType: "application/problem+json", body: JSON.stringify({ type: "about:blank", title: "Service Unavailable", status: 503, code: "unavailable", detail: "injected by the e2e test" }) }),
    );
    await page.getByTestId("feed-detail").getByRole("button", { name: /^Done/ }).click();
    await expect(page.getByTestId("api-problem")).toContainText("injected by the e2e test");
    await expect(page.locator(`[data-testid="feed-row"][data-id="${next}"]`)).toHaveCount(1);
    await expect(page.getByTestId("feed-status")).toContainText("failed and was undone");
    await page.unroute("**/api/v1/feed/*/done");
  }
  expect(problems).toEqual([]);
});

test("admin: remind me later sets remind_at via POST /feed/{id}/remind; agent panel shows the real draft", async ({ page }, info) => {
  const problems = watchPage(page);
  const bearer = await tokenFor(page, "admin");
  await expect(page.getByTestId("triage")).toBeVisible();
  const signal = Number(await page.locator("#tab-signal .ax-tab__count").innerText());
  if (signal === 0) await page.locator("#tab-noise").click();
  const rows = page.getByTestId("feed-row");
  await expect(rows.first()).toBeVisible();
  await rows.first().locator(".ax-row__main").click();
  const detail = page.getByTestId("feed-detail");
  const id = (await detail.getAttribute("data-id")) ?? "";
  // Agent panel (real drafts) beside the item.
  await detail.getByRole("button", { name: /^Agent/ }).click();
  const panel = page.getByTestId("agent-panel");
  await expect(panel).toHaveAttribute("data-real", "true");
  await expect(panel.getByTestId("draft-review")).toBeVisible();
  await expect(panel.getByTestId("approval-rule")).toContainText("second human");
  // The diff is readable inside the panel: no part of it clips or overflows to the right.
  await expect(panel.getByTestId("diff-after").first()).toBeVisible();
  const overflow = await panel.evaluate((el) => {
    const box = el.getBoundingClientRect();
    const diff = el.querySelector('[data-testid="draft-diff"]')?.getBoundingClientRect();
    return { scroll: el.scrollWidth - el.clientWidth, diffRight: diff ? diff.right - box.right : 0, panelRight: box.right - window.innerWidth };
  });
  expect(overflow.scroll).toBeLessThanOrEqual(1);
  expect(overflow.diffRight).toBeLessThanOrEqual(1);
  expect(overflow.panelRight).toBeLessThanOrEqual(1);
  await expectAccessible(page, "home agent panel");
  await shot(page, info, "j5-03-home-agent-panel-light", panel);
  await panel.getByRole("button", { name: /Close/ }).click();
  await expect(panel).toHaveCount(0);
  await detail.getByRole("button", { name: /^Remind/ }).click();
  await expect(page.locator(`[data-testid="feed-row"][data-id="${id}"]`)).toHaveCount(0);
  await expect
    .poll(async () => {
      const f = await call(page.request, bearer(), "GET", "/feed");
      const it = ((f.body.items as Array<{ id: string; status: string; remind_at?: string }>) ?? []).find((i) => i.id === id);
      return it ? `${it.status}:${it.remind_at ? "set" : "none"}` : "missing";
    })
    .toBe("reminded:set");
  expect(problems).toEqual([]);
});

type TagView = { tag: { item: { id: string }; tag: string }; by_me: boolean };
type FeedRow = { id: string; status: string; signal: boolean };

test("admin + analyst: Home tags and notes persist through /api/v1/feed/annotations; a private note stays with its author; only the tagger removes a tag", async ({ page, browser }, info) => {
  test.setTimeout(150_000);
  const problems = watchPage(page);
  const bearer = await tokenFor(page, "admin");
  await expect(page.getByTestId("triage")).toBeVisible();
  // The second person signs in in their own browser context.
  const ctx2 = await browser.newContext();
  const page2 = await ctx2.newPage();
  const otherBearer = await tokenFor(page2, "analyst");

  // An item open for the author that the second person can see too (hidden == missing for them otherwise).
  const mine = ((await call(page.request, bearer(), "GET", "/feed")).body.items as FeedRow[]) ?? [];
  const theirs = ((await call(page2.request, otherBearer(), "GET", "/feed")).body.items as FeedRow[]) ?? [];
  const item = mine.find((i) => i.status === "open" && theirs.some((t) => t.id === i.id));
  expect(item, "an open feed item that both e2e users can see").toBeTruthy();
  const id = item?.id ?? "";
  const suffix = info.project.name.replace(/[^a-z0-9]+/g, "-");
  const tag = `e2e-${suffix}`.slice(0, 64);
  const privateBody = `Private e2e note for ${suffix}`;
  const sharedBody = `Shared e2e note for ${suffix}`;

  if (!item?.signal) await page.locator("#tab-noise").click();
  await page.locator(`[data-testid="feed-row"][data-id="${id}"] .ax-row__main`).click();
  const detail = page.getByTestId("feed-detail");
  await expect(detail).toHaveAttribute("data-id", id);
  await expect(detail).not.toContainText("Saved in this browser only");
  await expect(detail).not.toContainText("Mock session");

  // Tag: stored by the API and removable by its author.
  await detail.getByTestId("tag-input").fill(tag);
  await detail.getByTestId("tag-input").press("Enter");
  await expect(detail.getByRole("button", { name: `Remove tag ${tag}` })).toBeVisible();
  await expect
    .poll(async () => (((await call(page.request, bearer(), "GET", "/feed/annotations")).body.tags as TagView[]) ?? []).some((t) => t.tag.item.id === id && t.tag.tag === tag && t.by_me))
    .toBe(true);

  // Notes: one for the author only, one for everyone who can see the item.
  const input = page.getByTestId("mention-input");
  await input.fill(privateBody);
  await input.press("Enter");
  await expect(detail.getByTestId("note").filter({ hasText: privateBody }).last().getByTestId("note-visibility")).toHaveText("Only me");
  await detail.getByTestId("note-visibility-select").selectOption("tenant");
  await input.fill(sharedBody);
  await input.press("Enter");
  const shared = detail.getByTestId("note").filter({ hasText: sharedBody }).last();
  await expect(shared.getByTestId("note-visibility")).toHaveText("Everyone who can see this item");
  await expect(shared.getByTestId("note-author")).toHaveText("You");
  await expect(shared.locator("time")).toBeVisible();
  await expectAccessible(page, "home tags and notes");
  await shot(page, info, "j5-16-home-tags-notes-light", detail);

  // The second person: the tag is there but not theirs, the shared note is there, the private one never is.
  const other = await call(page2.request, otherBearer(), "GET", "/feed/annotations");
  expect(other.status, JSON.stringify(other.body)).toBe(200);
  expect(((other.body.tags as TagView[]) ?? []).filter((t) => t.tag.item.id === id && t.tag.tag === tag).map((t) => t.by_me)).toEqual([false]);
  expect(JSON.stringify(other.body)).toContain(sharedBody);
  expect(JSON.stringify(other.body)).not.toContain(privateBody);
  // Removing someone else's tag is answered like a missing one, and the tag stays.
  expect((await call(page2.request, otherBearer(), "DELETE", `/feed/${id}/tags/${tag}`)).status).toBe(404);
  // Their Home shows the tag without a remove button (when the item is still open in their own feed).
  if (theirs.find((t) => t.id === id)?.status === "open") {
    if (!item?.signal) await page2.locator("#tab-noise").click();
    await page2.locator(`[data-testid="feed-row"][data-id="${id}"] .ax-row__main`).click();
    const d2 = page2.getByTestId("feed-detail");
    await expect(d2.getByText(`#${tag}`)).toBeVisible();
    await expect(d2.getByRole("button", { name: `Remove tag ${tag}` })).toHaveCount(0);
    await expect(d2.getByTestId("note").filter({ hasText: sharedBody }).last().getByTestId("note-author")).not.toHaveText("You");
    await expect(d2).not.toContainText(privateBody);
  }
  await ctx2.close();

  // Persisted: leaving Home and coming back reads both notes from the API again.
  await clientNav(page, "/outcomes");
  await clientNav(page, "/");
  if (!item?.signal) await page.locator("#tab-noise").click();
  await page.locator(`[data-testid="feed-row"][data-id="${id}"] .ax-row__main`).click();
  await expect(detail.getByTestId("note").filter({ hasText: privateBody }).last()).toBeVisible();
  await expect(detail.getByTestId("note").filter({ hasText: sharedBody }).last()).toBeVisible();
  // The author removes their own tag.
  await detail.getByRole("button", { name: `Remove tag ${tag}` }).click();
  await expect(detail.getByText(`#${tag}`)).toHaveCount(0);
  await expect
    .poll(async () => (((await call(page.request, bearer(), "GET", "/feed/annotations")).body.tags as TagView[]) ?? []).some((t) => t.tag.item.id === id && t.tag.tag === tag))
    .toBe(false);
  expect(problems).toEqual([]);
});

test("analyst: Financial and Risk Intelligence on /api/v1/intelligence — formulas, labels, non-fact links apart, metrics", async ({ page }, info) => {
  test.setTimeout(120_000);
  const problems = watchPage(page);
  await signIn(page, "analyst");
  await clientNav(page, "/intelligence/financial");
  const fin = page.getByTestId("intel-financial");
  await expect(fin).toBeVisible();
  const row = page.getByTestId("intel-exposure").getByRole("row").filter({ has: page.getByTestId("intel-customer").filter({ hasText: "Customer November" }) });
  await expect(row.getByTestId("intel-overdue")).toHaveText("EUR 48,000.00");
  await expect(row.getByTestId("intel-at-risk")).toHaveText("EUR 480,000.00");
  await expect(row.locator('[data-label="DERIVED"]').first()).toBeVisible();
  await expect(row.locator('[data-label="INFERRED"]').first()).toBeVisible();
  await expect(page.getByTestId("formula")).toHaveCount(6);
  await expect(page.getByTestId("intel-hidden-types")).toHaveText("none");
  await expect(page.getByTestId("metric-list")).toBeVisible();
  await themes(page, "j5-04-intel-financial", info, page.getByTestId("intel-exposure"));
  await shot(page, info, "j5-05-intel-formulas-metrics-light", page.getByTestId("formula-list"));

  await clientNav(page, "/intelligence/risk");
  await expect(page.getByTestId("intel-risk")).toBeVisible();
  const risk = page.getByTestId("risk-insights").getByTestId("insight-row");
  await expect(risk.first()).toBeVisible();
  await risk.first().locator(".ax-row__main").click();
  await expect(page.getByTestId("intel-customer-panel")).toBeVisible();
  await expect(page.getByTestId("opportunity-insights").getByTestId("insight-row").first()).toBeVisible();
  await themes(page, "j5-06-intel-risk", info);
  await shot(page, info, "j5-07-intel-risk-customer-light", page.getByTestId("intel-customer-panel"));
  expect(problems).toEqual([]);
});

test("admin: Outcomes — progress, attribution with caveats, ledger buckets, contract approval refused without MFA finance approver", async ({ page }, info) => {
  test.setTimeout(120_000);
  const problems = watchPage(page);
  const bearer = await tokenFor(page, "admin");
  await seedOutcome(page, bearer());
  await clientNav(page, "/outcomes");
  await expect(page.getByTestId("outcomes-view")).toBeVisible();
  await page.getByTestId("outcome-row").filter({ hasText: "Reduce overdue EUR invoices" }).first().click();
  const d = page.getByTestId("outcome-detail");
  await expect(d).toBeVisible();
  await expect(d.getByTestId("outcome-status")).toHaveAttribute("data-status", /^(in_progress|not_measured|verified|target_met_unverified|at_risk|breached)$/);
  await expect(d.getByTestId("attribution")).toBeVisible();
  await expect(page.getByTestId("ledger-totals")).toBeVisible();
  const contract = page.getByTestId("contract-row").filter({ hasText: "Overdue recovery success fee" }).first();
  await expect(contract).toHaveAttribute("data-approved", "false");
  await expect(contract.getByTestId("contract-approval-rule")).toContainText("MFA");
  await themes(page, "j5-08-outcomes", info);
  await contract.getByTestId("contract-approve").click();
  const prob = contract.getByTestId("api-problem");
  await expect(prob).toBeVisible();
  await expect(prob).toHaveAttribute("data-status", "403");
  await shot(page, info, "j5-09-outcomes-contract-refused-light", contract);
  await shot(page, info, "j5-10-outcomes-ledger-light", page.getByTestId("ledger-totals"));
  expect(problems).toEqual([]);
});

test("admin (requester): Approvals shows the real draft diff, edits with version, self-approval refused (problem+json); Agents kill switch refused without MFA", async ({ page }, info) => {
  test.setTimeout(120_000);
  const problems = watchPage(page);
  await signIn(page, "admin");
  await clientNav(page, "/automation/approvals");
  await expect(page.getByTestId("approvals-view")).toBeVisible();
  await page.getByTestId("draft-row").first().click();
  const review = page.getByTestId("draft-review");
  await expect(review).toBeVisible();
  await expect(review.getByTestId("diff-before").first()).toHaveText("42");
  await expect(review.getByTestId("diff-after").first()).toHaveText(/^(35|30)$/);
  await themes(page, "j5-11-approvals-draft", info, review);

  // Requester edit: version must move by one.
  const v0 = Number((await review.getAttribute("data-version")) ?? "0");
  const params = JSON.parse(await review.getByTestId("draft-params").inputValue()) as Record<string, unknown>;
  params.new_health_score = 30;
  await review.getByTestId("draft-params").fill(JSON.stringify(params, null, 2));
  await review.getByTestId("draft-save").click();
  await expect(page.getByTestId("draft-review")).toHaveAttribute("data-version", String(v0 + 1));
  await expect(page.getByTestId("draft-review").getByTestId("diff-after").first()).toHaveText("30");

  // Approve: the server refuses (requester, no MFA); the problem+json is shown with its correlation id.
  await page.getByTestId("draft-review").getByTestId("draft-approve").click();
  const prob = page.getByTestId("draft-review").getByTestId("api-problem");
  await expect(prob).toHaveAttribute("data-status", "403");
  await expect(prob).toContainText("correlation id");
  await expect(page.getByTestId("draft-review").getByTestId("draft-status")).toHaveAttribute("data-status", "pending_approval");
  await shot(page, info, "j5-12-approvals-refused-light", prob);

  await clientNav(page, "/agents");
  await expect(page.getByTestId("agents-view")).toBeVisible();
  await expect(page.getByTestId("agent-kill-state").first()).toHaveAttribute("data-engaged", "false");
  await page.getByTestId("agent-row").first().click();
  const ks = page.getByTestId("kill-switch");
  await ks.getByRole("textbox").fill("e2e: kill switch is MFA-admin only");
  await ks.getByTestId("kill-engage").click();
  await expect(ks.getByTestId("api-problem")).toHaveAttribute("data-status", "403");
  await expect(page.getByTestId("run-row").first()).toBeVisible();
  await themes(page, "j5-13-agents", info);
  expect(problems).toEqual([]);
});

test("restricted user: hidden insights, outcomes and drafts never appear (UI + JSON the browser received + direct API)", async ({ page }, info) => {
  test.setTimeout(150_000);
  const problems = watchPage(page);
  const api = recordApi(page);
  const bearer = await tokenFor(page, "restricted");
  await expect(page.getByTestId("triage")).toBeVisible();

  await clientNav(page, "/intelligence/financial");
  await expect(page.getByTestId("intel-hidden-types")).toContainText("invoice");
  const row = page.getByTestId("intel-exposure").getByRole("row").filter({ has: page.getByTestId("intel-customer").filter({ hasText: "Customer November" }) });
  await expect(row.getByTestId("intel-overdue")).toHaveText("—");
  const insightsSeen = page.waitForResponse((r) => r.url().includes("/api/v1/intelligence/insights") && r.request().method() === "GET");
  await clientNav(page, "/intelligence/risk");
  await expect(page.getByTestId("intel-risk")).toBeVisible();
  expect((await insightsSeen).status()).toBe(200);
  await expect(page.getByTestId("risk-insights").or(page.getByText("No risks visible to you."))).toBeVisible();
  await clientNav(page, "/outcomes");
  await expect(page.getByTestId("outcomes-empty")).toBeVisible();
  await expect(page.getByTestId("outcome-row")).toHaveCount(0);
  await shot(page, info, "j5-14-outcomes-restricted-light");
  await clientNav(page, "/automation/approvals");
  await expect(page.getByTestId("approvals-view")).toBeVisible();
  await page.getByTestId("draft-filter").selectOption("");
  await expect(page.getByTestId("drafts-empty").or(page.getByTestId("api-problem"))).toBeVisible();
  await expect(page.getByTestId("draft-row")).toHaveCount(0);
  await shot(page, info, "j5-15-approvals-restricted-light");

  // What the browser received never carries a finance-marked item.
  await expect.poll(() => api.some((a) => a.url.includes("/intelligence/insights"))).toBe(true);
  // Results of the M4/M5/M6 routes only (definition-level ontology reads legitimately name type markings).
  const text = JSON.stringify(api.filter((a) => /\/api\/v1\/(intelligence\/(insights|analysis|customers)|outcomes|agents|feed)/.test(a.url)).map((a) => a.body));
  expect(text).not.toContain('"finance"');
  expect(text).not.toContain(OUTCOME);
  expect(text).not.toContain("exposure-reviewer");
  expect(text).not.toContain("INV-n-1");

  // Direct API with the restricted user's own token: hidden == missing; no draft, no outcome, no marked insight.
  const t = bearer();
  const o = await call(page.request, t, "GET", `/outcomes/${OUTCOME}`);
  const missing = await call(page.request, t, "GET", "/outcomes/no_such_outcome_ui");
  expect(o.status).toBe(404);
  expect({ ...o.body, correlation_id: null, instance: null }).toEqual({ ...missing.body, correlation_id: null, instance: null });
  const list = await call(page.request, t, "GET", "/outcomes");
  expect(list.body.outcomes).toEqual([]);
  const drafts = await call(page.request, t, "GET", "/agents/drafts");
  expect([200, 403]).toContain(drafts.status);
  if (drafts.status === 200) expect(drafts.body.items).toEqual([]);
  const ins = await call(page.request, t, "GET", "/intelligence/insights");
  expect(((ins.body.items as Array<{ markings: string[] }>) ?? []).every((i) => !i.markings.includes("finance"))).toBe(true);
  const feed = await call(page.request, t, "GET", "/feed");
  expect(((feed.body.items as Array<{ markings?: string[] }>) ?? []).every((i) => !(i.markings ?? []).includes("finance"))).toBe(true);
  // Feed annotations: another person's private note never reaches this user.
  const ann = await call(page.request, t, "GET", "/feed/annotations");
  expect([200, 403]).toContain(ann.status);
  expect(JSON.stringify(ann.body)).not.toContain("Private e2e note");
  expect(problems).toEqual([]);
});
