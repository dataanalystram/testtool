import { expect, test, type Page } from "@playwright/test";
import { expectAccessible, snap, watchPage } from "../e2e/helpers";

/**
 * UX flows against the DEV server with VITE_AXIOM_MOCKS=1 (MSW, synthetic data, mock session).
 * These prove interaction patterns only. Every screen carries the MOCK DATA banner, asserted below;
 * nothing here is evidence of backend functionality.
 */
const mobile = (page: Page) => (page.viewportSize()?.width ?? 1200) <= 900;

test.beforeEach(async ({ page }) => {
  await page.goto("/");
  await expect(page.getByTestId("mock-banner")).toContainText("MOCK DATA — not connected");
  await expect(page.getByTestId("feed-row").first()).toBeVisible();
});

test("Home triage feed: Signal/Noise, j/k, e (optimistic), tags", async ({ page }, info) => {
  const problems = watchPage(page);
  await expect(page.getByRole("tab", { name: /Signal/ })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByTestId("feed-row")).toHaveCount(5);
  if (!mobile(page)) {
    const current = page.locator('.ax-row__main[aria-current="true"]');
    await expect(current).toContainText("Collection risk");
    await page.keyboard.press("j");
    await expect(current).toContainText("Collections agent drafted");
    await page.keyboard.press("k");
    await expect(current).toContainText("Collection risk");
  }
  await expectAccessible(page, "mock home feed");
  await snap(page, info, "mock-10-home-feed");
  if (!mobile(page)) {
    await page.keyboard.press("e");
    await expect(page.getByTestId("feed-row")).toHaveCount(4);
    await expect(page.getByTestId("feed-status")).toContainText("Marked done");
  }
  await page.getByRole("tab", { name: /Noise/ }).click();
  await expect(page.getByTestId("feed-row")).toHaveCount(3);
  await snap(page, info, "mock-11-home-noise");
  expect(problems).toEqual([]);
});

test("Split view + agent panel: resize, review, edit, approve (human-in-the-loop)", async ({ page }, info) => {
  const problems = watchPage(page);
  await page.getByTestId("feed-row").nth(1).getByRole("button").first().click();
  await expect(page.getByTestId("feed-detail")).toContainText("Collections agent drafted");
  if (!mobile(page)) {
    const handle = page.getByRole("separator", { name: "Resize feed list" });
    const before = Number(await handle.getAttribute("aria-valuenow"));
    await handle.focus();
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("ArrowRight");
    await expect(handle).toHaveAttribute("aria-valuenow", String(before + 32));
    await page.keyboard.press("a");
  } else {
    await page.getByTestId("item-bar").getByRole("button", { name: /Agent/ }).click();
  }
  const panel = page.getByTestId("agent-panel");
  await expect(panel).toContainText("Human review required");
  await panel.getByLabel(/Proposed action/).fill("Send reminder R2 and propose a 21-day plan (edited by reviewer).");
  await expectAccessible(page, "mock split + agent");
  await snap(page, info, "mock-12-split-agent");
  await panel.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByTestId("agent-decision")).toContainText("with your edits");
  await expect(page.getByTestId("agent-decision")).toContainText("MOCK — nothing was executed");
  expect(problems).toEqual([]);
});

test("Right-click / row menu, @-mention note with live preview", async ({ page }, info) => {
  const problems = watchPage(page);
  const first = page.getByTestId("feed-row").first().getByRole("button").first();
  if (!mobile(page)) {
    await first.click({ button: "right" });
  } else {
    await first.click();
    await page.getByTestId("item-bar").getByRole("button", { name: /More/ }).click();
  }
  const menu = page.getByRole("menu");
  await expect(menu.getByRole("menuitem", { name: /Mark done/ })).toBeVisible();
  await expectAccessible(page, "mock context menu");
  await snap(page, info, "mock-13-context-menu");
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();

  const note = page.getByTestId("mention-input");
  await note.click();
  await note.pressSequentially("Ask finance about @Invoice");
  await expect(page.getByRole("option", { name: /Invoice ageing report/ })).toBeVisible();
  await snap(page, info, "mock-14-mention-suggest");
  await page.keyboard.press("Enter");
  await page.keyboard.press("Enter");
  const chip = page.getByTestId("notes").getByRole("link", { name: "@Invoice ageing report" });
  await expect(chip).toHaveAttribute("href", "/trust/evidence?ref=ev-ageing-1");
  await chip.focus();
  await expect(page.getByTestId("notes").getByRole("tooltip")).toBeVisible();
  expect(problems).toEqual([]);
});

test("Command menu reaches feed actions with shortcut hints", async ({ page }, info) => {
  const problems = watchPage(page);
  await page.getByTestId("open-palette").click();
  const input = page.getByRole("combobox", { name: "Search actions and modules" });
  await expect(input).toBeFocused();
  await input.fill("mark");
  await expect(page.getByRole("option", { name: /Mark done/ })).toBeVisible();
  await expectAccessible(page, "mock command menu");
  await snap(page, info, "mock-15-command-menu");
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("feed-row")).toHaveCount(4);
  expect(problems).toEqual([]);
});

test("Ontology Studio and Knowledge Graph (mock views)", async ({ page }, info) => {
  await page.goto("/ontology/studio");
  await expect(page.getByTestId("mock-banner")).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: "Ontology Studio" })).toBeVisible();
  await expect(page.getByRole("table").first()).toBeVisible();
  await snap(page, info, "mock-16-ontology-studio");
  await page.goto("/ontology/graph");
  await expect(page.getByTestId("mock-banner")).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: "Knowledge Graph" })).toBeVisible();
  await expect(page.getByRole("table").first()).toBeVisible();
  await page.waitForTimeout(800); // let the graph layout settle for the screenshot
  await snap(page, info, "mock-17-knowledge-graph");
});
