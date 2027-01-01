import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiError } from "@/api/client";
import type { AxiomApi } from "@/api/endpoints";
import type { Draft, LiveApi } from "@/api/live";
import { AuthContext, type AuthState } from "@/auth/AuthContext";
import { connectors } from "@/mocks/data";
import { linkables, seedFeed } from "@/mocks/feed";
import { ThemeProvider } from "@/theme/theme";
import { App } from "./App";

function auth(over: Partial<AuthState> = {}): AuthState {
  return {
    status: "signed-in",
    mock: false,
    error: null,
    claims: { subject: "sub-1", username: "ana.analyst", email: null, tenant: "tenant-abc", tenants: ["tenant-abc"], roles: ["axiom-analyst"], expiresAt: 2_000_000_000, issuer: "http://kc/realms/axiom" },
    getAccessToken: () => "tok",
    signIn: vi.fn(async () => undefined),
    signOut: vi.fn(async () => undefined),
    ...over,
  };
}

function fakeApi(): AxiomApi & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    me: async () => (calls.push("me"), { data: { subject: "sub-1", tenant_id: "tenant-abc", kind: "human", roles: ["axiom-analyst"], mfa: false }, requestId: "rid-0001" }),
    listFeed: async () => (calls.push("feed"), { items: seedFeed(), next_cursor: null }),
    markFeedDone: async () => void calls.push("done"),
    remindFeed: async () => void calls.push("remind"),
    listLinkables: async () => (calls.push("links"), linkables),
    listConnectors: async () => (calls.push("connectors"), connectors),
    listApprovals: async () => (calls.push("approvals"), { items: [], next_cursor: null }),
    listCatalogAssets: async () => (calls.push("catalog"), { items: [], next_cursor: null }),
    getOntologySchema: async () => (calls.push("ontology"), { object_types: [], link_types: [] }),
    getNeighbourhood: async () => (calls.push("graph"), { nodes: [], edges: [] }),
  };
}

const unused = () => Promise.reject(new Error("not used in this test"));
function fakeLive(over: Partial<LiveApi> = {}): LiveApi {
  return {
    formulas: unused,
    questions: unused,
    analysis: unused,
    insights: unused,
    customer: unused,
    metrics: unused,
    agents: async () => ({ items: [] }),
    setKill: unused,
    run: unused,
    drafts: async () => ({ items: [] }),
    draft: unused,
    editDraft: unused,
    decide: unused,
    cancelDraft: unused,
    outcomes: async () => ({ outcomes: [] }),
    outcome: unused,
    contracts: async () => ({ contracts: [] }),
    approveContract: unused,
    ledger: async () => ({ entries: [] }),
    totals: async () => ({ totals: {} }),
    ...over,
  };
}

function problem(status: number, code: string, detail: string): ApiError {
  return new ApiError(status, { type: "about:blank", title: code, status, code, detail, correlation_id: "corr-1" } as never, "rid-9", detail);
}

function renderAt(path: string, a: AuthState, api = fakeApi(), live = fakeLive()) {
  window.history.pushState({}, "", path);
  render(
    <ThemeProvider>
      <AuthContext.Provider value={a}>
        <App api={api} live={live} />
      </AuthContext.Provider>
    </ThemeProvider>,
  );
  return api;
}

test("signed-out users see the sign-in page", async () => {
  const a = auth({ status: "signed-out", claims: null });
  renderAt("/data/catalog", a);
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(a.signIn).toHaveBeenCalledWith("/data/catalog");
});

test("Home (real mode) lists GET /feed; done is optimistic and rolls back on a server problem", async () => {
  const user = userEvent.setup();
  const api = fakeApi();
  api.markFeedDone = async () => {
    api.calls.push("done");
    throw problem(503, "unavailable", "the feed store is down (test)");
  };
  renderAt("/", auth(), api);
  expect(screen.getByRole("heading", { level: 1, name: "Home" })).toBeInTheDocument();
  const rows = await screen.findAllByTestId("feed-row");
  expect(rows).toHaveLength(5);
  expect(api.calls).toContain("feed");
  expect(api.calls).not.toContain("links"); // no links API in real mode
  expect(screen.queryByTestId("mock-banner")).not.toBeInTheDocument();
  expect(await screen.findByRole("button", { current: true })).toHaveTextContent("Collection risk");
  await user.keyboard("e");
  expect(await screen.findByTestId("api-problem")).toHaveTextContent("the feed store is down (test)");
  expect(screen.getAllByTestId("feed-row")).toHaveLength(5);
  expect(api.calls).toContain("done");
});

const DRAFT: Draft = {
  id: "d-1",
  run_id: "11111111-2222-3333-4444-555555555555",
  agent_id: "exposure-reviewer",
  requested_by: "sub-other",
  proposal_index: 0,
  action_type: "open_exposure_review",
  parameters: { customer: "c-1", new_health_score: 35, reason: "synthetic" },
  rationale: "Overdue invoices on an at-risk contract (synthetic)",
  diff: { action_type: "open_exposure_review", edits: [{ op: "modify", object: "c-1", object_type: "customer", before: { health_score: 42 }, after: { health_score: 35 }, expected_version: 1 }] },
  touched: { "c-1": 1 },
  classification: "internal",
  markings: ["finance"],
  risk_class: "low",
  status: "pending_approval",
  version: 1,
  approved_version: null,
  decided_by: null,
  decided_at: null,
  decision_comment: null,
  execution: null,
  compensation: null,
  error: null,
  created_at: "2026-12-31T10:00:00Z",
  updated_at: "2026-12-31T10:00:00Z",
  viewer_role: "reviewer",
  draft: { agent: "exposure-reviewer", proposed_action: "open_exposure_review", rationale: "x", policy_result: "requires_approval", risk_class: "low" },
};

test("Approvals (real): dry-run diff, decision sends the version, the server refusal is rendered from problem+json", async () => {
  const user = userEvent.setup();
  const sent: unknown[] = [];
  const live = fakeLive({
    drafts: async () => ({ items: [DRAFT] }),
    draft: async () => DRAFT,
    decide: async (id, d, v) => {
      sent.push([id, d, v]);
      throw problem(403, "forbidden", "not authorised for this operation");
    },
  });
  renderAt("/automation/approvals", auth(), fakeApi(), live);
  const review = await screen.findByTestId("draft-review");
  expect(within(review).getByTestId("diff-before")).toHaveTextContent("42");
  expect(within(review).getByTestId("diff-after")).toHaveTextContent("35");
  expect(within(review).getByTestId("approval-rule")).toHaveTextContent("second human");
  await user.click(within(review).getByTestId("draft-approve"));
  const p = await within(review).findByTestId("api-problem");
  expect(p).toHaveTextContent("not authorised for this operation");
  expect(p).toHaveAttribute("data-status", "403");
  expect(p).toHaveTextContent("rid-9");
  expect(sent).toEqual([["d-1", "approve", 1]]);
});

test("Outcomes (real): ledger totals stay in three buckets per currency; an unapproved contract says it is not binding", async () => {
  const live = fakeLive({
    totals: async () => ({ totals: { EUR: { fact_certified: "0", fact_uncertified: "960.000000", estimated: "4800.000000", entries: 2 } } }),
    contracts: async () => ({
      contracts: [
        { id: "k1", name: "fee", version: 1, spec: { title: "Recovery fee", outcome: "o", outcome_version: 1, currency: "EUR" }, created_by: "x", created_at: "", approved: false, approved_by: null, approved_at: null, markings: [] },
      ],
    }),
  });
  renderAt("/outcomes", auth(), fakeApi(), live);
  expect(await screen.findByTestId("bucket-estimated")).toHaveTextContent("4,800.00");
  expect(screen.getByTestId("bucket-fact-uncertified")).toHaveTextContent("960.00");
  expect(screen.getByTestId("bucket-fact-certified")).toHaveTextContent("0.00");
  expect(await screen.findByTestId("contract-row")).toHaveTextContent("not binding");
  expect(await screen.findByTestId("mfa-note")).toBeInTheDocument();
});

test("shell renders Home + all 25 modules, breadcrumbs, tenant from claims and honest pending state", async () => {
  renderAt("/overview", auth());
  const nav = screen.getByRole("navigation", { name: "Modules" });
  expect(within(nav).getAllByRole("link")).toHaveLength(26);
  expect(screen.getByRole("heading", { level: 1, name: "Executive overview" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Not available yet" })).toBeInTheDocument();
  expect(screen.getByText(/F\/H/)).toBeInTheDocument();
  // Pending modules are marked in the navigation too, never presented as complete.
  expect(within(nav).getByRole("link", { name: /Executive overview, not available yet/ })).toBeInTheDocument();
  expect(within(nav).getByRole("link", { name: /^Outcomes$/ })).toBeInTheDocument();
  expect(screen.getByTestId("tenant-switcher")).toHaveTextContent("tenant-abc");
  expect(within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByText("Executive overview")).toHaveAttribute("aria-current", "page");
  expect(screen.queryByTestId("mock-banner")).not.toBeInTheDocument();
});

test("without mocks a module with a mock view still shows BackendPending and makes no API call", async () => {
  const api = renderAt("/data/connectors", auth());
  expect(await screen.findByTestId("backend-pending")).toHaveTextContent("D: M2 Enterprise Connectors");
  expect(api.calls).toEqual([]);
});

test("mock session shows the persistent MOCK DATA banner and mock data", async () => {
  renderAt("/data/connectors", auth({ mock: true }));
  expect(screen.getByTestId("mock-banner")).toHaveTextContent("MOCK DATA — not connected");
  expect(await screen.findByText("CRM (synthetic fixture)")).toBeInTheDocument();
});

test("administration shows the token claims and the identity verified by GET /v1/me", async () => {
  const api = renderAt("/platform/admin", auth());
  expect(screen.getByTestId("session-tenant")).toHaveTextContent("tenant-abc");
  expect(await screen.findByTestId("api-tenant")).toHaveTextContent("tenant-abc");
  expect(screen.getByTestId("api-tenant-match")).toHaveTextContent("matches token");
  expect(screen.getByTestId("api-request-id")).toHaveTextContent("rid-0001");
  expect(api.calls).toEqual(["me"]);
  expect(screen.getAllByText("axiom-analyst", { selector: ".ax-badge" }).length).toBeGreaterThan(0);
});

test("command palette opens with Ctrl+K and navigates by keyboard", async () => {
  const user = userEvent.setup();
  renderAt("/", auth());
  await user.keyboard("{Control>}k{/Control}");
  const input = await screen.findByRole("combobox", { name: "Search actions and modules" });
  await user.type(input, "gdpr");
  // Scope to the palette: Home also has a tag-filter <select> whose options are "option"s.
  expect(within(screen.getByRole("listbox", { name: "Actions and modules" })).getAllByRole("option")).toHaveLength(1);
  await user.keyboard("{Enter}");
  expect(await screen.findByRole("heading", { level: 1, name: "Compliance" })).toBeInTheDocument();
});

test("theme toggle switches data-theme", async () => {
  renderAt("/", auth());
  const before = document.documentElement.dataset.theme;
  await userEvent.click(screen.getByTestId("theme-toggle"));
  expect(document.documentElement.dataset.theme).not.toBe(before);
});

test("unknown routes show not found", () => {
  renderAt("/nope", auth());
  expect(screen.getByRole("heading", { level: 1, name: "Page not found" })).toBeInTheDocument();
});

test("mock Home: j/k move, e marks done optimistically, Signal/Noise tabs, command menu lists actions with hints", async () => {
  const user = userEvent.setup();
  const api = renderAt("/", auth({ mock: true }));
  const rows = await screen.findAllByTestId("feed-row");
  expect(rows).toHaveLength(5);
  const current = () => screen.getByRole("button", { current: true });
  expect(current()).toHaveTextContent("Collection risk");
  await user.keyboard("j");
  expect(current()).toHaveTextContent("Collections agent drafted");
  await user.keyboard("k");
  expect(current()).toHaveTextContent("Collection risk");
  await user.keyboard("e");
  expect(screen.getAllByTestId("feed-row")).toHaveLength(4);
  expect(current()).toHaveTextContent("Collections agent drafted");
  expect(api.calls).toContain("done");
  await user.keyboard("a");
  expect(screen.getByTestId("agent-panel")).toHaveTextContent("Human review required");
  await user.click(screen.getByRole("button", { name: "Approve" }));
  expect(screen.getByTestId("agent-decision")).toHaveTextContent("MOCK — nothing was executed");
  await user.click(screen.getByRole("tab", { name: /Noise/ }));
  expect(screen.getAllByTestId("feed-row")).toHaveLength(3);
  await user.keyboard("{Control>}k{/Control}");
  const input = await screen.findByRole("combobox", { name: "Search actions and modules" });
  await user.type(input, "mark done");
  expect(screen.getByRole("option", { name: /Mark done/ })).toHaveTextContent("E");
});

test("mock Home: right-click opens the row context menu; @-mention inserts a link chip", async () => {
  const user = userEvent.setup();
  renderAt("/", auth({ mock: true }));
  const rows = await screen.findAllByTestId("feed-row");
  const main = within(rows[0] as HTMLElement).getAllByRole("button")[0] as HTMLElement;
  await user.pointer({ keys: "[MouseRight]", target: main });
  const menu = screen.getByRole("menu");
  expect(within(menu).getByRole("menuitem", { name: /Mark done/ })).toBeInTheDocument();
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("menu")).not.toBeInTheDocument();
  const note = screen.getByTestId("mention-input");
  await user.type(note, "Check @Invoice");
  expect(screen.getByRole("option", { name: /Invoice ageing report/ })).toBeInTheDocument();
  await user.keyboard("{Enter}");
  expect(note).toHaveValue("Check @Invoice ageing report ");
  await user.keyboard("{Enter}");
  expect(within(screen.getByTestId("notes")).getByRole("link", { name: "@Invoice ageing report" })).toHaveAttribute("href", "/trust/evidence?ref=ev-ageing-1");
});
