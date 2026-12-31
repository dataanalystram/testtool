import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { AxiomApi } from "@/api/endpoints";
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

function renderAt(path: string, a: AuthState, api = fakeApi()) {
  window.history.pushState({}, "", path);
  render(
    <ThemeProvider>
      <AuthContext.Provider value={a}>
        <App api={api} />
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

test("Home (real mode) is an honest pending triage feed and calls no planned API", async () => {
  const api = renderAt("/", auth());
  expect(screen.getByRole("heading", { level: 1, name: "Home" })).toBeInTheDocument();
  expect(screen.getByTestId("backend-pending")).toHaveTextContent("GET /api/v1/feed (planned)");
  expect(api.calls).toEqual([]);
});

test("shell renders Home + all 25 modules, breadcrumbs, tenant from claims and honest pending state", async () => {
  renderAt("/overview", auth());
  const nav = screen.getByRole("navigation", { name: "Modules" });
  expect(within(nav).getAllByRole("link")).toHaveLength(26);
  expect(screen.getByRole("heading", { level: 1, name: "Executive Overview" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: /Not yet available — backend pending \(workstream F\/H/ })).toBeInTheDocument();
  expect(screen.getByTestId("tenant-switcher")).toHaveTextContent("tenant-abc");
  expect(within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByText("Executive Overview")).toHaveAttribute("aria-current", "page");
  expect(screen.queryByTestId("mock-banner")).not.toBeInTheDocument();
});

test("without mocks a module with a mock view still shows BackendPending and makes no API call", async () => {
  const api = renderAt("/data/connectors", auth());
  expect(await screen.findByTestId("backend-pending")).toHaveTextContent("workstream D");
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
  const input = await screen.findByRole("combobox");
  await user.type(input, "gdpr");
  expect(screen.getAllByRole("option")).toHaveLength(1);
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
