import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { AxiomApi } from "@/api/endpoints";
import { AuthContext, type AuthState } from "@/auth/AuthContext";
import { connectors } from "@/mocks/data";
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

test("shell renders all 25 modules, breadcrumbs, tenant from claims and honest pending state", async () => {
  renderAt("/", auth());
  const nav = screen.getByRole("navigation", { name: "Modules" });
  expect(within(nav).getAllByRole("link")).toHaveLength(25);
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

test("administration shows the real session claims", () => {
  renderAt("/platform/admin", auth());
  expect(screen.getByTestId("session-tenant")).toHaveTextContent("tenant-abc");
  expect(screen.getByText("axiom-analyst", { selector: ".ax-badge" })).toBeInTheDocument();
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
