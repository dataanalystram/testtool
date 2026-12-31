import { Spinner } from "@axiom/ui";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";
import { createBrowserRouter, RouterProvider, type RouteObject } from "react-router";
import { ApiProvider } from "@/api/ApiContext";
import type { AxiomApi } from "@/api/endpoints";
import type { LiveApi } from "@/api/live";
import { useAuth } from "@/auth/AuthContext";
import { MODULES } from "@/modules/registry";
import { LoginPage } from "@/pages/LoginPage";
import { ModulePage } from "@/pages/ModulePage";
import { AccessRequestsView } from "@/catalog/AccessRequestsView";
import { EvidenceView } from "@/ontology/EvidenceView";
import { PathView } from "@/ontology/PathView";
import { NotFound } from "@/pages/NotFound";
import { AppShell } from "@/shell/AppShell";
import { HomePage } from "@/triage/HomePage";

export const routes: RouteObject[] = [
  {
    path: "/",
    element: <AppShell />,
    children: [
      { index: true, element: <HomePage /> },
      ...MODULES.map((m) => ({ path: m.path.slice(1), element: <ModulePage module={m} /> })),
      { path: "ontology/path", element: <PathView /> },
      { path: "ontology/evidence/:id", element: <EvidenceView /> },
      { path: "data/access-requests", element: <AccessRequestsView /> },
      { path: "*", element: <NotFound /> },
    ],
  },
];

function SignedInApp({ api, live }: { api?: AxiomApi; live?: LiveApi }) {
  const [qc] = useState(() => new QueryClient({ defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } } }));
  const [router] = useState(() => createBrowserRouter(routes));
  return (
    <QueryClientProvider client={qc}>
      <ApiProvider api={api} live={live}>
        <RouterProvider router={router} />
      </ApiProvider>
    </QueryClientProvider>
  );
}

/** Must be rendered inside ThemeProvider and an auth provider (OIDC or dev-only mock). */
export function App({ api, live }: { api?: AxiomApi; live?: LiveApi }) {
  const { status } = useAuth();
  if (status === "loading") {
    return (
      <main id="main" className="ax-login">
        <Spinner label="Checking session" />
      </main>
    );
  }
  if (status !== "signed-in") return <LoginPage />;
  return <SignedInApp api={api} live={live} />;
}
