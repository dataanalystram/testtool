# ADR-008: Frontend — TypeScript + React (Vite), Cytoscape.js for graphs

- Status: Accepted (owner decision 2026-12-30) · Date: 2026-12-30

## Decision
- Frontend applications are **TypeScript** (strict) + **React**, built with **Vite**; first app in `apps/web`.
- Graph visualisation uses **Cytoscape.js** (MIT). Neo4j is **not** introduced for visualisation (ADR-010).
- Every screen calls the real Axiom API; synthetic demo data is labelled *synthetic* on screen.
- CI: `tsc --noEmit`, ESLint, production build, `npm audit --audit-level=high`; dependencies pinned
  by lockfile (`npm ci`).

## Consequences
Backend stays Rust; no server-side JavaScript runtime in the data path. The UI holds no secrets;
it authenticates against Keycloak (OIDC auth-code + PKCE) in production.
