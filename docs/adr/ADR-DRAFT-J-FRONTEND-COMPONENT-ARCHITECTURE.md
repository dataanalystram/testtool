# ADR (DRAFT, number to be assigned by the coordinator): Frontend component architecture

- Status: **Draft** — proposed by workstream J (axiom-ws-frontend), 31 Dec 2026. Needs coordinator review.
- Scope: `apps/web/**`, `packages/ui/**`, `.github/workflows/frontend.yml`.
- Relates to: ADR-001 (TypeScript + React), ADR-002 (Keycloak), PARALLEL_DIRECTIVE §2, §14, §18; docs/integration/CONTRACTS.md.

## Context
The directive locks TypeScript and React and asks for an enterprise shell with 25 modules, Cytoscape.js for relationship graphs, React Flow for ontology/workflow design, accessibility and mobile testing, and clearly identified dev-only mocks. Shared contracts v0.1.0 are on `main` (JSON Schema snapshot `crates/contracts/schema/contracts.schema.json`); no Axiom HTTP routes exist yet.

## Decision
| Concern | Choice | Why |
|---|---|---|
| Build | Vite 6, TypeScript 5.9 `strict` + `noUncheckedIndexedAccess` | Static assets with no inline scripts (modulepreload polyfill off). |
| Routing | React Router 7 from a typed module registry (`src/modules/registry.ts`) | One source for nav, breadcrumbs, command palette, tests. |
| Server state | TanStack Query 5 | Caching, AbortSignal cancellation, retries. |
| Components | `packages/ui` (source-only). Radix primitives only where they inject no `<style>` (DropdownMenu, `modal={false}`); native `<dialog>` for modals | CSP is `style-src 'self'`; Radix Dialog/modal menus use react-remove-scroll, which injects inline `<style>`. Native `showModal()` gives focus trap, Escape and inert background. |
| Styling | Plain CSS + custom properties; light/dark via `data-theme` | No runtime CSS-in-JS (CSP); AA-contrast tokens. |
| Graphs | Cytoscape.js, always paired with a table view | Canvas alone is not accessible. |
| Design canvas | React Flow (`@xyflow/react` 12), read-only preview of contract `ObjectTypeDef`/`LinkTypeDef` | Edits become change proposals once workstream C exposes routes. |
| Auth | `oidc-client-ts`, Authorization Code + PKCE (S256), Keycloak client `axiom-web` | Tokens in an in-memory store only; sessionStorage holds just the transient OIDC state/PKCE verifier across the redirect. Refresh-token renew, no iframe. Reload drops the session; Keycloak SSO restores it without a password (e2e-tested). |
| Tenancy in UI | Tenant switcher shows the token's `axiom_tenant` claim only | The browser never sends a tenant header; switching tenant = signing in again. |
| API types | **Generated** from the contract JSON Schema by `json-schema-to-typescript` (`npm run gen:contracts` → `src/api/generated/contracts.ts`); CI `check:contracts` fails on drift | No hand-written shared types. UI-only "view models" exist only for routes not yet in the contract and are marked as such. |
| API client | CONTRACTS.md conventions: base `/api/v1`, `x-axiom-api-version: 1`, `x-request-id` per call, `idempotency-key` on mutations, RFC 9457 `application/problem+json` errors → `ApiError` | Matches the server contract. |
| Mocks | MSW on the dev server only, behind `VITE_AXIOM_MOCKS=1` | `vite build` throws if the flag is truthy (unit test + CI step asserts failure); `check-dist` asserts no mock code ships; a persistent "MOCK DATA — not connected" banner shows while on. Otherwise modules show "Not yet available — backend pending (workstream X)". |
| Quality | ESLint 9 + typescript-eslint + jsx-a11y (strict) + react-hooks; Vitest; Playwright + axe on desktop Chromium, Pixel 7 Chromium, iPhone 14 WebKit, against a real Keycloak | Directive §14. |
| Supply chain | Exact versions, committed lockfile, `npm ci`, `npm audit --audit-level=high`, dependency review, SHA-pinned actions | Reproducibility. |

`packages/ui` has no `node_modules`: apps/web resolves its imports (`resolve.dedupe`, tsconfig `paths`), avoiding a root `package.json` (shared file). Revisit with npm workspaces if a second app appears.

## Consequences
- All modules are navigable now and honestly empty until their backends land.
- `frame-ancestors` cannot be set in a `<meta>` CSP; the serving tier must send CSP + `frame-ancestors 'none'` headers (request to workstream B).
- When routes publish (OpenAPI), point `endpoints.ts` at them, delete the matching view models, and run e2e against the real API.

## Alternatives considered
Tailwind + shadcn/ui (Radix-modal style injection, extra build step); MUI/Chakra (runtime CSS-in-JS needs `unsafe-inline` or nonces); react-oidc-context (thin wrapper; we keep direct control of store and callback); hand-written contract types (drift risk — rejected per INT).

## Addendum (31 Dec 2026): keyboard-first triage interaction model

**Decision.** The console adopts a keyboard-first, triage-oriented interaction model: a unified Home feed
(risks, approvals, tasks, agent drafts) with Signal vs Noise tabs; resizable split panes (list + reading
pane + agent panel); `j`/`k` movement, `e` done, `h` remind, `a` agent panel, `c` note, `g`-sequences for
navigation, `?` for the shortcut sheet; a Cmd/Ctrl+K command menu that lists *every* registered action with
its shortcut hint; right-click / Shift+F10 row menus plus hover row actions; `@`-links to entities,
documents, evidence and outcomes with live previews; one tag system shared by all objects; a phone bottom
action bar; dense, calm light/dark styling.

**Provenance and licensing.** These patterns are *inspired by* the publicly documented product design of
Macro (macro.com). Macro's source is AGPL-3.0. **No Macro code, components, CSS, icons, fonts or other
assets were copied, adapted or referenced in the implementation**; everything is our own React/TypeScript
(`apps/web/src/commands`, `apps/web/src/triage`, `packages/ui`). Only the general interaction ideas listed
above, visible on public marketing/docs pages, informed the design. Reviewers should reject any future
change that imports from or pastes Macro sources.

**Constraints kept.**
- CSP unchanged: `style-src 'self'`, no inline `<style>`; dynamic sizes are set through the CSSOM (React
  `style` prop). The context menu and splitter are our own components (no scroll-lock style injection).
- Honest states: in real mode the feed shows *backend pending* (no feed API yet); populated feed, decisions,
  notes and tags exist only in dev-only MSW mock mode behind `VITE_AXIOM_MOCKS=1` with the persistent
  MOCK DATA banner; production builds refuse mocks. Agent decisions are human-in-the-loop and explicitly
  labelled "nothing executed" until the approvals decision API exists (workstreams G/I).
- First real integration: Administration calls axiom-api `GET /v1/me` (same-origin `/api/v1/me`) with the
  in-memory Keycloak token and shows the server-derived tenant and correlation id; e2e runs it against the
  unmodified `crates/api` router, PostgreSQL 18 and Keycloak in CI.
- Accessibility: WAI-ARIA window splitter, menu, combobox/listbox and tabs patterns; axe (WCAG 2.2 AA)
  on desktop, Pixel 7 and iPhone 14 (WebKit).
