# Axiom — architecture (M9 foundation, 1 Jan 2027)

Describes what is on `main` (`b902d46`) and marks everything else. Status words as in the README:
**tested** (in CI on main), **partial**, **planned**, **blocked** (external decision). Per-area
status table: [README](../README.md#status-by-area). Remaining work: [REMAINING_WORK](REMAINING_WORK.md).

## Request path

```
 customer IdP ──broker──► Keycloak 26.8.4 ──OIDC access token (tenant claim, MFA/markings)──┐
                                                                                             ▼
 browser (apps/web, React/TS, OIDC PKCE, tokens in memory) ──HTTPS──► axiom-server (crates/server)
                                                                      │  crates/api (Axum, /api/v1, RFC 9457)
                                                                      │   1 identity: validate token → Principal        [tested]
                                                                      │   2 authorization: default-deny decision/permit  [tested]
                                                                      │   3 tenancy: TenantDb::begin → bind_tenant(token)[tested]
                                                                      │   4 domain service (below) inside that transaction
                                                                      │   5 audit append (hash chain) + outbox (same tx) [tested]
                                                                      ▼
            PostgreSQL 18 (+pgvector): RLS enabled + forced on every tenant table; pooled or silo   [tested]
                         │ outbox                                   │ audit checkpoints → external sink
                         ▼                                          ▼
 axiom-worker: outbox relay, agent job queue (SKIP LOCKED), automation runs, discovery schedules   [tested]
                         │
                         ▼ crates/cloud traits → cloud-local | cloud-aws | cloud-gcp | cloud-azure  [tested on Floci/Azurite only]
```

Model decisions never authorise anything: every agent or workflow action is re-checked by the
authorization engine for the agent **and** the human it acts for, and mutating actions need a
recorded human approval (ADR-009, security/AGENT_SECURITY.md).

## Domain services on main

| Layer | Crates | Status | Notes |
|---|---|---|---|
| Ontology | `ontology`, `ontology-store-pg` | tested | typed object/link/action definitions, versioning + publish with impact analysis, security-aware traversal (hidden objects and their links are omitted, not masked) |
| Connectors | `connector-sdk`, `connectors-builtin` | partial | read-only by default; discovery, pagination, incremental sync, drift, webhooks in the SDK; records are **not yet materialised into the ontology** (M10) |
| Catalog | `catalog`, `catalog-store-pg` | tested | data + AI assets, glossary, lineage, quality rules, tag policies, access requests |
| Intelligence | `intelligence`, `intelligence-store-pg` | partial | deterministic metrics/insights over a secure ontology snapshot; exact-decimal migration pending (M13) |
| Agents | `agents`, `agents-store-pg` | partial | governed planning loop with budgets and kill switch, tool registry, injection defences, drafts → approval → governed executor with compensation; no real model provider yet (M11) |
| Model gateway | `model-gateway` | partial | provider trait, routing, per-tenant budgets/rate limits, marking redaction, hash-only audit; hosted adapters are configuration stubs, no live calls (M11) |
| Outcomes | `outcomes`, `outcomes-store-pg` | tested | outcome definitions and contracts, deterministic attribution, value ledger (estimated / contracted / certified kept apart), Home feed |
| Automation | `automation`, `automation-store-pg` | tested | certified versioned workflows, restricted condition language, approvals, simulation, compensation through the M5 executor |
| Reconciliation | `reconcile`, `reconcile-store-pg` | partial | rules/runs/findings, read-only discovery + drift, **dry-run** migration plans only (M12) |
| Assurance | `assurance`, `tools/assurance` | tested | CI evidence → hash-chained ledger (HMAC seal when the secret is set) → 201-control readiness report; readiness evidence, not certification |
| Shared contracts | `contracts` | tested | versioned wire types (0.3.0 on PR #29); JSON Schema snapshot → generated TS for the web app |

## Deployment shapes

Pooled (shared PG, RLS), silo (database + login + binding key per tenant) and BYOC (customer
cloud, metadata-only control-plane reports) — ADR-005, ADR-011, docs/BYOC_ARCHITECTURE.md. Helm
charts and OpenTofu modules are validated and smoke-tested in CI (`deploy-m8.yml`); no production
environment exists. Real-cloud (Stage C) validation is **blocked** pending owner authorisation
(docs/GCP_SANDBOX_PLAN.md).

## Frontend

`apps/web` (React + TypeScript, Vite) with `packages/ui`. 25 modules registered; 12 render live
data from the API (ontology studio/explorer/graph, catalog, glossary, lineage, financial + risk
intelligence, agents, approvals, outcomes), 13 show an explicit "backend pending" state. Mock data
exists only in a dev-only MSW mode that production builds strip and a build guard rejects. E2E:
Playwright against real Keycloak and the real API on desktop Chromium, mobile Chromium and mobile
WebKit, with axe accessibility checks.

## CI as the build machine

| Workflow | Proves |
|---|---|
| ci-stage-a | fmt, clippy `-D warnings`, all Rust tests on real PG18 + Keycloak, supply chain (audit, deny, gitleaks, trivy, checkov, SBOM), assurance report |
| ci-stage-b-emulators | cloud contract suites on Floci AWS/GCP/Azure + Azurite, outbox→queue e2e with fault injection, OpenTofu apply/destroy on emulators, compose smoke |
| frontend | lint, typecheck, unit, build guards, contract-type freshness, Playwright + axe |
| deploy-m8 | images (trivy, SBOM), compose smoke, Helm lint + kubeconform + checkov, tofu→helm wiring |
| integration-guards | migration blocks, no test-impls in prod graphs, contract snapshot + semver, skip report (skip ≠ pass) |
| dependency-review | PR dependency diff; enforced once the dependency graph is enabled (docs/ops/REPO_SECRETS.md) |

## Lessons from the owner's 28 Dec research

Source: `MOTHER_E2E_ARCHITECTURE` (owner, 28 Dec 2026). What it taught, and what this repo does about it:

1. **A shared database with a session-variable tenant filter failed one of 16 attacks.** An
   attacker running their own SQL set the tenant variable and crossed tenants. → Policies never read
   a variable; the tenant is bound per transaction by `axiom.bind_tenant` with a signed, single-use,
   short-lived token (ADR-005, `context_switch_attack.rs`).
2. **A separate database and login per customer stopped all 147 crossing attempts.** → Silo mode is
   a first-class mode behind the same API (`silo_mode.rs`), and per-silo logins cannot even connect
   to another silo's database.
3. **"The biggest gap was the shared program"** — one process held logins to every customer
   database. → Silo mode gives each tenant its own login and binding key; the target deployment is
   one service copy, one identity and one database server per customer (docs/BYOC_ARCHITECTURE.md).
   One process holding many silo pools (as `TenantDb::silo` allows) is acceptable for development
   only; production silo deployments run one tenant per process.
4. **Filters alone do not stop hostile text** (12 published prompt-injection defences bypassed).
   → Agents get nothing dangerous to use: read-only tools, default-deny authorization, approvals for
   writes, no secrets in agent context, untrusted memory marked `external_untrusted`
   (security/AGENT_SECURITY.md).
5. **The safest personal data is the data you never collect.** → Connectors will request only
   listed fields; audit rows store references and hashes, never payloads (AU-008).
6. **Restore, delete and cut-off must be practised, and are simpler per customer.** → Per-tenant
   servers make restore/delete single-tenant; drills are in docs/CLOUD_VALIDATION_RUNBOOK.md.
7. **Results on a laptop (PG 17.5, no network) are not cloud results.** → Every test writes evidence
   with environment, provider, emulator-vs-real and commit; emulator results are never presented as
   cloud evidence. Repeating the attack suite on Cloud SQL PG18 is an explicit open item.
8. **Defaults differ across managed databases** (Cloud SQL edition, PITR, delete protection). →
   IaC sets them explicitly; `tofu validate` + checkov + trivy run in CI.

## Decisions

docs/adr/ADR-001 … ADR-011 (core stack, identity, events/outbox, cloud portability, tenancy,
authorization policy language, R1 tenant tokens, frontend, model gateway, optional Neo4j,
deployment models), MULTICLOUD_TESTING.md.
