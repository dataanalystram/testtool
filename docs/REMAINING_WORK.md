# Remaining work — M10 to M20 (owner: INT2 coordinator; updated 2027-01-01 02:30 GMT)

Resume file for any agent. Source directive: the M10–M20 directive of 2027-01-01 (supersedes the
Phase 2 directive; milestone content unchanged, M18–M20 added). Baseline: `main` `b902d46` (M0–M9
merged, CI green — `PROGRESS.md`). Agent A = core platform and intelligence; Agent B = product,
security and enterprise readiness (directive §3). Coordinator (INT2) owns contracts, integration,
merge decisions. Reserved migration blocks / ports: `docs/integration/MIGRATION_REGISTER.md`,
`docs/integration/PORT_MAP.md`. Shared types: `axiom-contracts` 0.3.0 (PR #29) —
`docs/integration/CONTRACTS.md`.

Cross-cutting rules for every milestone: synthetic data only; external writes disabled by default;
no paid cloud; tests needing PG/Keycloak/Floci fail (never skip) under `AXIOM_REQUIRE_INTEGRATION=1`;
passed/failed/skipped reported separately; independent review with BLOCKER/MAJOR/MINOR/INFO
classification before merge (no unresolved BLOCKER/MAJOR); push after every edit.

## 0. Placeholder and incomplete functionality found in the code (2027-01-01 scan)

Scan: `grep -rnE "TODO|FIXME|XXX|HACK|unimplemented!|todo!\(|not (yet )?implemented|placeholder|stub"`
over `crates apps/web/src packages migrations tools deployment infrastructure .github`, plus the web
module registry and endpoint map. Result: **no `TODO`/`FIXME`/`unimplemented!`/`todo!` in code**
(clippy denies `todo`). Real gaps found:

| # | Where | What is incomplete | Milestone |
|---|---|---|---|
| P1 | `crates/model-gateway/src/provider.rs:78`, `lib.rs:39` | hosted-provider adapters are **stubs**: configuration + capability discovery, no network calls (`ProviderError` "adapter is a stub in this build") | M11 |
| P2 | `crates/cloud-azure/src/lib.rs:13` | Azure messaging uses a **stub by default** (`mocked: true`); real Service Bus messaging not implemented; Key Vault uses a fixed placeholder bearer token against emulators only | M19 |
| P3 | `apps/web/src/api/endpoints.ts` `PLANNED` | routes the web calls that **no backend serves**: `/connectors`, `/approvals` (generic), `/catalog/assets` summary view, `/ontology/schema`, `/graph/entities/{id}/neighbourhood`, `/links`; served only by the dev-only MSW mock | M14 (+M10/M13 APIs) |
| P4 | `apps/web/src/modules/registry.ts` | **13 of 25 modules have no real view** and show "backend pending": executive-overview, data-sources, connectors (mock-only view), data-quality, agent-studio, workflows, implementations, migrations, evidence, audit-logs, security, compliance, byoc; administration shows session cards only | M14 |
| P5 | `apps/web/src/agents/AgentsViews.tsx:138` | "A list-runs API is not available yet" — runs without a visible draft are not listed | M11 (API) + M14 |
| P6 | `apps/web/src/triage/FeedDetail.tsx:121`, `MentionInput.tsx:95` | tag and note inputs on the Home feed; **no tags/notes API** on main (`/v1/feed` has done/remind only) | M14 (+API add-on, contract `FeedTag`/`FeedNote`) |
| P7 | API has routes with **no UI**: `/v1/automation/workflows*`, `/v1/automation/runs*`, `/v1/assurance/*`, `/v1/catalog/assets/{id}/quality*`, `/v1/reconcile/migrations/plans*`, `/v1/reconcile/discovery/*`, `/v1/admin/principals/{subject}/status` | M14 |
| P8 | `crates/connectors-builtin` | connectors read records but nothing **materialises them into the ontology** (no mapping approval, provenance, identity resolution) | M10 (PR #30) |
| P9 | `crates/reconcile*` | migration plans are **dry-run only** (no execution, rollback, bulk) | M12 |
| P10 | `crates/outcomes`, `crates/contracts::outcomes` | `Outcome.baseline/target/observed` and some intelligence metric values are `f64` | M13 / contracts 0.4.0 |
| P11 | Stage A JUnit | **Fixed in PR #29:** a test function whose evidence records were all skipped is reported as *skipped* (not passed) by the Stage A summary, `junit-effective.xml` and the `skip-report` guard; a not-executed test with any local evidence fails the guard. Raw `junit.xml` is left as nextest wrote it | INT2 (done) |

---

## M10 — Enterprise connectors and ontology mapping · Agent A · branch `m10/data-intel` (PR #30 draft) · block 20270112… · ports +1000

- **Objective:** automatically map data from ≥3 representative systems (CRM, customer-success platform, PostgreSQL, generic REST) into one ontology with provenance, approvals, identity resolution, incremental sync, deletion propagation, drift, reconciliation, DQ.
- **Done (main):** connector SDK (auth, discovery, pagination, rate limits, retries, incremental sync, webhooks, drift, idempotency) and 7 read-only connectors with manifests and fixtures; catalog discovery events.
- **Done (PR #30, draft, CI green on code head `de6e07b`, not yet independently reviewed; updated by Agent A 2027-01-01):** `crates/dataintel` (pure core), `crates/dataintel-store-pg` (PG store, resumable sync with tombstones and recovery, identity runs/review, DQ, reconciliation, provenance, feed), migration `20270112000001` (15 RLS-forced tables, registered), 27 routes under `/api/v1/data-intel` + OpenAPI, PG18 suite (35 DP checks) and HTTP e2e (16 DA checks) passing; M10 resource types + grants in the central `default_policy` (`axiom_authorization::m10_grants`); contracts 0.3.0 swap: exact `Decimal` for DQ values/thresholds and identity scores (`numeric` columns), contract `MatchEvidence` (attribute + score only, DB-enforced), `to_contract` adapters for `DqMetric` and `IdentityLink`.
- **Missing:** independent review + security-owner sign-off on the `axiom-authorization` additions; `to_contract` adapters for `SchemaDriftEvent` and `SourceProvenance`; mapping-suggestion scores as `Decimal`; live-Keycloak e2e for the data-intel routes; `DataIntelRuntime` wiring in `axiom-server` (routes answer 503 in the deployed binary).
- **Next steps:** (1) review (`docs/reviews/M10_REVIEW_REQUEST.md`), resolve findings; (2) drift/provenance adapters; (3) server runtime wiring + live-Keycloak e2e; (4) merge after green CI + written security review; (5) later systems (Stripe, Xero, Jira, Dynamics, ServiceNow) via the same architecture.
- **Files:** `crates/dataintel*`, `migrations/20270112*`, `crates/api/src/dataintel.rs`, `docs/api/dataintel.openapi.yaml`, `crates/authorization/src/lib.rs` (M10 types + grants), `docs/research/m10/`, `docs/milestones/M10.md`, `docs/reviews/M10_REVIEW_REQUEST.md`.
- **Dependencies:** contracts 0.3.0 (PR #29, merged). Security owner: review of the authorization additions.
- **Tests required:** unit (pure crate), PG integration (RLS, idempotency, deletion, recovery), API e2e with restricted user — present and green; live-Keycloak e2e — missing.
- **Known bugs / review notes:** see the review request (12 self-assessment items; no open BLOCKER/MAJOR known to the author).
- **Security:** no connector write path (capability `writes_enabled` must be false); field allow-lists; provenance hashes values, never copies them into audit; identity evidence never carries compared values; credential references are portable secret-store names only (MFA human, existence checked, no values stored).
- **Acceptance:** directive §6 — ≥3 systems auto-mapped; updates, deletions, reconciliation, tenant isolation, provenance and recovery verified; no unauthorised external writes.
- **External blockers:** none (fixtures only; vendor docs cited, no live vendor accounts).

## M11 — Real AI and agentic infrastructure · Agent A · branch `build/m11-agents` / `m11/*` · block 20270113… · ports +1100

- **Objective:** real model providers (local Ollama / llama.cpp; configurable hosted), structured outputs, tool calling, planning, governed retrieval, multi-step runs, memory, run history, refusal codes, workflow→outcome mapping, cost/token tracking, cancellation, approvals, evidence-backed verification, continuous adversarial evals (AIUC-1-aligned).
- **Done (main):** governed runtime (`agents`, `agents-store-pg`): tool registry, injection defences, planning loop with budgets + kill switch, drafts → approval → governed executor with compensation, eval harness; `model-gateway`: routing, budgets, rate limits, marking redaction, hash-only audit, fake provider.
- **Missing:** live adapters (P1); `ModelCall` metering table; `GET /v1/agents/runs` list API with refusal filter (P5); agent memory; structured-output validation; `WorkflowOutcomeBinding` store; adversarial eval suite in CI.
- **Next steps:** (1) Ollama adapter behind config (127.0.0.1 only, disabled by default) + deterministic integration test with a recorded fixture server; (2) CI job that starts Ollama with a small open model **only if the runner has capacity** — otherwise record the live-validation blocker as the directive allows; (3) runs list API mapping `RunStatus::code`/`GatewayError::code` via `RefusalReasonCode::from_runtime_code`; (4) `model_calls` table (exact `Decimal` cost) in 20270113…; (5) prompt-injection / exfiltration eval set wired to CI with pass/fail counts.
- **Files:** `crates/model-gateway`, `crates/agents*`, `crates/api` (agents routes), `migrations/20270113*`.
- **Dependencies:** contracts 0.3.0 (`ModelProvider`, `ModelCall`, `AgentRun`, `RefusalReasonCode`, `WorkflowOutcomeBinding`); M10 for governed retrieval over mapped data (can start on existing ontology).
- **Tests:** adapter unit + fixture-server integration; budget/kill-switch/cancellation; authz re-check on every tool call for agent and human; adversarial suite.
- **Security:** model output never authorises; no secrets in context; hosted providers disabled by default; credentials by secret reference.
- **Acceptance:** §7 — a real model produces a structured plan, retrieves authorised context, proposes an action, produces evidence-backed results; no uncontrolled external execution.
- **External blockers:** live hosted-model access needs paid credits (not authorised); local model needs runner RAM/CPU (verify in CI).

## M12 — Enterprise implementation and migration engine · Agent A · `build/m12-automation` / `m12/*` · block 20270114… · ports +1200

- **Objective:** discover → target state → compare → plan → dependency order → map → bulk → dry run → approve → execute (controlled env) → reconcile → validate → rollback → verify outcome.
- **Done (main):** `reconcile*`: rules/runs/findings, read-only discovery with drift, dry-run migration plans; `automation*`: certified workflows, approvals, simulation, compensation.
- **Missing:** execution engine against a synthetic target; bulk processing with checkpoints; rollback execution; partial-failure recovery; `MigrationPlan` contract adoption; outcome verification link.
- **Next steps:** (1) adopt `axiom_contracts::MigrationPlan` (`execution_order`, external-writes-off validation); (2) synthetic source/target systems as PG schemas in the test DB; (3) executor with per-step idempotency keys + checkpoint table (20270114…); (4) fault injection mid-run and resume/rollback tests; (5) API + UI hand-off to M14.
- **Dependencies:** M10 mappings/drift; M11 approvals plumbing; M13 dependency analysis (ordering can start with plan-level deps).
- **Tests:** dry-run vs execute parity, idempotent re-run, rollback restores source-of-truth, restricted user cannot approve/execute.
- **Acceptance:** §8 — complete synthetic migration incl. safe recovery from partial failure.
- **External blockers:** none (external writes stay disabled; only synthetic targets).

## M13 — Advanced ontology and enterprise intelligence · Agent A · `build/m13-ontology` / `m13/*` · block 20270115… · ports +1300

- **Objective:** ontology editing, traversal, temporal graph, dependency/impact analysis, business functions, risk propagation, scenarios, financial exposure, revenue + process intelligence; PostgreSQL + Rust (graph DB only if benchmarks justify).
- **Done (main):** ontology engine with versions/impact/secure traversal; catalog lineage/impact; deterministic intelligence + exposure use case.
- **Missing:** temporal (as-of) queries; scenario simulation; risk propagation; exact-decimal metrics (P10); `ostore::link` hardening; `/links` search; glossary list route.
- **Next steps:** (1) valid-time columns + as-of traversal in 20270115…; (2) link hardening negative tests (cross-tenant, invisible endpoint, wrong type, duplicate); (3) `/v1/links` search + glossary list; (4) migrate metric values to `Decimal`; (5) impact analysis across mapped multi-system data from M10.
- **Dependencies:** M10 materialised data. **Tests:** traversal security, historical queries, financial calculations exact. **Acceptance:** §9.
- **External blockers:** none.

## M14 — Complete enterprise frontend · Agent B · `frontend/*`, `build/m14-frontend` · block 20270116… (API add-ons) · ports +1400

- **Objective:** every screen, route, button, filter, form and action verified; all listed workspaces on real APIs; feed tags/notes; desktop + mobile journeys with screenshots; design rules of the frontend design skill.
- **Done (main):** shell, 12 live modules, OIDC PKCE with in-memory tokens, Playwright (3 projects) + axe, build guards against mocks.
- **In flight:** PR #28 design system v2 (draft; last PR-head frontend run failed in e2e — must be fixed before merge).
- **Missing:** P3, P4, P6, P7; UI audit document with screenshots per screen; disabled/clearly-marked states for anything not backed by an API.
- **Next steps:** (1) finish and merge #28 after review; (2) UI inventory table (screen → API → state → test); (3) wire P7 screens (workflows, automation runs, assurance/compliance, data quality, migrations, discovery) — APIs already exist; (4) feed tags/notes API add-on + UI (contract `FeedTag`/`FeedNote`); (5) agent runs list once M11 API lands.
- **Acceptance:** §10 — every released screen on real services; incomplete functionality disabled or clearly identified; no mock feature presented as complete.
- **External blockers:** none.

## M15 — Performance, scalability and reliability · Agent A · `build/m15-performance` / `m15/*` · no migrations · ports +1500

- **Objective:** reproducible synthetic benchmarks (ingestion, traversal, resolution, search, concurrency, agents, workflows, PG, memory, CPU, recovery) + profiling + optimisation.
- **Done:** nothing.
- **Next steps:** (1) synthetic data generator (thousands → millions where runner resources allow); (2) `bench/` harness with criterion + HTTP load; (3) report template recording hardware, versions, dataset sizes, commands, results; (4) run on GitHub runners and label as such.
- **Acceptance:** §11 — reproducible reports; no fabricated claims; no emulator timing as cloud proof.
- **External blockers:** runner size limits large datasets (record actual limits).

## M16 — Security and continuous assurance · Agent B · `build/m16-assurance` / `m16/*` · block 20270117… · ports +1600

- **Objective:** review 201 controls; finish 16 implemented-untested; Keycloak admin-event ingestion, access reviews, offboarding, incidents, backup/restore, key rotation, audit integrity, adversarial/prompt-injection/exfiltration, tenant + BYOC isolation, supply chain; counsel items separate; no certification claims.
- **Done (main):** readiness report 26 tested / 16 untested / 143 planned / 16 counsel; supply-chain gates; exception expiry enforcement for Rust advisories and trivy (`docs/ops/REPO_SECRETS.md` §10).
- **Missing:** the 16 untested controls' tests; Keycloak admin events → audit; backup/restore drill in CI; key rotation tests; signed ledger (owner secret); dependency review (owner setting).
- **Next steps:** (1) list the 16 untested controls from `readiness.json` and write one test each; (2) Keycloak admin-event listener/poller into audit with hash chain, tested against real Keycloak; (3) pg_dump/restore drill job; (4) key rotation for binding/permit keys with dual-key window tests.
- **Acceptance:** §12. **External blockers:** owner secrets + dependency graph; counsel decisions.

## M17 — Enterprise end-to-end acceptance · Agent A · `build/m17-acceptance` / `m17/*` · block 20270118… (fixtures) · ports +1700

- **Objective:** 7 scenarios (retention, financial exposure, implementation, migration, governance, governed agents, outcome-based commercial value) through real APIs and UI on real PG/Keycloak/Floci, with restricted-user checks, failures, recovery, rollback.
- **Done:** §18 demo (16/16) on main covers parts of scenarios 1, 2, 5, 6.
- **Next steps:** scenario fixtures + Playwright journeys per scenario once M10–M14/M18 land; evidence bundle per scenario.
- **Dependencies:** M10–M14, M18. **Acceptance:** §13. **External blockers:** none.

## M18 — Commercial platform and customer administration · Agent B · `build/m18-commercial` / `m18/*` · block 20270119… · ports +1800

- **Objective:** onboarding, org/tenant provisioning and configuration, invitations, roles, plans, entitlements, feature access, usage metering/limits/quotas, model usage + cost attribution, billing abstractions, outcome-based pricing, contracts, value ledger reports, invoice preparation, reconciliation, support access, service status, exit/export/deletion, version management.
- **Done:** contract types in `axiom-contracts` 0.3.0 (`Plan`, `Entitlement`, `UsageMeter`, `OutcomeContract`, `OutcomeTerm`, `InvoiceDraft`, `InvoiceLine`, `ValueBasis`) with exact-decimal validation tests; value ledger (estimated/contracted/certified) exists in `outcomes`.
- **Missing:** everything else.
- **Next steps:** (1) `crates/commercial` pure engine (entitlement checks, quota enforcement, invoice draft generation from usage + certified ledger entries, idempotent by key); (2) store + migration in 20270119… with RLS; (3) simulated billing provider only; (4) tenant export + deletion workflows with audit; (5) admin UI with M14.
- **Security:** no floats; idempotent charges; approval before issuing; disputes/credits as records; never real charges.
- **Acceptance:** §14 — synthetic lifecycle onboarding → usage → measured outcome → simulated billing → export → offboarding.
- **External blockers:** real billing provider needs commercial approval (not needed for acceptance).

## M19 — Cloud portability and BYOC · Agent B · `build/m19-byoc` / `m19/*` · block 20270120… · ports +1900

- **Objective:** all supported Floci services pass on AWS/GCP/Azure; unsupported emulator behaviour documented; BYOC architecture and provisioning ready; real-cloud prep without applying.
- **Done (main):** adapters + contract suites green on Floci/Azurite; tofu apply/destroy on emulators; BYOC metadata-only control-plane tests; gated GCP sandbox workflow.
- **Missing:** Azure Service Bus (P2); documented emulator gaps refresh; real-cloud validation.
- **Next steps:** (1) Azure messaging adapter beyond the stub where the emulator supports it; (2) Stage A emulator-gated reporting done in PR #29 (P11); (3) refresh `docs/EMULATOR_LIMITATIONS.md`.
- **Acceptance:** §15 — emulator tests pass; real IAM/private networking/key custody/managed DB recovery/BYOC isolation stay **unverified** until real-cloud tests.
- **External blockers:** Stage C authorisation (budget, project, DR region, VPC-SC, reviewer).

## M20 — Production release and enterprise readiness · Agent B · `build/m20-release` / `m20/*` · block 20270121… · ports +2000

- **Objective:** release process, versioning, upgrade/rollback, operational runbooks, release tests and external release gates (directive §16).
- **Done:** images, Helm, compose smoke, SBOMs in CI (deploy-m8).
- **Next steps:** (1) release workflow producing signed, versioned artefacts (no publishing without approval); (2) upgrade/rollback tests on compose + kind; (3) runbooks; (4) release checklist mapping every external gate.
- **External blockers:** branch protection, IP approval for public repo, counsel items, Stage C, production environment authorisation.

---

## Owner actions (none can be done by agents)

1. Set `AXIOM_ASSURANCE_LEDGER_KEY`, `AXIOM_FORBIDDEN_NAMES_KEY`; enable dependency graph, secret scanning + push protection; set `AXIOM_DEPENDENCY_GRAPH_ENABLED=true` — `docs/ops/REPO_SECRETS.md`.
2. Decide branch protection for `main` (§7 of the same file).
3. Decide on the two unmerged branches `cloud/gcp-azure-recovered`, `research/ontology-deep-dive` (`docs/integration/BRANCH_INVENTORY.md`).
4. Stage C cloud authorisation; counsel items; IP approval for keeping the repository public.
