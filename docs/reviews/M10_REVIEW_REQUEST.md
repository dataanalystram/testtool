# M10 review request — data intelligence (PR #30, draft)

Owner: Agent A. Branch: `m10/data-intel`. Migration: `20270112000001_data_intel.sql` (block
20270112…). Port offset +1000. Contracts: 0.3.0 (PR #29, merged into this branch at `a5d28a5`).
Status: **ready for independent review, NOT for merge** — the coordinator merges after review.

## What to review

| Area | Files | Notes |
|---|---|---|
| Pure core | `crates/dataintel/src/*` | discovery + hostile-metadata guards, drift, mapping spec/transforms/validation, suggestions, approval workflow (SoD, humans only), materialisation with field-level provenance, identity matching (deterministic + Jaro-Winkler, ambiguity → review), relationships, reconciliation, DQ, health/capabilities, fixtures |
| Contracts boundary | `crates/dataintel/src/contract_shim.rs` | `Decimal` + `MatchEvidence` from `axiom-contracts` 0.3.0; exact ratios (`ratio`, integer arithmetic) and one-time quantisation of similarity scores (`unit_score`); `DqMetric::to_contract`, `IdentityLink::to_contract` (validated with the contract's `validate`) |
| PG store | `crates/dataintel-store-pg/src/*` | snapshots/drift/blocking, credential references, mapping versions + workflow, resumable page-per-transaction sync (checkpoint, pending watermark, Retry-After deferral, content-hash idempotency, tombstones), identity runs/review, DQ, reconciliation, provenance, feed; `numeric` values bound/read as exact decimal text |
| Migration | `migrations/20270112000001_data_intel.sql` | 15 tables, RLS enabled + forced, no DELETE/TRUNCATE grants, guards; scores `numeric(7,6)`, DQ values/thresholds `numeric(38,6)`; evidence CHECK (attribute + score keys only); credential-ref CHECK (portable names) |
| API | `crates/api/src/dataintel.rs`, `docs/api/dataintel.openapi.yaml` | 27 routes under `/api/v1/data-intel`, central authz on every route, audit events, problem+json, 503 when no runtime is wired |
| Authorization | `crates/authorization/src/lib.rs`: `resource_types::{DATA_SCHEMA, DATA_MAPPING, IDENTITY_LINK, DATA_QUALITY}` (in `ALL`), `m10_grants()` chained into `default_policy` | **security-owner crate**, edited at the coordinator's direction — needs the security owner's sign-off |
| Control check | `tools/assurance/control_checks.py` | Phase-2 blocks; byte-identical to PR #29's hunk (merged cleanly) |

## Tests (CI is the only compiler; counts from the nextest JUnit in artifact `evidence-stage-a`)

Code head `de6e07b`, ci-stage-a run 53083354694: **625 passed / 0 failed / 0 skipped**. M10 cases:
`axiom-dataintel` 37, `axiom-dataintel-store-pg::dataintel_pg` 6 (35 named DP evidence checks on
real PG18, all pass), `axiom-api::dataintel_api_e2e` 1 (16 named DA evidence checks DA-001..016 over
HTTP with a test token issuer, all pass), `axiom-authorization` 18. Lint (rustfmt + clippy
`-D warnings`), supply-chain, assurance control checks and integration guards green. Per-job table:
`docs/milestones/M10.md` § CI.

Default-deny policy tests (`axiom-dataintel` `policy::tests`) evaluate the real `default_policy`:
author reads/authors/operates but never approves or deletes; steward approves only with MFA and
never authors; analyst read/list only; viewer, auditor, finance approver and no-role subjects get
nothing on any M10 type; services never approve. No test installs M10 grants itself.

## Self-assessment (BLOCKER / MAJOR / MINOR / INFO)

| # | Sev | Finding | State |
|---|---|---|---|
| 1 | MAJOR (fixed) | Identity evidence carried the raw compared values (`left_value` / `right_value`, often personal data) into links and the database. | fixed: contract `MatchEvidence` (attribute + score only), unit assertion, DB CHECK refusing any other key in `di_identity_links.evidence` |
| 2 | MAJOR (fixed) | A successful sync reset `run_counts` to `{}` and the next read failed (`missing field pages`), breaking later pages / resume (6 DP tests + DA-001). | fixed: `#[serde(default)]` on `SyncCounts` |
| 3 | MAJOR (fixed) | DQ values/thresholds and identity scores were `f64` (shim), stored as `double precision`. | fixed: exact `Decimal` end to end, `numeric` columns, floats refused on the wire for thresholds |
| 4 | MINOR (fixed) | Credential references allowed `/` and `.`, which the local store and GCP Secret Manager refuse, so a recorded reference could never resolve. | fixed: portable `[a-z0-9][a-z0-9_-]{0,95}` in code and DB CHECK; path-style names refused (DP-052) |
| 5 | MINOR (fixed) | `decimal` mapping transform parsed through `f64` and could silently round long values. | fixed: exact decimal parse; values that would not survive the ontology's JSON number unchanged are refused |
| 6 | MINOR (fixed) | Tests self-installed the M10 grants. | fixed: grants live in the central default policy |
| 7 | MINOR | Edits to the security owner's `axiom-authorization` (4 resource types, `m10_grants`). | open — needs security-owner review |
| 8 | MINOR | `SchemaDriftEvent` / `SourceProvenance` keep M10's internal per-object shapes; no `to_contract` adapters yet. Mapping-suggestion scores (`suggest.rs`) are still `f64` (advisory, not stored as a contract value). | open — follow-up |
| 9 | MINOR | Data-intel API e2e uses the test token issuer, not a live Keycloak realm (realm roles exist in `deployment/keycloak/axiom-realm.json`). | open — follow-up |
| 10 | MINOR | `axiom-server` does not wire a `DataIntelRuntime`, so the deployed binary answers 503 on these routes (same pattern as other runtime-backed surfaces). | open — follow-up |
| 11 | INFO | Migration edited before its first merge (CHECKs tightened, `numeric` columns). Safe: never applied on `main`. | — |
| 12 | INFO | Jaro-Winkler similarity is computed in floating point and quantised once to 6 places before any threshold comparison; thresholds and stored scores are exact. | by design |

No open BLOCKER or MAJOR known to the author. Items 7–10 must be resolved or accepted before merge.

## Known gaps / not in this PR
- Drift/provenance contract adapters; suggestion scores as `Decimal` (item 8).
- Live-Keycloak e2e and server runtime wiring (items 9, 10).
- Later systems (Stripe, Xero, Jira, Dynamics, ServiceNow) via the same connector architecture.
- Frontend screens for mapping review / identity queue (M14).
