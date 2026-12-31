# M0.1 acceptance record (directive §9)

Branch `hardening/m0.1` (PR #3), M0.1 only, based on `main` a1b73b5 (cloud PR #2). Evidence below is
from real GitHub Actions runs on commit 03ce311 (code; later commits on this branch are docs-only).
Floci/emulator results are functional evidence only.

## CI evidence (commit 03ce311 on a1b73b5)
| Workflow / job | Result | Counts |
|---|---|---|
| ci-stage-a (push) [run 52860427057](https://github.com/dataanalystram/testtool/actions/runs/52860427057) (PR run [52860431676](https://github.com/dataanalystram/testtool/actions/runs/52860431676)) — `test` (real PostgreSQL 18.x pgvector image, real Keycloak 26.8.4, PgBouncer 1.26.2 transaction mode, `AXIOM_REQUIRE_INTEGRATION=1`) | success | nextest **128 run / 128 passed / 0 failed / 0 skipped**; evidence checks **154 pass / 0 fail / 0 local skips**; **20 emulator/real checks skipped** (cloud contract + cloud e2e: Stage A has no emulator; executed in Stage B), reported separately. Evidence artifact also carries the EVD-002 self-test record of the skip format (by design). |
| ci-stage-a — `lint` (rustfmt, clippy `-D warnings`) | success | |
| ci-stage-a — `supply-chain` (exception expiry check, realm policy check, cargo audit, cargo deny, gitleaks, trivy fs+config, checkov, tofu fmt/validate, SBOM) | success | |
| ci-stage-b-emulators (push [52860427029](https://github.com/dataanalystram/testtool/actions/runs/52860427029), PR [52860431669](https://github.com/dataanalystram/testtool/actions/runs/52860431669)) | success | 6/6 jobs: aws-floci-contract, gcp-floci-contract, azure-emulators-contract, cloud-e2e-all-providers, tofu-apply-emulators, compose-make-smoke |

Security evidence executed in Stage A (all `pass`, provider `local` = real PG18/Keycloak/PgBouncer in CI):
R1-001..008, CS-001..015, PI-001..005 (PI-005 through PgBouncer), TI ×13, SC ×4, SM ×6, PB ×6, AZ ×2,
E2E-001..008 + E2E-KC-01, ID ×18, KC ×3, KCM-001..009 (+001b, 003b), AU-001..008, AU-101..107, PA-001..005.

The previous `web` job was removed from `ci-stage-a`: the web app is owned by workstream J
(`.github/workflows/frontend.yml`). An earlier run on 2d2e733 ([52859429293](https://github.com/dataanalystram/testtool/actions/runs/52859429293)) failed because
the ontology strip left dangling `axiom-ontology` references and the web job; fixed in 03ce311.

## Re-run after merging main e4fe19d (contracts PR #4) + SC-001 / SB-5 changes (commit 702fa91)
| Workflow / job | Result | Counts |
|---|---|---|
| ci-stage-a push [52867889718](https://github.com/dataanalystram/testtool/actions/runs/52867889718), PR [52867894779](https://github.com/dataanalystram/testtool/actions/runs/52867894779) | success (test, lint, supply-chain) | nextest **151 passed / 0 failed / 0 skipped**; evidence **154 pass / 0 fail / 0 local skips**; 20 emulator checks skipped (Stage B scope) |
| integration-guards PR [52867894693](https://github.com/dataanalystram/testtool/actions/runs/52867894693) | success (migrations, test-impls, contracts) | |
| ci-stage-b-emulators push [52867889740](https://github.com/dataanalystram/testtool/actions/runs/52867889740), PR [52867894704](https://github.com/dataanalystram/testtool/actions/runs/52867894704) | see PR #3 checks | |

- **SC-001 (changed, request from WS D):** tables are discovered from the catalog with no fixed list or count; every
  `axiom` table needs RLS enabled + FORCE + a restrictive guard, and every table with a `tenant_id` column needs a
  policy referencing `tenant_id` unless it is owner-locked (guard admits only `axiom_migrator`). Run 702fa91:
  `tables=19 tenant_tables=16 unprotected=[]`.
- **SB-5 (closed by A, request from INT):** `axiom-config` has a `test-impls` feature; every crate's own `test-impls`
  must forward to `axiom-config/test-impls`. With it compiled in, staging/production/BYOC profiles refuse to start
  (`test_impls_enabled`); `AXIOM_TEST_*` environment variables are refused outside local profiles
  (`test_environment`). Tests: `crates/config/tests/test_impls_guard.rs`.

## Acceptance criteria
| §9 criterion | Status | Evidence |
|---|---|---|
| Replay issue resolved (R1) | **Met** | ADR-007; `r1_replay.rs` R1-001..008 (full rollback, savepoint, 48 concurrent replays, killed backend, scope, lifetimes, key rotation); CS-001..015; PI-005 through PgBouncer |
| Actual end-to-end authorization demonstrated | **Met** | `api_e2e.rs` E2E-001..008 on real Keycloak tokens + real PG18 (unauthenticated, unauthorised, cross-tenant, privilege escalation, redaction, rate limit, audit) |
| Tenant isolation verified | **Met** | TI-*, SC-*, SM-*, PI-*, E2E-004 (pooled + silo, PgBouncer transaction mode) |
| Audit and policy integrity issues addressed | **Met (design item open)** | AU-101..107 checkpoints detect truncation and consistent rewrite; PA-001..005 principal-bound approvals; external sink is a **design** (docs/AUDIT_EVIDENCE_SINK.md), not deployed |
| Required security integration tests genuinely executed | **Met** | `AXIOM_REQUIRE_INTEGRATION=1`; `Evidence::dependency_missing` fails instead of skipping; summary step fails on local skips |
| External CI successful | **Met** | runs above |
| No unresolved BLOCKER/MAJOR in milestone scope | **Met for code; two governance MAJORs need the owner** | see below |

## Open items
- **MAJOR (owner, governance, outside code scope):** repository `dataanalystram/testtool` is **public** (re-checked via GitHub API 30 Dec 2026 23:40 GMT) while licensed `LicenseRef-Axiom-Proprietary`; `main` had **no branch protection** / required checks when last checked (the CI token cannot read protection settings, so not re-verified). Not changed (needs the owner / the provider's owner).
- OI-M01-1 (resolved): the earlier `amr` failures were caused by Keycloak's quick-login brute-force lockout after back-to-back failed logins. KCM-003b now proves a client-bound direct-grant flow with authentication references yields `amr` containing `otp`, so Axiom sees `principal.mfa=true` for bob and `false` for password-only alice.
- OI-M01-2 (MINOR): token introspection reported `active=false` for a freshly issued token in the CI realm; recorded, not gated (KCM-005 gates on refresh failure + Axiom revocation). **Resolved in M0.2 (PR #10):** Keycloak >= 26.6.2 requires the introspecting client in the token `aud`; the resource server now introspects and KCM-005 gates active-before (security/SESSION_REVOCATION.md).
- OI-3 (MINOR, time-boxed) chrono exception: still present; CI now fails automatically after 2027-02-28 (`tools/ci/check_exceptions.sh`).
- MINOR: membership/role changes reach APIs only after token refresh (≤ 300 s access-token lifetime); back-channel logout → revocation list wiring is designed, not deployed.
- MAJOR before horizontal scaling (not in M0.1 single-instance scope): permit single-use ledger and approval store are in-process (per API instance); a shared PostgreSQL-backed ledger is needed before horizontal scaling.
- Separate release gate: real-cloud validation (Stage C) and the GCS Bucket Lock sink remain a separate, unexecuted release gate.

## Scope note
Per the owner's parallel-workstream directive (30 Dec 22:38) this branch is M0.1 only. The M1 ontology engine, synthetic multi-system use case, ontology API routes and the apps/web UI built earlier in this run are preserved on branch `ontology/king-handoff` (03915bf) for the ontology and frontend workstreams.

## Sign-off position
Code-scope §9 criteria are met with the runs above. M0.1 may be **frozen** once the owner decides the
two governance items (repository visibility, branch protection). Migration register entries for
20261231000005/6 live in `docs/integration/MIGRATION_REGISTER.md` (INT, PR #4).
