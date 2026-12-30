# M0.1 acceptance record (directive §9)

Branch `hardening/m0.1` (draft PR #3), rebased on `main` 806e8c5. Evidence below is from real
GitHub Actions runs; Floci/emulator results are functional evidence only.

## CI evidence (commit e0ab4b1, rebased on 806e8c5; docs-only commits after it)
| Workflow / job | Result | Counts |
|---|---|---|
| ci-stage-a (push) [run 52850898448](https://github.com/dataanalystram/testtool/actions/runs/52850898448) (PR run [52850904124](https://github.com/dataanalystram/testtool/actions/runs/52850904124)) — `test` (real PostgreSQL 18.x pgvector image, real Keycloak 26.8.4, PgBouncer 1.26.2 transaction mode, `AXIOM_REQUIRE_INTEGRATION=1`) | success | nextest 103 run / 103 passed / 0 failed / 0 skipped; evidence checks 165 pass / 0 fail / 0 local skips; 4 emulator checks skipped (Stage A has no emulator, reported separately) |
| ci-stage-a — `lint` (rustfmt, clippy `-D warnings`) | success | |
| ci-stage-a — `supply-chain` (exception expiry check, realm policy check, cargo audit, cargo deny, gitleaks, trivy fs+config, checkov, tofu fmt/validate, SBOM) | success | |
| ci-stage-b-emulators (PR) [run 52850904265](https://github.com/dataanalystram/testtool/actions/runs/52850904265) | success | Floci AWS contract 6/6; GCP/Azure emulator smoke; compose + make smoke |

## Acceptance criteria
| §9 criterion | Status | Evidence |
|---|---|---|
| Replay issue resolved (R1) | **Met** | ADR-007; `r1_replay.rs` R1-001..008 (full rollback, savepoint, 48 concurrent replays, killed backend, scope, lifetimes, key rotation); CS-001..015; PI-005 through PgBouncer |
| Actual end-to-end authorization demonstrated | **Met** | `api_e2e.rs` E2E-001..008 on real Keycloak tokens + real PG18 (unauthenticated, unauthorised, cross-tenant, privilege escalation, redaction, rate limit, audit) |
| Tenant isolation verified | **Met** | TI-*, SC-*, SM-*, PI-*, E2E-004 |
| Audit and policy integrity issues addressed | **Met (design item open)** | AU-101..107 checkpoints detect truncation and consistent rewrite; PA-001..005 principal-bound approvals; external sink is a **design** (docs/AUDIT_EVIDENCE_SINK.md), not deployed |
| Required security integration tests genuinely executed | **Met** | `AXIOM_REQUIRE_INTEGRATION=1`; `Evidence::dependency_missing` fails instead of skipping; summary step fails on local skips |
| External CI successful | **Met** | runs above |
| No unresolved BLOCKER/MAJOR in milestone scope | **Met for code; two governance MAJORs need the owner** | see below |

## Open items
- **MAJOR (owner):** repository `dataanalystram/testtool` is **public** (checked via GitHub API, 30 Dec 2026) while licensed `LicenseRef-Wigmore-Proprietary`; `main` has **no branch protection** and no required checks. Not changed (needs Ram / Wigmore owner).
- OI-M01-1 (resolved): the earlier `amr` failures were caused by Keycloak's quick-login brute-force lockout after back-to-back failed logins. KCM-003b now proves a client-bound direct-grant flow with authentication references yields `amr` containing `otp`, so Axiom sees `principal.mfa=true` for bob and `false` for password-only alice.
- OI-M01-2: token introspection reported `active=false` for a freshly issued token in the CI realm; recorded, not gated (KCM-005 gates on refresh failure + Axiom revocation).
- OI-3 chrono exception: still present; CI now fails automatically after 2027-02-28 (`tools/ci/check_exceptions.sh`).
- Membership/role changes reach APIs only after token refresh (≤ 300 s access-token lifetime); back-channel logout → revocation list wiring is designed, not deployed.
- Permit single-use ledger and approval store are in-process (per API instance); a shared PostgreSQL-backed ledger is needed before horizontal scaling.
- Real-cloud validation (Stage C) and the GCS Bucket Lock sink remain a separate, unexecuted release gate.

## Scope note
Per Ram's parallel-workstream directive (30 Dec 22:38) this branch is M0.1 only. The M1 ontology engine, synthetic multi-system use case, ontology API routes and the apps/web UI built earlier in this run are preserved on branch `ontology/king-handoff` (03915bf) for the ontology and frontend workstreams.
