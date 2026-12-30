# M0.1 acceptance record (directive §9) — with M1 delivered for review

Branch `hardening/m0.1` (draft PR #3), rebased on `main` 806e8c5. Evidence below is from real
GitHub Actions runs; Floci/emulator results are functional evidence only.

## CI evidence (commit 9f45beb, rebased on 806e8c5)
| Workflow / job | Result | Counts |
|---|---|---|
| ci-stage-a (push) [run 52848993542](https://github.com/dataanalystram/testtool/actions/runs/52848993542) — `test` (real PostgreSQL 18.x pgvector image, real Keycloak 26.8.4, PgBouncer 1.26.2 transaction mode, `AXIOM_REQUIRE_INTEGRATION=1`) | success | nextest 103 run / 103 passed / 0 failed / 0 skipped; evidence checks 164 pass / 0 fail / 0 local skips; 4 emulator checks skipped (Stage A has no emulator, reported separately) |
| ci-stage-a — `lint` (rustfmt, clippy `-D warnings`) | success | |
| ci-stage-a — `supply-chain` (exception expiry check, realm policy check, cargo audit, cargo deny, gitleaks, trivy fs+config, checkov, tofu fmt/validate, SBOM) | success | |
| ci-stage-a — `web` (npm ci, tsc, eslint, vite build, npm audit high) | success | 0 vulnerabilities |
| ci-stage-b-emulators (PR) [run 52848997763](https://github.com/dataanalystram/testtool/actions/runs/52848997763) | success | Floci AWS contract 6/6; GCP/Azure emulator smoke; compose + make smoke |

## Acceptance criteria
| §9 criterion | Status | Evidence |
|---|---|---|
| Replay issue resolved (R1) | **Met** | ADR-007; `r1_replay.rs` R1-001..008 (full rollback, savepoint, 48 concurrent replays, killed backend, scope, lifetimes, key rotation); CS-001..015; PI-005 through PgBouncer |
| Actual end-to-end authorization demonstrated | **Met** | `api_e2e.rs` E2E-001..009 on real Keycloak tokens + real PG18 (unauthenticated, unauthorised, cross-tenant, privilege escalation, redaction, rate limit, audit) |
| Tenant isolation verified | **Met** | TI-*, SC-*, SM-*, PI-*, E2E-004, ON-015 |
| Audit and policy integrity issues addressed | **Met (design item open)** | AU-101..107 checkpoints detect truncation and consistent rewrite; PA-001..005 principal-bound approvals; external sink is a **design** (docs/AUDIT_EVIDENCE_SINK.md), not deployed |
| Required security integration tests genuinely executed | **Met** | `AXIOM_REQUIRE_INTEGRATION=1`; `Evidence::dependency_missing` fails instead of skipping; summary step fails on local skips |
| External CI successful | **Met** | runs above |
| No unresolved BLOCKER/MAJOR in milestone scope | **Met for code; two governance MAJORs need the owner** | see below |

## Open items
- **MAJOR (owner):** repository `dataanalystram/testtool` is **public** (checked via GitHub API, 30 Dec 2026) while licensed `LicenseRef-Wigmore-Proprietary`; `main` has **no branch protection** and no required checks. Not changed (needs Ram / Wigmore owner).
- OI-M01-1: Keycloak `amr` claim via a copied direct-grant flow with authentication references was dropped after 2 failed CI loops; the later root cause found (quick-login brute-force lockout from back-to-back failures) may also explain those failures — retry in M1 review. Keycloak's own TOTP enforcement is proven (KCM-003); Axiom-side MFA requirements proven (E2E-005, PB-004).
- OI-M01-2: token introspection reported `active=false` for a freshly issued token in the CI realm; recorded, not gated (KCM-005 gates on refresh failure + Axiom revocation).
- OI-3 chrono exception: still present; CI now fails automatically after 2027-02-28 (`tools/ci/check_exceptions.sh`).
- Membership/role changes reach APIs only after token refresh (≤ 300 s access-token lifetime); back-channel logout → revocation list wiring is designed, not deployed.
- Permit single-use ledger and approval store are in-process (per API instance); a shared PostgreSQL-backed ledger is needed before horizontal scaling.
- Playwright smoke against a running API is not in CI yet (needs an API server binary + seeded realm job); UI CI covers typecheck, lint, build, audit.
- Real-cloud validation (Stage C) and the GCS Bucket Lock sink remain a separate, unexecuted release gate.
