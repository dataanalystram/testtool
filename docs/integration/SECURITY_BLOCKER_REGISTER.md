# Security blocker register (owner: INT; security semantics owned by King)

Blocks merge or release until closed. Report-only items are flagged to the coordinator/owner;
INT changes nothing on repository settings.

| ID | Severity | Item | Evidence | Owner | Blocks | Status |
|---|---|---|---|---|---|---|
| SB-1 | High | `main` has **no branch protection and no rulesets**: anyone with push (one admin today) can push/force-push to main, CI is not required | `GET /branches` → `main.protected=false`; `GET /rulesets` → `[]` (2026-12-30 23:14 GMT). `GET /branches/main/protection` returned 403 to the agent token | the owner (repo admin) | §16 "require PR, review, CI" is policy-only | open — report only |
| SB-2 | High | Repository is **public** (`visibility: public`, forking allowed) while it holds proprietary code (`LicenseRef-Axiom-Proprietary`), security design and research | `GET /repos/dataanalystram/testtool` | owner | release / customer data | open — report only, decision OD-6 |
| SB-3 | Medium | Single collaborator (`dataanalystram`, admin): "independent review" cannot be enforced by GitHub; review is by the coordinator agent | `GET /collaborators` | owner | §16 independent review | open — accepted process control |
| SB-4 | High | M0.1 security hardening (permit binding, R1 transaction-bound tenant binding, restricted policy install) not yet on main; PR #3 red | run 52859429293 | King | M1+ merges that rely on bound permits | open |
| SB-5 | Medium | `test-impls` must be refused by `axiom-config` in staging/production; guard now checks the feature graph, config-side refusal is King's | integration-guards `test-impls` job | King | production config | open |
| SB-6 | Low | RUSTSEC-2026-0543 (chrono unmaintained) ignored in `deny.toml` until 2027-02-28 (OI-3) | deny.toml | A | — | tracked |
| SB-7 | Medium | Secret scanning / push protection / Dependabot status not readable via API (`security_and_analysis: null` to the agent token) | `GET /repos/...` | owner | — | open — verify in settings |
