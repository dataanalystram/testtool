# Axiom consolidated progress (directive §20) — maintained by INT (axiom-int)

Snapshot: 2026-12-30 23:20 GMT, from the GitHub API (branches, PRs, Actions runs, Stage A JUnit
and evidence artifacts). Tests are counted from CI artifacts only; a skip is never a pass.
Registers: `docs/integration/` (branches, ownership, dependencies, interface versions,
migrations, security blockers, dependency map, merge queue, decisions).

| WS | Owner | Branch | Commit | Milestone | Tests passed / failed / skipped | CI | PR | Merge readiness |
|---|---|---|---|---|---|---|---|---|
| baseline | — | `main` | a1b73b5 | M0 + cloud §3 | Stage A green ([52852160930](https://github.com/dataanalystram/testtool/actions/runs/52852160930)); Stage B green ([52852161019](https://github.com/dataanalystram/testtool/actions/runs/52852161019)) | ✅ | — | — |
| INT Contracts + Integration | axiom-int | `integration/contracts-v1` | 45a7eff (+ docs commit) | contracts v0.1.0 | Stage A JUnit **131 / 0 / 0** (19 are `axiom-contracts`); evidence 109 pass / 0 fail / 22 skipped (20 emulator-only, 2 local allowlisted: EVD-002 self-test, PI-005 PgBouncer) | ci-stage-a ✅ [52859928475](https://github.com/dataanalystram/testtool/actions/runs/52859928475), integration-guards ✅ [52859928515](https://github.com/dataanalystram/testtool/actions/runs/52859928515) | [#4](https://github.com/dataanalystram/testtool/pull/4) | ready → merging on green of final head |
| A Security M0.1 | King (axiom-m01-core) | `hardening/m0.1` | 2d2e733 | M0.1 (+ M1 ontology + web, see OD-1/OD-2) | not countable: tests did not build | ci-stage-a ❌ [52859429293](https://github.com/dataanalystram/testtool/actions/runs/52859429293) (lint: fmt; test: build; supply-chain: cargo-deny; web: install) | [#3](https://github.com/dataanalystram/testtool/pull/3) (draft) | not ready |
| B Cloud/BYOC | axiom-ws-cloud | `cloud/*` | — (PR #2 merged at a1b73b5) | §3 done; BYOC follow-ups | on main | ✅ | #2 merged | n/a (no open PR) |
| C Ontology M1 | axiom-ws-ontology | `ontology/m1-engine` (local), `ontology/king-handoff` 03915bf | — | M1 | no CI run on a C branch yet | stage-b running on king-handoff | — | not ready |
| D Connectors M2 | axiom-ws-connectors | `connectors/sdk-v1` (local, not pushed) | — | M2 | no CI yet | — | — | not ready |
| J Frontend | axiom-ws-frontend | `frontend/shell-v1` | 34f3e7d | shell + packages/ui | no Stage A / frontend run on this head yet | stage-b running | — | not ready |
| E/F/G/H/I/K | wave 2 | — | — | M3–M9 | — | — | — | not started |

## Open blockers (top)
- SB-1/SB-2: `main` unprotected, repository public — report-only, Ram decides (OD-6, OD-7).
- SB-4: M0.1 (PR #3) red; M1+ security dependencies wait on it.
- OD-1/OD-2: PR #3 also carries ontology (C) and web (J) code.
