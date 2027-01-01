# Axiom consolidated progress — maintained by INT2 (coordinator)

Snapshot: 2026-12-31 06:00 GMT, from the GitHub API (PRs, merge commits, Actions runs). Earlier
snapshot 2026-12-30 23:20 GMT kept in git history. Tests are counted from CI artifacts only; a skip is never a pass.
Registers: `docs/integration/` (branches, ownership, dependencies, interface versions,
migrations, security blockers, dependency map, merge queue, decisions).

## Current status (directive §19) — 2027-01-01 02:45 GMT

| Item | Value |
|---|---|
| Date | 2027-01-01 |
| Latest main commit | `0c37d04` (merge of PR #29, 2027-01-01 03:20 GMT; PR head CI green — table below). Last fully verified main CI: `b902d46` (merge of PR #27) |
| Active agents | INT2 coordinator (`int2/housekeeping`); Agent A — M10 (`m10/data-intel`); Agent B — M14A design system (`frontend/design-v2`) |
| Current branches | 42 on the remote; 38 fully merged; 3 open-PR branches; 2 with unmerged commits needing an owner decision — `docs/integration/BRANCH_INVENTORY.md` |
| Latest pushed commits | `int2/housekeeping`: see PR #29 head; `m10/data-intel`: 00fc25c (at inventory); `frontend/design-v2`: 10a0cba (at inventory) |
| Completed milestones | M0–M0.5 security hardening, M1 ontology, M2 connectors (read-only SDK + 7 connectors), M3 catalog, M4 intelligence, M5 agents (governed runtime), M6 outcomes, M7/M7b automation + reconciliation, M8 deployment, M9 assurance, §18 demo 16/16 — all merged on main |
| Partially completed | M10 (draft PR #30), M14A (draft PR #28); contracts 0.3.0 incl. M18 types (PR #29) |
| Pending | M11, M12, M13, M15, M16, M17, M18 (beyond contract types), M19, M20 — `docs/REMAINING_WORK.md` |
| Open pull requests | ([#29](https://github.com/dataanalystram/testtool/pull/29) INT2 merged as `0c37d04`) [#30](https://github.com/dataanalystram/testtool/pull/30) M10 (draft), [#28](https://github.com/dataanalystram/testtool/pull/28) M14A (draft) |
| CI results | main: all green (below). PR #28 head: frontend e2e failing. PR #29: see PR checks |
| Security findings | no open BLOCKER/MAJOR on main. Open items: ledger unsigned + name guard unkeyed (secrets unset); dependency graph disabled; no branch protection; chrono advisory exception expires 2027-02-28 (CI fails from 2027-03-01); Stage A emulator-gated JUnit reporting fixed on PR #29 (P11); M10 shim carries compared values in match evidence (review note for #30) |
| Outstanding dependencies | M10 → contracts 0.3.0 (#29); M12 → M10 + M11 + M13; M14 → APIs from M10–M13; M17 → M10–M14 + M18; owner actions in `docs/ops/REPO_SECRETS.md` |
| Merge queue | ~~1. #29 INT2~~ (merged `0c37d04`) → 2. #30 M10 / M11 / M16 (parallel) → M13 → M12 → #28 + M14 → M15 → M17; M18/M19/M20 by dependency (`docs/integration/PHASE2_PLAN.md` §3) |

## PR #29 merged — `0c37d04` (2027-01-01 03:20 GMT, INT2)

[PR #29](https://github.com/dataanalystram/testtool/pull/29) (`int2/housekeeping`, contracts 0.3.0 + Phase 2 housekeeping)
merged with a merge commit: `0c37d04410e8b44d5d1bcd922ee2f39ed3503c40`, on verified green head
`6f24fc9ea74948be007ba5cff79b818ece4a2f4d` (includes the MINOR fix: `Decimal::from_raw` bounded to
`numeric(38, 6)`, `try_from_raw`, `Decimal::MAX` / `MIN`). Self-review (BLOCKER 0 / MAJOR 0 / MINOR 1 fixed / INFO 5)
and the per-job table are in the PR body.

| Workflow (PR head 6f24fc9) | Run | Jobs (pass / fail / skip) | Test results |
|---|---|---|---|
| ci-stage-a | [53079466008](https://github.com/dataanalystram/testtool/actions/runs/53079466008) | 5 / 0 / 0 | nextest 579 run: **554 passed / 0 failed / 25 skipped** (emulator-gated, every evidence record skipped); evidence local 416 / 0 / 0; emulator/real 27 skipped |
| frontend | [53079465941](https://github.com/dataanalystram/testtool/actions/runs/53079465941) | 3 / 0 / 0 | vitest 73/0/0; Playwright desktop-chromium, mobile-chromium, mobile-webkit 24/0/0 each; mock projects 5/0/0 each |
| ci-stage-b-emulators | [53079465933](https://github.com/dataanalystram/testtool/actions/runs/53079465933) | 6 / 0 / 0 | all emulator contract + tofu jobs green |
| deploy-m8 | [53079465960](https://github.com/dataanalystram/testtool/actions/runs/53079465960) | 3 / 0 / 0 | images/trivy/SBOM + compose smoke, tofu -> helm, helm lint/kubeconform/checkov/trivy |
| integration-guards | [53079465962](https://github.com/dataanalystram/testtool/actions/runs/53079465962) | 3 / 0 / 1 | `skip-report` skipped: runs only on `workflow_run` (default-branch file), so the PR's new accounting takes effect from this merge |
| dependency-review | [53079465943](https://github.com/dataanalystram/testtool/actions/runs/53079465943) | 1 / 0 / 1 | `dependency review` skipped: dependency graph disabled (owner action, `docs/ops/REPO_SECRETS.md` §6) |

CodeRabbit check: skipped. Post-merge `main` runs for `0c37d04` are the next verification (check the first
ci-stage-a -> integration-guards `workflow_run` skip-report on main).

## M10 data intelligence — PR #30 (Agent A, updated 2027-01-01)

| Item | Value |
|---|---|
| Branch / PR | `m10/data-intel` / [#30](https://github.com/dataanalystram/testtool/pull/30) (draft, not merged) |
| Code head | `de6e07b` (main incl. PR #29 merged in at `a5d28a5`, no rebase) |
| CI | ci-stage-a [53083354694](https://github.com/dataanalystram/testtool/actions/runs/53083354694): lint, test, supply-chain, control checks, readiness green — nextest **625 passed / 0 failed / 0 skipped** (JUnit); integration-guards [53083354651](https://github.com/dataanalystram/testtool/actions/runs/53083354651) green; per-job table in `docs/milestones/M10.md` |
| M10 evidence | DP (PG18) 35/35 pass, DA (HTTP e2e) 16/16 pass, `axiom-dataintel` 37 unit tests pass |
| Review | self-assessment `docs/reviews/M10_REVIEW_REQUEST.md`; independent review + security-owner sign-off (authorization additions) pending |
| Remaining | `docs/REMAINING_WORK.md` § M10 |

## Verified main CI — `b902d46` (2027-01-01, INT2)

`main` head = `b902d4619767ef86924ad17b70538d5b16a982d6` (merge of PR #27) at verification time
(2027-01-01 01:30 GMT); no later commit on `main`. Read from the Actions API (jobs, logs, artifacts)
by INT2. Counts come from JUnit/evidence artifacts and job logs; **skipped is never counted as
passed**, and emulator-gated results are listed separately.

| Workflow (event) | Run | Conclusion | Jobs (pass / fail / skip) | Test results |
|---|---|---|---|---|
| ci-stage-a (push) | [53058397395](https://github.com/dataanalystram/testtool/actions/runs/53058397395) | ✅ success | 5 / 0 / 0 (lint, test, supply-chain, assurance/control-checks, assurance/readiness-report) | nextest JUnit **560 passed / 0 failed / 0 skipped**. Evidence records: 417 pass / 0 fail / 28 skipped = 27 emulator-target records *not executed* in Stage A (no emulators there; executed in Stage B) + 1 permanent self-test skip (EVD-002). Note: the 25 JUnit entries of the emulator-gated suites (contract_floci 4, contract_azure_emulators 8, contract_floci_gcp 9, byoc_portability 1, outbox_to_cloud_queue 3) are reported by nextest as passed in Stage A although, per their evidence records, they did not execute there (no emulator endpoint set); they execute for real in Stage B. Executed-and-passed in Stage A is therefore 535 (backlog F12). Assurance control checks 10/10 pass; readiness: 26 implemented_tested / 16 implemented_untested / 143 planned / 16 counsel_decision (not a certification); ledger seal **unsigned** (secret not set). supply-chain: checkov 896 + 187 passed / 0 failed (10 skipped by policy in one scan); tofu validate ok. |
| ci-stage-b-emulators (push) | [53058397345](https://github.com/dataanalystram/testtool/actions/runs/53058397345) | ✅ success | 6 / 0 / 0 | aws-floci JUnit 7/0/0; gcp-floci 13/0/0; azure emulators 13/0/0; cloud-e2e-all-providers 7/0/0; tofu-apply-emulators 37 PASS / 0 FAIL / 0 SKIP (log) + tofu-upgrade evidence 14 pass; compose-make-smoke ok (PG, Keycloak, Floci AWS healthy). All 178 Stage B evidence records `pass`, target `emulator` (functional evidence only: emulators do not enforce IAM/network isolation). |
| frontend (push) | [53058397431](https://github.com/dataanalystram/testtool/actions/runs/53058397431) | ✅ success | 3 / 0 / 1 (`dependency review` skipped: runs on PRs only) | vitest 69/0/0; Playwright vs real Keycloak + real axiom-api: desktop-chromium 24/0/0, mobile-chromium 24/0/0, mobile-webkit 24/0/0 (72 passed); mock UX suites 4 × 5/0/0. |
| deploy-m8 (push) | [53058397392](https://github.com/dataanalystram/testtool/actions/runs/53058397392) | ✅ success | 3 / 0 / 0 | images + compose smoke: 26 PASS / 0 FAIL (`smoke.txt`); helm lint + kubeconform (45 valid, 3 skipped CRD-less kinds) + checkov 1086 passed / 0 failed; tofu→helm wiring 12 PASS, kubeconform 15 valid / 1 skipped. |
| integration-guards (push) | [53058397393](https://github.com/dataanalystram/testtool/actions/runs/53058397393) | ✅ success | 3 / 0 / 1 (`skip-report` runs only on `workflow_run`) | migrations, test-impls, contracts (contract tests + snapshot current) pass. |
| integration-guards (workflow_run of Stage A 53058397395) | [53058890389](https://github.com/dataanalystram/testtool/actions/runs/53058890389) | ✅ success | 1 / 0 / 3 (structural guards skip on `workflow_run` by design) | skip-report: JUnit 560/0/0; evidence 417/0/28; required (local) skips 0; allowed skips 28 (27 emulator + EVD-002). |
| gcp-sandbox (schedule) | [52970984280](https://github.com/dataanalystram/testtool/actions/runs/52970984280) | ✅ success (on `3bacef6`, 2026-12-31 13:13) | — | Stage C gate closed (no real-cloud apply; not authorised). Next scheduled run 05:17 UTC. |
| assurance | — | — | — | `workflow_call` only: runs inside ci-stage-a (above). |
| dependency-review (new in PR #29) | — | — | — | not on `main` yet. |

Other `integration-guards` runs shown with head `b902d46` (e.g. 53068873188) are `workflow_run`
triggers from *branch* Stage A runs (they execute in the default-branch context); they are not
main results.

No main workflow failed, so nothing needed fixing on `main`. Secrets status (ledger unsigned,
names guard unkeyed) and the dependency-graph 403 are owner settings: `docs/ops/REPO_SECRETS.md`.

## Workstream history (Phase 1)

| WS | Owner | Branch | Commit | Milestone | CI (push on merge commit, else last PR-head run) | PR | Status |
|---|---|---|---|---|---|---|---|
| baseline | — | `main` | 3bacef6 | M0 … M4 + frontend | ci-stage-a ✅ [52909285573](https://github.com/dataanalystram/testtool/actions/runs/52909285573); integration-guards ✅ [52909285627](https://github.com/dataanalystram/testtool/actions/runs/52909285627); stage-b + frontend running at snapshot | — | — |
| INT Contracts + Integration | axiom-int | `integration/contracts-v1`, `integration/schema-id-scrub` | e4fe19d, 1664acb | contracts 0.1.0 → **0.2.0** (countersigned, see `docs/integration/INTERFACE_VERSION_REGISTER.md`) | stage-b ✅ [52898847113](https://github.com/dataanalystram/testtool/actions/runs/52898847113), integration-guards ✅ [52898847138](https://github.com/dataanalystram/testtool/actions/runs/52898847138) (1664acb) | [#4](https://github.com/dataanalystram/testtool/pull/4), [#14](https://github.com/dataanalystram/testtool/pull/14) | merged |
| A Security M0.1 | King (axiom-m01-core) | `hardening/m0.1` | 10c5fe1 | M0.1 | ci-stage-a ✅ [52871831336](https://github.com/dataanalystram/testtool/actions/runs/52871831336), stage-b ✅ [52871831370](https://github.com/dataanalystram/testtool/actions/runs/52871831370), integration-guards ✅ [52871831396](https://github.com/dataanalystram/testtool/actions/runs/52871831396) | [#3](https://github.com/dataanalystram/testtool/pull/3) | merged |
| A Security M0.2 | King (axiom-m01-core) | `hardening/m0.2` | 11e3303 (head 0c298aa) | M0.2: durable permits/approvals, problem+json, `/api/v1/me`, revocation | PR head: ci-stage-a ✅ [52892019635](https://github.com/dataanalystram/testtool/actions/runs/52892019635), stage-b ✅ [52892019552](https://github.com/dataanalystram/testtool/actions/runs/52892019552), integration-guards ✅ [52892019614](https://github.com/dataanalystram/testtool/actions/runs/52892019614); frontend ❌ only `dependency review` (repo setting, 403) | [#10](https://github.com/dataanalystram/testtool/pull/10) | merged |
| B Cloud/BYOC | axiom-ws-cloud | `cloud/byoc-v2` | 10296ea | §6 BYOC v2 | ci-stage-a ✅ [52885671525](https://github.com/dataanalystram/testtool/actions/runs/52885671525), stage-b ✅ [52885671488](https://github.com/dataanalystram/testtool/actions/runs/52885671488), frontend ✅ [52885671598](https://github.com/dataanalystram/testtool/actions/runs/52885671598) | [#8](https://github.com/dataanalystram/testtool/pull/8) | merged |
| C Ontology M1 | axiom-ws-ontology | `ontology/m1-engine` | 782feae (head 1b3732e) | M1 ontology engine | PR head: ci-stage-a ✅ [52886479742](https://github.com/dataanalystram/testtool/actions/runs/52886479742), stage-b ✅ [52886479726](https://github.com/dataanalystram/testtool/actions/runs/52886479726), integration-guards ✅ [52886479697](https://github.com/dataanalystram/testtool/actions/runs/52886479697) | [#7](https://github.com/dataanalystram/testtool/pull/7) | merged |
| D Connectors M2 | axiom-ws-connectors | `connectors/sdk-v1` | 68335d2 | M2 connector SDK + read-only connectors | ci-stage-a ✅ [52897346230](https://github.com/dataanalystram/testtool/actions/runs/52897346230), stage-b ✅ [52897346209](https://github.com/dataanalystram/testtool/actions/runs/52897346209), integration-guards ✅ [52897346266](https://github.com/dataanalystram/testtool/actions/runs/52897346266) | [#9](https://github.com/dataanalystram/testtool/pull/9) | merged |
| E Catalog M3 | WS-E | `catalog/m3-catalog` | e732241 | M3 catalog + governance | ci-stage-a ✅ [52898779415](https://github.com/dataanalystram/testtool/actions/runs/52898779415), stage-b ✅ [52898779437](https://github.com/dataanalystram/testtool/actions/runs/52898779437), frontend ✅ [52898779441](https://github.com/dataanalystram/testtool/actions/runs/52898779441), integration-guards ✅ [52898779413](https://github.com/dataanalystram/testtool/actions/runs/52898779413) | [#11](https://github.com/dataanalystram/testtool/pull/11) | merged |
| F Intelligence M4 | WS-F | `intelligence/m4` | bc7dc5e | M4 deterministic engine, metrics, insights | ci-stage-a ✅ [52906240755](https://github.com/dataanalystram/testtool/actions/runs/52906240755), stage-b ✅ [52906240994](https://github.com/dataanalystram/testtool/actions/runs/52906240994), frontend ✅ [52906240729](https://github.com/dataanalystram/testtool/actions/runs/52906240729), integration-guards ✅ [52906240738](https://github.com/dataanalystram/testtool/actions/runs/52906240738) | [#13](https://github.com/dataanalystram/testtool/pull/13) | merged |
| J Frontend | axiom-ws-frontend | `frontend/shell-v1`, `frontend/ontology-v1`, `frontend/catalog-v1` | e849149, 3c01018, 3bacef6 | shell + ontology UI + catalog UI | 3c01018: ci-stage-a ✅ [52907776844](https://github.com/dataanalystram/testtool/actions/runs/52907776844), frontend ✅ [52907776810](https://github.com/dataanalystram/testtool/actions/runs/52907776810); 3bacef6: ci-stage-a ✅ [52909285573](https://github.com/dataanalystram/testtool/actions/runs/52909285573) (frontend/stage-b running at snapshot) | [#5](https://github.com/dataanalystram/testtool/pull/5), [#12](https://github.com/dataanalystram/testtool/pull/12), [#16](https://github.com/dataanalystram/testtool/pull/16) | merged |
| G Agentic M5 | WS-G | `agentic/m5` | ccd2445 | M5 governed agents + model gateway | in CI fix | [#15](https://github.com/dataanalystram/testtool/pull/15) | open |
| H Outcomes M6 | WS-H | `outcomes/m6` | 99baa6d | M6 outcomes, attribution, value ledger | new | [#17](https://github.com/dataanalystram/testtool/pull/17) | open |
| I/K | wave 2 | — | — | M7–M9 | — | — | not started |

Test counts (passed / failed / skipped) live in each run's `results` / `skip-report` summary; a skip is
never a pass. The PR-head `frontend` failures above are the `dependency review` job only (Dependency
graph not enabled for the repo → 403); every other frontend job passed.

## Open blockers (top)
- SB-1/SB-2: `main` unprotected, repository public — report-only, the owner decides (OD-6, OD-7).
- OD-10: two marking sources (roles for ontology, groups for catalog) — proposal: groups claim; WS A implements.
- Git history still contains the company name and personal names scrubbed from the tree on 31 Dec 2026 (`int/housekeeping-1`); a history rewrite or visibility change is the owner's decision.
