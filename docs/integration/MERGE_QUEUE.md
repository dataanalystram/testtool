# Merge queue (owner: INT)

Order follows directive §16. A PR enters "ready" only with: green required CI on its head
(Stage A; Stage B if cloud touched; frontend if web touched), passed/failed/skipped reported
separately, security review notes, migration register updated, self-review checklist, and the
coordinator's review. After every merge, dependents rebase on main and re-run CI.

| # | PR | Branch | Workstream | Depends on | Required checks | State |
|---|---|---|---|---|---|---|
| 1 | [#4](https://github.com/dataanalystram/testtool/pull/4) | integration/contracts-v1 | INT | — | ci-stage-a, integration-guards | CI running; INT authorised to merge on green |
| 2 | — | cloud/* | B | — | ci-stage-a, ci-stage-b | none open (PR #2 merged a1b73b5) |
| 3 | [#3](https://github.com/dataanalystram/testtool/pull/3) | hardening/m0.1 | A | #4 (rebase), — | ci-stage-a (+ web), ci-stage-b | draft, CI red (fmt, test build, cargo-deny, web install); scope overlaps C and J (OD-1, OD-2) |
| 4 | — | ontology/m1-engine | C | #3 | ci-stage-a | not opened |
| 5 | — | connectors/sdk-v1 | D | #4, C | ci-stage-a | not opened |
| 6 | — | frontend/shell-v1 | J | API from #3 | frontend, ci-stage-a | not opened (may merge early if independent) |

Rules: no merge of conflicting or unfinished code; no force-push to shared branches; merge with
the verified head SHA (`sha` parameter on the merge API) so a late push cannot slip in.
