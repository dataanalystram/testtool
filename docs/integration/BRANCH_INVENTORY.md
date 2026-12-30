# Branch inventory (owner: INT) — snapshot 2026-12-30 23:15 GMT

Source: GitHub API `GET /repos/dataanalystram/testtool/branches` and `/actions/runs`. Refresh
on every merge. "CI" is the latest run on that branch head at snapshot time.

| Branch | Head | Workstream / owner | Purpose | PR | Latest CI | Status |
|---|---|---|---|---|---|---|
| `main` | a1b73b5 | — | integration baseline (Stage A + B green) | — | ci-stage-a ✅ [52852160930](https://github.com/dataanalystram/testtool/actions/runs/52852160930), stage-b ✅ [52852161019](https://github.com/dataanalystram/testtool/actions/runs/52852161019) | protected: **no** (see SECURITY_BLOCKER_REGISTER SB-1) |
| `integration/contracts-v1` | see PR #4 | INT / axiom-int | contracts v0.1.0, guards, registers | [#4](https://github.com/dataanalystram/testtool/pull/4) | running | ready after green |
| `hardening/m0.1` | 2d2e733 | A / King (axiom-m01-core) | M0.1 security hardening (+ M1 ontology + apps/web in the same PR today) | [#3](https://github.com/dataanalystram/testtool/pull/3) draft | ci-stage-a ❌ [52859429293](https://github.com/dataanalystram/testtool/actions/runs/52859429293) (lint fmt, test build, cargo-deny, web install) | in progress |
| `ontology/king-handoff` | 03915bf | C / axiom-ws-ontology | earlier head of hardening/m0.1 kept as ontology hand-off | — | stage-b running | reference only (OD-1) |
| `ontology/m1-engine` | local only (a1b73b5) | C / axiom-ws-ontology | M1 ontology engine | — | — | not pushed yet |
| `connectors/sdk-v1` | local only (a1b73b5) | D / axiom-ws-connectors | M2 connector SDK | — | — | not pushed yet |
| `frontend/shell-v1` | 34f3e7d | J / axiom-ws-frontend | apps/web shell, packages/ui | — | stage-b running | in progress |
| `cloud/gcp-azure` | 646733c | B | merged as PR #2 | [#2](https://github.com/dataanalystram/testtool/pull/2) merged | ✅ | merged; can be deleted |
| `cloud/gcp-azure-recovered` | 28937e1 | B | recovery copy of the above | — | stage-b ✅ | stale; candidate for deletion (owner decision) |
| `wip/m0-tenant-binding` | 57573ef | A | merged as PR #1 | [#1](https://github.com/dataanalystram/testtool/pull/1) merged | ✅ | merged; can be deleted |
| `build/stage-b` | e5c4f62 | B | Stage B build branch | — | — | stale (superseded by #2) |
| `build/research-merge` | 4982f6a | research | research merge | — | — | reference |
| `research/compliance` | 78565ca | research | compliance research | — | — | reference |
| `research/enterprise` | f07ee67 | research | enterprise / connector research | — | — | reference |
| `research/floci` | 7ba3e64 | research | Floci emulator research | — | — | reference |
| `research/landscape` | 6f782a2 | research | market landscape | — | — | reference |

Runs also seen for branches no longer on the remote: `wip/amr-trial` (ci-stage-a ❌),
`wip/cloud-docs-save` (✅). No branch deletions were made by INT (report-only).
