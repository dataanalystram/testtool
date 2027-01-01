# Branch and pull-request inventory (owner: INT2) — snapshot 2027-01-01 02:05 GMT

Source: GitHub API (`/branches`, `/pulls?state=all`) and `git rev-list` against `origin/main` at
`b902d46`. **No branch has been deleted**; this is an inventory only. Previous snapshots are in git
history of this file. Refresh on every merge.

## Open pull requests

| PR | Branch | Head | Agent / WS | State | Notes |
|---|---|---|---|---|---|
| [#29](https://github.com/dataanalystram/testtool/pull/29) | `int2/housekeeping` | see PR | INT2 (coordinator) | ready | docs/CI/contracts only; merge after CI green + written review |
| [#30](https://github.com/dataanalystram/testtool/pull/30) | `m10/data-intel` | 00fc25c | Agent A — M10 | draft (WIP) | consumes contracts 0.3.0 once #29 merges; migration block 20270112… |
| [#28](https://github.com/dataanalystram/testtool/pull/28) | `frontend/design-v2` | 10a0cba | Agent B — M14A | draft | last PR-head frontend run failed (e2e + the old 403 dependency-review job, which #29 moves); must follow the frontend design skill |

## Branches

`ahead`/`behind` = commits relative to `origin/main`. *Merged* = no commits missing from main (ahead 0).

| Branch | Head | Last commit | Ahead | Behind | Merged into main | PR | Purpose / action |
|---|---|---|---|---|---|---|---|
| `a-scratch/m0.2` | 5d8ddc3 | 2026-12-31 | 0 | 570 | yes | — | scratch/recovery or research branch, fully contained in main; delete later only with owner approval |
| `agentic/m5` | 0bf8e7e | 2026-12-31 | 0 | 318 | yes | #15 merged | merged work; safe to delete later **only with owner approval** |
| `agentic-scratch/m5-fix` | c1fd0dc | 2026-12-31 | 0 | 329 | yes | — | scratch/recovery or research branch, fully contained in main; delete later only with owner approval |
| `agentic-scratch/m5` | 793c4f9 | 2026-12-31 | 0 | 396 | yes | — | scratch/recovery or research branch, fully contained in main; delete later only with owner approval |
| `assurance/m9` | e525485 | 2026-12-31 | 0 | 217 | yes | #22 merged | merged work; safe to delete later **only with owner approval** |
| `automation/m7b` | cd8762f | 2026-12-31 | 0 | 33 | yes | #24 merged | merged work; safe to delete later **only with owner approval** |
| `automation/m7` | f617c55 | 2026-12-31 | 0 | 172 | yes | #20 merged | merged work; safe to delete later **only with owner approval** |
| `build/research-merge` | 4982f6a | 2026-12-30 | 0 | 783 | yes | — | scratch/recovery or research branch, fully contained in main; delete later only with owner approval |
| `build/stage-b` | e5c4f62 | 2026-12-30 | 0 | 804 | yes | — | scratch/recovery or research branch, fully contained in main; delete later only with owner approval |
| `catalog/m3-catalog` | 8ad9751 | 2026-12-31 | 0 | 485 | yes | #11 merged | merged work; safe to delete later **only with owner approval** |
| `cloud/byoc-v2` | 9d9450b | 2026-12-31 | 0 | 665 | yes | #8 merged | merged work; safe to delete later **only with owner approval** |
| `cloud/gcp-azure` | 646733c | 2026-12-30 | 0 | 774 | yes | #2 merged | merged work; safe to delete later **only with owner approval** |
| `cloud/gcp-azure-recovered` | 28937e1 | 2026-12-30 | 4 | 783 | no | — | sandbox-recovery copy of PR #2 work; content landed on main via PR #2 except `infrastructure/tofu/gcp-sandbox/{main.tf,.terraform.lock.hcl}` (the sandbox stack on main lives elsewhere; owner to confirm nothing is lost) |
| `connectors/sdk-v1` | 9f47485 | 2026-12-31 | 0 | 523 | yes | #9 merged | merged work; safe to delete later **only with owner approval** |
| `demo/e2e-18` | 47e46e6 | 2026-12-31 | 0 | 22 | yes | #26 merged | merged work; safe to delete later **only with owner approval** |
| `deploy/m8` | a9b8fbc | 2026-12-31 | 0 | 83 | yes | #23 merged | merged work; safe to delete later **only with owner approval** |
| `frontend/catalog-v1` | 74b2243 | 2026-12-31 | 0 | 397 | yes | #16 merged | merged work; safe to delete later **only with owner approval** |
| `frontend/design-v2` | 10a0cba | 2027-01-01 | 27 | 0 | no | #28 (draft) | M14A design system v2 (Agent B, wave 1) |
| `frontend/live-v1` | 6214cec | 2026-12-31 | 0 | 138 | yes | #21 merged | merged work; safe to delete later **only with owner approval** |
| `frontend/ontology-v1` | 0899ebc | 2026-12-31 | 0 | 452 | yes | #12 merged | merged work; safe to delete later **only with owner approval** |
| `frontend/shell-v1` | 1959bd5 | 2026-12-31 | 0 | 692 | yes | #5 merged | merged work; safe to delete later **only with owner approval** |
| `hardening/m0.1` | 439971c | 2026-12-31 | 0 | 735 | yes | #3 merged | merged work; safe to delete later **only with owner approval** |
| `hardening/m0.2` | 0c298aa | 2026-12-31 | 0 | 567 | yes | #10 merged | merged work; safe to delete later **only with owner approval** |
| `hardening/m0.3` | 706e795 | 2026-12-31 | 0 | 244 | yes | #19 merged | merged work; safe to delete later **only with owner approval** |
| `hardening/m0.4` | 5ef4284 | 2026-12-31 | 0 | 113 | yes | #25 merged | merged work; safe to delete later **only with owner approval** |
| `hardening/m0.5` | 0b05761 | 2026-12-31 | 0 | 1 | yes | #27 merged | merged work; safe to delete later **only with owner approval** |
| `int/housekeeping-1` | 96846a2 | 2026-12-31 | 0 | 387 | yes | #18 merged | merged work; safe to delete later **only with owner approval** |
| `int2/housekeeping` | c4e9e32 | 2027-01-01 | 23 | 0 | no | #29 | INT2: contracts 0.3.0, verified CI, runbooks, plan/handoff docs |
| `integration/contracts-v1` | 27f1cb9 | 2026-12-30 | 0 | 770 | yes | #4 merged | merged work; safe to delete later **only with owner approval** |
| `integration/schema-id-scrub` | 3b6d2f7 | 2026-12-31 | 0 | 521 | yes | #14 merged | merged work; safe to delete later **only with owner approval** |
| `intelligence/m4` | ee8ec4b | 2026-12-31 | 0 | 439 | yes | #13 merged | merged work; safe to delete later **only with owner approval** |
| `m10/data-intel` | 00fc25c | 2027-01-01 | 11 | 0 | no | #30 (draft) | M10 data intelligence (Agent A, wave 1) |
| `main` | b902d46 | 2026-12-31 | 0 | 0 | yes | — | integration baseline (M0–M9 merged) |
| `ontology/king-handoff` | 03915bf | 2026-12-30 | 0 | 747 | yes | — | scratch/recovery or research branch, fully contained in main; delete later only with owner approval |
| `ontology/m1-engine` | 1b3732e | 2026-12-31 | 0 | 610 | yes | #7 merged | merged work; safe to delete later **only with owner approval** |
| `outcomes/m6` | 2c3e03a | 2026-12-31 | 0 | 263 | yes | #17 merged | merged work; safe to delete later **only with owner approval** |
| `research/compliance` | 78565ca | 2026-12-30 | 0 | 824 | yes | — | scratch/recovery or research branch, fully contained in main; delete later only with owner approval |
| `research/enterprise` | f07ee67 | 2026-12-30 | 0 | 828 | yes | — | scratch/recovery or research branch, fully contained in main; delete later only with owner approval |
| `research/floci` | 7ba3e64 | 2026-12-30 | 0 | 831 | yes | — | scratch/recovery or research branch, fully contained in main; delete later only with owner approval |
| `research/landscape` | 6f782a2 | 2026-12-30 | 0 | 831 | yes | — | scratch/recovery or research branch, fully contained in main; delete later only with owner approval |
| `research/ontology-deep-dive` | 0107ecf | 2026-12-31 | 1 | 734 | no | #6 merged | research; content is on main (PR #6 merged), one extra commit 0107ecf re-adds `docs/research/ONTOLOGY_CATALOG_DEEP_DIVE.md` (+285 lines) which is NOT on main |
| `wip/m0-tenant-binding` | 57573ef | 2026-12-30 | 0 | 817 | yes | #1 merged | merged work; safe to delete later **only with owner approval** |

## Findings

- 42 branches: 38 fully merged, 3 open-PR branches (#28, #29, #30), 2 with commits not on main
  (`cloud/gcp-azure-recovered`, `research/ontology-deep-dive`) — both need an owner decision, see table.
- No branch protection on `main` (see `docs/ops/REPO_SECRETS.md` §7). Deleting merged branches is
  optional housekeeping and needs the owner's approval; nothing was deleted.
- Directive branch names for M10–M20 (`build/m10-connectors` … `build/m20-release`) are accepted
  alongside the Phase 2 prefixes (`m10/*` …); the migration block and port offset follow the milestone.
