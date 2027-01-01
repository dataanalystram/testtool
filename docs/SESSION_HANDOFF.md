# Session handoff (owner: INT2 coordinator) — updated 2027-01-01 02:40 GMT

No credentials or secrets in this file. Paths below are the coordinator's sandbox clones
(`<project>/work/ws/<name>`); any agent can recreate them with `git clone` + `git checkout <branch>`.

## State

| Item | Value |
|---|---|
| Latest main SHA | `b902d4619767ef86924ad17b70538d5b16a982d6` (merge of PR #27); main CI green — `PROGRESS.md` → Verified main CI |
| Contracts | 0.2.0 on main; **0.3.0 on PR #29** (Phase 2 + M18 types; CI snapshot patch from run 53073306381 applied) |
| PR #29 base | merged `main` 15b8386 (PR #28 design v2) into the branch, no rebase |
| Repository | public (owner decision); no branch protection; dependency graph off; ledger/name-guard secrets unset |

## Active branches and worktrees

| Branch | Worktree (sandbox) | Agent | PR | Remote head at writing | Notes |
|---|---|---|---|---|---|
| `int2/housekeeping` | `work/ws/int2` | INT2 coordinator | [#29](https://github.com/dataanalystram/testtool/pull/29) | see PR (pushed after every edit; local = remote) | docs/CI/contracts only |
| `m10/data-intel` | `work/ws/m10` | Agent A (M10) | [#30](https://github.com/dataanalystram/testtool/pull/30) draft | 00fc25c at inventory time | uses a local contract shim until #29 merges |
| `frontend/design-v2` | `work/ws/design` | Agent B (M14A) | [#28](https://github.com/dataanalystram/testtool/pull/28) merged | 10a0cba | merged as 15b8386 |

Uncommitted changes in `work/ws/int2`: none (a local `apps/web/node_modules` symlink used to run
`gen-contracts.mjs` is excluded via `.git/info/exclude` and must never be committed).

## How contract changes are produced without a local Rust toolchain

1. Edit `crates/contracts/src/*`, push.
2. `integration-guards` → job `contracts` fails with artifact `contracts-bootstrap-patch`
   (fmt + Cargo.lock + regenerated `schema/contracts.schema.json`). Download, `git apply`, push.
   Tip: PR-triggered guard runs are cancelled by the next push (concurrency per PR); dispatch the
   workflow on the branch (`POST …/actions/workflows/integration-guards.yml/dispatches {"ref":"<branch>"}`)
   to get a run that survives further pushes.
3. Regenerate web types: `cd apps/web && node build/gen-contracts.mjs` (needs
   `json-schema-to-typescript@18.3.0`; `npm ci` in `apps/web`, or a side install symlinked as
   `apps/web/node_modules`), then push `apps/web/src/api/generated/contracts.ts`.
4. Bump rules: additive → MINOR (guard enforces version > base on any schema change).

## Current technical decisions (this session)

- Contracts 0.3.0 is additive over 0.2.0 (no existing type changed); `Outcome` floats → `Decimal`
  deferred to 0.4.0 (breaking).
- `MappingApprovalState` follows the M10 workflow: draft → in_review → approved/rejected;
  approved → blocked (breaking drift) → in_review; approved → superseded.
- Identity match evidence carries attribute names and scores, never compared values.
- Dependency review moved to its own workflow: probe → review only when the dependency graph is
  enabled; skipped (not passed) otherwise; `AXIOM_DEPENDENCY_GRAPH_ENABLED=true` locks it on.
- Migration blocks and ports reserved for M10–M20 (`MIGRATION_REGISTER.md`, `PORT_MAP.md`); the
  same table is enforced in `integration-guards` and in the assurance check `ACC-MIGRATION-REGISTER`.

## Known failures / open problems

- P11 fixed on PR #29: Stage A emulator-gated test functions (all evidence records skipped) are
  reported as skipped, not passed (`crates/evidence` prints an `AXIOM-EVIDENCE <status> <suite>/<id>`
  marker per record; nextest `ci` profile stores success output; `tools/ci/evidence_summary.py`
  and `integration-guards` → `skip-report` reclassify). The skip-report change takes effect once it
  is on `main` (workflow_run uses the default branch's definition).
- Runner queue congestion: free-plan concurrency; cancel superseded runs on your own branch.

## Required owner actions

See `docs/REMAINING_WORK.md` → Owner actions, and `docs/ops/REPO_SECRETS.md`.

## Next recommended task per agent

- **INT2:** merge #29 once CI is green with a written review; tell M10 to swap its shim for
  `axiom-contracts` 0.3.0; review #30 and #28 when they leave draft; refresh `PROGRESS.md` and
  `BRANCH_INVENTORY.md` after every merge.
- **Agent A:** M10 store + API + PG tests (REMAINING_WORK § M10 next steps 1–5), then M11 Ollama adapter + runs list API.
- **Agent B:** fix #28 e2e, merge; then M14 P7 screens on existing APIs; then M16 untested controls.
