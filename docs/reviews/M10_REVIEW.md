# M10 independent review — data intelligence (PR #30, `m10/data-intel`)

Reviewer: independent reviewer (did not author the code), at the coordinator's request.
Reviewed head: `6efa2f0` (diff against `main`: 39 files, +9031/-16). Review fixes pushed on top of it:
`6a6a15c`, `6f57651`, `5e58c9c` and this document. Final-head CI is recorded in the PR body and in
`docs/milestones/M10.md` after merge.

Scope read: `docs/reviews/M10_REVIEW_REQUEST.md`, `docs/milestones/M10.md`, the M10 section of the
M10–M20 directive, the shared agent rules; the migration, `crates/dataintel`, `crates/dataintel-store-pg`,
`crates/api/src/dataintel.rs`, `crates/api/src/lib.rs` changes, the `axiom-authorization` diff, the
OpenAPI document, the DP (PG18) and DA (HTTP) suites, and `crates/server/src/main.rs`.

## Verdict

No open BLOCKER or MAJOR after the fixes below. One MAJOR found and fixed (tenant isolation at the
secret-store boundary). Open items are MINOR/INFO follow-ups; none weakens a control.

## Findings

| # | Sev | Finding | State |
|---|---|---|---|
| R1 | MAJOR | **Credential references were resolved against a deployment-wide secret store.** `DataIntelRuntime::secrets()` took no tenant, so `POST .../credentials` checked a name against the whole deployment's store: tenant A could record a reference to tenant B's (or the platform's) secret name, and the 422 "not found" vs 201 answer was a cross-tenant existence oracle. Nothing consumes the reference yet, but the first connector that resolves credentials from it would have used another tenant's secret. | **fixed** `6a6a15c`: `secrets(&self, tenant: Uuid)` — the host must return a provider confined to that tenant's namespace (documented on the trait); the API passes the caller's tenant. New HTTP check **DA-017**: another tenant's MFA admin registering tenant alpha's secret name gets 422 and sees no reference; alpha stays at v1. |
| R2 | MINOR | Credential rotation required MFA only in the database guard, which runs after the secret-store lookup, so a non-MFA author could still probe names (422 vs 403); the `m10_grants` Update grant on `data_schema` has no MFA condition. | **fixed** `6a6a15c`: the route refuses a subject without MFA (403, audited, `dataintel:mfa_required`) before touching the store; DA-017 asserts it. The DB guard stays as defence in depth. |
| R3 | MINOR | OpenAPI said `200` for the four routes that answer `201` (credential rotation, create mapping, create version, identity run), and the shared problem response omitted `400 invalid_id` and `502 connector_failed`. | **fixed** `5e58c9c`. Methods per path checked against the router (all match); the existing unit test keeps the path set in step. |
| R4 | MINOR | `GET /identity/links` and `POST /identity/links/{id}/decision` check the `identity_link` resource type but not the visibility (classification / markings) of the two linked entities, unlike `/entities/{id}/provenance`. Exposure is entity ids, source record ids, method and score (no compared values — evidence is attribute + score only), to roles that already hold `identity_link` read. | open — follow-up: filter links through `SecurityContext::present` on both entities (hidden == missing). |
| R5 | MINOR | The `di_identity_links.evidence` CHECK constrains the keys of object elements only; a non-object array element (e.g. a bare string) is not explicitly refused by the CHECK. The application only writes contract `MatchEvidence` objects. | open — follow-up: add `NOT jsonb_path_exists(evidence, '$[*] ? (@.type() != "object")')` in the next data-intel migration (this one is now final once merged). |
| R6 | MINOR | `axiom-server` wires no `DataIntelRuntime`, so in the deployed binary the connector-backed operations (connection test, discover, credential rotation, sync, DQ run, reconciliation run) answer `503 connectors_unavailable`. Reads, mapping authoring / approval, identity runs and decisions, provenance and the feed work. | **accepted for merge** — not a small wiring change: a real runtime needs a per-tenant connection registry (connector construction, base URL / egress allow-list, credential resolution through the tenant-scoped reference from R1), which does not exist yet. The routes fail closed with a documented problem code; wiring only a secret store would enable rotation alone and add a deployment-wide provider, the exact shape R1 removes. Tracked in `docs/REMAINING_WORK.md` § M10. |
| R7 | MINOR | Author's items 7–9 carried: `axiom-authorization` edits (security-owner crate); drift / provenance contract adapters and `f64` suggestion scores; DA suite uses the test issuer, not live Keycloak. | R7a reviewed (below), accepted; R7b/R7c open follow-ups. |
| I1 | INFO | Authorization diff: four resource types added to `ALL`; `m10_grants` chained into `default_policy`. Read/List for `ontology_admin`, `data_steward`, `analyst` only; author Create/Update on mappings, Update (operate) on schema, Create on quality and identity; steward `Approve` on schema / mapping / identity with `RequireMfa`; no `Delete` to anyone; ceiling Confidential; viewer / auditor / finance approver get nothing; `no-machine-approve` deny applies. Least privilege and default-deny hold; `policy::tests` evaluate the real default policy (no self-installed grants in DP or DA). | acceptable; the independent review covers the security-owner sign-off request. |
| I2 | INFO | Tenant isolation: all 15 tables go through `axiom.apply_tenant_rls` (ENABLE + FORCE, permissive `tenant_isolation` + RESTRICTIVE `tenant_guard`); every inter-table FK is tenant-composite; the generic `catalog_conformance` test (in the green `test` job) asserts both for every table. Store queries rely on forced RLS inside a `begin_as` tenant transaction rather than explicit `tenant_id` predicates — the repository's established pattern. DA-012 / DP-017 / DA-011 verify cross-tenant 404s and header mismatch 403. | ok |
| I3 | INFO | Append-only: 10 tables reject UPDATE/DELETE, 5 workflow tables reject DELETE, all 15 reject TRUNCATE; no DELETE grant; mapping content immutable with status-only transitions; decisions SoD + MFA + human in the DB (DP-013/014/015/016/018). | ok |
| I4 | INFO | Secrets: only reference names are stored (portable-name CHECK refuses padding, spaces, slashes, long tokens); secret values are fetched only to check existence and never logged, audited or returned (DA-014 asserts the value is absent). Connector errors reach clients as an error class only. Internal errors log server-side and answer a generic 500. | ok |
| I5 | INFO | Injection / SSRF: connection config is supplied by the host runtime keyed by (tenant, connector, connection); no request field carries a URL or host. Identifiers are regex-checked in code and in DB CHECKs (DA-016, DP-050/051). | ok |
| I6 | INFO | Idempotency: content-hash ledger, page-per-transaction checkpoints, pending watermark, Retry-After deferral, tombstone retirement/revival (DP-003/004/005/020/021/022). Exact decimals: DQ values/thresholds and scores `numeric`, floats refused on the wire for thresholds; the `decimal` transform refuses any value that would not round-trip exactly through the ontology's JSON number. | ok |
| I7 | INFO | CI accounting: Stage A's effective JUnit marks 25 cloud-emulator cases as skipped (they execute in Stage B); they are counted as skips, not passes. | ok |

## CI on the reviewed head `6efa2f0`

Counts from the nextest JUnit in artifact `evidence-stage-a` (run 53084607654).

| Workflow (run) | Job | Result | Tests pass / fail / skip |
|---|---|---|---|
| ci-stage-a ([53084607654](https://github.com/dataanalystram/testtool/actions/runs/53084607654)) | test | success | raw 625 / 0 / 0; effective 600 / 0 / 25 (emulator cases run in Stage B). M10: `axiom-dataintel` 37, `dataintel_pg` 6 (DP checks), `dataintel_api_e2e` 1 (DA-001..016), `axiom-authorization` 18 |
| ci-stage-a | lint, supply-chain, assurance control-checks, readiness-report | success | — |
| integration-guards ([53084607656](https://github.com/dataanalystram/testtool/actions/runs/53084607656)) | contracts, migrations, test-impls | success; skip-report skipped | — |
| frontend ([53084607778](https://github.com/dataanalystram/testtool/actions/runs/53084607778)) | lint·typecheck·unit·build·audit, playwright e2e + axe, results | success | — |
| deploy-m8 ([53084607725](https://github.com/dataanalystram/testtool/actions/runs/53084607725)) | helm/kubeconform/checkov/trivy, tofu→helm, images + compose smoke | success | — |
| ci-stage-b-emulators ([53084607724](https://github.com/dataanalystram/testtool/actions/runs/53084607724)) | aws / azure / gcp contracts, cloud-e2e, compose-make-smoke | success; tofu-apply-emulators still running when superseded | — |
| dependency-review ([53084607710](https://github.com/dataanalystram/testtool/actions/runs/53084607710)) | dependency graph probe | success; dependency review skipped | — |
