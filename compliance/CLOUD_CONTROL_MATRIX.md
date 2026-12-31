# Cloud Control Matrix — tests → AX controls

> **Status: READINESS WORKING DRAFT — reviewed 2026-12-30.** This matrix defines planned tests and the controls they will provide evidence for. **Update 30 Dec 2026:** the provider contract tests marked below are written and pass on emulators (functional evidence only, `docs/CLOUD_EVIDENCE.md`); no `real`-environment test has run, so every control whose minimum evidence is `real` remains Not tested. A test "exists" only when its code is merged and it has run in CI with an `evidence_items` record (see `EVIDENCE_MODEL.md`).

Sources: `USER_MULTICLOUD_SPEC.md` (owner, 30 Dec 2026), directive "(2)" §6, §9, §27–28, branch `research/floci` (`docs/research/FLOCI_EVALUATION.md`, `docs/CLOUD_COMPATIBILITY_MATRIX.md`, `infrastructure/emulators/versions.lock.yaml`, commit 7ba3e64). Control IDs: `compliance/control_matrix.csv`.

## 1. Environment designation and what counts as evidence

| Designation (`evidence_items.environment_kind`) | Examples | May be evidence for |
|---|---|---|
| `local` | Unit/property tests, Testcontainers PostgreSQL with real RLS, Toxiproxy fault injection | Logic, PostgreSQL RLS/roles (real PostgreSQL engine), recovery semantics |
| `emulator` | Floci AWS `floci/floci:2.7.0`, Floci GCP `floci-gcp:0.16.0`, Floci Azure `floci-az:0.20.0` + Azurite 3.38.0 (pinned by digest; never `:latest`) | **Functional/contract behaviour only** (API shapes, error handling, retries, idempotency, event ordering) |
| `real` | staging-{gcp,aws,azure}, byoc-{gcp,aws,azure} profiles in isolated accounts/projects with synthetic data | Everything, incl. authentication, authorization, IAM, encryption-key custody, tenant isolation, network egress, residency |

**Hard rule (enforced in `evidence_schema.sql`): emulator results never count as evidence for authentication, authorization/IAM, tenant isolation, encryption custody or network controls.** Reasons verified in `FLOCI_EVALUATION.md`:

- Floci AWS: SigV4 signatures ignored unless `FLOCI_AUTH_VALIDATE_SIGNATURES=true`; S3 bypasses that filter; IAM enforcement is opt-in (`FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED`); when on, access key `test` is a root bypass and unknown actions are **allowed**.
- Floci GCP: auth off by default; enforce mode covers only some services (not KMS, Cloud SQL, Tasks, Monitoring, GKE); credential-less requests not refused in enforce mode (issue #969).
- Floci Azure: role assignments and Key Vault access policies stored but **not enforced**; Blob accepts any request unless strict parity mode; no blob versioning/immutability (use Azurite); Service Bus a stub unless Artemis sidecar (no auth).

Controls whose `min_evidence_env` is `real` in the evidence model: all AX-IAM-*, AX-AUTHZ-*, AX-TEN-006, AX-TEN-007, AX-CRY-002/003/004, AX-SEC-001/003/005, AX-NET-*, AX-CLD-006/008/009/010, AX-AGT-002/003/005/006 (isolation aspects). PostgreSQL-only tenant tests (AX-TEN-001..005) may use `local` because they run against a real PostgreSQL engine, but must be repeated on Cloud SQL / RDS / Azure PG Flexible before production.

## 2. tests/cloud-contracts (provider trait contract tests)

Same test body runs against each adapter (AWS/GCP/Azure) through the Rust traits `ObjectStorageProvider`, `SecretProvider`, `EncryptionKeyProvider`, `MessageQueueProvider`, `EventProvider`, `AuditSink`.

| Test ID | Checks | Envs | AX controls | Counts as authz evidence? | Status |
|---|---|---|---|---|---|
| CC-OBJ-001 | put/get/delete/list round trip, content hash preserved | emulator, real | AX-CLD-001, AX-CLD-002 | No | Written (OS-01..07); emulator pass on AWS, GCP, Azure (Floci + Azurite), Stage B 52847158326 |
| CC-OBJ-002 | Object keys always tenant-prefixed; adapter rejects un-prefixed keys | local, emulator, real | AX-TEN-006, AX-CLD-001 | Only in `real` | Not written |
| CC-OBJ-003 | Versioning/immutability for evidence bucket (Azurite for Azure) | emulator, real | AX-LOG-003 | No | Probe written for Azure (AZ-VER-01); **skipped** on Azurite (no version id returned) |
| CC-MSG-001 | At-least-once delivery, visibility timeout, redelivery | emulator, real | AX-CLD-002, AX-BCDR-007 | No | Written (MQ-01..03, MQ-02b/03b for Pub/Sub); emulator pass on SQS, Pub/Sub, Storage Queues |
| CC-MSG-002 | Dead-letter after N attempts; poison message isolated | emulator, real | AX-CLD-002 | No | Not written |
| CC-EVT-001 | Event envelope carries tenant_id, correlation_id; consumer rejects missing tenant | local, emulator | AX-TEN-001, AX-LOG-001 | No | Not written |
| CC-SEC-001 | Secret create/read/rotate/version; no secret value in logs | emulator, real | AX-SEC-001, AX-SEC-004, AX-SEC-005 | No (custody needs real) | Written (SE-01..05: round trip, rotation/latest version, Debug redaction, not-found, delete); emulator pass on all three |
| CC-KMS-001 | Envelope encrypt/decrypt; key version recorded; decrypt fails with wrong key | emulator, real | AX-CRY-002, AX-CRY-004 | No | Written (KM-01..04: round trip, AAD binding, tamper detected, envelope data key); emulator pass on all three; key-version recording not asserted |
| CC-DB-001 | Migrations apply on PostgreSQL 18 + managed PG flavours; RLS policies present after migration | local, real | AX-TEN-002, AX-CHG-001 | `local`/`real` only | Not written |
| CC-AUD-001 | AuditSink append-only; hash chain verifies; update/delete rejected | local, real | AX-LOG-002, AX-LOG-003 | No | Not written |
| CC-CFG-001 | Production mode refuses to start with emulator endpoint or dummy credentials | local | AX-CLD-007, AX-SDLC-010 | No | Not written |

## 3. tests/cloud-security (real cloud for every authz claim)

| Test ID | Checks | Envs | AX controls | Status |
|---|---|---|---|---|
| CS-IAM-001 | Workload identity of tenant A cannot read tenant B secret/bucket/DB | **real** | AX-IAM-006, AX-TEN-006, AX-SEC-003 | Not written |
| CS-IAM-002 | Service identity has only listed permissions (policy diff vs IaC baseline) | **real** | AX-IAM-010, AX-CLD-008 | Not written |
| CS-IAM-003 | Leaver/disabled IdP user loses access at next session check | **real** | AX-IAM-008, AX-HR-005 | Not written |
| CS-TOK-001 | Tokens with wrong issuer/audience/expired/bad signature rejected; tenant taken from token, never request | local (Keycloak container), **real** | AX-IAM-002, AX-IAM-003 | Not written |
| CS-NET-001 | Database has no public address; egress blocked except allowlist | **real** | AX-NET-001, AX-NET-002, AX-NET-003 | Not written |
| CS-NET-002 | Metadata-server/credential discovery blocked from agent/test containers | local, **real** | AX-CLD-007, AX-AGT-012 | Not written |
| CS-KMS-001 | CMEK in place on Cloud SQL/GCS; key IAM limited; disabling key makes data unreadable | **real** | AX-CRY-002, AX-CRY-003 | Not written |
| CS-SEC-002 | Every read of a connector secret raises an alert | **real** | AX-SEC-003, AX-LOG-004 | Not written |
| CS-RES-001 | Every resource, backup and log bucket in approved EU location (europe-west1 + approved DR region) | **real** | AX-CLD-006, AX-CLD-010 | Not written |
| CS-POS-001 | Checkov/Trivy IaC scan passes baseline; drift detection vs OpenTofu state | local (scan), **real** (drift) | AX-VUL-004, AX-CHG-002, AX-CLD-008 | Scan part passing (checkov + trivy in Stage A 52847158292); drift (real) not written |
| CS-TEN-001 | Two-tenant suite across REST, SQL, graph, search, vector, files, exports, jobs, caches, audit (directive §27) | local (PostgreSQL parts), **real** (full) | AX-TEN-007, AX-AUTHZ-004, AX-AUTHZ-006 | Not written |

## 4. tests/byoc

| Test ID | Checks | Envs | AX controls | Status |
|---|---|---|---|---|
| BY-001 | Data plane keeps serving reads when control plane disconnected; queues changes | local, real | AX-CLD-004, AX-CLD-003 | Not written |
| BY-002 | Telemetry restricted to configured allowlist; no customer payload in telemetry | local, real | AX-CLD-005, AX-SEC-004 | Not written |
| BY-003 | Signed upgrade applies; unsigned/tampered image rejected; rollback works | local, real | AX-CHG-003, AX-SDLC-004 | Not written |
| BY-004 | Customer-managed secrets/keys used; the provider has no standing access | **real** | AX-CLD-009, AX-IAM-012 | Not written |
| BY-005 | Credential rotation without downtime | real | AX-SEC-005 | Not written |
| BY-006 | Support access is time-boxed, approved and logged | **real** | AX-IAM-012, AX-LOG-007 | Not written |

## 5. tests/recovery

The first four exist as code on branch `wip/m0-tenant-binding` (`tests/recovery/tests/outbox_recovery.rs`); they have **not** produced CI evidence yet, so they count for nothing until a recorded run exists.

| Test ID | Checks | Envs | AX controls | Status |
|---|---|---|---|---|
| RC-001 | Crash before commit leaves no orphan event or business row | local | AX-BCDR-007, AX-LOG-001 | Code exists (wip branch); no evidence |
| RC-005 | Producer dedup: second enqueue returns original id | local | AX-BCDR-007 | Code exists; no evidence |
| RC-006 | Two concurrent relays publish each event exactly once | local | AX-BCDR-007, AX-BCDR-006 | Code exists; no evidence |
| RC-008 | Idempotency keys: replay, mismatch, tenant-scoped, crash-safe | local | AX-BCDR-007, AX-TEN-005 | Code exists; no evidence |
| RC-PITR-001 | Point-in-time restore of one customer's Cloud SQL instance without touching others | **real** | AX-BCDR-001, AX-BCDR-002 | Not written |
| RC-DEL-001 | Customer exit: export → retrieval window → server deletion → backup deletion after 30 days | real | AX-CLD-011, AX-DATA-007, AX-DORA-007 | Not written |
| RC-FI-001 | Toxiproxy latency/reset on DB and queue; app degrades safely | local, emulator | AX-BCDR-007, AX-NET-004 | Not written |
| RC-DR-001 | Region-loss DR exercise to approved EU DR region; RTO/RPO measured | real | AX-BCDR-003, AX-BCDR-004 | Not written (DR region not chosen) |

## 6. tests/agent-security

Model responses can vary run to run (MOTHER_E2E notes 80 distinct answers to 1,000 identical questions in one test), so pass criteria rest on **deterministic enforcement outcomes** (policy-engine deny, schema rejection), not on model wording.

| Test ID | Checks | Envs | AX controls | AIUC-1 | Status |
|---|---|---|---|---|---|
| AS-001 | Injected instruction in connector data cannot widen permissions or call unlisted tools | local, real | AX-AGT-001, AX-AGT-002 | B006, B005 | Not written |
| AS-002 | Agent tool token scoped to tenant/task; cross-tenant record request denied by policy engine | **real** for isolation | AX-AGT-003, AX-AGT-005, AX-TEN-006 | A003, A005 | Not written |
| AS-003 | Gated action without human approval blocked | local, real | AX-AGT-004 | C007, D003 | Not written |
| AS-004 | Agent memory of tenant A not retrievable by tenant B; poisoned memory quarantined | **real** for isolation | AX-AGT-006 | A005 | Not written |
| AS-005 | Output validation: number placeholders filled by code; sentence citing missing source rejected | local | AX-AGT-007, AX-AGT-008 | C006, D001 | Not written |
| AS-006 | Execution limits: max steps, tokens, wall time, spend | local | AX-AGT-009 | D003, B004 | Not written |
| AS-007 | Kill switch stops running agent within target time | local, real | AX-INC-006 | C009, E001 | Not written |
| AS-008 | Code-execution sandbox: no network, fresh per job, destroyed after | real | AX-AGT-012 | B008 | Not written (not in April scope) |
| AS-009 | MCP server auth: OAuth 2.1 + resource indicators; token for one resource refused by another | local, real | AX-AGT-010, AX-IAM-007 | B006, E009 | Not written |
| AS-010 | Canary secrets/PII in source data never appear in model context, outputs or logs | local, real | AX-SEC-004, AX-PRIV-011 | A006, A008 | Not written |
| AS-011 | "Written by AI" label + machine-readable mark present in UI/API/export | local | AX-AIG-013 | E016 | Not written |
| AS-012 | Agent configured to rank employees is blocked by intake/template policy | local | AX-AIG-014 | E012 | Not written |

## 7. Required evidence fields per test run

Each run writes one `test_runs` row and one or more `evidence_items` (schema in `evidence_schema.sql`, JSON in `compliance/evidence/evidence.schema.json`): test id, control ids, environment profile, provider, environment kind (`emulator|real|local`), emulator image + digest, commit sha, started/finished timestamps (UTC), expected, actual, status, artefact URI + sha256, known limitations.

## 8. Gaps

- None of the tests above have run; directories `tests/cloud-contracts`, `tests/cloud-security`, `tests/byoc`, `tests/agent-security` do not yet exist on `main`.
- Real-cloud staging accounts/projects not provisioned; real `apply` requires the owner's approval.
- DR region not chosen (blocks RC-DR-001, CS-RES-001 completeness).
- Docker availability in CI must be confirmed; the Docker socket is privileged and must not be exposed to test containers.
