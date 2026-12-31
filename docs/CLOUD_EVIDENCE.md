# Cloud evidence (Stage A + Stage B)

Status: updated 31 Dec 2026 (PR #8); earlier sections from 30 Dec 2026. Counts below are copied from CI evidence artifacts (JSONL evidence records +
nextest JUnit) of the runs named, summarised with `.github/scripts/contract_summary.py`. Nothing
here is from a real cloud: every record is `target = emulator` (or `local`), which is **functional
evidence only — not proof of IAM, network isolation, key custody or residency**
([EMULATOR_LIMITATIONS.md](EMULATOR_LIMITATIONS.md)). Real-cloud (Stage C) evidence: **none**;
pending owner authorisation ([GCP_SANDBOX_PLAN.md](GCP_SANDBOX_PLAN.md)).

## Latest: PR #8 (`cloud/byoc-v2`) head `726d6ca`, 31 Dec 2026

| Workflow | Run | Result |
|---|---|---|
| ci-stage-a | [52879662366](https://github.com/dataanalystram/testtool/actions/runs/52879662366) | lint ✅, supply-chain ✅, test ✅ — nextest **168 run: 168 passed, 0 skipped** (emulator-gated tests record SKIPPED evidence in Stage A and run for real in Stage B) |
| ci-stage-b-emulators | [52879662340](https://github.com/dataanalystram/testtool/actions/runs/52879662340) | aws ✅, gcp ✅, azure ✅, cloud-e2e-all-providers ✅, compose-make-smoke ✅, tofu-apply-emulators ✅ — **all 6 jobs green** |
| integration-guards | [52879662391](https://github.com/dataanalystram/testtool/actions/runs/52879662391) | ✅ |

Per-cloud totals from the Stage B evidence artifacts (`evidence-stage-b-*`, JSONL records
summarised with `.github/scripts/contract_summary.py`; JUnit failures = 0 in every job). Skipped
is counted separately and is **0 everywhere**: the former Pub/Sub timing gaps and the Azurite
blob-versioning gap are gone.

| Cloud / job | Emulator | Passed | Failed | Skipped | JUnit tests | New required checks in this PR |
|---|---|---:|---:|---:|---:|---|
| AWS | Floci 2.7.0 | 19 | 0 | 0 | 7 | shared MQ-02 now polls (timing-independent) |
| GCP | floci-gcp 0.16.0 (strict projects, access log) | 27 | 0 | 0 | 13 | MQ-02b nack, MQ-03b nack-after-ack, MQ-02c real deadline, GCP-STRICT-01, GCP-META-01 (117 API requests, 0 metadata requests; positive control logged, answered 404) |
| Azure | floci-az 0.20.0 + Azurite 3.38.0 | 34 | 0 | 0 | 13 | AZ-VER-01 version ids, AZ-VER-02 previous version readable, AZ-VER-03 negative control |
| Cross-cloud e2e, run 1 | all three + PG18 + Keycloak | 49 | 0 | 0 | 7 | BYOC portability PORT-01..03 + BYOC-CP-01/02 per cloud (5 × 3), PORT-PARITY, endpoint-spoofing parity SPOOF-01..19 + LOOP-01..04 (23) |
| Cross-cloud e2e, after emulator restart | same | 49 | 0 | 0 | 7 | same |
| OpenTofu upgrade (Floci AWS) | Floci 2.7.0 | 14 | 0 | 0 | — | UPG-01..14: apply v1, data, migrate, v2 plan deletes nothing, apply v2, data intact, same key/bucket, destroy |

GCP breakdown: object storage 7, secrets 5, encryption 4, queue 3, Pub/Sub nack 2, real deadline
1, strict projects 1, metadata negative 1, BYOC project separation 3. Azure breakdown: Azurite
blob 7 + versioning 3 + BYOC 2 + queue 3; floci-az blob 7, Key Vault secrets 5, keys 4, queue 3.

## Earlier runs

### Runs (PR #2)

PR #2 head `7be046f` (pull-request merge ref `277dbb9` onto `main` `806e8c5`):

| Workflow | Run | Result |
|---|---|---|
| ci-stage-a | [52847158292](https://github.com/dataanalystram/testtool/actions/runs/52847158292) | lint ✅, supply-chain ✅ (cargo audit, cargo deny, gitleaks, trivy fs+config, checkov, tofu fmt/validate, SBOM), test ✅ — nextest **112 run: 112 passed, 0 skipped** |
| ci-stage-b-emulators | [52847158326](https://github.com/dataanalystram/testtool/actions/runs/52847158326) | aws-floci-contract ✅, gcp-floci-contract ✅, azure-emulators-contract ✅, cloud-e2e-all-providers ✅, compose-make-smoke ✅, tofu-apply-emulators ✅ — **all 6 jobs green** |

Stage A note: 20 of the 112 are emulator-gated contract / e2e tests (4 AWS, 6 GCP, 7 Azure,
3 outbox e2e) that find no emulator in Stage A, write a SKIPPED evidence record and return, so
nextest counts them as passed there. They execute for real in Stage B, where
`AXIOM_REQUIRE_EMULATORS=1` turns a missing emulator into a failure. Separating these in the
nextest summary is an M0.1 CI item (skip reporting) on the hardening branch.

## Per-cloud contract results (Stage B run 52847158326)

Shared suite = `crates/cloud/src/contract.rs`: OS-01..07 object storage, SE-01..05 secrets,
KM-01..04 encryption, MQ-01..03 queues.

### GCP — floci-gcp 0.16.0 (adapter `axiom-cloud-gcp`)

| Suite | Provider | Passed | Failed | Skipped |
|---|---|---:|---:|---:|
| object storage | gcp-gcs | 7 | 0 | 0 |
| secrets | gcp-secretmanager | 5 | 0 | 0 |
| encryption | gcp-kms | 4 | 0 | 0 |
| queue | gcp-pubsub | 3 | 0 | 0 |
| Pub/Sub timing (MQ-02b, MQ-03b, sweep tolerance) | gcp-pubsub | 2 | 0 | 0 |
| BYOC project separation (BYOC-01..03) | gcs / secretmanager / kms | 3 | 0 | 0 |
| **GCP total** | | **24** | **0** | **0** |

JUnit: 10 tests, 0 failures. In this run MQ-02/MQ-03 passed directly (no sweep-lag skip).

### Azure — floci-az 0.20.0 + Azurite 3.38.0 (adapter `axiom-cloud-azure`)

| Suite | Provider | Passed | Failed | Skipped |
|---|---|---:|---:|---:|
| object storage | azure-blob-floci | 7 | 0 | 0 |
| object storage | azure-blob-azurite | 7 | 0 | 0 |
| secrets | azure-keyvault-secrets (floci-az) | 5 | 0 | 0 |
| encryption (Key Vault RSA-OAEP-256 wrap + local AES-256-GCM) | azure-keyvault-keys (floci-az) | 4 | 0 | 0 |
| queue | azure-queue-floci | 3 | 0 | 0 |
| queue | azure-queue-azurite | 3 | 0 | 0 |
| BYOC account separation (BYOC-AZ-01, -02) | azure-blob-azurite | 2 | 0 | 0 |
| blob versioning probe (AZ-VER-01) | azure-blob-azurite | 0 | 0 | **1** |
| **Azure total** | | **31** | **0** | **1** |

JUnit: 12 tests, 0 failures. **AZ-VER-01 skipped, not passed:** Azurite returned no
`x-ms-version-id` for two writes (`v1=Ok(None) v2=Ok(None)`), so blob versioning is not emulated
for this account. The raw `fail` record is superseded by a `skipped` record whose reason starts
"emulator capability gap". Blob versioning / immutability (needed for the evidence bucket,
AX-LOG-003) is therefore **unproven on Azure** until Stage C.

### AWS — Floci AWS 2.7.0 (adapter `axiom-cloud-aws`)

| Suite | Provider | Passed | Failed | Skipped |
|---|---|---:|---:|---:|
| object storage | aws-s3 | 7 | 0 | 0 |
| secrets | aws-secretsmanager | 5 | 0 | 0 |
| encryption | aws-kms | 4 | 0 | 0 |
| queue | aws-sqs | 3 | 0 | 0 |
| **AWS total** | | **19** | **0** | **0** |

JUnit: 7 tests, 0 failures (includes the two new endpoint unit tests; see "Fixes" below).

### End-to-end: PG18 outbox → cloud queue, Keycloak alongside (job cloud-e2e-all-providers)

Real PostgreSQL 18 + real Keycloak 26.8.4 + all three emulators. Each phase ran twice: before and
after restarting the emulators.

| Check | aws-sqs | gcp-pubsub | azure-queue-floci |
|---|---|---|---|
| E2E-01 outbox → queue | pass / pass | pass / pass | pass / pass |
| E2E-02 broker outage (fault proxy) → retry, no loss | pass / pass | pass / pass | pass / pass |
| E2E-03 crash replay is idempotent | pass / pass | pass / pass | pass / pass |
| E2E-KC-01 Keycloak token with tenant claim (`local`) | pass / pass | | |

Totals: 10 passed, 0 failed, 0 skipped per phase (20 records); JUnit 4 tests, 0 failures.

### Provisioning: OpenTofu apply → verify → destroy on emulators (job tofu-apply-emulators)

37 checks, 0 failed, 0 skipped (job log). "Exists"/"enabled" means the emulator stored the setting; enforcement is not emulated.

| Cloud | Module | Result |
|---|---|---|
| GCP | `infrastructure/tofu/gcp-tenant-data` ×2 tenants on floci-gcp (CMEK and key IAM off: not emulated) | ✅ 12 checks passed: apply; bucket, secret, topic, KMS key exist for both tenants; BYOC secret not visible from other project; destroy; state empty |
| AWS | `infrastructure/tofu/aws-tenant-storage` ×2 tenants on Floci AWS | ✅ 15 checks passed: apply; per tenant bucket exists, versioning on, SSE-KMS, KMS rotation on, queue and secret exist; destroy; state empty |
| Azure | `tests/tofu-emulators/azure` fixture ×2 on floci-az | ✅ 10 checks passed: apply; resource group, storage account, Key Vault exist for both tenants; BYOC vault not in other RG; destroy; state empty |

## Grand total (Stage B run 52847158326, contract + BYOC + probes, excluding e2e)

| Cloud | Passed | Failed | Skipped |
|---|---:|---:|---:|
| GCP | 24 | 0 | 0 |
| Azure | 31 | 0 | 1 |
| AWS | 19 | 0 | 0 |
| **All** | **74** | **0** | **1** |

## Fixes recorded with this evidence

- **AWS emulator endpoint check** (`crates/cloud-aws/src/lib.rs`): previously a string-prefix match
  (`starts_with("http://127.0.0.1:")`), which accepted userinfo tricks such as
  `http://127.0.0.1:1@evil.example` and `http://localhost:4566@evil.example`, whose real host is
  `evil.example` (a dotted look-alike such as `http://127.0.0.1.evil.example` was already refused
  because the prefix requires `:` after the IP; it is now covered by a test too). It now parses the URL exactly like the GCP and
  Azure adapters (loopback IPv4/IPv6 or `localhost`, explicit port, no userinfo/path/query/fragment),
  the struct fields are private so the validator cannot be bypassed, and
  `loopback_endpoint_is_parsed_not_prefix_matched` covers 17 refused spoofs plus normalisation.
  Passed in Stage A run 52847158292.
- **Checkov on the GCP sandbox stack:** CKV_GCP_125 (WIF trust now pins `sub` = repo + environment,
  plus immutable repo id and `main` ref) and CKV_GCP_117 (planner uses per-service viewer roles, no
  basic `roles/viewer`). No new checkov skips.
- **Trivy:** one narrow inline ignore, `AVD-AWS-0132` on the AWS **emulator test fixture's** access-log
  bucket only (`tests/tofu-emulators/aws/main.tf`): S3 server-access-log destination buckets do not
  support SSE-KMS, so that sink uses SSE-S3. Production module `aws-tenant-storage` is unaffected.

## What this does not show

IAM least privilege, WIF trust enforcement, CMEK/HSM custody, key rotation, VPC/VPC-SC/NSG
isolation, residency, budgets, quotas, TTL cleanup in a billing account, Service Bus, real Pub/Sub
timing. All are Stage C items (GCP first) and remain **open release gates**.
