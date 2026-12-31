# ADR-004: Cloud portability — provider traits, one contract suite, official SDK adapters

- Status: Accepted — confirmed by owner 2026-12-30 · Date: 2026-12-30

## Context
Axiom runs as provider-managed SaaS (GCP first) and as BYOC in customer AWS, GCP or Azure accounts
(directive §9, USER_MULTICLOUD_SPEC). Code must not fork per cloud, and emulator results must never
be mistaken for cloud evidence.

## Decision
- Domain code depends only on traits in `crates/cloud`: `ObjectStorageProvider`, `SecretProvider`,
  `EncryptionKeyProvider`, `MessageQueueProvider`, `AuditSink` (M0) and later `EventProvider`,
  `WorkloadIdentityProvider`, `ComputeProvider`, `DeploymentProvider`.
- Every adapter runs the **same contract suite** (`crates/cloud/src/contract.rs`): object storage
  OS-01..07 (round-trip, head size, prefix-list tenant isolation, not-found, create-only write,
  path-traversal key rejected, idempotent delete); secrets SE-01..05 (round-trip, rotation returns
  latest version, Debug redaction, not-found, delete); encryption KM-01..04 (round-trip, AAD
  binding, tamper detection, envelope data key); queues MQ-01..03 (send/receive, redelivery after
  visibility timeout, ack removes). Blob versioning and DLQ checks are to be added (M1).
- Adapters use official SDKs only: `aws-sdk-rust`, `google-cloud-*` (official Rust SDK),
  `azure_*` (official Azure SDK for Rust). Endpoints are overridable for emulators; the config
  crate refuses emulator endpoints or dummy credentials in production profiles.
- Test tiers (docs/adr/MULTICLOUD_TESTING.md): local in-memory adapters (Stage A) → Floci /
  Azurite emulators (Stage B) → real cloud sandbox accounts (Stage C, manual approval) → BYOC
  rehearsal (Stage D).

## Status in M0
Traits, contract suite and local adapters exist and run in Stage A. AWS adapter and Stage B
workflow are written; GCP and Azure adapters are not started (docs/BUILD_ROADMAP.md).

## Owner decision 2026-12-30 (owner, directive M0_1_M1 §1)
Confirmed: **GCP is the first production cloud**; AWS and Azure are future deployment targets.
**Floci is development and test infrastructure only**: emulator results are functional evidence,
never evidence of production IAM, network security or key custody. GCP adapters (Cloud Storage,
Secret Manager, Cloud KMS, Pub/Sub) are prioritised before Azure. No paid cloud resources without
explicit owner authorisation. Deployment models: [ADR-011](ADR-011-DEPLOYMENT-MODELS.md).
