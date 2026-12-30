# ADR: Multi-cloud testing strategy (stages A–D)

Status: accepted for M0 (30 Dec 2026); Stage B extended to GCP and Azure adapters 30 Dec 2026 (PR #2). Related: [ADR-004 cloud portability](ADR-004-CLOUD-PORTABILITY.md),
[cloud threat model](../../security/CLOUD_THREAT_MODEL.md), [validation runbook](../CLOUD_VALIDATION_RUNBOOK.md).

## Context

Core logic depends only on the traits in `crates/cloud` (object storage, secrets, KMS, queues,
events, workload identity, audit sink, compute, deployment). Every adapter must behave the same,
and we must always know which evidence came from a real cloud and which did not.

## Decision

One shared contract suite (`crates/cloud/src/contract.rs`) runs, unchanged, against every
adapter. Each check writes an evidence record tagged `local`, `emulator` or `real`.

| Stage | Where | Runs | Proves | Does not prove |
|-------|-------|------|--------|----------------|
| A | every push (`ci.yml`) | contract suite vs `cloud-local` adapters; all DB / identity / audit suites on real PG18 + Keycloak | trait semantics; database-enforced isolation | anything about a cloud |
| B | pushes to main / build/** and PRs (`cloud-emulators.yml`) | the same contract suite vs Floci AWS 2.7.0 (S3, Secrets Manager, KMS, SQS), floci-gcp 0.16.0 (GCS, Secret Manager, Cloud KMS, Pub/Sub) and floci-az 0.20.0 + Azurite 3.38.0 (Blob, Key Vault secrets + keys, Storage Queues); BYOC namespace-separation checks; PG18 outbox → SQS / Pub/Sub / Storage Queue end to end with fault-injection proxy, crash replay and emulator restart, Keycloak alongside; OpenTofu apply → verify → destroy of the tenant modules on all three emulators; compose + Makefile smoke | adapters speak each cloud's wire protocol, meet the shared contract, provision with OpenTofu and recover from injected faults ([evidence](../CLOUD_EVIDENCE.md)) | IAM, SigV4, WIF, RBAC, key policies, network controls, key custody, residency ([limitations](../EMULATOR_LIMITATIONS.md)) |
| C | manual, approved sandbox accounts (planned; GCP first: [GCP_SANDBOX_PLAN.md](../GCP_SANDBOX_PLAN.md), `gcp-sandbox.yml` gate closed) | same suite vs real AWS / GCP / Azure, plus negative authorisation tests | real authz, KMS custody, regional behaviour | customer-specific BYOC config |
| D | customer BYOC account (planned) | BYOC validation pack ([runbook](../CLOUD_VALIDATION_RUNBOOK.md)) | the deployed estate matches the reference | — |

### Emulator rules

- Images pinned by digest from `infrastructure/emulators/versions.lock.yaml`; never `:latest`.
- Ports bound to `127.0.0.1`; Floci UI disabled (`FLOCI_SERVICES_UI_ENABLED=false`); no Docker
  socket mounted, so container-backed emulator services are deliberately unavailable.
- Dummy credentials only. `axiom_cloud_aws::EmulatorEndpoint` builds SDK clients with an explicit
  loopback endpoint and static dummy credentials, refuses non-loopback endpoints (URL parsed, not
  prefix-matched, same rule as `axiom_cloud_gcp::loopback_endpoint` and
  `axiom_cloud_azure::validate_endpoint`; userinfo tricks such as `http://127.0.0.1:1@evil.example`
  are refused and unit-tested in all three adapters), and never loads
  the ambient credential chain, so instance metadata is never consulted. Stage B also sets
  `AWS_EC2_METADATA_DISABLED=true`.
- `crates/config` refuses to start in production with an emulator endpoint or dummy credentials.
- Stage B sets `AXIOM_REQUIRE_EMULATORS=1`, so a missing emulator fails the job instead of
  silently skipping.
- **Emulator results are evidence of functional behaviour only, never of authorisation.**

## Consequences

- GCP adapter (`crates/cloud-gcp`): official `google-cloud-storage`, `google-cloud-secretmanager-v1`
  and `google-cloud-kms-v1` crates; Pub/Sub over its documented REST API (`pull` +
  `modifyAckDeadline` express the trait's explicit visibility timeout; the gRPC streaming client
  cannot); GCS object admin uses the documented JSON API in emulator mode only, because floci-gcp
  lacks the gRPC `google.storage.v2` control surface. Azure adapter (`crates/cloud-azure`): documented
  REST via `reqwest` (Blob, Key Vault secrets and keys, Storage Queues). Both pass the shared suite on
  the emulators. Floci is development and test
  infrastructure only (directive §1).
- A skip is never a pass: a contract check that fails only because of a documented emulator gap is
  re-recorded as `skipped` with a reason starting "emulator capability gap" (today: Azure blob
  versioning on Azurite, `AZ-VER-01`; floci-gcp Pub/Sub sweep lag can skip MQ-02/03, which are then
  covered by the required MQ-02b/03b). `.github/scripts/contract_summary.py` counts passed, failed
  and skipped separately.
- Known emulator gaps (Floci evaluation): floci-az has no blob versioning (Azurite used);
  floci-gcp Cloud SQL operations leak across projects (#1104, never test against it); floci-az
  recreated vaults serve old secrets (#1085).
- Floci's entrypoint needs `SYS_CHROOT`, `SETUID`, `SETGID` to drop root; compose grants exactly
  those on top of `cap_drop: ALL` (found in CI run 52783265795).
