# ADR: Multi-cloud testing strategy (stages A–D)

Status: accepted for M0 (30 Dec 2026). Related: [ADR-004 cloud portability](ADR-004-CLOUD-PORTABILITY.md),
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
| B | pushes to main / build/** and PRs (`cloud-emulators.yml`) | contract suite vs Floci AWS 2.7.0 (S3, Secrets Manager, KMS, SQS); hardened start-up smoke of floci-gcp 0.16.0, floci-az 0.20.0, Azurite 3.38.0; compose + Makefile smoke | the AWS adapter speaks the AWS wire protocol and meets the contract | IAM, SigV4, key policies, network controls, key custody (Floci enforces none of these by default) |
| C | manual, approved sandbox accounts (planned) | same suite vs real AWS / GCP / Azure, plus negative authorisation tests | real authz, KMS custody, regional behaviour | customer-specific BYOC config |
| D | customer BYOC account (planned) | BYOC validation pack ([runbook](../CLOUD_VALIDATION_RUNBOOK.md)) | the deployed estate matches the reference | — |

### Emulator rules

- Images pinned by digest from `infrastructure/emulators/versions.lock.yaml`; never `:latest`.
- Ports bound to `127.0.0.1`; Floci UI disabled (`FLOCI_SERVICES_UI_ENABLED=false`); no Docker
  socket mounted, so container-backed emulator services are deliberately unavailable.
- Dummy credentials only. `axiom_cloud_aws::EmulatorEndpoint` builds SDK clients with an explicit
  loopback endpoint and static dummy credentials, refuses non-loopback endpoints, and never loads
  the ambient credential chain, so instance metadata is never consulted. Stage B also sets
  `AWS_EC2_METADATA_DISABLED=true`.
- `crates/config` refuses to start in production with an emulator endpoint or dummy credentials.
- Stage B sets `AXIOM_REQUIRE_EMULATORS=1`, so a missing emulator fails the job instead of
  silently skipping.
- **Emulator results are evidence of functional behaviour only, never of authorisation.**

## Consequences

- GCP and Azure adapters are still to be written ([roadmap](../BUILD_ROADMAP.md)). Candidates:
  `google-cloud-storage` 1.23.0 and `azure_storage_blob` 1.1.0, or documented REST via reqwest
  if those crates do not meet the contract; that choice gets its own ADR.
- Known emulator gaps (Floci evaluation): floci-az has no blob versioning (Azurite used);
  floci-gcp Cloud SQL operations leak across projects (#1104, never test against it); floci-az
  recreated vaults serve old secrets (#1085).
- Floci's entrypoint needs `SYS_CHROOT`, `SETUID`, `SETGID` to drop root; compose grants exactly
  those on top of `cap_drop: ALL` (found in CI run 52783265795).
