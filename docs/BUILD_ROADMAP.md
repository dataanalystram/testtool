# Build roadmap

Status as of 30 Dec 2026. Counts are copied from CI logs; a criterion is "met" only when a CI run
shows it. Directive milestones M1–M9 follow M0 and are not started.

## CI evidence

| Run | Commit | Result |
|-----|--------|--------|
| [Stage A 52772516574](https://github.com/dataanalystram/testtool/actions/runs/52772516574) | fc26355 | test 71/74 (3 failed), lint failed, supply-chain passed — starting point |
| [Stage A 52779611567](https://github.com/dataanalystram/testtool/actions/runs/52779611567) | 57573ef | lint, supply-chain, test all passed; nextest **79 tests run: 79 passed, 0 skipped** |
| [Stage A 52781022419](https://github.com/dataanalystram/testtool/actions/runs/52781022419) | 3419814 (main, merge of PR #1) | success |
| [Stage A 52786214575](https://github.com/dataanalystram/testtool/actions/runs/52786214575) | af22cc6 (build/stage-b) | all jobs passed; nextest **85 tests run: 85 passed, 0 skipped** (the 4 Floci contract tests return early in Stage A and record a SKIPPED evidence item, so 81 are substantive) |
| [Stage B 52782961399](https://github.com/dataanalystram/testtool/actions/runs/52782961399) | 9901de1 | aws-floci-contract **6 tests run: 6 passed** (S3, Secrets Manager, KMS, SQS contract on Floci AWS 2.7.0 + 2 unit tests); gcp-azure smoke passed |
| [Stage B 52786214669](https://github.com/dataanalystram/testtool/actions/runs/52786214669) | af22cc6 | aws-floci-contract, gcp-azure-emulator-smoke, compose-make-smoke all passed |

| [Stage A 52847158292](https://github.com/dataanalystram/testtool/actions/runs/52847158292) | 7be046f (PR #2, cloud/gcp-azure) | lint, supply-chain (incl. trivy, checkov on the new GCP stacks), test passed; nextest **112 run: 112 passed, 0 skipped** (20 are emulator-gated tests that return early in Stage A and run for real in Stage B) |
| [Stage B 52847158326](https://github.com/dataanalystram/testtool/actions/runs/52847158326) | 7be046f (PR #2) | contract evidence: **GCP 24 passed / 0 failed / 0 skipped, Azure 31 / 0 / 1 (AZ-VER-01 blob versioning skipped on Azurite), AWS 19 / 0 / 0**; PG18 outbox → SQS / Pub/Sub / Storage Queue e2e 10/10 before and after emulator restart; OpenTofu apply → verify → destroy on all three emulators ([CLOUD_EVIDENCE.md](CLOUD_EVIDENCE.md)) |

Later runs on `main` are listed in the final session report and the Actions tab.

## M0 acceptance criteria (directive §M0)

| Criterion | State | Evidence |
|-----------|-------|----------|
| Repository inventory | met | [README](../README.md) repository map |
| Architecture decision records | met (6 + multi-cloud) | [docs/adr/](adr/) |
| Threat model | met (design doc) | [THREAT_MODEL.md](../security/THREAT_MODEL.md), [CLOUD_THREAT_MODEL.md](../security/CLOUD_THREAT_MODEL.md) |
| Data flow diagrams | met | [DATA_FLOW.md](../security/DATA_FLOW.md) |
| Tenant model (pooled + silo) | met, tested | context-switch CS-001..015, RLS attack suite, pool isolation PI-001..004, silo SM-001..006, catalog SC-001..004 |
| Keycloak integration | met, tested | live Keycloak 26.8.4 KC-001..003; token validation ID-001..020 |
| Authorization | partial | default-deny crate + property tests; no API to enforce it yet (M1) |
| PostgreSQL security | met, tested | `bind_tenant` design ([ADR-005](adr/ADR-005-TENANCY-POOLED-AND-SILO.md), [TENANT_ISOLATION.md](../security/TENANT_ISOLATION.md)) |
| Audit events | met, tested | AU-001..008 |
| Secrets management | partial | secret trait + local + AWS Secrets Manager, GCP Secret Manager, Azure Key Vault adapters (emulator contract pass); real-cloud custody is Stage C |
| CI/CD security gates | met | Stage A supply-chain (audit, deny, gitleaks, trivy, checkov, tofu, SBOM) |
| Compliance control matrix | in research branch | `research/compliance` (merged into main at the end of this session if CI stays green) |
| Secure local deployment | met, tested | [compose](../deployment/compose/compose.yaml) + Makefile, Stage B compose-make-smoke |
| Security regression tests | met | all of the above run on every push |

## Open issues

| ID | Issue | Plan |
|----|-------|------|
| OI-3 | `RUSTSEC-2026-0543` (chrono unmaintained) ignored in `deny.toml` until **2027-02-28** | replace chrono or re-review by that date |
| R1 | Binding-token replay after the binding transaction rolled back (nonce row rolls back too); same tenant, ≤ 5 min | M1: non-transactional consumed-nonce record |
| PI-005 | PgBouncer transaction-mode check not run in CI | add a PgBouncer service to Stage A |
| OI-4 | ~~GCP and Azure adapters not written~~ — done in PR #2: GCS, Secret Manager, Cloud KMS, Pub/Sub; Blob, Key Vault secrets + keys, Storage Queues; shared suite green on emulators | closed for emulators; real-cloud is OI-7 |
| OI-5 | Floci containers are not read-only in compose (writable paths unconfirmed); Keycloak dev mode cannot be read-only | confirm Floci paths, add tmpfs + `read_only` |
| OI-6 | No API service yet, so authorization is not enforced end to end | M1 |
| OI-7 | No real-cloud (Stage C) evidence; needs approved sandbox accounts and budget | owner approval; plan in [GCP_SANDBOX_PLAN.md](GCP_SANDBOX_PLAN.md), workflow `gcp-sandbox.yml` gate closed |
| OI-9 | GCP sandbox stack mixes bootstrap (WIF, SAs, IAM, org policy, budget) with workload resources; the least-privilege deployer cannot manage the former (GSP-1) | split into bootstrap (owner-applied) + workload stacks before the first apply |
| OI-10 | Azure blob versioning / immutability unproven (AZ-VER-01 skipped: Azurite returns no version id) | Stage C real storage account |
| OI-11 | Budget alerts do not cap spend (no kill switch yet, GSP-3) | build before Stage C |
| OI-8 | taiki-e/install-action v2.91.13 has no prebuilt cargo-nextest 0.9.155 for x86_64 and falls back to cargo-binstall (CI warning) | bump the action pin |

## Next milestones

M1 core data and ontology (API service, entity / relationship model, schema registry, outbox
relay worker), then M2 connectors, per the directive.
