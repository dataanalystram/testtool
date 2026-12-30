# Floci Evaluation for Wigmore Axiom multi-cloud testing

**Date reviewed:** 2026-12-30 · **Method:** source code, docs and issue review at pinned commits, plus video transcripts and frame analysis. **No live emulator calls were executed** because the sandbox had no Docker daemon. Operation-level detail is in [`docs/CLOUD_COMPATIBILITY_MATRIX.md`](../CLOUD_COMPATIBILITY_MATRIX.md), and pins are in [`infrastructure/emulators/versions.lock.yaml`](../../infrastructure/emulators/versions.lock.yaml).

## 1. Verdict

**Adopt Floci for local functional and contract tests on all three clouds. Never use it as evidence for authentication, authorisation, encryption custody or tenant isolation.** Those controls need real-cloud tests (staging/BYOC profiles).

| Cloud | Emulator | Verdict | Why |
|---|---|---|---|
| AWS | `floci/floci:2.7.0` (MIT; ~32.7k stars, 479 contributors; releases on the 15th and last day of each month) | **Adopt** for S3, SQS, SNS, Secrets Manager, KMS, RDS-Postgres (+pgvector), EKS contract tests | Broad, mature coverage. Real AES-GCM KMS, real Postgres, real k3s. IAM enforcement is opt-in and permissive. |
| GCP | `floci/floci-gcp:0.16.0` (MIT; 51 contributors) | **Adopt with gaps** for GCS, Pub/Sub, Secret Manager, KMS, Cloud SQL, Cloud Run, Scheduler, Workload Identity federation | Pre-1.0. Cloud Tasks never dispatches, there is no KMS auto-rotation, and Cloud SQL operations leak across projects (#1104). |
| Azure | `floci/floci-az:0.20.0` (MIT) **+ Azurite 3.38.0** for Blob versioning | **Adopt with gaps** for Blob (basic), Key Vault, PG Flexible, Entra tokens, Managed Identity, Policy | RBAC and access policies are not enforced. No blob versioning or immutability. Service Bus is a stub unless the Artemis sidecar is enabled. |
| OCI | `floci/floci-oci:0.9.1` | Optional, not evaluated in depth | Out of the spec's required scope. |

Reviewed commits (`main`): floci `41d5d71dc9ee00786999551fde82e008759f551e`, floci-gcp `46e2a037cde8cd578ff4c9ddffafd2690f274041`, floci-az `6034a75d203bfdb81932219c01037810f5b9aa21`, floci-cli `c3b5f7b294c73d3573775c3082394dc3d9cc20a8`, floci-oci `d6cd073bb5ec8b8d32f319d67edd93155bf3e537`. File:line refs below are from those commits.

## 2. Limitations (with sources)

### AWS (floci)
1. **No authentication by default.** SigV4 signatures are ignored unless `FLOCI_AUTH_VALIDATE_SIGNATURES=true`: `SigV4HeaderSignatureFilter.java:175` returns early. S3 requests are routed around that filter (`:180`).
2. **IAM enforcement is opt-in** (`FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED`, `IamEnforcementFilter.java:338`). When it is on:
   - access key id `test` is a root bypass (`IamEnforcementFilter.java:376-377`, `SigV4RequestValidator.java:55`)
   - an action the catalogue does not recognise is **allowed** (`IamEnforcementFilter.java:468`, comment: "unknown action → ALLOW")
3. **The account is derived from the access key id only.** Floci's docs say this is not a security boundary.
4. **S3 SSE-KMS is metadata only.** Key ids are echoed back, but a bucket's default SSE-KMS key "is applied as configured but not simulated" (`docs/services/s3.md` L1080-1081). Replication configuration is stored and nothing is replicated.
5. **Secrets Manager rotation** runs a Lambda, so it needs the Docker socket.

### GCP (floci-gcp)
1. **Auth is off by default.** Enforce mode covers only Resource Manager, Cloud Run, Secret Manager, Pub/Sub, Scheduler, Logging sinks, IAM, GCS and Firebase Auth. It does **not** cover KMS, Cloud SQL, Tasks, Monitoring or GKE.
2. Open issues:
   - #969: credential-less requests are not refused in enforce mode
   - #973: no GKE Workload Identity metadata server
   - **#1104: Cloud SQL `operations.list` returns every project's operations**, a cross-tenant leak inside the emulator. Do not write tests that depend on per-project operation isolation.
3. **KMS:** `rotationPeriod` is stored, but there is no automatic rotation.
4. **Secret Manager:** no rotation methods and no regional secrets.
5. **Cloud Tasks** stores tasks and never dispatches them. `RunTask` only increments `dispatchCount` (`tasks/StoredTask.java:14`).
6. No `kmsKeyName` (CMEK) handling was found in the GCS package. Customer-supplied keys (CSEK headers) are present (`GcsCustomerEncryption.java:9`).

### Azure (floci-az)
1. **Role assignments are stored and not enforced. Key Vault access policies are recorded and not enforced.** Blob accepts any request unless the `strict` parity mode is set (`blob/BlobAccessGate.java:30-31`).
2. **No blob versioning.** A `versionid` query returns NotImplemented (`BlobServiceHandler.java:4080-4081`, issue #991). Use Azurite 3.38.0 for versioning tests.
3. **No immutability policies** (#988).
4. **#1085:** a vault recreated after a purge serves the **old secrets**. Purge/recreate tests will give false results.
5. **Service Bus** is a stub by default (`mocked: true`). Real messaging needs an Artemis sidecar, which runs **without auth**.
6. The stock Postgres image serves no TLS (`postgres/PostgresConnectionInfo.java:16`), so TLS-required connection tests must run against real cloud.

### All clouds
- No tamper-evident audit (CloudTrail log validation), no HSM or key-custody evidence, and no Conditional Access or MFA. These are *Requires real-cloud*.
- The OpenTofu compat suites (AWS `~> 5.0`, google `~> 7.36`, azurerm `>= 4`) exist in all three repos but were not run with OpenTofu 1.13.14. floci-az needs TLS on for azurerm.
- Rust: floci-gcp has Rust tests for GCS only. There is no testcontainers-rs Floci module, so use `GenericImage` pinned by digest.

## 3. Security notes for running the emulators

| Risk | Control |
|---|---|
| **Docker socket = host root.** RDS, ECS, EKS, Lambda, Cloud SQL, Cloud Run, GKE, PG Flexible, AKS and Container Apps all mount `/var/run/docker.sock`. | Run **rootless Docker** (or rootless Podman) on dev machines and CI runners. Mount the socket only into profiles that need container-backed services. Never on shared runners. Treat the emulator as privileged in the threat model. |
| Exposed ports | Bind every port to **`127.0.0.1`** (`127.0.0.1:4566:4566`). Use an isolated Docker network with no egress (`internal: true`) for test profiles. |
| Web UI | Set **`FLOCI_SERVICES_UI_ENABLED=false`**. The UI auto-starts an extra `floci-ui` sidecar. |
| CLI endpoint | floci-cli defaults to `localhost.floci.io`, which depends on **public DNS** resolving to loopback. Always pass `--endpoint http://127.0.0.1:4566`. |
| CLI image | floci-cli defaults to `floci/floci:latest`. Always pass `--image=floci/floci:2.7.0@sha256:a1e1…8687` (full digest in the lock file). |
| Credentials | Use only dummy credentials (`test`/`test` is the documented root bypass, fine locally). The app must **refuse to start in production mode** if it detects an emulator endpoint or dummy credentials (spec requirement). |
| Metadata discovery | Block 169.254.169.254 and the cloud SDK credential chains in test containers. Point SDKs at the emulator explicitly. |
| Data | Synthetic data only, including the two synthetic tenants and the Wigmore internal tenant. |
| Telemetry | Floci: none found in review (assumption, not verified). The AWS Emulator has anonymous telemetry **on by default**, so disable it if adopted. |

## 4. Newer alternatives (watch list)

| Tool | Licence | Notes | Decision |
|---|---|---|---|
| **AWS Emulator** (official, by AWS) | CC0 | Launched 11 Nov 2026. HTTPS on `127.0.0.1:9297`. Anonymous telemetry on by default. Largely AI-written. | **Use as a second-opinion fidelity check** for AWS contract tests (run the same suite against both). Do not replace Floci yet. |
| MiniStack | MIT | AWS emulator | Watch |
| fakecloud | **AGPL** | AWS emulator | Reject: licence risk for a commercial platform |
| kumo, LocalEmu | — | AWS emulators | Watch |
| Miniblue | — | Azure | Watch, as a possible gap-filler for Azure enforcement |
| groundfog | Apache-2.0 | GCP | Watch |
| cloudemu | — | GCP | Watch |

## 5. Facts vs assumptions

**Facts (verified from source, docs, registry or release files on 2026-12-30):** image tags and digests; release checksums; licences; the file:line behaviours in §2; issue numbers; CLI defaults (`localhost.floci.io`, `floci/floci:latest`); floci-cli 1.1.5 still has `start`, `env`, `az`, `gcp`, `doctor` and `--image`; Toxiproxy 2.13.0 behaviour (re-run locally, see the video notes).

**Assumptions / not verified:**
- every row is unexecuted against a running emulator
- persistence behaviour across restarts
- ECS, CloudWatch, Event Hubs, Container Apps, AKS and Monitor behaviour beyond handler entry points
- OpenTofu 1.13.14 with the compat suites
- line numbers drifting between `main` and the release tags
- Floci sending no telemetry

## 6. Sources (all reviewed 2026-12-30)

- https://github.com/floci-io/floci (commit above), incl. `docs/services/s3.md`, `docs/services/iam.md`
- https://github.com/floci-io/floci-gcp, issues #969, #973, #1104
- https://github.com/floci-io/floci-az, issues #988, #991, #1085
- https://github.com/floci-io/floci-cli/releases/tag/1.1.5
- https://github.com/floci-io/floci-oci
- https://floci.io (docs)
- Docker Hub `floci/*`, registry v2 manifests (digests)
- Video sources: see [`VIDEO_NOTES_CLOUD_TOOLING.md`](VIDEO_NOTES_CLOUD_TOOLING.md)
