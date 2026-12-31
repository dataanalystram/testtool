# Emulator limitations: what Stage B does NOT prove

Status: 30 Dec 2026. Applies to every result produced by `.github/workflows/cloud-emulators.yml`
(Stage B) and to every evidence record with `"target": "emulator"`.

**Emulator results are evidence of functional behaviour only.** A green Stage B run means our
adapters speak each cloud's wire protocol, meet the shared provider contract, provision with
OpenTofu, and recover from the faults we inject. It is **not** evidence of production IAM,
network isolation, encryption key custody, data residency, quota behaviour or any other
security enforcement. Those need Stage C (approved real sandbox accounts, pending owner
authorisation) and are tracked as open real-cloud release gates (directive §9).

Emulators pinned in `infrastructure/emulators/versions.lock.yaml`:
Floci AWS 2.7.0, floci-gcp 0.16.0, floci-az 0.20.0, Azurite 3.38.0 (all by digest). Source
references below are to the commits reviewed in `docs/CLOUD_COMPATIBILITY_MATRIX.md`
(floci `41d5d71`, floci-gcp `46e2a03`, floci-az `6034a75`).

## How we run them (hardening that we do control)

- Ports bound to `127.0.0.1` only (checked in the Azure job); no Docker socket mounted, so
  container-backed emulator services (Cloud SQL, RDS, PG Flexible Server, GKE/EKS/AKS) are
  deliberately unavailable; `no-new-privileges`, memory, CPU and PID limits; Floci UI disabled.
- Adapters refuse non-loopback emulator endpoints by **parsing** the URL (userinfo tricks such as
  `http://127.0.0.1:1@evil.example` are rejected; unit-tested in `axiom-cloud-gcp`,
  `axiom-cloud-azure` and, since 30 Dec 2026, `axiom-cloud-aws`, which previously used a string-prefix
  check). Emulator HTTP clients ignore ambient proxies.
- No credential discovery in emulator mode: GCP clients use anonymous credentials (no ADC, no
  metadata server); AWS clients use static dummy keys with no credential chain; Azure emulator
  auth (`Auth::EmulatorNone` / `Auth::AccountSas`) is refused for non-loopback endpoints.
  Stage B also sets `AWS_EC2_METADATA_DISABLED=true` and `GOOGLE_APPLICATION_CREDENTIALS=/nonexistent`.
  floci-gcp serves a GCE metadata server on its main port by default
  (`FLOCI_GCP_SERVICES_COMPUTE_METADATA_SERVER_ENABLED=true`), so a client that fell back to
  metadata credentials would succeed silently against the emulator. Stage B therefore runs
  floci-gcp with its HTTP access log on and requires `GCP-META-01`: zero `/computeMetadata/`
  requests during the whole GCP suite, with a positive control proving the log sees such a
  request. floci-gcp also runs with `FLOCI_GCP_PROJECTS_STRICT=true` (unregistered projects answer
  403; tests register theirs through Resource Manager, `GCP-STRICT-01` checks the refusal).
- Azurite account keys are generated per run (`openssl rand`) and masked; no emulator key is
  stored in the repository.
- Synthetic data only.

## Per provider

### AWS (Floci AWS 2.7.0)

| Area | What the emulator does | Consequence for our evidence |
|---|---|---|
| IAM / authn | SigV4 signatures not checked unless `FLOCI_AUTH_VALIDATE_SIGNATURES=true`; IAM policies enforced only with `FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED=true` (both off in Stage B). Dummy `test`/`test` keys. | No proof of IAM least privilege, KMS key-policy restrictions (`aws-tenant-storage` key policy is applied but not enforced), bucket policies (TLS-only policy applied, not enforced) or STS/IRSA behaviour. |
| Network | No VPC, endpoints policies, PrivateLink or security groups in the data path. | No proof of private networking or egress restriction. |
| Encryption | KMS uses real AES-GCM locally with emulator-held key material; encryption context is honoured. | Proves envelope/AAD logic only. No proof of HSM custody, key-policy separation, rotation schedules or CloudTrail key-use logging. |
| Production enforcement | Object Lock, S3 Block Public Access, SCPs, GuardDuty, CloudTrail are absent or not enforced. | Apply succeeds; enforcement unproven. |

### GCP (floci-gcp 0.16.0)

| Area | What the emulator does | Consequence for our evidence |
|---|---|---|
| IAM / authn | Auth is OFF by default (Stage B leaves it off). Enforce mode exists for some services but not Cloud KMS; credential-less requests are not refused even in enforce mode (floci-gcp#969). Cloud KMS has no key IAM policy API, so `gcp-tenant-data` is applied with `runtime_service_account = null` on the emulator. | No proof that the runtime service account is limited to its tenant's resources, that Workload Identity Federation conditions hold, or that SA-key creation is blocked. The BYOC checks (`BYOC-01..03`) show **namespace** separation between projects, not IAM isolation: any caller can name another project. |
| Network | No VPC, Private Google Access, firewall or VPC Service Controls in the data path. | The sandbox VPC, deny-all firewalls and the VPC-SC perimeter in `infrastructure/tofu/gcp-sandbox-bootstrap` / `gcp-sandbox-deploy` are validated (tofu validate, checkov) but never exercised. |
| Encryption | Cloud KMS uses real AES-256-GCM with emulator-held software keys; AAD is enforced (our `KM-02` and `BYOC-02` pass). Automatic rotation is stored, not performed. Cloud Storage has no CMEK (`kmsKeyName`) support, so the module runs with `enable_cmek = false` on the emulator. Secret Manager stores user-managed replication but drops replica locations. | No proof of CMEK on buckets/secrets/topics, key rotation, HSM protection level, key-destruction scheduling, or Secret Manager residency. |
| Messaging | Pub/Sub expired leases are requeued by a sweeper every 1 s, so redelivery can lag an ack deadline by up to ~1 s. Handled without skips: the shared `MQ-02` now polls every 250 ms up to visibility + 15 s instead of sleeping a fixed 2.5 s, so it is independent of sweep timing; `MQ-02b` (nack via `modifyAckDeadline` 0 under a 600 s lease, same message id within 5 s), `MQ-03b` (nack after ack does not resurrect) and `MQ-02c` (real 10 s deadline: hidden for ≥ 9 s, back within 33 s) are required. floci-gcp 0.16.0 has no lease-sweep setting; a nack ordering fix (floci-gcp #1026) lands after 0.16.0. Google documents a 0 deadline as making the message available for redelivery, delivery timing best-effort. No broker-side dedup (also true on real Pub/Sub); consumers dedupe by event id. | Timing behaviour of real Pub/Sub (and its 10 s minimum subscription deadline) must be confirmed in Stage C. |
| Production enforcement | Org policies (resource locations, no SA keys, public access prevention), budgets and quotas are not emulated in our runs. Cloud SQL `operations.list` leaks across projects (floci-gcp#1104): never used. | Residency (europe-west1 only), budgets, quotas and org-policy guardrails are unproven until Stage C. |

### Azure (floci-az 0.20.0, Azurite 3.38.0)

| Area | What the emulator does | Consequence for our evidence |
|---|---|---|
| IAM / authn | floci-az serves Blob/Queue requests with no credential and Key Vault requests with any bearer token unless `parity: strict`; RBAC role assignments and Key Vault access policies are stored, not enforced. Azurite does verify SAS/Shared Key signatures (`BYOC-AZ-02` shows a SAS signed with another account's key is refused) but has no Entra ID or RBAC. | No proof of Managed Identity, Entra token validation, RBAC (the `Key Vault Secrets User` assignment in the fixture is stored only), or Key Vault access policies. |
| Network | `publicNetworkAccess: Disabled`, storage network rules and Key Vault network ACLs are stored, not enforced (our fixture sets them; traffic still flows). No private endpoints. | No proof of network isolation. |
| Encryption | Key Vault keys are software keys held by the emulator (no HSM; `premium` SKU is a label). Our `KeyVaultEnvelope` does AES-256-GCM locally and wraps the data key with RSA-OAEP-256 in Key Vault; the AAD binding is enforced by our code, not by the emulator. Purged-then-recreated vaults can serve old secrets (floci-az#1085); we never recreate vault names. floci-az has no blob versioning or immutability (#991, #988). Blob versioning is tested on Azurite ≥ 3.38.0 (Azure/Azurite#2735), started with `--accountConfigAsJson 'axiomci:{"isBlobVersioningEnabled":true},axiomtenantb:{"isBlobVersioningEnabled":false}'` (both accounts also in `AZURITE_ACCOUNTS`): `AZ-VER-01` (distinct version ids) and `AZ-VER-02` (previous version readable via `?versionid=`) are required, `AZ-VER-03` is the negative control (versioning-off account returns no version id). Azurite versioning limits (README v3.38.0): Loki metadata store; no soft-delete or blob-expiry integration; no version-scoped SAS (sr=bv); no version-level immutability; `Put Page` / `Append Block` create no versions; `include=deletedwithversions` ignored; batch sub-requests to another account treat versioning as off. | No proof of HSM custody, purge protection, soft-delete retention, storage CMEK, immutable storage / legal hold. |
| Messaging | Service Bus messaging is a stub by default (real messaging needs an unauthenticated Artemis sidecar), so we use Storage Queues (implemented natively by floci-az and Azurite). | Service Bus behaviour (sessions, DLQ, duplicate detection) is not covered; Storage Queues have no broker dedup. |
| Production enforcement | Azure Policy deny/audit effects are evaluated on ARM writes, but we do not rely on them; Defender, diagnostic settings delivery and activity-log immutability are not emulated. | Unproven until Stage C. |

## Things no emulator here can prove (all providers)

- That production identities are short-lived and least-privileged (needs real IAM + negative tests).
- That data, backups, logs and model calls stay in europe-west1 (needs real resource inventory).
- That networks are private and egress is restricted (needs real VPC / VPC-SC / NSG tests).
- That keys are HSM-backed, rotated, and usable only by the tenant's identity.
- Budget alerts, quotas and automated cleanup actually firing in a billing account.
- Tenant isolation against a malicious caller (emulators let any caller address any project,
  account or resource group).

## Where each gap is closed

| Gap | Closed by | Status |
|---|---|---|
| Real IAM / WIF / Managed Identity negative tests | Stage C sandbox suite (`docs/GCP_SANDBOX_PLAN.md` §8, C-GCP-01..13) | pending owner authorisation |
| CMEK, rotation, HSM | Stage C: apply `gcp-tenant-data` with `enable_cmek = true` | pending |
| Residency, org policy, budgets, quotas, TTL cleanup | Stage C sandbox (`infrastructure/tofu/gcp-sandbox-bootstrap` + `gcp-sandbox-deploy`) | validate-only today; bootstrap/deploy split done (GSP-1) |
| Azure blob immutability / legal hold, versioning with soft delete, version-scoped SAS (not emulated; basic versioning now covered on Azurite by AZ-VER-01..03) | Stage C on a real storage account | not started |
| AWS / Azure real-cloud equivalents | Later stages (GCP first per directive) | not started |
