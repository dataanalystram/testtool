# Cloud Compatibility Matrix — Floci emulators (AWS / GCP / Azure)

> **No live emulator calls were executed to produce this matrix.** The sandbox had no Docker daemon. Every status below comes from reading source code and documentation at the pinned commits, plus open issues, on **2026-12-30**. A status is a claim about what the code appears to implement, not a test result. The first local test run (`make test-cloud`) must re-confirm each row and record evidence per the compliance evidence schema in the spec.

| Emulator | Image (pin by digest, see `infrastructure/emulators/versions.lock.yaml`) | Reviewed commit (main) |
|---|---|---|
| AWS | `floci/floci:2.7.0` | `floci-io/floci@41d5d71dc9ee00786999551fde82e008759f551e` |
| GCP | `floci/floci-gcp:0.16.0` | `floci-io/floci-gcp@46e2a037cde8cd578ff4c9ddffafd2690f274041` |
| Azure | `floci/floci-az:0.20.0` (+ `azurite:3.38.0` for Blob versioning) | `floci-io/floci-az@6034a75d203bfdb81932219c01037810f5b9aa21` |

Caveat on refs: the images are release tags, the commits are `main` on the review date. A line number can drift between the two; re-check against the tag before you rely on a specific line.

## Status legend

| Status | Meaning |
|---|---|
| **Fully** | Source/docs show a working implementation of the operation's functional behaviour. Still not executed here. |
| **Partially** | Implemented with a documented gap (e.g. metadata only, stub by default, not enforced). |
| **Unsupported** | Source returns NotImplemented, or docs/issues say it is missing or wrong. |
| **Unverified** | Only a handler entry point or a string match was found, or no matching code was found. Treat as unknown until a test runs. |
| **Requires real-cloud** | Cannot be proven on any emulator (HSM custody, tamper-evident audit, Conditional Access, tenant isolation). |

**Cross-cutting rule:** on all three clouds, authentication, authorisation and tenant isolation results from Floci are **never** accepted as security evidence. Those controls are *Requires real-cloud* whatever the row's functional status (Floci's AWS docs say account separation "is not a security boundary").

**Source refs** look like `repo@commit dir/File.java:line`. They show where the operation string first appears in that service's package (grep), or the file:line verified in the run-1 review where noted. A grep hit locates code. It does not prove behaviour.

**Defaults that apply to every row unless overridden:** AWS SigV4 signatures are not checked unless `FLOCI_AUTH_VALIDATE_SIGNATURES=true` (`floci@41d5d71` SigV4HeaderSignatureFilter.java:175). AWS IAM is enforced only with `FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED=true` (IamEnforcementFilter.java:338). GCP auth is off by default. Azure role assignments and Key Vault access policies are stored but not enforced.

## Summary

| Cloud | Fully | Partially | Unsupported | Unverified | Requires real-cloud |
|---|---|---|---|---|---|
| AWS | 18 | 6 | 0 | 9 | 4 |
| GCP | 13 | 3 | 5 | 6 | 0 |
| Azure | 6 | 5 | 2 | 8 | 1 |

## AWS

| Cloud | Service | Operation(s) | Status | Auth | Authz | Network | Persistence | IaC (OpenTofu) | Source refs |
|---|---|---|---|---|---|---|---|---|---|
| AWS | S3 | PutObject / GetObject / DeleteObject / ListObjectsV2 | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses; bucket policy validated (S3BucketPolicyValidator) | Path/virtual-host on :4566 | Persistence mode dependent (Unverified) | aws ~>5.0 compat-opentofu suite exists | `floci@41d5d71` s3/S3BucketPolicyValidator.java:36 |
| AWS | S3 | Multipart upload (Create/UploadPart/Complete) | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` s3/S3AccessLogOperations.java:58 |
| AWS | S3 | Versioning (PutBucketVersioning, ListObjectVersions) | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` s3/S3CloudTrailEvents.java:28 (CloudTrail event map; impl per run-1 review) |
| AWS | S3 | Object Lock / Retention / Legal hold | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` docs/services/s3.md (Object Lock bullet, ~L1077); `floci@41d5d71` s3/S3Controller.java:492 |
| AWS | S3 | SSE-KMS (key id on object / bucket default) | Partially | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | KMS key policy not consulted for S3 data (assumption) | :4566 | Metadata only — object bytes not KMS-encrypted | — | `floci@41d5d71` docs/services/s3.md L1080-1081 |
| AWS | S3 | Replication (PutBucketReplication) | Partially | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Config stored only, no replication | — | run-1 review; `floci@41d5d71` s3/S3CloudTrailEvents.java:95 |
| AWS | S3 | Presigned URLs | Partially | Signature validated only when signature validation on (S3Controller excluded from SigV4 filter, SigV4HeaderSignatureFilter.java:180) | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | n/a | — | `floci@41d5d71` s3/PreSignedUrlGenerator.java:303 |
| AWS | RDS (PostgreSQL) | CreateDBInstance / DeleteDBInstance / ModifyDBInstance | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | Real Postgres container via Docker socket; host port mapping | Container volume (Unverified) | aws ~>5.0 suite | `floci@41d5d71` rds/RdsQueryHandler.java:117 |
| AWS | RDS (PostgreSQL) | pgvector via FLOCI_SERVICES_RDS_DEFAULT_POSTGRES_IMAGE | Fully | DB password auth (Postgres) | n/a | Docker | Container | — | run-1 review (image override; vector extension allowed) |
| AWS | RDS (PostgreSQL) | Snapshots (CreateDBSnapshot / RestoreDBInstanceFromDBSnapshot) | Unverified | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | Docker | Unverified | — | `floci@41d5d71` rds/RdsQueryHandler.java:188 |
| AWS | RDS (PostgreSQL) | IAM database authentication | Unverified | Unverified | Unverified | Docker | n/a | — | `floci@41d5d71` rds/RdsQueryHandler.java:387 |
| AWS | RDS (PostgreSQL) | Storage encryption at rest (StorageEncrypted) | Requires real-cloud | — | — | — | Flag only (assumption) | — | `floci@41d5d71` rds/RdsQueryHandler.java:1008 |
| AWS | SQS | SendMessage / ReceiveMessage / DeleteMessage / ChangeMessageVisibility | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | aws ~>5.0 suite | `floci@41d5d71` sqs/SqsJsonHandler.java:50 |
| AWS | SQS | FIFO (MessageGroupId, deduplication) | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` sqs/GuardedMessageQueue.java:404 |
| AWS | SQS | DLQ redrive (maxReceiveCount) + StartMessageMoveTask | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` sqs/SqsService.java:131; `floci@41d5d71` sqs/SqsJsonHandler.java:63 |
| AWS | SNS | CreateTopic / Subscribe / Publish | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | aws ~>5.0 suite | `floci@41d5d71` sns/SnsJsonHandler.java:67 |
| AWS | SNS | FIFO topics, FilterPolicy | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` sns/SnsService.java:1574 |
| AWS | EventBridge | PutRule / PutTargets / PutEvents with EventPattern | Unverified | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` eventbridge/EventBridgeHandler.java:79 |
| AWS | EventBridge | Archive / StartReplay | Unverified | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` eventbridge/EventBridgeHandler.java:101 |
| AWS | Secrets Manager | CreateSecret / GetSecretValue / PutSecretValue / version stages | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | aws ~>5.0 suite | `floci@41d5d71` secretsmanager/SecretsManagerJsonHandler.java:119 |
| AWS | Secrets Manager | RotateSecret (runs rotation Lambda) | Partially | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | Lambda needs Docker socket | Unverified | — | `floci@41d5d71` secretsmanager/SecretRotationScheduler.java:22 |
| AWS | Secrets Manager | DeleteSecret / RestoreSecret | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` secretsmanager/SecretsManagerJsonHandler.java:107 |
| AWS | KMS | CreateKey / Encrypt / Decrypt / GenerateDataKey (real AES-GCM) | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses; key policy (PutKeyPolicy) stored | :4566 | Unverified | aws ~>5.0 suite | `floci@41d5d71` kms/KmsService.java:2036; `floci@41d5d71` kms/KmsJsonHandler.java:112 |
| AWS | KMS | EnableKeyRotation / RotateKeyOnDemand / ListKeyRotations | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` kms/KmsJsonHandler.java:143-144 |
| AWS | KMS | Grants / ScheduleKeyDeletion | Unverified | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` kms/KmsJsonHandler.java:129 |
| AWS | KMS | HSM-backed keys / FIPS / key custody evidence | Requires real-cloud | — | — | — | — | — | Not emulatable |
| AWS | IAM / STS | CreateRole / AttachRolePolicy / PutRolePolicy | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | Stored; evaluated only when enforcement on | :4566 | Unverified | aws ~>5.0 suite | `floci@41d5d71` iam/IamQueryHandler.java:343 |
| AWS | IAM / STS | Policy evaluation when enforcing | Partially | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | Unknown actions ALLOWED (IamEnforcementFilter.java:468); akid `test` root bypass (:376-377) | :4566 | n/a | — | `floci@41d5d71` IamEnforcementFilter.java:338,376-377,468; SigV4RequestValidator.java:55 |
| AWS | IAM / STS | AssumeRole / AssumeRoleWithWebIdentity / GetCallerIdentity | Partially | Account derived from access key id only (not a security boundary) | Trust policy evaluator present (AssumeRolePolicyEvaluator) | :4566 | n/a | — | `floci@41d5d71` iam/AssumeRolePolicyEvaluator.java:25 |
| AWS | IAM / STS | Tenant isolation / authz evidence | Requires real-cloud | — | — | — | — | — | Floci docs: not a security boundary |
| AWS | CloudWatch | PutMetricData / GetMetricData / PutMetricAlarm | Unverified | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` cloudwatch/CloudWatchMetricsJsonHandler.java:67 |
| AWS | CloudWatch | Logs: CreateLogGroup / PutLogEvents / FilterLogEvents / PutRetentionPolicy | Unverified | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` cloudwatch/CloudWatchLogsHandler.java:92 |
| AWS | ECS | CreateCluster / RegisterTaskDefinition / RunTask / CreateService | Unverified | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | Docker socket | Unverified | — | `floci@41d5d71` ecs/EcsJsonHandler.java:43 |
| AWS | EKS | CreateCluster (real k3s) / CreateNodegroup | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | Docker socket; k3s API port | Container | — | `floci@41d5d71` eks/EksClusterManager.java:4279 |
| AWS | EKS | Pod Identity associations | Fully | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | Docker | Unverified | — | `floci@41d5d71` eks/EksAddonService.java:18 |
| AWS | CloudTrail | CreateTrail / StartLogging / LookupEvents / PutEventSelectors | Unverified | SigV4 not checked unless FLOCI_AUTH_VALIDATE_SIGNATURES | IAM opt-in (FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED); akid `test` bypasses | :4566 | Unverified | — | `floci@41d5d71` cloudtrail/CloudTrailEventHistory.java:20 |
| AWS | CloudTrail | Tamper-evident audit (log file validation) as compliance evidence | Requires real-cloud | — | — | — | — | — | Not emulatable |

## GCP

| Cloud | Service | Operation(s) | Status | Auth | Authz | Network | Persistence | IaC (OpenTofu) | Source refs |
|---|---|---|---|---|---|---|---|---|---|
| GCP | GCS | objects insert/get/delete/list, resumable upload, compose | Fully | Auth off by default; enforce mode covers GCS | IAM in enforce mode only | Local HTTP/gRPC port | Unverified | google ~>7.36 suite; Rust tests exist for GCS | `floci-gcp@46e2a03` gcs/GcsGrpcController.java:453 |
| GCP | GCS | Object versioning / generations | Fully | Auth off by default | enforce only | Local | Unverified | — | `floci-gcp@46e2a03` gcs/GcsBucketController.java:134 |
| GCP | GCS | Retention policy / soft delete | Unverified | Auth off by default | enforce only | Local | Unverified | — | `floci-gcp@46e2a03` gcs/GcsService.java:332 |
| GCP | GCS | CMEK (kmsKeyName) / CSEK | Unverified | Auth off by default | — | Local | No `kmsKeyName` string in gcs package; CSEK headers present (GcsCustomerEncryption.java:9) | — | grep of `floci-gcp@46e2a03` gcs/ |
| GCP | Cloud SQL (PostgreSQL) | instances insert / users / databases (real Postgres container) | Fully | DB password auth | Not covered by enforce mode | Docker socket | Container | google ~>7.36 suite | `floci-gcp@46e2a03` cloudsql/CloudSqlService.java:493 |
| GCP | Cloud SQL (PostgreSQL) | operations.list tenancy | Unsupported | — | Returns ops of ALL projects (issue #1104) — cross-tenant leak | — | — | — | floci-io/floci-gcp#1104 |
| GCP | Cloud SQL (PostgreSQL) | backupRuns / clone / restoreBackup | Unverified | — | — | — | No matching strings in cloudsql package | — | grep of `floci-gcp@46e2a03` cloudsql/ |
| GCP | Pub/Sub | Publish / Pull / StreamingPull / Acknowledge / ModifyAckDeadline | Fully | Auth off by default; enforce covers Pub/Sub | enforce only | Local gRPC/REST | Unverified | google ~>7.36 suite | `floci-gcp@46e2a03` pubsub/PubSubIamAuthorizationAdapter.java:23 |
| GCP | Pub/Sub | Dead-letter policy, ordering keys, Seek, snapshots | Fully | Auth off by default | enforce only | Local | Unverified | — | `floci-gcp@46e2a03` pubsub/PubSubRestController.java:625; `floci-gcp@46e2a03` pubsub/PubSubRestController.java:655 |
| GCP | Pub/Sub | Push subscriptions | Unverified | Auth off by default | — | Outbound HTTP from emulator | Unverified | — | `floci-gcp@46e2a03` pubsub/PubSubRestController.java:317 |
| GCP | Secret Manager | AddSecretVersion / AccessSecretVersion / Disable / Destroy | Fully | Auth off by default; enforce covers Secret Manager | enforce only | Local | Unverified | google ~>7.36 suite | `floci-gcp@46e2a03` secretmanager/SecretManagerController.java:3 |
| GCP | Secret Manager | Rotation schedules / regional secrets | Unsupported | — | — | — | No rotation methods, no regional secrets (run-1) | — | `floci-gcp@46e2a03` secretmanager/SecretManagerService.java:64 |
| GCP | Cloud KMS | KeyRing / CryptoKey / Encrypt / Decrypt / versions / AsymmetricSign | Fully | Auth off by default; KMS NOT in enforce scope | None | Local | Unverified | google ~>7.36 suite | `floci-gcp@46e2a03` cloudkms/CloudKmsController.java:18 |
| GCP | Cloud KMS | Automatic rotation (rotationPeriod) | Partially | — | — | — | Field stored, no auto-rotation (run-1) | — | `floci-gcp@46e2a03` cloudkms/CloudKmsHttpController.java:589 |
| GCP | Cloud KMS | Key IAM policy (GetIamPolicy/SetIamPolicy) | Unverified | — | No GetIamPolicy string in cloudkms package | — | — | — | grep of `floci-gcp@46e2a03` cloudkms/ |
| GCP | IAM | Service accounts / keys / custom roles / testIamPermissions | Fully | Auth off by default; enforce covers IAM | enforce only | Local | Unverified | google ~>7.36 suite | `floci-gcp@46e2a03` iam/IamController.java:53 |
| GCP | IAM | Credential-less requests refused in enforce mode | Unsupported | Open issue #969 | — | — | — | — | floci-io/floci-gcp#969 |
| GCP | Workload Identity | Pools / providers + STS OIDC token exchange | Fully | OIDC subject token verified | enforce only | Local | Unverified | — | `floci-gcp@46e2a03` iam/IamService.java:82; `floci-gcp@46e2a03` sts/StsService.java:29 |
| GCP | Workload Identity | generateAccessToken / generateIdToken / signBlob / signJwt | Fully | Auth off by default | enforce only | Local | n/a | — | `floci-gcp@46e2a03` iamcredentials/IamCredentialsController.java:35 |
| GCP | Workload Identity | GKE Workload Identity metadata server | Unsupported | Open issue #973 | — | — | — | — | floci-io/floci-gcp#973 |
| GCP | Cloud Logging | entries:write / entries:list / sinks / exclusions | Fully | Auth off by default; enforce covers sinks only | sinks only | Local | Unverified | — | `floci-gcp@46e2a03` cloudlogging/CloudLoggingHttpController.java:50 |
| GCP | Cloud Monitoring | timeSeries / metricDescriptors / alertPolicies / uptime checks | Unverified | Auth off by default; NOT in enforce scope | None | Local | Unverified | — | `floci-gcp@46e2a03` cloudmonitoring/CloudMonitoringHttpController.java:122 |
| GCP | Cloud Run | services / revisions / jobs / executions | Fully | Auth off by default; enforce covers Cloud Run | enforce only (invoker) | Docker socket; ingress proxy | Container | google ~>7.36 suite | `floci-gcp@46e2a03` cloudrun/CloudRunController.java:115 |
| GCP | GKE | clusters (real k3s) / node pools | Partially | Auth off by default; NOT in enforce scope | None | Docker socket | Container | — | `floci-gcp@46e2a03` gke/GkeClusterManager.java:37 |
| GCP | Cloud Tasks | CreateQueue / CreateTask | Partially | Auth off by default; NOT in enforce scope | None | Local | Stored | — | `floci-gcp@46e2a03` tasks/CloudTasksController.java:5 |
| GCP | Cloud Tasks | Dispatch to HTTP target / RunTask | Unsupported | — | — | Never dispatched; RunTask only increments dispatchCount | — | — | `floci-gcp@46e2a03` tasks/CloudTasksController.java:18; tasks/StoredTask.java:14 |
| GCP | Cloud Scheduler | CreateJob / RunJob / PauseJob, HTTP + Pub/Sub targets, OIDC token | Fully | Auth off by default; enforce covers Scheduler | enforce only | Outbound to targets | Unverified | — | `floci-gcp@46e2a03` scheduler/ScheduleDispatcher.java:25; `floci-gcp@46e2a03` scheduler/ScheduleInvoker.java:126 |

## Azure

| Cloud | Service | Operation(s) | Status | Auth | Authz | Network | Persistence | IaC (OpenTofu) | Source refs |
|---|---|---|---|---|---|---|---|---|---|
| Azure | Blob Storage | Put/Get/Delete/List blob, block blobs (PutBlock/PutBlockList) | Fully | Any token accepted unless strict parity | Role assignments stored, NOT enforced | Local HTTP(S) | Unverified | azurerm >=4 suite (needs TLS on) | `floci-az@6034a75` blob/BlobServiceHandler.java:397 |
| Azure | Blob Storage | Blob versioning (versionid) | Unsupported | — | — | — | Returns NotImplemented | — | `floci-az@6034a75` blob/BlobServiceHandler.java:4080-4081; floci-io/floci-az#991 → use Azurite 3.38.0 |
| Azure | Blob Storage | Immutability policies / legal hold | Unsupported | — | — | — | Missing (issue #988) | — | floci-io/floci-az#988; `floci-az@6034a75` blob/BlobServiceHandler.java:738 |
| Azure | Blob Storage | SAS / shared key validation | Partially | Validated only in `strict` parity mode | — | Local | n/a | — | `floci-az@6034a75` blob/BlobAccessGate.java:30-31 |
| Azure | Blob Storage | Soft delete / snapshots / leases | Unverified | Any token accepted unless strict parity | — | Local | Unverified | — | `floci-az@6034a75` blob/BlobServiceHandler.java:979; `floci-az@6034a75` blob/BlobAccessGate.java:41 |
| Azure | PostgreSQL Flexible Server | flexibleServers / databases / firewallRules / configurations / administrators | Fully | Postgres password; no TLS in stock image (PostgresConnectionInfo.java:16) | RBAC not enforced | Docker socket | Container | azurerm >=4 suite | `floci-az@6034a75` postgres/PostgresArmSurface.java:39 |
| Azure | PostgreSQL Flexible Server | Backups / PITR / Entra auth | Unverified | — | — | — | No `backups` string in postgres package | — | grep of `floci-az@6034a75` postgres/ |
| Azure | Service Bus | queues / topics / subscriptions / rules (ARM) | Partially | Any token accepted unless strict parity | Not enforced | Local | Stub by default (`mocked: true`) | azurerm >=4 suite | `floci-az@6034a75` servicebus/ServiceBusArmService.java:74 |
| Azure | Service Bus | Real messaging, DLQ, sessions (Artemis sidecar) | Partially | Artemis sidecar has no auth | — | Sidecar network | Unverified | — | `floci-az@6034a75` servicebus/ArtemisManagementAccess.java:7; `floci-az@6034a75` servicebus/ServiceBusArmService.java:638 |
| Azure | Event Hubs | eventhubs / consumer groups / partitions / capture | Unverified | Any token accepted unless strict parity | Not enforced | Artemis-backed (ArtemisConfigGenerator) | Unverified | — | `floci-az@6034a75` eventhub/EventHubArmModels.java:82 |
| Azure | Key Vault | secrets / keys / encrypt / decrypt / wrapkey / rotate | Fully | Any token accepted unless strict parity | Access policies recorded NOT enforced; RBAC flag stored | Local HTTPS | Unverified | azurerm >=4 suite | `floci-az@6034a75` keyvault/KeyVaultHandler.java:349; `floci-az@6034a75` keyvault/KeyVaultHandler.java:333 |
| Azure | Key Vault | Soft delete / purge / recover | Partially | — | — | — | Recreated vault after purge serves OLD secrets (issue #1085) | — | floci-io/floci-az#1085; `floci-az@6034a75` keyvault/KeyVaultArmService.java:62 |
| Azure | Managed Identity | User-assigned identities, federated credentials, IMDS token endpoint | Fully | IMDS issues tokens | — | IMDS on emulator port (not 169.254.169.254 unless routed) | n/a | azurerm >=4 suite | `floci-az@6034a75` managedidentity/ManagedIdentityHandler.java:42 |
| Azure | Entra ID | oauth2/v2.0/token (client_credentials, federated), JWKS, OIDC discovery — real RS256 | Fully | Real signed tokens | App roles modelled (AppRoleAssignments) | Local | n/a | — | `floci-az@6034a75` entra/EntraServiceHandler.java:19; `floci-az@6034a75` entra/FederatedCredentialAuthenticator.java:91 |
| Azure | Entra ID | Conditional Access / MFA / tenant-wide consent | Requires real-cloud | — | — | — | — | — | Not emulatable |
| Azure | Container Apps | managedEnvironments / containerApps / revisions / ingress | Unverified | Any token accepted unless strict parity | Not enforced | Docker socket; ingress proxy | Container | — | `floci-az@6034a75` containerapps/ContainerAppIngressProxy.java:22 |
| Azure | Container Apps | Jobs | Unverified | — | — | — | No `jobs` string in containerapps package | — | grep of `floci-az@6034a75` containerapps/ |
| Azure | AKS | managedClusters (k3s) / agentPools / user credentials / OIDC issuer + workload identity | Unverified | Any token accepted unless strict parity | Not enforced | Docker socket | Container | — | `floci-az@6034a75` aks/AksHandler.java:208 |
| Azure | Azure Monitor | diagnosticSettings / metricAlerts / actionGroups / activity log export | Unverified | Any token accepted unless strict parity | Not enforced | Local | Unverified | — | `floci-az@6034a75` monitor/DiagnosticSettings.java:19 |
| Azure | Azure Policy | Definitions / assignments; deny, append, audit on writes | Fully | Any token accepted unless strict parity | Policy effects enforced on ARM writes | Local | Unverified | — | `floci-az@6034a75` policy/PolicyHandler.java:91; `floci-az@6034a75` policy/PolicyHandler.java:44 |
| Azure | Azure Policy | modify / deployIfNotExists effects | Unverified | — | — | — | — | — | `floci-az@6034a75` policy/PolicyEngine.java:33 |
| Azure | Authorization (RBAC) | roleAssignments / roleDefinitions | Partially | — | Stored, NOT enforced | Local | Unverified | azurerm >=4 suite | `floci-az@6034a75` authorization/AuthorizationArmSurface.java:57 |

## IaC limitations (OpenTofu)

- All three repos ship `compatibility-tests/compat-opentofu` suites (AWS provider `~> 5.0`, google `~> 7.36`, azurerm `>= 4`). They were **not run** with OpenTofu 1.13.14, so that pairing is Unverified.
- floci-az needs TLS enabled for the azurerm provider.
- Emulator and real-cloud tfvars/backends must be kept separate. Real `apply` needs approval (spec).

## Open issues referenced

floci-gcp #969 (credential-less requests in enforce mode), #973 (GKE Workload Identity metadata server), #1104 (Cloud SQL operations.list leaks across projects). floci-az #988 (immutability), #991 (blob versioning), #1085 (purged vault serves old secrets).
