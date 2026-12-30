# BYOC architecture (target, M0 draft)

**Status:** reference design. Only a static OpenTofu module (`infrastructure/tofu/aws-tenant-storage`)
exists; it passes `tofu validate` and checkov in CI. Nothing has been applied to any cloud account.
Real-cloud validation needs the owner's approval ([CLOUD_VALIDATION_RUNBOOK.md](CLOUD_VALIDATION_RUNBOOK.md)).

## Deployment models

| Model | Data plane | Control plane | Tenant mode |
|-------|-----------|---------------|-------------|
| SaaS pooled | Wigmore account | Wigmore | pooled (shared DB, RLS) |
| SaaS silo | Wigmore account, dedicated DB / login / key per tenant | Wigmore | silo ([ADR-005](adr/ADR-005-TENANCY-POOLED-AND-SILO.md)) |
| BYOC | **customer** cloud account (GCP first; AWS, Azure) | Wigmore, outbound-only link | silo by construction |

The same binaries and the same contract-tested adapters run in every model
([ADR-004](adr/ADR-004-CLOUD-PORTABILITY.md)); only configuration differs.

## BYOC data plane per cloud

| Capability (trait) | GCP | AWS | Azure |
|--------------------|-----|-----|-------|
| Database | Cloud SQL for PostgreSQL 18 | RDS for PostgreSQL 18 | Azure Database for PostgreSQL Flexible Server 18 |
| ObjectStorageProvider | Cloud Storage | S3 (`crates/cloud-aws`, contract passing on Floci) | Blob Storage |
| SecretProvider | Secret Manager | Secrets Manager (`crates/cloud-aws`) | Key Vault secrets |
| EncryptionKeyProvider | Cloud KMS (CMEK) | KMS (`crates/cloud-aws`) | Key Vault keys |
| MessageQueueProvider | Pub/Sub | SQS (`crates/cloud-aws`) | Service Bus |
| WorkloadIdentityProvider | GKE Workload Identity | IRSA / EKS Pod Identity | AKS Workload Identity |
| Compute | GKE / Cloud Run | EKS | AKS |
| AuditSink | Logging bucket with retention lock | S3 Object Lock / CloudTrail Lake | immutable Blob |

GCP and Azure adapters are not written yet ([BUILD_ROADMAP.md](BUILD_ROADMAP.md)).

## Control-plane link

- Outbound-only from the customer account (no inbound ports), mutually authenticated, carrying
  deployment manifests and health / usage metadata only, never tenant business data.
- The customer holds the KMS keys; revoking them makes the data plane unreadable to Wigmore.
- Break-glass support access is time-boxed, customer-approved and audited.

## Exit and portability

Data export uses documented formats from the customer's own database and buckets. The EU Data
Act exit-timeline wording is pending counsel review (open decision).
