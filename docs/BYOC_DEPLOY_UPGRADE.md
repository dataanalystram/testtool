# BYOC deployment and upgrade procedure

**Status:** procedure verified on emulators only (Stage B job `tofu-apply-emulators`, step
"deploy v1, write data, migrate, upgrade to v2"). Nothing here has been run against a real cloud
account; real-cloud execution is a separate, owner-authorised release gate
([CLOUD_VALIDATION_RUNBOOK.md](CLOUD_VALIDATION_RUNBOOK.md)).

## Planes and who may change what

| Stack | Plane | Applied by | Credentials | Contents |
|---|---|---|---|---|
| bootstrap (`infrastructure/tofu/gcp-sandbox-bootstrap`) | data-plane account, trust layer | the customer / account owner, once | their own short-lived user credentials (`gcloud auth application-default login`) | APIs, Workload Identity Federation, deployer / planner / runtime service accounts and roles, org-policy guardrails, VPC-SC perimeter (dry run), budget + kill switch |
| deploy (`infrastructure/tofu/gcp-sandbox-deploy`, `aws-tenant-storage`, `gcp-tenant-data`) | data plane | approval-gated CI (`.github/workflows/gcp-sandbox.yml`, GitHub environment with required reviewer) | GitHub OIDC -> Workload Identity Federation -> short-lived token (15-30 min) for the deployer SA; no keys anywhere | VPC, firewall, buckets, KMS keys, queues, secrets per tenant |
| control plane | control plane | Axiom operations | its own identity, never the customer's | fleet view built from `ControlPlaneReport`s only |

The deployer identity cannot modify the bootstrap stack (it holds no IAM-admin, WIF-admin or
org-policy roles), so a compromised pipeline cannot widen its own access.

## What crosses the boundary

Only a `ControlPlaneReport` (`crates/cloud/src/byoc.rs`) leaves the data plane: a flat JSON
object with allowlisted keys (`deployment_id`, `tenant_id`, `provider`, `region`, `component`,
`check_id`, `version`, `schema_version`, `status`, counts, `latency_ms`, SHA-256 digests,
`observed_at`) and narrow typed values, at most 4 KiB. Unknown keys, nested values, free text,
base64 and long strings are refused (unit + property tests in `crates/cloud/tests/byoc_profile.rs`;
the emulator scenario `BYOC-CP-01/02` in `tests/cloud-e2e/tests/byoc_portability.rs` checks that
plaintext, ciphertext, secret values, object keys and key ids never appear in a report on AWS,
GCP and Azure emulators). Tenant data, keys and secrets stay in the customer account; the
customer holds the KMS keys.

## Credential model

* Data-plane workloads: platform-issued workload identity only (GKE Workload Identity / Cloud Run
  service identity, IRSA / EKS Pod Identity, AKS Workload Identity / managed identity).
* CI: OIDC federation, token lifetime <= 1 h (`check_token_lifetime`), bound to one repository id,
  one GitHub environment and the main branch.
* Never: service-account key files, IAM user access keys, client secrets, storage account keys.
  BYOC profiles refuse them at startup (`axiom_config::AppConfig`, codes `static_credential` /
  `dummy_credential`; tests `byoc_profiles_refuse_static_cloud_keys`,
  `byoc_profiles_refuse_emulator_dummy_credentials`).
* Emulator clients use anonymous / dummy credentials against loopback endpoints only and never
  consult a metadata server (`GCP-META-01` in Stage B; endpoint-spoofing parity table
  `SPOOF-01..19` for AWS, GCP and Azure).

## First deployment

1. Owner creates the project / account and applies the bootstrap stack with their own
   credentials; records the outputs (WIF provider, deployer, planner, runtime SA) as GitHub
   environment variables.
2. Dispatch the deploy workflow: plan runs as the read-only planner; the reviewer approves the
   GitHub environment; apply runs the reviewed plan file only, as the deployer.
3. Run database migrations (sqlx, forward-only, fresh connection as the migration role), then
   start the application with the `byoc-<cloud>` profile. The startup guard refuses emulator
   endpoints, dummy and static credentials.
4. Verify: health report reaches the control plane; the provider contract suite (Stage D,
   real cloud, owner-authorised) passes for this account.

## Upgrade (release vN -> vN+1)

1. **Plan vN+1** against the live state. The plan must contain **no delete or replace** of a
   data-bearing resource (bucket, KMS key, queue, secret, database). A plan that does is
   rejected and redesigned (e.g. `moved` blocks, new resource beside the old one plus a data
   migration).
2. **Migrate** data / schema with the vN infrastructure still in place (expand step; the old
   release keeps working).
3. **Apply vN+1** from the reviewed plan file.
4. **Verify**: data written before the upgrade reads back byte-identical; key ids and bucket
   names unchanged; the new release's feature is present; versioning / encryption settings kept.
5. **Contract** step (remove what vN needed) only in a later release.

Emulator proof (Floci AWS, `tests/tofu-emulators/aws-upgrade` + `.github/scripts/tofu_upgrade_emulator.sh`):
`UPG-01` apply v1, `UPG-02/03` write a record and enqueue an event, `UPG-04` migrate (copy into
the v2 layout), `UPG-05` v2 plan deletes nothing, `UPG-06` apply v2, `UPG-07/08` original and
migrated record byte-identical, `UPG-09` same bucket and KMS key, `UPG-10` queued event survives,
`UPG-11` v2 dead-letter queue present, `UPG-12` versioning still enabled, `UPG-13/14` destroy and
empty state. Emulators do not prove IAM, KMS custody or provider-side replacement semantics for
every attribute; Stage C repeats the plan check against real state.

## Rollback

Infrastructure: re-apply the vN plan (only valid while vN+1 made additive changes). Data:
restore from object versions / database PITR. Keys are never rolled back or recreated.

## Web tier security headers (deployment requirement)

The web app (`apps/web`) must be served with these as **HTTP response headers** set by the
serving tier (ingress, CDN or static server), not only as `<meta>` tags, because
`frame-ancestors` is ignored in a `<meta>` CSP:

* `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'`
  (plus the `connect-src` origins of the API and the identity provider for that deployment);
* `X-Frame-Options: DENY` (legacy browsers), `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`.

The frontend workstream owns the exact policy values; the deployment stacks must set them.
