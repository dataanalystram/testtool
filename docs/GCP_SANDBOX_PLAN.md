# GCP sandbox deployment plan (Stage C, GCP first)

Status: **PLAN ONLY — real-cloud execution is pending owner authorisation** (directive §3, §9).
Nothing in this repository has been applied to Google Cloud. Written 30 Dec 2026.

Code this plan describes:

| Piece | Path | State today |
|---|---|---|
| Bootstrap stack, owner-applied once with the owner's own short-lived credentials (APIs, WIF, deployer/planner/runtime service accounts and roles, org policies, VPC-SC perimeter, budget + kill switch) | `infrastructure/tofu/gcp-sandbox-bootstrap/main.tf` | `tofu validate` + checkov + trivy in Stage A only |
| Deploy stack, applied only by the approval-gated workflow as the deployer SA (VPC, firewalls, access-log bucket, tenants) | `infrastructure/tofu/gcp-sandbox-deploy/main.tf` | `tofu validate` + checkov + trivy in Stage A only |
| Per-tenant data module (KMS key ring/key, CMEK bucket, Secret Manager secret, Pub/Sub topic + subscription, runtime IAM) | `infrastructure/tofu/gcp-tenant-data/main.tf` | validated in Stage A; applied to floci-gcp in Stage B (`tofu-apply-emulators`, CMEK and key IAM off — see `docs/EMULATOR_LIMITATIONS.md`) |
| Approval-gated workflow for the deploy stack only (plan → reviewed apply → TTL destroy) | `.github/workflows/gcp-sandbox.yml` | gate CLOSED: `vars.GCP_SANDBOX_AUTHORIZED` is not set |
| Adapters under test | `crates/cloud-gcp` (GCS, Secret Manager, Cloud KMS, Pub/Sub) | contract suite green against floci-gcp 0.16.0 (`docs/CLOUD_EVIDENCE.md`) |

Emulator results never count as evidence for IAM, network isolation, key custody or residency.
This plan is how those claims get real evidence.

## 1. Scope and guardrails

- **One project**, created by the owner in a provider organisation sandbox folder, with no
  production data and no customer data. Synthetic tenants only (`sandbox_tenants`, default
  `["sandbox-a"]`; add `sandbox-b` for the cross-tenant tests).
- **Region:** `europe-west1` (St. Ghislain, Belgium) only. Enforced three ways: the `region`
  variable's validation, the `gcp.resourceLocations` org policy (`in:europe-west1-locations`),
  and Pub/Sub `message_storage_policy`. The DR region is an **open owner/counsel decision**;
  `dr_region` must stay `null` (validation fails otherwise).
- **No paid resources without the owner's explicit yes.** The stack uses only low-cost
  services (KMS software keys, GCS, Secret Manager, Pub/Sub, a VPC with no VMs). No Cloud SQL,
  GKE, Cloud Run or VMs in this first pass.
- **Every resource is labelled** `environment=sandbox`, `system=axiom`,
  `owner=<owner_label>`, `expires-at=<YYYY-MM-DD>`, `managed-by=opentofu` (provider
  `default_labels`).

## 2. Identity: GitHub OIDC → Workload Identity Federation, short-lived credentials

- **No service-account keys anywhere.** Org policies `iam.disableServiceAccountKeyCreation` and
  `iam.disableServiceAccountKeyUpload` are enforced on the project.
- Pool `github-actions`, provider `github-oidc`, issuer `https://token.actions.githubusercontent.com`.
- **Trust condition** (all three required):
  - `assertion.sub` equals `repo:dataanalystram/testtool:environment:gcp-sandbox` or
    `…:environment:gcp-sandbox-plan` (pins owner/repo **and** the GitHub environment; the repo must
    keep GitHub's default OIDC `sub` template);
  - `assertion.repository_id` equals the immutable numeric repository id (defeats squatting after a
    rename or transfer);
  - `assertion.ref == 'refs/heads/main'`.
  The repo and environment names are literals in the condition; the matching variables carry
  validations, so a tfvars override cannot widen trust. Moving the repo to a provider org is a
  reviewed code change.
- **Token lifetime:** `google-github-actions/auth` with `access_token_lifetime` 900 s for plan,
  1800 s for apply/destroy. Nothing is cached between jobs.
- `iam.automaticIamGrantsForDefaultServiceAccounts` enforced (default SAs get no Editor).

## 3. Least-privilege service accounts

| SA | Who can impersonate | Roles | Never has |
|---|---|---|---|
| `axiom-sandbox-planner` | jobs in env `gcp-sandbox-plan` on `main` | per-service viewer roles only: `iam.securityReviewer`, `iam.serviceAccountViewer`, `iam.workloadIdentityPoolViewer`, `serviceusage.serviceUsageViewer`, `cloudkms.viewer`, `secretmanager.viewer`, `pubsub.viewer`, `storage.bucketViewer`, `compute.networkViewer`, `orgpolicy.policyViewer` | basic roles (`roles/viewer` was removed: CKV_GCP_117), any write |
| `axiom-sandbox-deployer` | jobs in env `gcp-sandbox` (required reviewer) on `main` | `cloudkms.admin`, `secretmanager.admin`, `storage.admin`, `pubsub.admin`, `compute.networkAdmin`, `compute.securityAdmin` | Owner/Editor, project-level `serviceAccountUser`, key creation |
| `axiom-sandbox-runtime` | the workloads under test | per tenant, granted in `gcp-tenant-data`: encrypter/decrypter on **its** key, object admin on **its** bucket, secret accessor on **its** secret, publisher/subscriber on **its** topic/subscription | project-level roles |

Read access to the state bucket, the billing budget (billing-account scope) and the VPC-SC
perimeter (organisation scope) is granted by the owner bootstrap, outside this stack.

**GSP-1 resolved (cloud/byoc-v2).** The stack is split: `gcp-sandbox-bootstrap` (APIs, WIF
pool/provider, the three SAs, project IAM, org policies, VPC-SC perimeter, budget + kill-switch
topic) is applied and destroyed once by the owner with their own short-lived credentials;
`gcp-sandbox-deploy` (VPC, firewalls, access-log bucket, tenants) is applied and TTL-destroyed by
the approval-gated workflow as the deployer, which holds no IAM-admin, WIF-admin, org-policy or
billing roles and so cannot widen its own access. The deploy stack takes the runtime SA email as
the input `runtime_service_account` (bootstrap output), set as `GCP_RUNTIME_SERVICE_ACCOUNT`.

## 4. Restricted networks

- Custom VPC `axiom-sandbox` (no auto subnets; `compute.skipDefaultNetworkCreation` enforced),
  one subnet `10.20.0.0/24` in europe-west1 with Private Google Access and full flow logs.
- Firewall: deny-all ingress and deny-all egress (priority 65534, logged); one allow rule to
  `restricted.googleapis.com` (`199.36.153.4/30`, tcp/443). `compute.vmExternalIpAccess` deny-all,
  `compute.requireOsLogin` enforced.
- **VPC Service Controls:** perimeter `axiom_sandbox` around the project restricting Storage,
  Secret Manager, Cloud KMS and Pub/Sub, created only when the owner supplies `access_policy_id`.
  It starts in **dry-run** (`use_explicit_dry_run_spec = true`): violations are logged, not
  blocked, until the owner reviews the logs and promotes it.
- DNS for `*.googleapis.com` → restricted VIP is still to add (private zone) — part of GSP-2.

## 5. Budget, quotas and resource limits

- `google_billing_budget` on the project, default **50** (billing-account currency), credits
  excluded, alerts at 50 %, 90 %, 100 % actual and 100 % forecast, to Pub/Sub topic
  `axiom-sandbox-budget-alerts` and the owner's Monitoring channels.
- **Kill switch (GSP-3, not built yet):** a subscriber on the budget topic that, at 100 %, disables
  billing on the project or triggers the TTL destroy. Until it exists, the budget only alerts; it
  does not cap spend.
- **Quotas:** the owner sets project quota overrides before the first apply (owner action; not
  manageable from this stack without `serviceusage.quotaAdmin`): Compute CPUs 0, external IPs 0,
  GCS/Pub/Sub/KMS defaults. No VMs are created in this pass.
- Bucket lifecycle: access-log bucket deletes objects after 30 days; tenant buckets are
  `force_destroy = true` in the sandbox only.

## 6. Automated cleanup (TTL)

- `expires_at` (YYYY-MM-DD, required) is stamped on every resource as the `expires-at` label.
- `gcp-sandbox.yml` runs daily at 05:17 UTC; when today is after `vars.GCP_SANDBOX_EXPIRES_AT`
  it runs `tofu destroy` as the deployer, **behind the same `gcp-sandbox` environment approval**.
  (Owner decision: keep destroy approval-gated, or allow unattended destroy via a separate
  environment without reviewers. Recommended: unattended destroy, because cleanup failing open
  costs money.)
- After destroy, the run must list remaining labelled resources (Cloud Asset Inventory search on
  `labels.system=axiom`, the label value of the split stacks) and fail if any remain (open item, not yet implemented).

## 7. Explicit deployment approval

Nothing reaches Google Cloud until **all** of these hold:

1. Owner sets repository variable `GCP_SANDBOX_AUTHORIZED=true` (not set today).
2. Owner creates GitHub environments `gcp-sandbox-plan` and `gcp-sandbox`; `gcp-sandbox` has a
   named required reviewer and "prevent self-review", deployment branch `main` only.
3. Owner creates the project, billing link, state bucket (CMEK, versioned, europe-west1) and runs
   `infrastructure/tofu/gcp-sandbox-bootstrap` (GSP-1), then sets `GCP_WIF_PROVIDER`, `GCP_PLAN_SERVICE_ACCOUNT`,
   `GCP_DEPLOYER_SERVICE_ACCOUNT`, `GCP_RUNTIME_SERVICE_ACCOUNT`, `GCP_SANDBOX_PROJECT`,
   `GCP_SANDBOX_STATE_BUCKET`, `GCP_SANDBOX_EXPIRES_AT`, `GCP_SANDBOX_OWNER` as environment variables.
4. A run is started by `workflow_dispatch` on `main`. The plan job (read-only SA) uploads the
   plan; the apply job waits for the reviewer and applies **only that saved plan**.

## 8. Stage C test list (what the sandbox must prove)

Each result is an evidence record with `target = real`. A check counts only when it has run.

| ID | Check | Controls |
|---|---|---|
| C-GCP-01 | Shared provider contract suite (`crates/cloud/src/contract.rs`) green against real GCS, Secret Manager, Cloud KMS, Pub/Sub with the runtime SA | AX-CLD-002 |
| C-GCP-02 | Runtime SA for tenant A is **denied** on tenant B's bucket, secret, key and subscription (403) | AX-TEN-006, AX-IAM-006, AX-SEC-003 |
| C-GCP-03 | Planner SA cannot write anything; deployer cannot create SA keys, change IAM or org policy | AX-IAM-010, AX-CLD-008 |
| C-GCP-04 | WIF rejects tokens from another repo, another environment, a non-`main` ref, and a fork PR | AX-IAM-002 |
| C-GCP-05 | CMEK in force on bucket, secret and topic; disabling the key version makes reads fail; re-enable restores | AX-CRY-002, AX-CRY-003 |
| C-GCP-06 | KMS rotation schedule present; key IAM limited to the tenant's runtime SA + service agents | AX-CRY-004 |
| C-GCP-07 | Residency: every resource, bucket, secret replica and topic storage is in europe-west1 (Asset Inventory) | AX-CLD-006, AX-CLD-010 |
| C-GCP-08 | Org policies effective: SA key creation refused; public bucket refused; non-EU location refused | AX-CLD-008 |
| C-GCP-09 | Network: no external IPs possible; egress outside restricted VIP is dropped (firewall logs); VPC-SC dry-run logs show expected violations only | AX-NET-001..003 |
| C-GCP-10 | Pub/Sub real timing: redelivery after ack deadline (10 s minimum), at-least-once, dedupe by event id | AX-CLD-002, AX-BCDR-007 |
| C-GCP-11 | Budget alert message arrives on the topic (test threshold); kill switch works once built | AX-CLD-008 |
| C-GCP-12 | TTL destroy leaves zero labelled resources | AX-CLD-008 |
| C-GCP-13 | Audit: Cloud Audit Logs record every secret access and KMS use by the runtime SA | AX-SEC-003, AX-LOG-004 |

## 9. Open items and owner decisions

| ID | Item | Owner |
|---|---|---|
| GSP-1 | Split bootstrap vs workload stacks (deployer cannot manage IAM/org policy/budget) | **done** in engineering (cloud/byoc-v2); owner bootstrap pending authorisation |
| GSP-2 | Private DNS zone for restricted.googleapis.com; promote VPC-SC from dry-run | engineering + owner |
| GSP-3 | Budget kill switch (disable billing or trigger destroy at 100 %) | engineering; owner approves the action |
| D-1 | Authorise Stage C at all; budget amount; sandbox project and billing account | owner |
| D-2 | TTL destroy unattended or approval-gated | owner |
| D-3 | DR region (currently none; must stay null) | owner + counsel |
| D-4 | Repo ownership move to a provider org (changes the WIF literal) and branch protection on `main` | The provider's owner |
