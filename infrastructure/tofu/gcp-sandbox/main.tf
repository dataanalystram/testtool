# Wigmore Axiom GCP SANDBOX (docs/GCP_SANDBOX_PLAN.md).
#
# STATUS: validate-only. CI runs `tofu validate`, checkov and trivy on this directory. It has
# NEVER been applied, and must not be until the owner authorises real-cloud execution (directive
# §3, §9). The only path to apply is the approval-gated workflow .github/workflows/gcp-sandbox.yml
# (GitHub environment `gcp-sandbox` with a required reviewer), which is disabled by default.
#
# What it sets up for a short-lived sandbox project in europe-west1 (Belgium):
#   * Workload Identity Federation for GitHub Actions OIDC (no service-account keys), bound to
#     ONE repository id + ONE GitHub environment;
#   * least-privilege service accounts: a deployer (impersonated by CI) and a runtime identity
#     that only receives resource-level roles on its tenant's resources;
#   * a custom VPC with no default network, deny-all firewall, Private Google Access, flow logs,
#     and an optional VPC Service Controls perimeter (needs an org access policy: owner decision);
#   * org-policy guardrails at project level: resource locations, no SA keys, public access
#     prevention, uniform bucket access, no external IPs, no default-SA grants;
#   * a billing budget with alert thresholds and a Pub/Sub kill-switch topic;
#   * TTL labels (expires-at) on everything for the scheduled cleanup job.

terraform {
  required_version = ">= 1.13.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.36"
    }
  }
  # State: a CMEK-encrypted, versioned GCS bucket in the sandbox project, created by the owner
  # before the first authorised apply (docs/GCP_SANDBOX_PLAN.md). Partial config: the bucket is
  # supplied only by the approval-gated workflow (`-backend-config=bucket=...`); CI validation
  # runs `tofu init -backend=false`.
  backend "gcs" {
    prefix = "axiom-sandbox"
  }
}

variable "project_id" {
  description = "Sandbox project id (created by the owner; Wigmore organisation, sandbox folder)."
  type        = string
}

variable "billing_account" {
  description = "Billing account id that pays for the sandbox (owner provides)."
  type        = string
}

variable "region" {
  description = "Primary region. Only europe-west1 (St. Ghislain, Belgium) is approved."
  type        = string
  default     = "europe-west1"
  validation {
    condition     = var.region == "europe-west1"
    error_message = "Only europe-west1 is approved for Wigmore-managed data."
  }
}

variable "dr_region" {
  description = "Disaster-recovery region. OPEN owner/counsel decision; must stay null until decided."
  type        = string
  default     = null
  validation {
    condition     = var.dr_region == null
    error_message = "The DR region has not been approved yet (owner/counsel decision)."
  }
}

variable "github_repository" {
  description = "owner/repo allowed to federate. The trust condition below pins this literal so a tfvars override cannot widen it; moving the repo (e.g. to a Wigmore org) is a reviewed code change."
  type        = string
  default     = "dataanalystram/testtool"
  validation {
    condition     = var.github_repository == "dataanalystram/testtool"
    error_message = "The federated repository is pinned in the WIF attribute_condition; change both in code review."
  }
}

variable "github_repository_id" {
  description = "Numeric GitHub repository id (immutable; protects against repo rename/transfer squatting)."
  type        = string
}

variable "github_environment" {
  description = "GitHub environment whose jobs may impersonate the deployer (has a required reviewer)."
  type        = string
  default     = "gcp-sandbox"
  validation {
    condition     = var.github_environment == "gcp-sandbox"
    error_message = "Pinned in the WIF attribute_condition; change both in code review."
  }
}

variable "github_plan_environment" {
  description = "GitHub environment whose jobs may impersonate the read-only planner."
  type        = string
  default     = "gcp-sandbox-plan"
  validation {
    condition     = var.github_plan_environment == "gcp-sandbox-plan"
    error_message = "Pinned in the WIF attribute_condition; change both in code review."
  }
}

variable "budget_amount" {
  description = "Monthly budget in the billing account currency."
  type        = number
  default     = 50
}

variable "budget_notification_channels" {
  description = "Cloud Monitoring notification channel ids for budget alerts (owner provides)."
  type        = list(string)
  default     = []
}

variable "expires_at" {
  description = "Sandbox expiry as YYYY-MM-DD; the scheduled cleanup destroys everything after it."
  type        = string
  validation {
    condition     = can(regex("^20[0-9]{2}-[01][0-9]-[0-3][0-9]$", var.expires_at))
    error_message = "expires_at must be YYYY-MM-DD."
  }
}

variable "owner_label" {
  description = "Accountable owner (label-safe, e.g. ram-somaraju)."
  type        = string
}

variable "access_policy_id" {
  description = "Access Context Manager policy id for VPC Service Controls (null = no perimeter yet)."
  type        = string
  default     = null
}

variable "sandbox_tenants" {
  description = "Synthetic tenant slugs to provision (synthetic data only)."
  type        = set(string)
  default     = ["sandbox-a"]
}

provider "google" {
  project = var.project_id
  region  = var.region
  default_labels = {
    "environment" = "sandbox"
    "system"      = "wigmore-axiom"
    "owner"       = var.owner_label
    "expires-at"  = var.expires_at
    "managed-by"  = "opentofu"
  }
}

data "google_project" "this" {
  project_id = var.project_id
}

locals {
  apis = toset([
    "iam.googleapis.com", "iamcredentials.googleapis.com", "sts.googleapis.com",
    "cloudkms.googleapis.com", "secretmanager.googleapis.com", "storage.googleapis.com",
    "pubsub.googleapis.com", "compute.googleapis.com", "billingbudgets.googleapis.com",
    "orgpolicy.googleapis.com", "logging.googleapis.com", "monitoring.googleapis.com",
  ])
  github_principal      = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repo_env/${var.github_repository_id}:${var.github_environment}"
  github_plan_principal = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repo_env/${var.github_repository_id}:${var.github_plan_environment}"
}

resource "google_project_service" "apis" {
  for_each           = local.apis
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# ---------------------------------------------------------------- Workload Identity Federation

resource "google_iam_workload_identity_pool" "github" {
  project                   = var.project_id
  workload_identity_pool_id = "github-actions"
  display_name              = "GitHub Actions (axiom sandbox)"
  description               = "OIDC federation for ${var.github_repository}; short-lived tokens only"
  depends_on                = [google_project_service.apis]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc"
  display_name                       = "GitHub OIDC"
  attribute_mapping = {
    "google.subject"          = "assertion.sub"
    "attribute.repository"    = "assertion.repository"
    "attribute.repository_id" = "assertion.repository_id"
    "attribute.environment"   = "assertion.environment"
    "attribute.ref"           = "assertion.ref"
    "attribute.repo_env"      = "assertion.repository_id + ':' + assertion.environment"
  }
  # Three independent bindings, all required:
  #  * sub pins owner/repo AND the GitHub environment (default sub format for environment jobs is
  #    `repo:<owner>/<repo>:environment:<env>`; the repo must not customise its OIDC sub template);
  #  * repository_id pins the immutable numeric id (defeats rename/transfer squatting of the name);
  #  * ref pins the default branch.
  # Only the approval-gated deploy environment and the read-only plan environment can federate.
  attribute_condition = "(assertion.sub == 'repo:dataanalystram/testtool:environment:gcp-sandbox' || assertion.sub == 'repo:dataanalystram/testtool:environment:gcp-sandbox-plan') && assertion.repository_id == '${var.github_repository_id}' && assertion.ref == 'refs/heads/main'"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

# ---------------------------------------------------------------- service accounts

resource "google_service_account" "deployer" {
  project      = var.project_id
  account_id   = "axiom-sandbox-deployer"
  display_name = "Axiom sandbox deployer (OpenTofu via GitHub OIDC)"
}

resource "google_service_account" "planner" {
  project      = var.project_id
  account_id   = "axiom-sandbox-planner"
  display_name = "Axiom sandbox planner (read-only, tofu plan via GitHub OIDC)"
}

resource "google_service_account" "runtime" {
  project      = var.project_id
  account_id   = "axiom-sandbox-runtime"
  display_name = "Axiom sandbox runtime (Workload Identity)"
}

# CI may impersonate ONLY the deployer, ONLY from the protected environment.
resource "google_service_account_iam_member" "deployer_wif" {
  service_account_id = google_service_account.deployer.name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.github_principal
}

resource "google_service_account_iam_member" "planner_wif" {
  service_account_id = google_service_account.planner.name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.github_plan_principal
}

# Planner: read-only, predefined per-service viewer roles only (no basic roles/viewer, which
# CKV_GCP_117 flags and which also reads far more than tofu plan needs). Read access to the
# state bucket, the billing budget (billing-account scope) and the VPC-SC perimeter
# (organisation scope) is granted by the owner bootstrap, outside this stack.
resource "google_project_iam_member" "planner" {
  for_each = toset([
    "roles/iam.securityReviewer",
    "roles/iam.serviceAccountViewer",
    "roles/iam.workloadIdentityPoolViewer",
    "roles/serviceusage.serviceUsageViewer",
    "roles/cloudkms.viewer",
    "roles/secretmanager.viewer",
    "roles/pubsub.viewer",
    "roles/storage.bucketViewer",
    "roles/compute.networkViewer",
    "roles/orgpolicy.policyViewer",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.planner.email}"
}

# Deployer: the narrowest predefined roles that can manage this stack. No Owner/Editor, no
# project-level serviceAccountUser, no key-creation rights.
resource "google_project_iam_member" "deployer" {
  for_each = toset([
    "roles/cloudkms.admin",
    "roles/secretmanager.admin",
    "roles/storage.admin",
    "roles/pubsub.admin",
    "roles/compute.networkAdmin",
    "roles/compute.securityAdmin",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.deployer.email}"
}

# ---------------------------------------------------------------- network

resource "google_compute_network" "vpc" {
  project                 = var.project_id
  name                    = "axiom-sandbox"
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "workloads" {
  project                  = var.project_id
  name                     = "axiom-sandbox-${var.region}"
  region                   = var.region
  network                  = google_compute_network.vpc.id
  ip_cidr_range            = "10.20.0.0/24"
  private_ip_google_access = true

  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 1.0
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_firewall" "deny_all_ingress" {
  project   = var.project_id
  name      = "axiom-sandbox-deny-all-ingress"
  network   = google_compute_network.vpc.id
  direction = "INGRESS"
  priority  = 65534
  deny {
    protocol = "all"
  }
  source_ranges = ["0.0.0.0/0"]
  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_firewall" "deny_all_egress" {
  project            = var.project_id
  name               = "axiom-sandbox-deny-all-egress"
  network            = google_compute_network.vpc.id
  direction          = "EGRESS"
  priority           = 65534
  destination_ranges = ["0.0.0.0/0"]
  deny {
    protocol = "all"
  }
  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# Google APIs only via restricted.googleapis.com (VPC-SC compatible VIP).
resource "google_compute_firewall" "allow_restricted_google_apis" {
  project            = var.project_id
  name               = "axiom-sandbox-allow-restricted-apis"
  network            = google_compute_network.vpc.id
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = ["199.36.153.4/30"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_access_context_manager_service_perimeter" "sandbox" {
  count          = var.access_policy_id == null ? 0 : 1
  parent         = "accessPolicies/${var.access_policy_id}"
  name           = "accessPolicies/${var.access_policy_id}/servicePerimeters/axiom_sandbox"
  title          = "axiom_sandbox"
  perimeter_type = "PERIMETER_TYPE_REGULAR"
  # Dry-run first: violations are logged, not enforced, until the owner promotes the spec.
  use_explicit_dry_run_spec = true
  spec {
    resources = ["projects/${data.google_project.this.number}"]
    restricted_services = [
      "storage.googleapis.com", "secretmanager.googleapis.com",
      "cloudkms.googleapis.com", "pubsub.googleapis.com",
    ]
  }
}

# ---------------------------------------------------------------- org-policy guardrails

resource "google_org_policy_policy" "resource_locations" {
  name   = "projects/${var.project_id}/policies/gcp.resourceLocations"
  parent = "projects/${var.project_id}"
  spec {
    rules {
      values {
        allowed_values = ["in:europe-west1-locations"]
      }
    }
  }
  depends_on = [google_project_service.apis]
}

resource "google_org_policy_policy" "boolean" {
  for_each = toset([
    "iam.disableServiceAccountKeyCreation",
    "iam.disableServiceAccountKeyUpload",
    "iam.automaticIamGrantsForDefaultServiceAccounts",
    "storage.publicAccessPrevention",
    "storage.uniformBucketLevelAccess",
    "compute.skipDefaultNetworkCreation",
    "compute.requireOsLogin",
  ])
  name   = "projects/${var.project_id}/policies/${each.value}"
  parent = "projects/${var.project_id}"
  spec {
    rules {
      enforce = "TRUE"
    }
  }
  depends_on = [google_project_service.apis]
}

resource "google_org_policy_policy" "no_external_ip" {
  name   = "projects/${var.project_id}/policies/compute.vmExternalIpAccess"
  parent = "projects/${var.project_id}"
  spec {
    rules {
      deny_all = "TRUE"
    }
  }
  depends_on = [google_project_service.apis]
}

# ---------------------------------------------------------------- budget + kill switch

resource "google_pubsub_topic" "budget_alerts" {
  #checkov:skip=CKV_GCP_83:Budget notifications carry no customer data; Google-managed encryption.
  project = var.project_id
  name    = "axiom-sandbox-budget-alerts"
  message_storage_policy {
    allowed_persistence_regions = [var.region]
  }
}

resource "google_billing_budget" "sandbox" {
  billing_account = var.billing_account
  display_name    = "axiom-sandbox-${var.project_id}"

  budget_filter {
    projects               = ["projects/${data.google_project.this.number}"]
    credit_types_treatment = "EXCLUDE_ALL_CREDITS"
  }

  amount {
    specified_amount {
      units = tostring(var.budget_amount)
    }
  }

  threshold_rules {
    threshold_percent = 0.5
  }
  threshold_rules {
    threshold_percent = 0.9
  }
  threshold_rules {
    threshold_percent = 1.0
  }
  threshold_rules {
    threshold_percent = 1.0
    spend_basis       = "FORECASTED_SPEND"
  }

  all_updates_rule {
    pubsub_topic                     = google_pubsub_topic.budget_alerts.id
    monitoring_notification_channels = var.budget_notification_channels
    disable_default_iam_recipients   = false
  }
}

# ---------------------------------------------------------------- tenants (synthetic data only)

resource "google_storage_bucket" "access_logs" {
  #checkov:skip=CKV_GCP_62:This is the usage-log sink itself.
  #checkov:skip=CKV_GCP_78:Log sink objects are write-once and expire by lifecycle; versioning adds nothing.
  project                     = var.project_id
  name                        = "axiom-sandbox-${substr(md5(var.project_id), 0, 8)}-access-logs"
  location                    = upper(var.region)
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true

  lifecycle_rule {
    condition {
      age = 30
    }
    action {
      type = "Delete"
    }
  }
}

module "tenant" {
  source                  = "../gcp-tenant-data"
  for_each                = var.sandbox_tenants
  project_id              = var.project_id
  tenant_slug             = each.value
  region                  = var.region
  runtime_service_account = google_service_account.runtime.email
  access_log_bucket       = google_storage_bucket.access_logs.name
  force_destroy           = true
  labels                  = { "expires-at" = var.expires_at }
  depends_on              = [google_project_service.apis]
}

output "workload_identity_provider" {
  description = "Value for google-github-actions/auth `workload_identity_provider`."
  value       = google_iam_workload_identity_pool_provider.github.name
}

output "deployer_service_account" {
  value = google_service_account.deployer.email
}

output "planner_service_account" {
  value = google_service_account.planner.email
}

output "runtime_service_account" {
  value = google_service_account.runtime.email
}

output "tenants" {
  value = { for k, m in module.tenant : k => { bucket = m.bucket, kms_key = m.kms_key, topic = m.topic } }
}
