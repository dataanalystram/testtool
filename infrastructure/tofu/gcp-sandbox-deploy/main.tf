# Axiom GCP SANDBOX - DEPLOY stack (docs/GCP_SANDBOX_PLAN.md).
#
# STATUS: validate-only. CI runs `tofu validate`, checkov and trivy on this directory. It has
# NEVER been applied. The only path to apply is the approval-gated workflow
# .github/workflows/gcp-sandbox.yml (GitHub environment `gcp-sandbox`, required reviewer),
# impersonating the deployer service account created by ../gcp-sandbox-bootstrap through
# Workload Identity Federation (short-lived token, no keys). Disabled by default.
#
# Holds only workload resources: custom VPC (no default network, deny-all firewall, Private
# Google Access, flow logs), the access-log bucket and per-tenant data resources (synthetic data
# only). IAM, federation, org policy and billing live in the bootstrap stack, which this
# identity cannot modify. Applying vN then vN+1 of this stack is the upgrade path
# (docs/BYOC_DEPLOY_UPGRADE.md).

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
    prefix = "axiom-sandbox/deploy"
  }
}

variable "project_id" {
  description = "Sandbox project id (created by the owner in the organisation sandbox folder)."
  type        = string
}

variable "region" {
  description = "Primary region. Only europe-west1 (St. Ghislain, Belgium) is approved."
  type        = string
  default     = "europe-west1"
  validation {
    condition     = var.region == "europe-west1"
    error_message = "Only europe-west1 is approved for Axiom-managed data."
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

variable "expires_at" {
  description = "Sandbox expiry as YYYY-MM-DD; the scheduled cleanup destroys everything after it."
  type        = string
  validation {
    condition     = can(regex("^20[0-9]{2}-[01][0-9]-[0-3][0-9]$", var.expires_at))
    error_message = "expires_at must be YYYY-MM-DD."
  }
}

variable "owner_label" {
  description = "Accountable owner (label-safe, e.g. owner-label)."
  type        = string
}

variable "runtime_service_account" {
  description = "Runtime service account email (bootstrap output `runtime_service_account`)."
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\\.iam\\.gserviceaccount\\.com$", var.runtime_service_account))
    error_message = "runtime_service_account must be a user-managed service account email (no default compute SA)."
  }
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
    "system"      = "axiom"
    "owner"       = var.owner_label
    "expires-at"  = var.expires_at
    "managed-by"  = "opentofu"
  }
}

# ---------------------------------------------------------------- network

resource "google_compute_network" "vpc" {
  project                 = var.project_id
  name                    = "axiom-sandbox"
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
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
  runtime_service_account = var.runtime_service_account
  access_log_bucket       = google_storage_bucket.access_logs.name
  force_destroy           = true
  labels                  = { "expires-at" = var.expires_at }
}

output "tenants" {
  value = { for k, m in module.tenant : k => { bucket = m.bucket, kms_key = m.kms_key, topic = m.topic } }
}

# Inputs for infrastructure/tofu/axiom-helm-values (M8 chart wiring).
output "workload_subnet_cidr" {
  value = google_compute_subnetwork.workloads.ip_cidr_range
}

output "google_apis_vip_cidr" {
  value = one(google_compute_firewall.allow_restricted_google_apis.destination_ranges)
}
