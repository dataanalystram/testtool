# Per-tenant data-plane resources on GCP (pooled tenant set, silo, or a BYOC customer project):
# Cloud KMS key, Cloud Storage bucket, Secret Manager secret, Pub/Sub topic + pull subscription,
# and resource-level (never project-level) IAM for the tenant's runtime service account.
#
# Used by:
#   * infrastructure/tofu/gcp-sandbox      (validate only; real apply needs owner authorisation)
#   * tests/tofu-emulators/gcp             (applied AGAINST floci-gcp ONLY in CI Stage B)
# floci-gcp accepts and stores most settings below but does not enforce IAM, CMEK custody,
# residency or org policy: an emulator apply proves the module is well-formed and the API
# calls succeed, nothing more (docs/EMULATOR_LIMITATIONS.md).

terraform {
  required_version = ">= 1.13.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.36"
    }
  }
}

variable "project_id" {
  description = "Project that holds this tenant's data (BYOC: the customer's project)."
  type        = string
}

variable "tenant_slug" {
  description = "Tenant slug (lowercase letters, digits, hyphens)."
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,24}$", var.tenant_slug))
    error_message = "tenant_slug must match ^[a-z][a-z0-9-]{2,24}$."
  }
}

variable "region" {
  description = "Data region. Only owner-approved regions are accepted."
  type        = string
  default     = "europe-west1"
  validation {
    condition     = contains(["europe-west1"], var.region)
    error_message = "Only europe-west1 (Belgium) is approved. A DR region is an open owner/counsel decision."
  }
}

variable "runtime_service_account" {
  description = "Email of the tenant runtime service account (Workload Identity). null = no IAM bindings."
  type        = string
  default     = null
}

variable "enable_cmek" {
  description = "Encrypt bucket, secret and topic with the tenant KMS key. Keep true outside emulators."
  type        = bool
  default     = true
}

variable "access_log_bucket" {
  description = "Existing bucket receiving Cloud Storage usage logs (null disables usage logs)."
  type        = string
  default     = null
}

variable "labels" {
  description = "Extra labels; the sandbox adds expires-at for automated cleanup."
  type        = map(string)
  default     = {}
}

variable "noncurrent_version_days" {
  description = "Days to keep noncurrent object versions."
  type        = number
  default     = 90
}

variable "force_destroy" {
  description = "Allow destroying a non-empty bucket (sandbox/emulator only)."
  type        = bool
  default     = false
}

locals {
  name   = "axiom-${var.tenant_slug}"
  labels = merge({ "axiom-tenant" = var.tenant_slug, "managed-by" = "opentofu", "data-class" = "customer" }, var.labels)
}

data "google_project" "this" {
  count      = var.enable_cmek ? 1 : 0
  project_id = var.project_id
}

resource "google_kms_key_ring" "tenant" {
  project  = var.project_id
  name     = "${local.name}-ring"
  location = var.region
}

resource "google_kms_crypto_key" "tenant" {
  #checkov:skip=CKV_GCP_82:Sandbox/emulator tenants are destroyed by TTL cleanup; production wrappers set prevent_destroy (docs/GCP_SANDBOX_PLAN.md).
  name            = "${local.name}-data"
  key_ring        = google_kms_key_ring.tenant.id
  purpose         = "ENCRYPT_DECRYPT"
  rotation_period = "7776000s" # 90 days
  labels          = local.labels

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "SOFTWARE"
  }
}

# Google-managed service agents that must use the key for CMEK.
resource "google_kms_crypto_key_iam_member" "storage_agent" {
  count         = var.enable_cmek ? 1 : 0
  crypto_key_id = google_kms_crypto_key.tenant.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${data.google_project.this[0].number}@gs-project-accounts.iam.gserviceaccount.com"
}

resource "google_kms_crypto_key_iam_member" "secretmanager_agent" {
  count         = var.enable_cmek ? 1 : 0
  crypto_key_id = google_kms_crypto_key.tenant.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${data.google_project.this[0].number}@gcp-sa-secretmanager.iam.gserviceaccount.com"
}

resource "google_kms_crypto_key_iam_member" "pubsub_agent" {
  count         = var.enable_cmek ? 1 : 0
  crypto_key_id = google_kms_crypto_key.tenant.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${data.google_project.this[0].number}@gcp-sa-pubsub.iam.gserviceaccount.com"
}

resource "google_storage_bucket" "documents" {
  #checkov:skip=CKV_GCP_62:Usage logging is enabled when access_log_bucket is set; the sandbox root sets it.
  project                     = var.project_id
  name                        = "${local.name}-${substr(md5(var.project_id), 0, 8)}-docs"
  location                    = upper(var.region)
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = var.force_destroy
  labels                      = local.labels

  versioning {
    enabled = true
  }

  dynamic "encryption" {
    for_each = var.enable_cmek ? [1] : []
    content {
      default_kms_key_name = google_kms_crypto_key.tenant.id
    }
  }

  dynamic "logging" {
    for_each = var.access_log_bucket == null ? [] : [1]
    content {
      log_bucket = var.access_log_bucket
    }
  }

  lifecycle_rule {
    condition {
      days_since_noncurrent_time = var.noncurrent_version_days
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.storage_agent]
}

resource "google_secret_manager_secret" "connector" {
  project   = var.project_id
  secret_id = "${local.name}-connector"
  labels    = local.labels

  replication {
    user_managed {
      replicas {
        location = var.region
        dynamic "customer_managed_encryption" {
          for_each = var.enable_cmek ? [1] : []
          content {
            kms_key_name = google_kms_crypto_key.tenant.id
          }
        }
      }
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.secretmanager_agent]
}

resource "google_pubsub_topic" "events" {
  project                    = var.project_id
  name                       = "${local.name}-events"
  labels                     = local.labels
  kms_key_name               = var.enable_cmek ? google_kms_crypto_key.tenant.id : null
  message_retention_duration = "86400s"

  message_storage_policy {
    allowed_persistence_regions = [var.region]
  }

  depends_on = [google_kms_crypto_key_iam_member.pubsub_agent]
}

resource "google_pubsub_subscription" "events" {
  project                    = var.project_id
  name                       = "${local.name}-events"
  topic                      = google_pubsub_topic.events.id
  ack_deadline_seconds       = 30
  message_retention_duration = "604800s"
  labels                     = local.labels

  expiration_policy {
    ttl = "" # never expires
  }
}

# ---------------------------------------------------------------- least-privilege runtime IAM
# Resource-level bindings only; the runtime identity gets no project-level role.

resource "google_kms_crypto_key_iam_member" "runtime" {
  count         = var.runtime_service_account == null ? 0 : 1
  crypto_key_id = google_kms_crypto_key.tenant.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${var.runtime_service_account}"
}

resource "google_storage_bucket_iam_member" "runtime" {
  count  = var.runtime_service_account == null ? 0 : 1
  bucket = google_storage_bucket.documents.name
  role   = "roles/storage.objectUser"
  member = "serviceAccount:${var.runtime_service_account}"
}

resource "google_secret_manager_secret_iam_member" "runtime" {
  count     = var.runtime_service_account == null ? 0 : 1
  project   = var.project_id
  secret_id = google_secret_manager_secret.connector.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${var.runtime_service_account}"
}

resource "google_pubsub_topic_iam_member" "runtime" {
  count   = var.runtime_service_account == null ? 0 : 1
  project = var.project_id
  topic   = google_pubsub_topic.events.name
  role    = "roles/pubsub.publisher"
  member  = "serviceAccount:${var.runtime_service_account}"
}

resource "google_pubsub_subscription_iam_member" "runtime" {
  count        = var.runtime_service_account == null ? 0 : 1
  project      = var.project_id
  subscription = google_pubsub_subscription.events.name
  role         = "roles/pubsub.subscriber"
  member       = "serviceAccount:${var.runtime_service_account}"
}

output "bucket" {
  value = google_storage_bucket.documents.name
}

output "kms_key" {
  value = google_kms_crypto_key.tenant.id
}

output "secret" {
  value = google_secret_manager_secret.connector.id
}

output "topic" {
  value = google_pubsub_topic.events.id
}

output "subscription" {
  value = google_pubsub_subscription.events.id
}
