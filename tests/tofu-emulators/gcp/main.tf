# Applies infrastructure/tofu/gcp-tenant-data for two BYOC-style tenant projects to floci-gcp.
# EMULATOR ONLY. Emulator-only toggles (documented gaps, docs/EMULATOR_LIMITATIONS.md):
#   enable_cmek = false            floci-gcp Cloud Storage has no kmsKeyName support
#   runtime_service_account = null floci-gcp Cloud KMS has no key IAM policy API

terraform {
  required_version = ">= 1.13.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.36"
    }
  }
}

variable "endpoint" {
  type    = string
  default = "http://127.0.0.1:4588"
  validation {
    condition     = can(regex("^http://(127\\.0\\.0\\.1|localhost):[0-9]+$", var.endpoint))
    error_message = "Emulator fixtures only run against a loopback endpoint."
  }
}

variable "tenants" {
  type = map(string)
  default = {
    "tenant-a" = "axiom-ci-tenant-a"
    "tenant-b" = "axiom-ci-tenant-b"
  }
}

provider "google" {
  project      = "axiom-ci-tenant-a"
  region       = "europe-west1"
  access_token = "emulator-unverified"

  user_project_override = false

  storage_custom_endpoint          = "${var.endpoint}/storage/v1/"
  secret_manager_custom_endpoint   = "${var.endpoint}/v1/"
  kms_custom_endpoint              = "${var.endpoint}/v1/"
  pubsub_custom_endpoint           = "${var.endpoint}/v1/"
  iam_custom_endpoint              = "${var.endpoint}/"
  resource_manager_custom_endpoint = "${var.endpoint}/v1/"
  service_usage_custom_endpoint    = "${var.endpoint}/v1/"
  cloud_billing_custom_endpoint    = "${var.endpoint}/v1/"
}

module "tenant" {
  source                  = "../../../infrastructure/tofu/gcp-tenant-data"
  for_each                = var.tenants
  project_id              = each.value
  tenant_slug             = each.key
  region                  = "europe-west1"
  enable_cmek             = false
  runtime_service_account = null
  force_destroy           = true
  labels                  = { "environment" = "ci-emulator" }
}

output "tenants" {
  value = { for k, m in module.tenant : k => { bucket = m.bucket, kms_key = m.kms_key, secret = m.secret, topic = m.topic, subscription = m.subscription } }
}
