# Upgrade fixture (EMULATOR ONLY): the same tenant stack at release v1 and v2, applied in place on
# Floci AWS by .github/scripts/tofu_upgrade_emulator.sh to prove an upgrade keeps tenant data and
# never replaces data-bearing resources (docs/BYOC_DEPLOY_UPGRADE.md).
#
# v1 -> v2 changes: noncurrent-version retention 90 -> 60 days (in-place lifecycle update), a
# release tag on every resource (in-place), and a new dead-letter queue wired to the events queue
# (additive). Nothing in v2 may delete or replace the bucket, the KMS key, the queue or the secret.

terraform {
  required_version = ">= 1.13.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "endpoint" {
  type    = string
  default = "http://127.0.0.1:4566"
  validation {
    condition     = can(regex("^http://(127\\.0\\.0\\.1|localhost):[0-9]+$", var.endpoint))
    error_message = "Emulator fixtures only run against a loopback endpoint."
  }
}

variable "release" {
  type = string
  validation {
    condition     = contains(["v1", "v2"], var.release)
    error_message = "release must be v1 or v2."
  }
}

locals {
  tenant = "tenant-up"
  v2     = var.release == "v2"
}

provider "aws" {
  region                      = "eu-west-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  skip_region_validation      = true
  s3_use_path_style           = true

  endpoints {
    s3             = var.endpoint
    kms            = var.endpoint
    sqs            = var.endpoint
    secretsmanager = var.endpoint
    iam            = var.endpoint
    sts            = var.endpoint
  }

  default_tags {
    tags = { "axiom-release" = var.release }
  }
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["eks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "key_admin" {
  name               = "axiom-${local.tenant}-key-admin"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role" "data_plane" {
  name               = "axiom-${local.tenant}-data-plane"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_s3_bucket" "access_logs" {
  bucket        = "axiom-ci-upgrade-access-logs"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# S3 server access logging destination buckets do not support SSE-KMS (AWS constraint).
#trivy:ignore:AVD-AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

module "tenant" {
  source                  = "../../../infrastructure/tofu/aws-tenant-storage"
  tenant_slug             = local.tenant
  access_log_bucket       = aws_s3_bucket.access_logs.bucket
  key_admin_role_arn      = aws_iam_role.key_admin.arn
  data_plane_role_arn     = aws_iam_role.data_plane.arn
  noncurrent_version_days = local.v2 ? 60 : 90
}

resource "aws_sqs_queue" "dead_letter" {
  count                             = local.v2 ? 1 : 0
  name                              = "axiom-${local.tenant}-events-dlq"
  kms_master_key_id                 = module.tenant.kms_key_arn
  kms_data_key_reuse_period_seconds = 300
  message_retention_seconds         = 1209600
}

resource "aws_sqs_queue" "events" {
  name                              = "axiom-${local.tenant}-events"
  kms_master_key_id                 = module.tenant.kms_key_arn
  kms_data_key_reuse_period_seconds = 300
  message_retention_seconds         = 345600
  redrive_policy                    = local.v2 ? jsonencode({ deadLetterTargetArn = aws_sqs_queue.dead_letter[0].arn, maxReceiveCount = 5 }) : null
}

resource "aws_secretsmanager_secret" "connector" {
  name                    = "axiom/${local.tenant}/connector"
  kms_key_id              = module.tenant.kms_key_arn
  recovery_window_in_days = 0
}

output "tenant" {
  value = {
    bucket      = module.tenant.bucket
    kms_key_arn = module.tenant.kms_key_arn
    queue       = aws_sqs_queue.events.url
    dlq         = local.v2 ? aws_sqs_queue.dead_letter[0].url : ""
    secret      = aws_secretsmanager_secret.connector.arn
  }
}
