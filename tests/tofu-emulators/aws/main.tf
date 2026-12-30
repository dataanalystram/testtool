# Applies infrastructure/tofu/aws-tenant-storage for two tenants to Floci AWS, plus each tenant's
# SQS queue and Secrets Manager secret encrypted with the tenant key. EMULATOR ONLY.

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

variable "tenants" {
  type    = set(string)
  default = ["tenant-a", "tenant-b"]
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
  for_each           = var.tenants
  name               = "axiom-${each.value}-key-admin"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role" "data_plane" {
  for_each           = var.tenants
  name               = "axiom-${each.value}-data-plane"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_s3_bucket" "access_logs" {
  bucket        = "axiom-ci-access-logs"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# S3 server access logging destination buckets do not support SSE-KMS (AWS constraint, also stated
# in the trivy rule text), so this log sink uses SSE-S3.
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
  source              = "../../../infrastructure/tofu/aws-tenant-storage"
  for_each            = var.tenants
  tenant_slug         = each.value
  access_log_bucket   = aws_s3_bucket.access_logs.bucket
  key_admin_role_arn  = aws_iam_role.key_admin[each.value].arn
  data_plane_role_arn = aws_iam_role.data_plane[each.value].arn
}

resource "aws_sqs_queue" "events" {
  for_each                          = var.tenants
  name                              = "axiom-${each.value}-events"
  kms_master_key_id                 = module.tenant[each.value].kms_key_arn
  kms_data_key_reuse_period_seconds = 300
  message_retention_seconds         = 345600
}

resource "aws_secretsmanager_secret" "connector" {
  for_each                = var.tenants
  name                    = "axiom/${each.value}/connector"
  kms_key_id              = module.tenant[each.value].kms_key_arn
  recovery_window_in_days = 0
}

output "tenants" {
  value = { for t in var.tenants : t => { bucket = module.tenant[t].bucket, kms_key_arn = module.tenant[t].kms_key_arn, queue = aws_sqs_queue.events[t].url, secret = aws_secretsmanager_secret.connector[t].arn } }
}
