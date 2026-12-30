# Per-tenant document storage baseline for AWS (silo / BYOC). M0: validated by `tofu validate`,
# checkov and trivy in CI Stage A; NOT applied to any account (see docs/CLOUD_VALIDATION_RUNBOOK.md).

terraform {
  required_version = ">= 1.13.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "tenant_slug" {
  description = "Tenant slug (lowercase, digits, hyphens)."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,40}$", var.tenant_slug))
    error_message = "tenant_slug must match ^[a-z0-9][a-z0-9-]{1,40}$."
  }
}

variable "access_log_bucket" {
  description = "Existing bucket that receives S3 server access logs."
  type        = string
}

variable "key_admin_role_arn" {
  description = "IAM role that administers the tenant key (never the data-plane role)."
  type        = string
}

variable "data_plane_role_arn" {
  description = "IAM role of this tenant's data plane (the only principal allowed to use the key)."
  type        = string
}

variable "noncurrent_version_days" {
  description = "Days to keep noncurrent object versions."
  type        = number
  default     = 90
}

resource "aws_kms_key" "tenant" {
  description             = "axiom tenant ${var.tenant_slug} document encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
}

data "aws_iam_policy_document" "kms" {
  # In a KMS key policy, Resource "*" means "this key" (AWS requirement), not every resource.
  #checkov:skip=CKV_AWS_356:Key policy resource must be "*" and refers only to this key.
  #checkov:skip=CKV_AWS_109:Key administration is limited to the named admin role, not the account.
  #checkov:skip=CKV_AWS_111:Write actions are limited to the named admin role, not the account.
  statement {
    sid = "KeyAdministration"
    actions = [
      "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*",
      "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:Delete*", "kms:TagResource",
      "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
    ]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = [var.key_admin_role_arn]
    }
  }
  statement {
    sid       = "TenantDataPlaneUse"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = [var.data_plane_role_arn]
    }
  }
}

resource "aws_s3_bucket" "documents" {
  bucket_prefix = "axiom-${var.tenant_slug}-docs-"
  #checkov:skip=CKV_AWS_144:Cross-region replication is a per-tenant DR decision (ADR-005), enabled by the DR module, not the baseline.
  #checkov:skip=CKV2_AWS_62:Event notifications are wired by the ingestion module.
}

resource "aws_s3_bucket_public_access_block" "documents" {
  bucket                  = aws_s3_bucket.documents.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "documents" {
  bucket = aws_s3_bucket.documents.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "documents" {
  bucket = aws_s3_bucket.documents.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "documents" {
  bucket = aws_s3_bucket.documents.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.tenant.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_logging" "documents" {
  bucket        = aws_s3_bucket.documents.id
  target_bucket = var.access_log_bucket
  target_prefix = "s3/${var.tenant_slug}/"
}

resource "aws_s3_bucket_lifecycle_configuration" "documents" {
  bucket = aws_s3_bucket.documents.id
  rule {
    id     = "expire-noncurrent"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = var.noncurrent_version_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "tls_only" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.documents.arn, "${aws_s3_bucket.documents.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "documents" {
  bucket = aws_s3_bucket.documents.id
  policy = data.aws_iam_policy_document.tls_only.json
}

output "bucket" {
  value = aws_s3_bucket.documents.id
}

output "kms_key_arn" {
  value = aws_kms_key.tenant.arn
}
