# Disposable target for explicitly authorized S3 release checks only.
resource "random_id" "s3_acceptance" {
  count       = var.s3_acceptance_enabled ? 1 : 0
  byte_length = 4
}

resource "aws_s3_bucket" "s3_acceptance" {
  count         = var.s3_acceptance_enabled ? 1 : 0
  bucket        = "${var.project}-s3-acceptance-${random_id.s3_acceptance[0].hex}"
  force_destroy = true

  tags = { Project = var.project, Purpose = "Disposable S3 acceptance target" }

  lifecycle {
    precondition {
      condition     = data.aws_partition.current.partition == "aws"
      error_message = "The current S3 SDK resource contract supports the aws partition only."
    }
  }
}

resource "aws_s3_bucket_public_access_block" "s3_acceptance" {
  count                   = var.s3_acceptance_enabled ? 1 : 0
  bucket                  = aws_s3_bucket.s3_acceptance[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "s3_acceptance" {
  count  = var.s3_acceptance_enabled ? 1 : 0
  bucket = aws_s3_bucket.s3_acceptance[0].id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

data "aws_iam_policy_document" "agent_s3_acceptance" {
  count = var.s3_acceptance_enabled ? 1 : 0
  statement {
    sid       = "PutPolicyOnDisposableBucketOnly"
    actions   = ["s3:PutBucketPolicy"]
    resources = [aws_s3_bucket.s3_acceptance[0].arn]
  }
}

resource "aws_iam_role_policy" "agent_s3_acceptance" {
  count  = var.s3_acceptance_enabled ? 1 : 0
  name   = "${var.project}-s3-acceptance"
  role   = aws_iam_role.agent.name
  policy = data.aws_iam_policy_document.agent_s3_acceptance[0].json
}

output "s3_acceptance_bucket_name" {
  value = var.s3_acceptance_enabled ? aws_s3_bucket.s3_acceptance[0].id : null
}
