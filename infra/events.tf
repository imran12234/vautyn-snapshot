data "aws_partition" "current" {}

data "aws_region" "current" {}

locals {
  trail_name = "${var.project}-trail"
  # Constructed independently of aws_cloudtrail.arn to avoid a cycle with the
  # bucket policy (the trail depends_on that policy).
  trail_arn = "arn:${data.aws_partition.current.partition}:cloudtrail:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:trail/${local.trail_name}"
}

resource "random_id" "cloudtrail_bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "cloudtrail" {
  bucket        = "${var.project}-cloudtrail-${random_id.cloudtrail_bucket_suffix.hex}"
  force_destroy = true

  tags = {
    Project = var.project
  }
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.cloudtrail.arn
        Condition = {
          StringEquals = {
            "aws:SourceArn" = local.trail_arn
          }
        }
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.cloudtrail.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "aws:SourceArn" = local.trail_arn
          }
        }
      }
    ]
  })
}

resource "aws_cloudtrail" "main" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.cloudtrail.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  depends_on = [aws_s3_bucket_policy.cloudtrail]
}

resource "aws_cloudwatch_log_group" "eventbridge_probe" {
  name              = "/vautyn/eventbridge-probe"
  retention_in_days = 1
}

data "aws_iam_policy_document" "eventbridge_probe_logs" {
  statement {
    sid    = "TrustEventsToStoreLogEvents"
    effect = "Allow"

    principals {
      type = "Service"
      identifiers = [
        "events.amazonaws.com",
        "delivery.logs.amazonaws.com",
      ]
    }

    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]

    resources = [
      "${aws_cloudwatch_log_group.eventbridge_probe.arn}:*",
    ]
  }
}

resource "aws_cloudwatch_log_resource_policy" "eventbridge_probe" {
  policy_name     = "${var.project}-eventbridge-probe"
  policy_document = data.aws_iam_policy_document.eventbridge_probe_logs.json
}

resource "aws_cloudwatch_event_rule" "iam_attach_role_policy" {
  name = "${var.project}-iam-attach-role-policy"

  event_pattern = jsonencode({
    source        = ["aws.iam", "aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      "$or" = [
        {
          eventSource = ["iam.amazonaws.com"]
          eventName   = ["AttachRolePolicy"]
        },
        {
          eventSource = ["s3.amazonaws.com"]
          eventName   = ["PutBucketPolicy"]
        }
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "iam_attach_role_policy_logs" {
  rule = aws_cloudwatch_event_rule.iam_attach_role_policy.name
  arn  = aws_cloudwatch_log_group.eventbridge_probe.arn

  depends_on = [aws_cloudwatch_log_resource_policy.eventbridge_probe]
}

output "eventbridge_rule_name" {
  value = aws_cloudwatch_event_rule.iam_attach_role_policy.name
}

output "eventbridge_probe_log_group" {
  value = aws_cloudwatch_log_group.eventbridge_probe.name
}
