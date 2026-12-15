locals {
  correlation_worker_name = "${var.project}-correlation-worker"
  correlation_worker_zip  = "${path.module}/../build/lambda/vautyn-correlation-worker.zip"

  correlation_lambda_timeout_seconds = 30
  correlation_batch_window_seconds   = 1
  # AWS recommends at least 6 * Lambda timeout + batch window (181 seconds).
  correlation_visibility_timeout_seconds = 210
  # -1 means unreserved. Do not use 0; AWS treats that as disabling execution.
  correlation_reserved_concurrency = (
    var.correlation_concurrency_mode == "reserved" ? 5 : -1
  )
  # Pipeline activation still creates the EventBridge SQS target and enables
  # the mapping together. Mapping-only acceptance enables the existing mapping
  # without that target so a captured envelope can be replayed once.
  correlation_eventbridge_target_enabled = var.correlation_pipeline_enabled
  correlation_mapping_enabled            = var.correlation_pipeline_enabled || var.correlation_mapping_only_enabled
}

data "aws_iam_policy_document" "correlation_queue_kms" {
  statement {
    sid    = "EnableAccountAdministration"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }

    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowEventBridgeEncryption"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey",
    ]
    resources = ["*"]

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.iam_attach_role_policy.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_kms_key" "correlation_queue" {
  description             = "Encrypts ${var.project} correlation processing queues"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.correlation_queue_kms.json

  tags = {
    Project = var.project
  }
}

resource "aws_kms_alias" "correlation_queue" {
  name          = "alias/${var.project}-correlation-queue"
  target_key_id = aws_kms_key.correlation_queue.key_id
}

resource "aws_sqs_queue" "correlation_dlq" {
  name                              = "${var.project}-correlation-dlq"
  message_retention_seconds         = 1209600
  receive_wait_time_seconds         = 20
  kms_master_key_id                 = aws_kms_key.correlation_queue.arn
  kms_data_key_reuse_period_seconds = 300

  tags = {
    Project = var.project
  }
}

resource "aws_sqs_queue" "correlation" {
  name                              = "${var.project}-correlation"
  message_retention_seconds         = 345600
  receive_wait_time_seconds         = 20
  visibility_timeout_seconds        = local.correlation_visibility_timeout_seconds
  kms_master_key_id                 = aws_kms_key.correlation_queue.arn
  kms_data_key_reuse_period_seconds = 300

  tags = {
    Project = var.project
  }
}

resource "aws_sqs_queue_redrive_policy" "correlation" {
  queue_url = aws_sqs_queue.correlation.id

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.correlation_dlq.arn
    maxReceiveCount     = 10
  })
}

resource "aws_sqs_queue_redrive_allow_policy" "correlation_dlq" {
  queue_url = aws_sqs_queue.correlation_dlq.id

  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.correlation.arn]
  })
}

data "aws_iam_policy_document" "eventbridge_correlation_queue" {
  statement {
    sid    = "AllowAttachRolePolicyRule"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.correlation.arn]

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.iam_attach_role_policy.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_sqs_queue_policy" "correlation" {
  queue_url = aws_sqs_queue.correlation.id
  policy    = data.aws_iam_policy_document.eventbridge_correlation_queue.json
}

resource "aws_cloudwatch_event_target" "iam_attach_role_policy_correlation" {
  count = local.correlation_eventbridge_target_enabled ? 1 : 0

  rule      = aws_cloudwatch_event_rule.iam_attach_role_policy.name
  target_id = "${var.project}-correlation-queue"
  arn       = aws_sqs_queue.correlation.arn

  depends_on = [aws_sqs_queue_policy.correlation]
}

data "aws_iam_policy_document" "correlation_worker_assume_role" {
  statement {
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "correlation_worker" {
  name               = "${var.project}-correlation-worker-tf"
  assume_role_policy = data.aws_iam_policy_document.correlation_worker_assume_role.json

  tags = {
    Project = var.project
  }
}

data "aws_iam_policy_document" "correlation_worker" {
  statement {
    sid = "ConsumeCorrelationQueue"
    actions = [
      "sqs:DeleteMessage",
      "sqs:GetQueueAttributes",
      "sqs:ReceiveMessage",
    ]
    resources = [aws_sqs_queue.correlation.arn]
  }

  statement {
    sid       = "QuerySpanCandidates"
    actions   = ["dynamodb:Query"]
    resources = ["${aws_dynamodb_table.spans.arn}/index/GSI1"]
  }

  statement {
    sid = "ReadAndFinalizeCorrelations"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:PutItem",
    ]
    resources = [aws_dynamodb_table.spans.arn]
  }

  statement {
    sid       = "DecryptCorrelationQueue"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.correlation_queue.arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["sqs.${data.aws_region.current.region}.${data.aws_partition.current.dns_suffix}"]
    }
  }

  statement {
    sid = "WriteWorkerLogs"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.correlation_worker.arn}:*"]
  }
}

resource "aws_iam_role_policy" "correlation_worker" {
  name   = "${var.project}-correlation-worker"
  role   = aws_iam_role.correlation_worker.id
  policy = data.aws_iam_policy_document.correlation_worker.json
}

resource "aws_cloudwatch_log_group" "correlation_worker" {
  name              = "/aws/lambda/${local.correlation_worker_name}"
  retention_in_days = 14

  tags = {
    Project = var.project
  }
}

resource "aws_lambda_function" "correlation_worker" {
  function_name = local.correlation_worker_name
  description   = "Processes EventBridge CloudTrail events from SQS for Vautyn correlation"
  role          = aws_iam_role.correlation_worker.arn
  runtime       = "python3.12"
  architectures = ["x86_64"]
  handler       = "vautyn.worker.lambda_handler"

  filename         = local.correlation_worker_zip
  source_code_hash = filebase64sha256(local.correlation_worker_zip)

  timeout                        = local.correlation_lambda_timeout_seconds
  memory_size                    = 256
  reserved_concurrent_executions = local.correlation_reserved_concurrency

  environment {
    variables = merge(
      {
        VAUTYN_TABLE                 = aws_dynamodb_table.spans.name
        VAUTYN_CORRELATION_QUEUE_ARN = aws_sqs_queue.correlation.arn
      },
      var.correlation_policy_processing == "required" ? {
        VAUTYN_POLICY_PROCESSING = "required"
        VAUTYN_BOUNDARY_PATH     = var.correlation_boundary_path
      } : {}
    )
  }

  lifecycle {
    precondition {
      condition = (
        var.correlation_policy_processing != "required" ||
        var.correlation_boundary_path != ""
      )
      error_message = "correlation_boundary_path must be set when correlation_policy_processing is required."
    }
  }

  logging_config {
    log_format            = "JSON"
    application_log_level = "INFO"
    system_log_level      = "WARN"
    log_group             = aws_cloudwatch_log_group.correlation_worker.name
  }

  depends_on = [
    aws_cloudwatch_log_group.correlation_worker,
    aws_iam_role_policy.correlation_worker,
  ]

  tags = {
    Project = var.project
  }
}

resource "aws_lambda_event_source_mapping" "correlation" {
  event_source_arn = aws_sqs_queue.correlation.arn
  function_name    = aws_lambda_function.correlation_worker.arn
  enabled          = local.correlation_mapping_enabled

  batch_size                         = 5
  maximum_batching_window_in_seconds = local.correlation_batch_window_seconds
  function_response_types            = ["ReportBatchItemFailures"]

  scaling_config {
    maximum_concurrency = 5
  }

  depends_on = [aws_iam_role_policy.correlation_worker]
}

output "correlation_processing_queue_arn" {
  value = aws_sqs_queue.correlation.arn
}

output "correlation_processing_queue_url" {
  value = aws_sqs_queue.correlation.url
}

output "correlation_dlq_arn" {
  value = aws_sqs_queue.correlation_dlq.arn
}

output "correlation_dlq_url" {
  value = aws_sqs_queue.correlation_dlq.url
}

output "correlation_worker_function_name" {
  value = aws_lambda_function.correlation_worker.function_name
}

output "correlation_worker_log_group_name" {
  value = aws_cloudwatch_log_group.correlation_worker.name
}

output "correlation_event_source_mapping_uuid" {
  value = aws_lambda_event_source_mapping.correlation.uuid
}

output "correlation_pipeline_enabled" {
  value = var.correlation_pipeline_enabled
}

output "correlation_mapping_only_enabled" {
  value = var.correlation_mapping_only_enabled
}

output "correlation_eventbridge_target_enabled" {
  value = local.correlation_eventbridge_target_enabled
}

output "correlation_mapping_enabled" {
  value = local.correlation_mapping_enabled
}

output "correlation_concurrency_mode" {
  value = var.correlation_concurrency_mode
}

output "correlation_policy_processing" {
  value = var.correlation_policy_processing
}

output "correlation_boundary_path" {
  value = var.correlation_boundary_path
}
