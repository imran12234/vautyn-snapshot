locals {
  collector_name               = "${var.project}-collector"
  collector_zip                = "${path.module}/../build/lambda/vautyn-collector.zip"
  collector_timeout_seconds    = 30
  collector_memory_size        = 512
  collector_log_retention_days = 14
}

data "aws_iam_policy_document" "collector_assume_role" {
  statement {
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    actions = ["sts:AssumeRole"]
  }
}

data "aws_iam_policy_document" "collector" {
  statement {
    sid = "WriteImmutableEvidence"
    actions = [
      "s3:PutObject",
    ]
    resources = ["${aws_s3_bucket.evidence.arn}/spans/*"]
  }

  statement {
    sid = "ReadImmutableEvidence"
    actions = [
      "s3:GetObject",
      "s3:GetObjectVersion",
    ]
    resources = ["${aws_s3_bucket.evidence.arn}/spans/*"]
  }

  statement {
    sid = "ReadAndWriteSpans"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:PutItem",
      "dynamodb:Query",
    ]
    resources = [aws_dynamodb_table.spans.arn]
  }

  statement {
    sid = "WriteCollectorLogs"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.collector.arn}:*"]
  }
}

resource "aws_iam_role" "collector" {
  name               = "${var.project}-collector-tf"
  assume_role_policy = data.aws_iam_policy_document.collector_assume_role.json

  tags = {
    Project = var.project
  }
}

resource "aws_iam_role_policy" "collector" {
  name   = "${var.project}-collector"
  role   = aws_iam_role.collector.id
  policy = data.aws_iam_policy_document.collector.json
}

resource "aws_cloudwatch_log_group" "collector" {
  name              = "/aws/lambda/${local.collector_name}"
  retention_in_days = local.collector_log_retention_days

  tags = {
    Project = var.project
  }
}

resource "aws_lambda_function" "collector" {
  function_name = local.collector_name
  description   = "Vautyn FastAPI collector for authenticated agent span ingestion"
  role          = aws_iam_role.collector.arn
  runtime       = "python3.12"
  architectures = ["x86_64"]
  handler       = "vautyn.collector_handler.handler"

  filename         = local.collector_zip
  source_code_hash = filebase64sha256(local.collector_zip)

  timeout     = local.collector_timeout_seconds
  memory_size = local.collector_memory_size

  environment {
    variables = {
      VAUTYN_TABLE                     = aws_dynamodb_table.spans.name
      VAUTYN_BUCKET                    = aws_s3_bucket.evidence.id
      VAUTYN_AWS_ACCOUNT               = data.aws_caller_identity.current.account_id
      VAUTYN_AUTH_MODE                 = "api_gateway_iam"
      VAUTYN_COLLECTOR_API_ID          = var.collector_ingress_enabled ? aws_apigatewayv2_api.collector[0].id : ""
      VAUTYN_COLLECTOR_CALLER_ROLE_ARN = aws_iam_role.agent.arn
    }
  }

  logging_config {
    log_format            = "JSON"
    application_log_level = "INFO"
    system_log_level      = "WARN"
    log_group             = aws_cloudwatch_log_group.collector.name
  }

  depends_on = [
    aws_cloudwatch_log_group.collector,
    aws_iam_role_policy.collector,
  ]

  tags = {
    Project = var.project
  }
}

resource "aws_apigatewayv2_api" "collector" {
  count = var.collector_ingress_enabled ? 1 : 0

  name          = "${var.project}-collector"
  protocol_type = "HTTP"
  description   = "Vautyn collector ingress authenticated by API Gateway IAM authorization."

  tags = {
    Project = var.project
  }
}

resource "aws_apigatewayv2_integration" "collector" {
  count = var.collector_ingress_enabled ? 1 : 0

  api_id                 = aws_apigatewayv2_api.collector[0].id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.collector.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "collector_spans" {
  count = var.collector_ingress_enabled ? 1 : 0

  api_id             = aws_apigatewayv2_api.collector[0].id
  route_key          = "POST /spans"
  target             = "integrations/${aws_apigatewayv2_integration.collector[0].id}"
  authorization_type = "AWS_IAM"
}

resource "aws_apigatewayv2_route" "collector_health" {
  count = var.collector_ingress_enabled ? 1 : 0

  api_id             = aws_apigatewayv2_api.collector[0].id
  route_key          = "GET /health"
  target             = "integrations/${aws_apigatewayv2_integration.collector[0].id}"
  authorization_type = "AWS_IAM"
}

resource "aws_apigatewayv2_stage" "collector" {
  count = var.collector_ingress_enabled ? 1 : 0

  api_id      = aws_apigatewayv2_api.collector[0].id
  name        = "$default"
  auto_deploy = true

  tags = {
    Project = var.project
  }
}

resource "aws_lambda_permission" "collector_http_api" {
  for_each = var.collector_ingress_enabled ? { Spans = "POST/spans", Health = "GET/health" } : {}

  statement_id   = "AllowCollectorHttpApi${each.key}"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.collector.function_name
  principal      = "apigateway.amazonaws.com"
  source_arn     = "${aws_apigatewayv2_api.collector[0].execution_arn}/$default/${each.value}"
  source_account = data.aws_caller_identity.current.account_id
}

data "aws_iam_policy_document" "agent_collector_invoke" {
  count = var.collector_ingress_enabled ? 1 : 0

  statement {
    sid     = "InvokeCollectorRoutes"
    actions = ["execute-api:Invoke"]
    resources = [
      "${aws_apigatewayv2_api.collector[0].execution_arn}/$default/POST/spans",
      "${aws_apigatewayv2_api.collector[0].execution_arn}/$default/GET/health",
    ]
  }
}

resource "aws_iam_role_policy" "agent_collector_invoke" {
  count = var.collector_ingress_enabled ? 1 : 0

  name   = "${var.project}-collector-invoke"
  role   = aws_iam_role.agent.id
  policy = data.aws_iam_policy_document.agent_collector_invoke[0].json
}

output "collector_function_name" {
  value = aws_lambda_function.collector.function_name
}

output "collector_log_group_name" {
  value = aws_cloudwatch_log_group.collector.name
}

output "collector_ingress_enabled" {
  value = var.collector_ingress_enabled
}

output "collector_url" {
  value = var.collector_ingress_enabled ? aws_apigatewayv2_api.collector[0].api_endpoint : null
}
