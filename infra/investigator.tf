locals {
  investigator_name               = "${var.project}-investigator"
  investigator_zip                = "${path.module}/../build/lambda/vautyn-investigator.zip"
  investigator_ui_dist            = "${path.module}/../build/frontend/investigator-deploy"
  investigator_timeout_seconds    = 30
  investigator_memory_size        = 512
  investigator_log_retention_days = 14
  investigator_ui_types = {
    html = "text/html"
    js   = "application/javascript"
    css  = "text/css"
    json = "application/json"
    svg  = "image/svg+xml"
    txt  = "text/plain"
    map  = "application/json"
  }
  investigator_ui_files = (
    var.investigator_hosting_enabled && fileexists("${local.investigator_ui_dist}/index.html")
    ? fileset(local.investigator_ui_dist, "**")
    : toset([])
  )
}

data "aws_iam_policy_document" "investigator_assume_role" {
  statement {
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    actions = ["sts:AssumeRole"]
  }
}

data "aws_iam_policy_document" "investigator" {
  statement {
    sid = "ReadSessionPartition"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:Query",
    ]
    resources = [aws_dynamodb_table.spans.arn]
  }

  statement {
    sid = "WriteInvestigatorLogs"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = [
      "arn:${data.aws_partition.current.partition}:logs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${local.investigator_name}:*",
    ]
  }
}

resource "aws_iam_role" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  name               = "${var.project}-investigator-tf"
  assume_role_policy = data.aws_iam_policy_document.investigator_assume_role.json

  tags = {
    Project = var.project
  }
}

resource "aws_iam_role_policy" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  name   = "${var.project}-investigator"
  role   = aws_iam_role.investigator[0].id
  policy = data.aws_iam_policy_document.investigator.json
}

resource "aws_cloudwatch_log_group" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  name              = "/aws/lambda/${local.investigator_name}"
  retention_in_days = local.investigator_log_retention_days

  tags = {
    Project = var.project
  }
}

resource "aws_lambda_function" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  function_name = local.investigator_name
  description   = "Vautyn FastAPI investigator session reads"
  role          = aws_iam_role.investigator[0].arn
  runtime       = "python3.12"
  architectures = ["x86_64"]
  handler       = "vautyn.investigator_handler.handler"

  filename         = local.investigator_zip
  source_code_hash = var.investigator_hosting_enabled ? filebase64sha256(local.investigator_zip) : null

  timeout     = local.investigator_timeout_seconds
  memory_size = local.investigator_memory_size

  environment {
    variables = {
      VAUTYN_TABLE                        = aws_dynamodb_table.spans.name
      VAUTYN_AWS_ACCOUNT                  = data.aws_caller_identity.current.account_id
      VAUTYN_SESSION_STORE                = "dynamodb"
      VAUTYN_INVESTIGATOR_AUTH_MODE       = "api_gateway_iam"
      VAUTYN_INVESTIGATOR_API_ID          = aws_apigatewayv2_api.investigator[0].id
      VAUTYN_INVESTIGATOR_CALLER_ROLE_ARN = aws_iam_role.investigator_caller[0].arn
      VAUTYN_COLLECTOR_CALLER_ROLE_ARN    = aws_iam_role.agent.arn
    }
  }

  logging_config {
    log_format            = "JSON"
    application_log_level = "INFO"
    system_log_level      = "WARN"
    log_group             = aws_cloudwatch_log_group.investigator[0].name
  }

  depends_on = [
    aws_cloudwatch_log_group.investigator,
    aws_iam_role_policy.investigator,
  ]

  tags = {
    Project = var.project
  }
}

resource "aws_apigatewayv2_api" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  name          = local.investigator_name
  protocol_type = "HTTP"
  description   = "Vautyn investigator reads authenticated by API Gateway IAM authorization."

  cors_configuration {
    allow_credentials = false
    allow_headers = [
      "authorization",
      "content-type",
      "host",
      "x-amz-content-sha256",
      "x-amz-date",
      "x-amz-security-token",
    ]
    allow_methods = ["GET", "OPTIONS"]
    allow_origins = [
      "https://${aws_cloudfront_distribution.investigator_ui[0].domain_name}",
    ]
    max_age = 300
  }

  tags = {
    Project = var.project
  }
}

resource "aws_apigatewayv2_integration" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  api_id                 = aws_apigatewayv2_api.investigator[0].id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.investigator[0].invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "investigator_events" {
  count = var.investigator_hosting_enabled ? 1 : 0

  api_id             = aws_apigatewayv2_api.investigator[0].id
  route_key          = "GET /sessions/{session_id}/events"
  target             = "integrations/${aws_apigatewayv2_integration.investigator[0].id}"
  authorization_type = "AWS_IAM"
}

resource "aws_apigatewayv2_route" "investigator_findings" {
  count = var.investigator_hosting_enabled ? 1 : 0

  api_id             = aws_apigatewayv2_api.investigator[0].id
  route_key          = "GET /events/{event_id}/findings"
  target             = "integrations/${aws_apigatewayv2_integration.investigator[0].id}"
  authorization_type = "AWS_IAM"
}

resource "aws_apigatewayv2_stage" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  api_id      = aws_apigatewayv2_api.investigator[0].id
  name        = "$default"
  auto_deploy = true

  tags = {
    Project = var.project
  }
}

resource "aws_lambda_permission" "investigator_http_api" {
  count = var.investigator_hosting_enabled ? 1 : 0

  statement_id   = "AllowInvestigatorHttpApiEvents"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.investigator[0].function_name
  principal      = "apigateway.amazonaws.com"
  source_arn     = "${aws_apigatewayv2_api.investigator[0].execution_arn}/$default/GET/sessions/*/events"
  source_account = data.aws_caller_identity.current.account_id
}

resource "aws_lambda_permission" "investigator_http_api_findings" {
  count = var.investigator_hosting_enabled ? 1 : 0

  statement_id   = "AllowInvestigatorHttpApiFindings"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.investigator[0].function_name
  principal      = "apigateway.amazonaws.com"
  source_arn     = "${aws_apigatewayv2_api.investigator[0].execution_arn}/$default/GET/events/*/findings"
  source_account = data.aws_caller_identity.current.account_id
}

resource "aws_cognito_user_pool" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  name = "${var.project}-investigator"

  admin_create_user_config {
    allow_admin_create_user_only = true
  }

  mfa_configuration = "OFF"

  password_policy {
    minimum_length    = 12
    require_lowercase = true
    require_numbers   = true
    require_symbols   = true
    require_uppercase = true
  }

  tags = {
    Project = var.project
  }
}

resource "aws_cognito_user_pool_domain" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  domain       = "${var.project}-investigator-${data.aws_caller_identity.current.account_id}"
  user_pool_id = aws_cognito_user_pool.investigator[0].id
}

resource "aws_cognito_user_pool_client" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  name         = "${var.project}-investigator-web"
  user_pool_id = aws_cognito_user_pool.investigator[0].id

  generate_secret                      = false
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid"]
  supported_identity_providers         = ["COGNITO"]
  prevent_user_existence_errors        = "ENABLED"
  enable_token_revocation              = true

  callback_urls = [
    "https://${aws_cloudfront_distribution.investigator_ui[0].domain_name}/",
  ]
  logout_urls = [
    "https://${aws_cloudfront_distribution.investigator_ui[0].domain_name}/",
  ]

  explicit_auth_flows = [
    "ALLOW_REFRESH_TOKEN_AUTH",
  ]

  access_token_validity  = 1
  id_token_validity      = 1
  refresh_token_validity = 24

  token_validity_units {
    access_token  = "hours"
    id_token      = "hours"
    refresh_token = "hours"
  }
}

resource "aws_cognito_identity_pool" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  identity_pool_name               = "${var.project} investigator"
  allow_unauthenticated_identities = false
  allow_classic_flow               = false

  cognito_identity_providers {
    client_id               = aws_cognito_user_pool_client.investigator[0].id
    provider_name           = aws_cognito_user_pool.investigator[0].endpoint
    server_side_token_check = true
  }
}

data "aws_iam_policy_document" "investigator_caller_assume" {
  count = var.investigator_hosting_enabled ? 1 : 0

  statement {
    sid     = "CognitoIdentity"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = ["cognito-identity.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "cognito-identity.amazonaws.com:aud"
      values   = [aws_cognito_identity_pool.investigator[0].id]
    }

    condition {
      test     = "ForAnyValue:StringLike"
      variable = "cognito-identity.amazonaws.com:amr"
      values   = ["authenticated"]
    }
  }

  statement {
    sid     = "OperatorAssume"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [data.aws_caller_identity.current.arn]
    }
  }
}

resource "aws_iam_role" "investigator_caller" {
  count = var.investigator_hosting_enabled ? 1 : 0

  name               = "${var.project}-investigator-role-tf"
  assume_role_policy = data.aws_iam_policy_document.investigator_caller_assume[0].json

  tags = {
    Project = var.project
  }
}

data "aws_iam_policy_document" "investigator_caller_invoke" {
  count = var.investigator_hosting_enabled ? 1 : 0

  statement {
    sid     = "InvokeInvestigatorEvents"
    actions = ["execute-api:Invoke"]
    resources = [
      "${aws_apigatewayv2_api.investigator[0].execution_arn}/$default/GET/sessions/*/events",
      "${aws_apigatewayv2_api.investigator[0].execution_arn}/$default/GET/events/*/findings",
    ]
  }
}

resource "aws_iam_role_policy" "investigator_caller_invoke" {
  count = var.investigator_hosting_enabled ? 1 : 0

  name   = "${var.project}-investigator-invoke"
  role   = aws_iam_role.investigator_caller[0].id
  policy = data.aws_iam_policy_document.investigator_caller_invoke[0].json
}

resource "aws_cognito_identity_pool_roles_attachment" "investigator" {
  count = var.investigator_hosting_enabled ? 1 : 0

  identity_pool_id = aws_cognito_identity_pool.investigator[0].id

  roles = {
    authenticated = aws_iam_role.investigator_caller[0].arn
  }
}

resource "random_id" "investigator_ui_suffix" {
  count = var.investigator_hosting_enabled ? 1 : 0

  byte_length = 4
}

resource "aws_s3_bucket" "investigator_ui" {
  count = var.investigator_hosting_enabled ? 1 : 0

  bucket        = "${var.project}-investigator-ui-${random_id.investigator_ui_suffix[0].hex}"
  force_destroy = true

  tags = {
    Project = var.project
  }
}

resource "aws_s3_bucket_public_access_block" "investigator_ui" {
  count = var.investigator_hosting_enabled ? 1 : 0

  bucket = aws_s3_bucket.investigator_ui[0].id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "investigator_ui" {
  count = var.investigator_hosting_enabled ? 1 : 0

  bucket = aws_s3_bucket.investigator_ui[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_cloudfront_origin_access_control" "investigator_ui" {
  count = var.investigator_hosting_enabled ? 1 : 0

  name                              = "${var.project}-investigator-ui"
  description                       = "Vautyn investigator timeline origin access"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

data "aws_cloudfront_cache_policy" "caching_optimized" {
  count = var.investigator_hosting_enabled ? 1 : 0

  name = "Managed-CachingOptimized"
}

resource "aws_cloudfront_distribution" "investigator_ui" {
  count = var.investigator_hosting_enabled ? 1 : 0

  enabled             = true
  is_ipv6_enabled     = true
  comment             = "Vautyn investigator timeline"
  default_root_object = "index.html"
  price_class         = "PriceClass_100"
  http_version        = "http2"

  origin {
    domain_name              = aws_s3_bucket.investigator_ui[0].bucket_regional_domain_name
    origin_id                = "investigator-ui"
    origin_access_control_id = aws_cloudfront_origin_access_control.investigator_ui[0].id
  }

  default_cache_behavior {
    target_origin_id       = "investigator-ui"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    compress               = true
    cache_policy_id        = data.aws_cloudfront_cache_policy.caching_optimized[0].id
  }

  custom_error_response {
    error_code         = 403
    response_code      = 200
    response_page_path = "/index.html"
  }

  custom_error_response {
    error_code         = 404
    response_code      = 200
    response_page_path = "/index.html"
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }

  tags = {
    Project = var.project
  }
}

data "aws_iam_policy_document" "investigator_ui" {
  count = var.investigator_hosting_enabled ? 1 : 0

  statement {
    sid     = "AllowCloudFrontRead"
    actions = ["s3:GetObject"]
    resources = [
      "${aws_s3_bucket.investigator_ui[0].arn}/*",
    ]

    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "AWS:SourceArn"
      values   = [aws_cloudfront_distribution.investigator_ui[0].arn]
    }
  }
}

resource "aws_s3_bucket_policy" "investigator_ui" {
  count = var.investigator_hosting_enabled ? 1 : 0

  bucket = aws_s3_bucket.investigator_ui[0].id
  policy = data.aws_iam_policy_document.investigator_ui[0].json

  depends_on = [aws_s3_bucket_public_access_block.investigator_ui]
}

resource "aws_s3_object" "investigator_ui" {
  for_each = local.investigator_ui_files

  bucket        = aws_s3_bucket.investigator_ui[0].id
  key           = each.value
  source        = "${local.investigator_ui_dist}/${each.value}"
  etag          = filemd5("${local.investigator_ui_dist}/${each.value}")
  content_type  = lookup(local.investigator_ui_types, element(split(".", each.value), length(split(".", each.value)) - 1), "application/octet-stream")
  cache_control = each.value == "index.html" ? "no-store" : "public, max-age=31536000, immutable"
}

resource "aws_s3_object" "investigator_runtime_config" {
  count = var.investigator_hosting_enabled ? 1 : 0

  bucket        = aws_s3_bucket.investigator_ui[0].id
  key           = "config.js"
  content_type  = "application/javascript"
  cache_control = "no-store"
  content = trimspace(<<-CONFIG
    window.__VAUTYN_RUNTIME__ = {
      mode: "hosted",
      region: ${jsonencode(var.region)},
      userPoolId: ${jsonencode(aws_cognito_user_pool.investigator[0].id)},
      userPoolClientId: ${jsonencode(aws_cognito_user_pool_client.investigator[0].id)},
      userPoolDomain: ${jsonencode("https://${aws_cognito_user_pool_domain.investigator[0].domain}.auth.${var.region}.amazoncognito.com")},
      identityPoolId: ${jsonencode(aws_cognito_identity_pool.investigator[0].id)},
      investigatorApiUrl: ${jsonencode(aws_apigatewayv2_api.investigator[0].api_endpoint)}
    };
  CONFIG
  )
}

output "investigator_hosting_enabled" {
  value = var.investigator_hosting_enabled
}

output "investigator_function_name" {
  value = var.investigator_hosting_enabled ? aws_lambda_function.investigator[0].function_name : null
}

output "investigator_api_url" {
  value = var.investigator_hosting_enabled ? aws_apigatewayv2_api.investigator[0].api_endpoint : null
}

output "investigator_ui_url" {
  value = var.investigator_hosting_enabled ? "https://${aws_cloudfront_distribution.investigator_ui[0].domain_name}/" : null
}

output "investigator_user_pool_id" {
  value = var.investigator_hosting_enabled ? aws_cognito_user_pool.investigator[0].id : null
}

output "investigator_user_pool_client_id" {
  value = var.investigator_hosting_enabled ? aws_cognito_user_pool_client.investigator[0].id : null
}

output "investigator_identity_pool_id" {
  value = var.investigator_hosting_enabled ? aws_cognito_identity_pool.investigator[0].id : null
}

output "investigator_caller_role_arn" {
  value = var.investigator_hosting_enabled ? aws_iam_role.investigator_caller[0].arn : null
}
