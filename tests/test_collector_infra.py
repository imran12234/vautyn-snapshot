from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
COLLECTOR_TF = (ROOT / "infra" / "collector.tf").read_text()
WORKER_TF = (ROOT / "infra" / "correlation_worker.tf").read_text()
VARIABLES_TF = (ROOT / "infra" / "variables.tf").read_text()


def test_collector_ingress_is_disabled_by_default() -> None:
    variable = VARIABLES_TF.split('variable "collector_ingress_enabled"', 1)[1]
    assert "default     = false" in variable
    assert "count = var.collector_ingress_enabled ? 1 : 0" in COLLECTOR_TF
    assert 'resource "aws_apigatewayv2_api" "collector"' in COLLECTOR_TF
    assert "collector_ingress_enabled" in COLLECTOR_TF


def test_collector_plan_cannot_enable_the_processing_pipeline() -> None:
    assert "correlation_pipeline_enabled" not in COLLECTOR_TF
    assert "correlation_mapping_only_enabled" not in COLLECTOR_TF
    assert (
        "count = local.correlation_eventbridge_target_enabled ? 1 : 0" in WORKER_TF
    )
    assert "enabled          = local.correlation_mapping_enabled" in WORKER_TF
    assert (
        "correlation_eventbridge_target_enabled = var.correlation_pipeline_enabled"
        in WORKER_TF
    )


def test_collector_lambda_is_unreserved_and_uses_separate_package() -> None:
    assert "reserved_concurrent_executions" not in COLLECTOR_TF
    assert "vautyn-collector.zip" in COLLECTOR_TF
    assert "vautyn.collector_handler.handler" in COLLECTOR_TF
    assert re.search(
        r"VAUTYN_AWS_ACCOUNT\s+=\s+data\.aws_caller_identity\.current\.account_id",
        COLLECTOR_TF,
    )
    assert re.search(r"VAUTYN_TABLE\s+=\s+aws_dynamodb_table\.spans\.name", COLLECTOR_TF)
    assert re.search(r"VAUTYN_BUCKET\s+=\s+aws_s3_bucket\.evidence\.id", COLLECTOR_TF)
    assert re.search(
        r'VAUTYN_AUTH_MODE\s+=\s+"api_gateway_iam"',
        COLLECTOR_TF,
    )


def test_collector_iam_is_limited_to_evidence_and_span_writes() -> None:
    policy = COLLECTOR_TF.split(
        'data "aws_iam_policy_document" "collector"', 1
    )[1].split('resource "aws_iam_role" "collector"', 1)[0]
    assert "s3:PutObject" in policy
    assert "s3:GetObject" in policy
    assert "s3:GetObjectVersion" in policy
    assert "dynamodb:GetItem" in policy
    assert "dynamodb:PutItem" in policy
    assert "dynamodb:Query" in policy
    assert "sqs:ReceiveMessage" not in policy
    assert "iam:AttachRolePolicy" not in policy
    assert "${aws_s3_bucket.evidence.arn}/spans/*" in policy
    assert "aws_dynamodb_table.spans.arn" in policy
    assert "GSI1" not in policy


def test_ingress_authenticates_both_routes_without_shared_secrets() -> None:
    for name in ("collector_spans", "collector_health"):
        route = COLLECTOR_TF.split(f'resource "aws_apigatewayv2_route" "{name}"', 1)[1].split("\n}", 1)[0]
        assert re.search(r'authorization_type\s*=\s*"AWS_IAM"', route)
    assert "collector_sigv4" not in COLLECTOR_TF + VARIABLES_TF
    assert "VAUTYN_SECRET_ACCESS_KEY" not in COLLECTOR_TF
    assert "VAUTYN_ACCESS_KEY_ID" not in COLLECTOR_TF
    assert "VAUTYN_COLLECTOR_API_ID" in COLLECTOR_TF
    assert "VAUTYN_COLLECTOR_CALLER_ROLE_ARN" in COLLECTOR_TF


def test_agent_can_only_invoke_exact_collector_routes() -> None:
    policy = COLLECTOR_TF.split('data "aws_iam_policy_document" "agent_collector_invoke"', 1)[1].split('resource "aws_iam_role_policy"', 1)[0]
    assert '["execute-api:Invoke"]' in policy
    assert "/$default/POST/spans" in policy
    assert "/$default/GET/health" in policy
    assert "lambda:InvokeFunction" not in policy
    assert "iam:AttachRolePolicy" not in policy
    permission = COLLECTOR_TF.split('resource "aws_lambda_permission" "collector_http_api"', 1)[1].split('data "aws_iam_policy_document"', 1)[0]
    assert "source_account" in permission
    assert '/$default/${each.value}' in permission
