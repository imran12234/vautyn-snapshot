from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
INVESTIGATOR_TF = (ROOT / "infra" / "investigator.tf").read_text()
WORKER_TF = (ROOT / "infra" / "correlation_worker.tf").read_text()
VARIABLES_TF = (ROOT / "infra" / "variables.tf").read_text()
COLLECTOR_TF = (ROOT / "infra" / "collector.tf").read_text()


def test_investigator_hosting_is_disabled_by_default() -> None:
    variable = VARIABLES_TF.split('variable "investigator_hosting_enabled"', 1)[1]
    assert "default     = false" in variable
    assert INVESTIGATOR_TF.count("count = var.investigator_hosting_enabled ? 1 : 0") >= 8


def test_investigator_plan_cannot_enable_the_processing_pipeline() -> None:
    assert "correlation_pipeline_enabled" not in INVESTIGATOR_TF
    assert "correlation_mapping_only_enabled" not in INVESTIGATOR_TF
    assert (
        "count = local.correlation_eventbridge_target_enabled ? 1 : 0" in WORKER_TF
    )
    assert "enabled          = local.correlation_mapping_enabled" in WORKER_TF


def test_investigator_lambda_is_unreserved_and_uses_separate_package() -> None:
    assert "reserved_concurrent_executions" not in INVESTIGATOR_TF
    assert "vautyn-investigator.zip" in INVESTIGATOR_TF
    assert "vautyn.investigator_handler.handler" in INVESTIGATOR_TF
    assert re.search(r'VAUTYN_SESSION_STORE\s+=\s+"dynamodb"', INVESTIGATOR_TF)
    assert re.search(
        r'VAUTYN_INVESTIGATOR_AUTH_MODE\s+=\s+"api_gateway_iam"',
        INVESTIGATOR_TF,
    )
    assert "VAUTYN_INVESTIGATOR_CALLER_ROLE_ARN" in INVESTIGATOR_TF
    assert "VAUTYN_COLLECTOR_CALLER_ROLE_ARN" in INVESTIGATOR_TF


def test_investigator_iam_is_read_only_and_not_ingest() -> None:
    policy = INVESTIGATOR_TF.split(
        'data "aws_iam_policy_document" "investigator" {', 1
    )[1].split('resource "aws_iam_role" "investigator"', 1)[0]
    assert "dynamodb:Query" in policy
    assert "dynamodb:GetItem" in policy
    assert "dynamodb:PutItem" not in policy
    assert "s3:PutObject" not in policy
    assert "s3:GetObject" not in policy
    assert "sqs:ReceiveMessage" not in policy
    assert "sqs:SendMessage" not in policy
    assert "iam:AttachRolePolicy" not in policy
    assert "GSI1" not in policy
    assert "aws_dynamodb_table.spans.arn" in policy


INVESTIGATOR_SESSION_PERMISSION_SUFFIX = "/$default/GET/sessions/*/events"
INVESTIGATOR_FINDING_PERMISSION_SUFFIX = "/$default/GET/events/*/findings"
INVESTIGATOR_EXECUTION_ARN = (
    "arn:aws:execute-api:us-east-1:623242866475:investapi"
)
CONCRETE_SESSION = "v6275e6533ee24722955c7e185bd11a06"


def investigator_permission_matches(candidate: str, suffix: str) -> bool:
    pattern = re.escape(
        f"{INVESTIGATOR_EXECUTION_ARN}{suffix}"
    ).replace(r"\*", r"[^/]+")
    return re.fullmatch(pattern, candidate) is not None


def test_investigator_lambda_permissions_match_only_read_paths() -> None:
    permission = INVESTIGATOR_TF.split(
        'resource "aws_lambda_permission" "investigator_http_api"', 1
    )[1].split("\n}", 1)[0]
    route = INVESTIGATOR_TF.split(
        'resource "aws_apigatewayv2_route" "investigator_events"', 1
    )[1].split("\n}", 1)[0]
    finding_permission = INVESTIGATOR_TF.split(
        'resource "aws_lambda_permission" "investigator_http_api_findings"', 1
    )[1].split("\n}", 1)[0]
    finding_route = INVESTIGATOR_TF.split(
        'resource "aws_apigatewayv2_route" "investigator_findings"', 1
    )[1].split("\n}", 1)[0]
    assert "GET /sessions/{session_id}/events" in route
    assert (
        "${aws_apigatewayv2_api.investigator[0].execution_arn}/$default/GET/sessions/*/events"
        in permission
    )
    assert "GET /events/{event_id}/findings" in finding_route
    assert re.search(r'authorization_type\s*=\s*"AWS_IAM"', finding_route)
    assert (
        "${aws_apigatewayv2_api.investigator[0].execution_arn}/$default/GET/events/*/findings"
        in finding_permission
    )
    assert "/$default/GET/sessions/{session_id}/events" not in permission
    assert "/$default/*" not in permission
    assert "execution_arn}/*" not in permission
    allowed = (
        f"{INVESTIGATOR_EXECUTION_ARN}/$default/GET/sessions/{CONCRETE_SESSION}/events"
    )
    assert investigator_permission_matches(
        allowed, INVESTIGATOR_SESSION_PERMISSION_SUFFIX
    )
    assert not investigator_permission_matches(
        f"arn:aws:execute-api:us-east-1:623242866475:otherapi/$default/GET/sessions/{CONCRETE_SESSION}/events",
        INVESTIGATOR_SESSION_PERMISSION_SUFFIX,
    )
    assert not investigator_permission_matches(
        f"{INVESTIGATOR_EXECUTION_ARN}/prod/GET/sessions/{CONCRETE_SESSION}/events",
        INVESTIGATOR_SESSION_PERMISSION_SUFFIX,
    )
    assert not investigator_permission_matches(
        f"{INVESTIGATOR_EXECUTION_ARN}/$default/POST/sessions/{CONCRETE_SESSION}/events",
        INVESTIGATOR_SESSION_PERMISSION_SUFFIX,
    )
    assert not investigator_permission_matches(
        f"{INVESTIGATOR_EXECUTION_ARN}/$default/GET/health",
        INVESTIGATOR_SESSION_PERMISSION_SUFFIX,
    )
    assert not investigator_permission_matches(
        f"{INVESTIGATOR_EXECUTION_ARN}/$default/GET/sessions/{CONCRETE_SESSION}/spans",
        INVESTIGATOR_SESSION_PERMISSION_SUFFIX,
    )
    assert not investigator_permission_matches(
        f"{INVESTIGATOR_EXECUTION_ARN}/*", INVESTIGATOR_SESSION_PERMISSION_SUFFIX
    )
    assert not investigator_permission_matches(
        f"{INVESTIGATOR_EXECUTION_ARN}/$default/*",
        INVESTIGATOR_SESSION_PERMISSION_SUFFIX,
    )
    event_id = "ba924586-edb6-41d5-9c80-ae534cd3fe3f"
    assert investigator_permission_matches(
        f"{INVESTIGATOR_EXECUTION_ARN}/$default/GET/events/{event_id}/findings",
        INVESTIGATOR_FINDING_PERMISSION_SUFFIX,
    )
    assert not investigator_permission_matches(
        f"{INVESTIGATOR_EXECUTION_ARN}/$default/GET/events/{event_id}/raw",
        INVESTIGATOR_FINDING_PERMISSION_SUFFIX,
    )


def test_investigator_route_uses_iam_and_rejects_agent_invoke() -> None:
    route = INVESTIGATOR_TF.split(
        'resource "aws_apigatewayv2_route" "investigator_events"', 1
    )[1].split("\n}", 1)[0]
    assert re.search(r'authorization_type\s*=\s*"AWS_IAM"', route)
    assert "GET /sessions/{session_id}/events" in route
    caller = INVESTIGATOR_TF.split(
        'data "aws_iam_policy_document" "investigator_caller_invoke"', 1
    )[1].split('resource "aws_iam_role_policy" "investigator_caller_invoke"', 1)[0]
    assert '["execute-api:Invoke"]' in caller
    assert "/$default/GET/sessions/*/events" in caller
    assert "/$default/GET/events/*/findings" in caller
    assert "POST/spans" not in caller
    assert "GET/health" not in caller
    assert "lambda:InvokeFunction" not in caller
    assert "iam:AttachRolePolicy" not in caller
    assert "VAUTYN_SECRET_ACCESS_KEY" not in INVESTIGATOR_TF
    assert "VAUTYN_ACCESS_KEY_ID" not in INVESTIGATOR_TF
    assert "VAUTYN_INVESTIGATOR_SECRET_ACCESS_KEY" not in INVESTIGATOR_TF


def test_investigator_cognito_is_admin_only_and_not_unauthenticated() -> None:
    assert "allow_admin_create_user_only = true" in INVESTIGATOR_TF
    assert "allow_unauthenticated_identities = false" in INVESTIGATOR_TF
    assert "generate_secret                      = false" in INVESTIGATOR_TF
    assert 'allowed_oauth_flows                  = ["code"]' in INVESTIGATOR_TF
    assert "vautyn-investigator-role-tf" in INVESTIGATOR_TF or (
        "${var.project}-investigator-role-tf" in INVESTIGATOR_TF
    )
    assert "sts:SetSourceIdentity" not in INVESTIGATOR_TF


def test_investigator_ui_stays_private_and_has_no_bundle_secrets() -> None:
    assert "block_public_acls       = true" in INVESTIGATOR_TF
    assert 'key           = "config.js"' in INVESTIGATOR_TF
    assert "window.__VAUTYN_RUNTIME__" in INVESTIGATOR_TF
    assert "secret" not in INVESTIGATOR_TF.lower().split("generate_secret")[-1].split(
        "resource ", 1
    )[0]
    assert "collector" in COLLECTOR_TF
    assert "investigator_hosting_enabled" not in COLLECTOR_TF
