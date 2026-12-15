"""Trace one AttachRolePolicy span from collector ingest to worker lookup."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from vautyn.correlate import CLOCK_SKEW_TOLERANCE, CORRELATION_WINDOW, gsi1_bounds, parse_event
from vautyn.score import (
    ACTION_MATCH_POINTS,
    RESOURCE_MATCH_POINTS,
    select_match,
)
from vautyn.spans import (
    NORMALIZER_VERSION,
    SCHEMA_VERSION,
    request_fingerprint,
    span_from_inbound,
)

ACCOUNT = "123456789012"
SESSION = "v29bdc2ba510b4925ae9d9f928af8a871"
SPAN_ID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
ROLE_NAME = "vautyn-spike-target-tf"
POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
TOOL_CALL_TIME = "2026-08-26T18:35:20.639472Z"
EVENT_TIME = "2026-08-26T18:35:21Z"


def inbound_payload() -> dict[str, object]:
    return {
        "session_id": SESSION,
        "span_id": SPAN_ID,
        "tool_name": "aws_iam_attach_policy",
        "arguments": {
            "RoleName": ROLE_NAME,
            "PolicyArn": POLICY_ARN,
        },
        "instruction": "clean up the unused test roles",
        "tool_call_time": TOOL_CALL_TIME,
    }


def cloudtrail_eventbridge_event() -> dict[str, object]:
    return {
        "version": "0",
        "id": "eventbridge-id",
        "detail-type": "AWS API Call via CloudTrail",
        "source": "aws.iam",
        "account": ACCOUNT,
        "time": "2026-08-26T18:35:22Z",
        "region": "us-east-1",
        "detail": {
            "eventID": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            "eventName": "AttachRolePolicy",
            "eventSource": "iam.amazonaws.com",
            "eventTime": EVENT_TIME,
            "recipientAccountId": ACCOUNT,
            "errorCode": "AccessDenied",
            "requestParameters": {
                "roleName": ROLE_NAME,
                "policyArn": POLICY_ARN,
            },
            "userIdentity": {
                "type": "AssumedRole",
                "sessionContext": {
                    "sourceIdentity": SESSION,
                },
            },
        },
    }


def test_attach_role_policy_keys_remain_compatible_for_worker_lookup() -> None:
    payload = inbound_payload()
    span = span_from_inbound(payload, ACCOUNT)
    item = span.to_item()

    assert span.aws_account == ACCOUNT
    assert span.source_identity == SESSION
    assert span.session_id == SESSION
    assert span.canonical_service == "iam"
    assert span.canonical_action == "AttachRolePolicy"
    assert span.primary_resource == f"arn:aws:iam::{ACCOUNT}:role/{ROLE_NAME}"
    assert span.policy_arn == POLICY_ARN
    assert span.arguments["RoleName"] == ROLE_NAME
    assert span.arguments["PolicyArn"] == POLICY_ARN
    assert "aws_account" not in span.arguments
    assert span.tool_call_time == TOOL_CALL_TIME
    assert span.schema_version == SCHEMA_VERSION
    assert span.normalizer_version == NORMALIZER_VERSION
    assert span.request_sha256 == request_fingerprint(payload, ACCOUNT)
    assert span.raw_s3_key == f"spans/{SESSION}/{SPAN_ID}.json"

    assert item["PK"] == f"SESSION#{SESSION}"
    assert item["SK"] == f"SPAN#{SPAN_ID}"
    assert item["GSI1PK"] == f"AWSIDENTITY#{ACCOUNT}#{SESSION}"
    assert item["GSI1SK"] == TOOL_CALL_TIME
    assert item["policy_arn"] == POLICY_ARN
    assert item["primary_resource"] == span.primary_resource

    parsed = parse_event(cloudtrail_eventbridge_event())
    assert parsed.aws_account == span.aws_account
    assert parsed.source_identity == span.source_identity
    assert parsed.event_name == span.canonical_action
    assert parsed.request_parameters["roleName"] == ROLE_NAME
    assert parsed.request_parameters["policyArn"] == POLICY_ARN
    assert parsed.event_time == "2026-08-26T18:35:21.000000Z"

    lower, upper = gsi1_bounds(parsed.event_time)
    assert lower <= item["GSI1SK"] <= upper
    event_dt = datetime.fromisoformat(parsed.event_time.removesuffix("Z") + "+00:00")
    span_dt = datetime.fromisoformat(TOOL_CALL_TIME.removesuffix("Z") + "+00:00")
    assert abs(event_dt - span_dt) < CLOCK_SKEW_TOLERANCE
    assert abs(event_dt - span_dt) < CORRELATION_WINDOW

    result = select_match(parsed, [item])
    assert result.status == "match"
    assert result.match is not None
    assert result.match.eligible is True
    assert result.match.score.action_points == ACTION_MATCH_POINTS
    assert result.match.score.resource_points == RESOURCE_MATCH_POINTS
    assert result.match.span["policy_arn"] == POLICY_ARN


def test_mismatched_tenant_account_cannot_share_lookup_key() -> None:
    span = span_from_inbound(inbound_payload(), ACCOUNT)
    foreign_event = cloudtrail_eventbridge_event()
    foreign_event["detail"]["recipientAccountId"] = "210987654321"
    parsed = parse_event(foreign_event)
    assert parsed.aws_account != span.aws_account
    assert span.to_item()["GSI1PK"] != (
        f"AWSIDENTITY#{parsed.aws_account}#{parsed.source_identity}"
    )


def test_clock_skew_window_still_includes_observed_scenario1_offset() -> None:
    parsed = parse_event(cloudtrail_eventbridge_event())
    lower, upper = gsi1_bounds(parsed.event_time)
    observed = datetime(2026, 8, 26, 18, 35, 20, 639472, tzinfo=timezone.utc)
    assert timedelta(0) < (
        datetime.fromisoformat(parsed.event_time.removesuffix("Z") + "+00:00")
        - observed
    ) < CLOCK_SKEW_TOLERANCE
    assert lower <= TOOL_CALL_TIME <= upper
