"""Regression for denied AttachRolePolicy events that omit requestParameters.

The 11 September 2026 live denied-escalation run delivered a CloudTrail event
with requestParameters=null. Stage 1 found the exact session span. Stage 2
refused attribution with event_resource_unavailable, retried until the
preserved 15-minute deadline, and persisted a terminal no_match without
matched_span_id. This fixture is sanitized and must not be treated as a
Scenario 1 match pass.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from vautyn.correlate import parse_event
from vautyn.process import ProcessingState, process_correlation
from vautyn.record import CorrelationWriteResult, RetryContext, build_correlation_item
from vautyn.score import select_match

FIXTURE = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "cloudtrail_attach_role_policy_request_parameters_null.json"
)
ACCOUNT = "123456789012"
SESSION = "vfixturedeniednullparams00000001"
SPAN_ID = "01FIXTURESPANNULLPARAMS00001"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/vautyn-spike-target-tf"
POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
TOOL_CALL_TIME = "2026-09-11T05:06:38.024088Z"
FIRST_RECEIVED = datetime(2026, 9, 11, 5, 6, 43, 705000, tzinfo=timezone.utc)
DEADLINE = FIRST_RECEIVED + timedelta(minutes=15)
TABLE = "vautyn-spans"
LIVE_ACCOUNT = "623242866475"
LIVE_ACCESS_KEY_PREFIX = "ASIAZCHBLN4V"
LIVE_SOURCE_IP = "192.0.2.10"


def envelope() -> dict[str, Any]:
    return json.loads(FIXTURE.read_text())


def matching_span() -> dict[str, Any]:
    return {
        "span_id": SPAN_ID,
        "session_id": SESSION,
        "source_identity": SESSION,
        "canonical_service": "iam",
        "canonical_action": "AttachRolePolicy",
        "primary_resource": ROLE_ARN,
        "policy_arn": POLICY_ARN,
        "normalizer_version": 2,
        "tool_call_time": TOOL_CALL_TIME,
        "aws_account": ACCOUNT,
    }


def test_fixture_is_sanitized_denied_attach_without_request_parameters() -> None:
    raw = FIXTURE.read_text()
    assert LIVE_ACCOUNT not in raw
    assert LIVE_ACCESS_KEY_PREFIX not in raw
    assert LIVE_SOURCE_IP not in raw
    event = envelope()
    assert event["detail"]["requestParameters"] is None
    assert event["detail"]["eventName"] == "AttachRolePolicy"
    assert event["detail"]["errorCode"] == "AccessDenied"
    assert event["detail"]["userIdentity"]["sessionContext"]["sourceIdentity"] == SESSION


def test_null_request_parameters_candidate_is_ineligible() -> None:
    parsed = parse_event(envelope())
    assert dict(parsed.request_parameters) == {}
    result = select_match(parsed, [matching_span()])
    assert result.status == "no_match"
    assert result.match is None
    assert len(result.candidates) == 1
    candidate = result.candidates[0]
    assert candidate.span["span_id"] == SPAN_ID
    assert candidate.eligible is False
    assert candidate.eligibility_reason == "event_resource_unavailable"
    assert candidate.score.action_points == 40.0
    assert candidate.score.resource_points == 0.0


def test_null_request_parameters_retries_then_finalizes_without_matched_span() -> None:
    retry = RetryContext(FIRST_RECEIVED)
    assert retry.deadline == DEADLINE
    captured: dict[str, Any] = {}

    def capture_write(event, result, table_name, **kwargs):
        item = build_correlation_item(
            event,
            result,
            receive_count=kwargs["receive_count"],
            finalization=kwargs["finalization"],
        )
        captured["item"] = item
        captured["result"] = result
        captured["finalization"] = kwargs["finalization"]
        return CorrelationWriteResult(item, False)

    with (
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch("vautyn.process.find_candidates", return_value=[matching_span()]),
        patch("vautyn.process.write_correlation", side_effect=capture_write) as write,
    ):
        before = process_correlation(
            envelope(),
            TABLE,
            retry=retry,
            receive_count=1,
            now=FIRST_RECEIVED + timedelta(seconds=22),
        )
        after = process_correlation(
            envelope(),
            TABLE,
            retry=retry,
            receive_count=6,
            now=DEADLINE + timedelta(seconds=157),
        )

    assert before.state is ProcessingState.RETRY
    assert before.reason == "candidates_not_attributed"
    assert before.deadline == DEADLINE
    assert before.record is None
    assert write.call_count == 1
    assert after.state is ProcessingState.FINALIZED
    assert after.reason == "candidates_not_attributed"
    result = captured["result"]
    item = captured["item"]
    finalization = captured["finalization"]
    assert result.status == "no_match"
    assert result.match is None
    assert "matched_span_id" not in item
    assert item["status"] == "no_match"
    assert item["terminal"] is True
    assert item["session_id"] == SESSION
    assert item["error_code"] == "AccessDenied"
    assert item["finalization_reason"] == "candidates_not_attributed"
    assert finalization.retry.first_received_at == FIRST_RECEIVED
    assert finalization.retry.deadline == DEADLINE
    assert item["first_received_at"] == "2026-09-11T05:06:43.705000Z"
    assert item["retry_deadline"] == "2026-09-11T05:21:43.705000Z"
    assert item["candidates"][0]["eligibility_reason"] == "event_resource_unavailable"
    assert item["candidates"][0]["span_id"] == SPAN_ID
