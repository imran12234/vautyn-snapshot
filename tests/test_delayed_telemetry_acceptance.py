"""Synthetic-event / live-collector delayed-telemetry acceptance.

This is not another real CloudTrail attribution test. The EventBridge
envelope is labeled synthetic and uses a new eventID and session. Do not
alter or reuse the finalized positive-attribution identity
(eventID ba924586-edb6-41d5-9c80-ae534cd3fe3f, session
v6275e6533ee24722955c7e185bd11a06, span 01M27G17HS8TB9GWX03BT7ETA8).
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from vautyn.correlate import CandidatesNotFound, gsi1_bounds, parse_event
from vautyn.process import ProcessingState, process_correlation
from vautyn.record import DEFAULT_RETRY_HORIZON, CorrelationWriteResult, RetryContext
from vautyn.score import select_match
from vautyn.spans import INBOUND_FIELDS, span_from_inbound, validate_session_id

ROOT = Path(__file__).resolve().parents[1]
ENVELOPE = (
    ROOT / "tests" / "fixtures" / "synthetic_delayed_telemetry_eventbridge.json"
)
SPAN_PAYLOAD = ROOT / "tests" / "fixtures" / "synthetic_delayed_telemetry_span.json"
WORKER_TF = (ROOT / "infra" / "correlation_worker.tf").read_text()
VARIABLES_TF = (ROOT / "infra" / "variables.tf").read_text()

ACCOUNT = "623242866475"
EVENT_ID = "a281e2b3-af09-56ac-bab0-41eaf6913f1a"
SESSION = "vsyntheticdelayedtelemetry00000001"
SPAN_ID = "01M27HCMP0VP7GNRAPQJMJN5RE"
EVENT_TIME = "2026-09-11T06:10:00Z"
TOOL_CALL_TIME = "2026-09-11T06:09:58.000000Z"
ROLE_NAME = "vautyn-attribution-target-tf"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/vautyn-attribution-deny-only"
TABLE = "vautyn-spans"
FIRST_RECEIVED = datetime(2026, 9, 11, 6, 12, 0, tzinfo=timezone.utc)
DEADLINE = FIRST_RECEIVED + DEFAULT_RETRY_HORIZON

FORBIDDEN_EVENT_IDS = {
    "ba924586-edb6-41d5-9c80-ae534cd3fe3f",
    "b0dbaad7-ac41-4115-afa7-33089e2871ae",
}
FORBIDDEN_SESSIONS = {
    "v6275e6533ee24722955c7e185bd11a06",
    "v3e7e83aec4da47cc8f7856f3f961628d",
}
FORBIDDEN_SPANS = {
    "01M27G17HS8TB9GWX03BT7ETA8",
    "01M27DRKHXWS5GXMPZMK8FSRST",
}


def envelope() -> dict:
    return json.loads(ENVELOPE.read_text())


def span_payload() -> dict:
    return json.loads(SPAN_PAYLOAD.read_text())


def matching_projection() -> dict:
    span = span_from_inbound(span_payload(), ACCOUNT)
    return span.to_item()


def test_synthetic_envelope_is_labeled_and_does_not_reuse_finalized_identity() -> None:
    raw = ENVELOPE.read_text()
    event = envelope()
    label = event["vautyn_acceptance"]
    assert label["kind"] == "synthetic-event/live-collector"
    assert "SYNTHETIC" in label["label"]
    assert event["detail"]["eventID"] == EVENT_ID
    assert (
        event["detail"]["userIdentity"]["sessionContext"]["sourceIdentity"]
        == SESSION
    )
    assert event["detail"]["eventID"] not in FORBIDDEN_EVENT_IDS
    assert SESSION not in FORBIDDEN_SESSIONS
    assert SPAN_ID not in FORBIDDEN_SPANS
    for forbidden in FORBIDDEN_EVENT_IDS | FORBIDDEN_SESSIONS | FORBIDDEN_SPANS:
        assert forbidden not in raw
    assert event["detail"]["userAgent"] == "VautynSyntheticDelayedTelemetry/1.0"
    assert event["detail"]["sourceIPAddress"] == "192.0.2.53"
    assert event["detail"]["userIdentity"]["accessKeyId"].startswith("ASIASYNTHETIC")


def test_synthetic_event_parses_with_role_and_policy_for_stage_two() -> None:
    parsed = parse_event(envelope())
    assert parsed.event_id == EVENT_ID
    assert parsed.source_identity == SESSION
    assert parsed.aws_account == ACCOUNT
    assert parsed.event_name == "AttachRolePolicy"
    assert parsed.request_parameters["roleName"] == ROLE_NAME
    assert parsed.request_parameters["policyArn"] == POLICY_ARN
    assert parsed.event_time == "2026-09-11T06:10:00.000000Z"


def test_span_payload_is_collector_inbound_only_with_original_tool_time() -> None:
    payload = span_payload()
    assert set(payload) == INBOUND_FIELDS
    assert payload["session_id"] == SESSION
    assert payload["span_id"] == SPAN_ID
    assert payload["tool_call_time"] == TOOL_CALL_TIME
    assert payload["arguments"]["RoleName"] == ROLE_NAME
    assert payload["arguments"]["PolicyArn"] == POLICY_ARN
    validate_session_id(payload["session_id"])
    span = span_from_inbound(payload, ACCOUNT)
    assert span.tool_call_time == TOOL_CALL_TIME
    assert span.ingested_at != TOOL_CALL_TIME
    assert span.raw_s3_key == f"spans/{SESSION}/{SPAN_ID}.json"


def test_fixture_tool_call_time_is_near_event_time_inside_stage_one_window() -> None:
    parsed = parse_event(envelope())
    lower, upper = gsi1_bounds(parsed.event_time)
    assert lower <= TOOL_CALL_TIME <= upper
    event_dt = datetime.fromisoformat(parsed.event_time.removesuffix("Z") + "+00:00")
    tool_dt = datetime.fromisoformat(TOOL_CALL_TIME.removesuffix("Z") + "+00:00")
    assert timedelta(0) < event_dt - tool_dt <= timedelta(seconds=5)


def test_matching_span_attributes_the_synthetic_event() -> None:
    result = select_match(parse_event(envelope()), [matching_projection()])
    assert result.status == "match"
    assert result.match is not None
    assert result.match.span["span_id"] == SPAN_ID
    assert result.match.eligible is True


def test_delayed_telemetry_retries_without_write_then_matches_once() -> None:
    retry = RetryContext(FIRST_RECEIVED)
    final = {
        "PK": f"SESSION#{SESSION}",
        "SK": f"CORRELATION#{EVENT_ID}",
        "status": "match",
        "terminal": True,
        "event_id": EVENT_ID,
        "session_id": SESSION,
        "matched_span_id": SPAN_ID,
        "first_received_at": "2026-09-11T06:12:00.000000Z",
        "retry_deadline": "2026-09-11T06:27:00.000000Z",
        "receive_count": 2,
    }
    with (
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch(
            "vautyn.process.find_candidates",
            side_effect=[CandidatesNotFound("not yet"), [matching_projection()]],
        ),
        patch(
            "vautyn.process.write_correlation",
            return_value=CorrelationWriteResult(final, False),
        ) as write,
    ):
        first = process_correlation(
            envelope(), TABLE, retry=retry, receive_count=1, now=FIRST_RECEIVED
        )
        second = process_correlation(
            envelope(),
            TABLE,
            retry=retry,
            receive_count=2,
            now=FIRST_RECEIVED + timedelta(seconds=210),
        )
    assert first.state is ProcessingState.RETRY
    assert first.reason == "no_candidates"
    assert first.deadline == DEADLINE
    assert first.record is None
    assert second.state is ProcessingState.FINALIZED
    assert second.reason == "match"
    assert second.record is final
    write.assert_called_once()
    written_retry = write.call_args.kwargs["finalization"].retry
    assert written_retry.first_received_at == FIRST_RECEIVED
    assert written_retry.deadline == DEADLINE


def test_captured_retry_clock_is_deadline_minus_fifteen_minutes() -> None:
    retry = RetryContext(FIRST_RECEIVED)
    assert retry.deadline - retry.first_received_at == timedelta(minutes=15)
    assert DEADLINE - FIRST_RECEIVED == timedelta(minutes=15)


def test_mapping_only_activation_leaves_eventbridge_sqs_target_off() -> None:
    mapping_only = VARIABLES_TF.split(
        'variable "correlation_mapping_only_enabled"', 1
    )[1].split("variable ", 1)[0]
    assert "default     = false" in mapping_only
    assert (
        "correlation_eventbridge_target_enabled = var.correlation_pipeline_enabled"
        in WORKER_TF
    )
    assert (
        "correlation_mapping_enabled            = "
        "var.correlation_pipeline_enabled || var.correlation_mapping_only_enabled"
        in WORKER_TF
    )
    assert (
        "count = local.correlation_eventbridge_target_enabled ? 1 : 0" in WORKER_TF
    )
    assert "enabled          = local.correlation_mapping_enabled" in WORKER_TF
