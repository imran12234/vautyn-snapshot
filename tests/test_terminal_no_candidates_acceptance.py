"""Synthetic terminal no-candidates acceptance.

Never POST a matching span. The EventBridge envelope is labeled synthetic
and uses a new eventID and session. Do not reuse delayed-telemetry or
positive-attribution identities.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from vautyn.correlate import CandidatesNotFound, parse_event
from vautyn.process import ProcessingState, process_correlation
from vautyn.record import (
    DEFAULT_RETRY_HORIZON,
    CorrelationWriteResult,
    FinalizationContext,
    RetryContext,
    build_correlation_item,
)
from vautyn.score import MatchResult

ROOT = Path(__file__).resolve().parents[1]
ENVELOPE = (
    ROOT
    / "tests"
    / "fixtures"
    / "synthetic_terminal_no_candidates_eventbridge.json"
)
WORKER_TF = (ROOT / "infra" / "correlation_worker.tf").read_text()

ACCOUNT = "623242866475"
EVENT_ID = "5e283752-f446-574a-8a63-1f40d2e30e44"
SESSION = "vsyntheticterminalnocand000000001"
TABLE = "vautyn-spans"
FIRST_RECEIVED = datetime(2026, 9, 11, 6, 45, 0, tzinfo=timezone.utc)
DEADLINE = FIRST_RECEIVED + DEFAULT_RETRY_HORIZON
VISIBILITY_SECONDS = 210

FORBIDDEN_EVENT_IDS = {
    "ba924586-edb6-41d5-9c80-ae534cd3fe3f",
    "b0dbaad7-ac41-4115-afa7-33089e2871ae",
    "a281e2b3-af09-56ac-bab0-41eaf6913f1a",
}
FORBIDDEN_SESSIONS = {
    "v6275e6533ee24722955c7e185bd11a06",
    "v3e7e83aec4da47cc8f7856f3f961628d",
    "vsyntheticdelayedtelemetry00000001",
}


def envelope() -> dict:
    return json.loads(ENVELOPE.read_text())


def test_terminal_fixture_is_labeled_and_does_not_reuse_prior_identities() -> None:
    raw = ENVELOPE.read_text()
    event = envelope()
    label = event["vautyn_acceptance"]
    assert label["kind"] == "synthetic-event/terminal-no-candidates"
    assert "SYNTHETIC" in label["label"]
    assert "Never POST" in label["label"]
    assert event["detail"]["eventID"] == EVENT_ID
    assert (
        event["detail"]["userIdentity"]["sessionContext"]["sourceIdentity"]
        == SESSION
    )
    for forbidden in FORBIDDEN_EVENT_IDS | FORBIDDEN_SESSIONS:
        assert forbidden not in raw
    assert event["detail"]["userAgent"] == "VautynSyntheticTerminalNoCandidates/1.0"


def test_synthetic_event_parses_and_has_no_span_fixture() -> None:
    parsed = parse_event(envelope())
    assert parsed.event_id == EVENT_ID
    assert parsed.source_identity == SESSION
    assert parsed.aws_account == ACCOUNT
    span_fixture = (
        ROOT / "tests" / "fixtures" / "synthetic_terminal_no_candidates_span.json"
    )
    assert not span_fixture.exists()


def test_no_candidates_retries_before_deadline_then_terminal_no_match() -> None:
    retry = RetryContext(FIRST_RECEIVED)
    parsed = parse_event(envelope())
    empty = MatchResult(status="no_match", match=None, candidates=())
    final = build_correlation_item(
        parsed,
        empty,
        receive_count=6,
        finalization=FinalizationContext(
            retry=retry,
            attempted_at=DEADLINE,
            reason="no_candidates",
        ),
    )
    with (
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch(
            "vautyn.process.find_candidates",
            side_effect=CandidatesNotFound("none"),
        ),
        patch("vautyn.process.write_correlation") as write,
    ):
        first = process_correlation(
            envelope(), TABLE, retry=retry, receive_count=1, now=FIRST_RECEIVED
        )
        before = process_correlation(
            envelope(),
            TABLE,
            retry=retry,
            receive_count=5,
            now=DEADLINE - timedelta(microseconds=1),
        )
        write.return_value = CorrelationWriteResult(final, False)
        terminal = process_correlation(
            envelope(),
            TABLE,
            retry=retry,
            receive_count=6,
            now=DEADLINE,
        )
    assert first.state is ProcessingState.RETRY
    assert first.reason == "no_candidates"
    assert first.deadline == DEADLINE
    assert first.record is None
    assert before.state is ProcessingState.RETRY
    assert before.reason == "no_candidates"
    assert terminal.state is ProcessingState.FINALIZED
    assert terminal.reason == "no_candidates"
    assert write.call_count == 1
    written_retry = write.call_args.kwargs["finalization"].retry
    assert written_retry.first_received_at == FIRST_RECEIVED
    assert written_retry.deadline == DEADLINE


def test_terminal_no_candidates_record_has_no_matched_span() -> None:
    parsed = parse_event(envelope())
    retry = RetryContext(FIRST_RECEIVED)
    item = build_correlation_item(
        parsed,
        MatchResult(status="no_match", match=None, candidates=()),
        receive_count=6,
        finalization=FinalizationContext(
            retry=retry,
            attempted_at=DEADLINE,
            reason="no_candidates",
        ),
    )
    assert item["status"] == "no_match"
    assert item["finalization_reason"] == "no_candidates"
    assert item["terminal"] is True
    assert "matched_span_id" not in item
    assert item["candidates"] == []
    assert item["first_received_at"] == "2026-09-11T06:45:00.000000Z"
    assert item["retry_deadline"] == "2026-09-11T07:00:00.000000Z"
    assert item["session_id"] == SESSION
    assert item["event_id"] == EVENT_ID


def test_observation_bound_exceeds_deadline_for_visibility_redelivery() -> None:
    # Visibility is 210s. The receive after the 15-minute deadline is the
    # terminal attempt. Five intervals of 210s = 1050s after first receive.
    intervals_to_sixth_receive = 5 * VISIBILITY_SECONDS
    assert intervals_to_sixth_receive > int(DEFAULT_RETRY_HORIZON.total_seconds())
    overall_timeout = timedelta(minutes=25)
    assert overall_timeout > DEFAULT_RETRY_HORIZON + timedelta(
        seconds=VISIBILITY_SECONDS
    )
    assert "correlation_visibility_timeout_seconds = 210" in WORKER_TF
    assert "maxReceiveCount     = 10" in WORKER_TF
