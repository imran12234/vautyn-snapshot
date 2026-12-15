from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch

from botocore.exceptions import ClientError
import pytest

from vautyn.correlate import CandidatesNotFound
from vautyn.process import (
    AttributionAttempt,
    ProcessingState,
    decide_attempt,
    process_correlation,
)
from vautyn.record import CorrelationWriteResult, RetryContext
from vautyn.score import MatchResult, ScoreBreakdown, ScoredCandidate

FIRST = datetime(2026, 9, 10, 12, tzinfo=timezone.utc)
DEADLINE = FIRST + timedelta(minutes=15)
TABLE = "vautyn-spans"
POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"


def raw_event() -> dict[str, Any]:
    return {
        "detail": {
            "eventID": "event-1",
            "eventName": "AttachRolePolicy",
            "eventSource": "iam.amazonaws.com",
            "eventTime": "2026-09-10T12:00:01Z",
            "recipientAccountId": "123456789012",
            "errorCode": "AccessDenied",
            "requestParameters": {
                "roleName": "target-role",
                "policyArn": POLICY,
            },
            "userIdentity": {
                "sessionContext": {"sourceIdentity": "v-session"}
            },
        }
    }


def span(span_id: str = "span-1", *, seconds: int = 0) -> dict[str, Any]:
    return {
        "span_id": span_id,
        "canonical_service": "iam",
        "canonical_action": "AttachRolePolicy",
        "primary_resource": "arn:aws:iam::123456789012:role/target-role",
        "policy_arn": POLICY,
        "normalizer_version": 2,
        "tool_call_time": (
            FIRST + timedelta(seconds=1 + seconds)
        ).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    }


def no_match_attempt() -> AttributionAttempt:
    candidate = ScoredCandidate(
        span=span(),
        score=ScoreBreakdown(20, 0, 0, 20, 0),
        eligible=True,
        eligibility_reason=None,
    )
    return AttributionAttempt(
        result=MatchResult("no_match", None, (candidate,)),
        unresolved_reason="candidates_not_attributed",
    )


def stored(status: str = "match") -> dict[str, Any]:
    item = {
        "PK": "SESSION#v-session",
        "SK": "CORRELATION#event-1",
        "record_type": "correlation",
        "schema_version": 2,
        "terminal": True,
        "status": status,
        "event_id": "event-1",
        "aws_account": "123456789012",
        "session_id": "v-session",
        "correlated_at": "2026-09-10T12:01:00.000000Z",
        "candidates": [],
        "scorer": {},
    }
    if status == "match":
        item["matched_span_id"] = "span-1"
    return item


def test_missing_candidates_before_deadline_retries_without_write() -> None:
    retry = RetryContext(FIRST)
    with (
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch(
            "vautyn.process.find_candidates",
            side_effect=CandidatesNotFound("not visible"),
        ),
        patch("vautyn.process.write_correlation") as write,
    ):
        outcome = process_correlation(
            raw_event(), TABLE, retry=retry, receive_count=1, now=FIRST
        )
    assert outcome.state is ProcessingState.RETRY
    assert outcome.reason == "no_candidates"
    assert outcome.deadline == DEADLINE
    assert outcome.record is None
    write.assert_not_called()


def test_scored_no_match_before_deadline_retries_without_write() -> None:
    with (
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch("vautyn.process.find_candidates", return_value=[span()]),
        patch(
            "vautyn.process.select_match",
            return_value=no_match_attempt().result,
        ),
        patch("vautyn.process.write_correlation") as write,
    ):
        outcome = process_correlation(
            raw_event(),
            TABLE,
            retry=RetryContext(FIRST),
            receive_count=2,
            now=FIRST + timedelta(minutes=10),
        )
    assert outcome.state is ProcessingState.RETRY
    assert outcome.reason == "candidates_not_attributed"
    write.assert_not_called()


def test_delayed_telemetry_retries_then_persists_exactly_one_match() -> None:
    retry = RetryContext(FIRST)
    final = stored()
    with (
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch(
            "vautyn.process.find_candidates",
            side_effect=[CandidatesNotFound("not yet"), [span()]],
        ),
        patch(
            "vautyn.process.write_correlation",
            return_value=CorrelationWriteResult(final, False),
        ) as write,
    ):
        first = process_correlation(
            raw_event(), TABLE, retry=retry, receive_count=1, now=FIRST
        )
        second = process_correlation(
            raw_event(),
            TABLE,
            retry=retry,
            receive_count=2,
            now=FIRST + timedelta(minutes=1),
        )
    assert first.state is ProcessingState.RETRY
    assert second.state is ProcessingState.FINALIZED
    assert second.record is final
    write.assert_called_once()


def test_deadline_boundary_and_retry_clock_stability() -> None:
    retry = RetryContext(FIRST)
    attempt = no_match_attempt()
    before = decide_attempt(
        attempt, retry, now=DEADLINE - timedelta(microseconds=1)
    )
    at = decide_attempt(attempt, retry, now=DEADLINE)
    later = decide_attempt(
        attempt, retry, now=DEADLINE + timedelta(minutes=30)
    )
    assert before[0] is ProcessingState.RETRY
    assert at[0] is ProcessingState.FINALIZED
    assert later[0] is ProcessingState.FINALIZED
    assert retry.deadline == DEADLINE


@pytest.mark.parametrize(
    ("candidates", "reason"),
    [
        (CandidatesNotFound("none"), "no_candidates"),
        ([span("wrong")], "candidates_not_attributed"),
    ],
)
def test_exhausted_horizon_writes_terminal_no_match(
    candidates: Any, reason: str
) -> None:
    final = stored("no_match")
    patches = [
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch(
            "vautyn.process.find_candidates",
            side_effect=candidates if isinstance(candidates, Exception) else None,
            return_value=None if isinstance(candidates, Exception) else candidates,
        ),
        patch(
            "vautyn.process.select_match",
            return_value=no_match_attempt().result,
        ),
        patch(
            "vautyn.process.write_correlation",
            return_value=CorrelationWriteResult(final, False),
        ),
    ]
    with patches[0], patches[1], patches[2], patches[3] as write:
        outcome = process_correlation(
            raw_event(),
            TABLE,
            retry=RetryContext(FIRST),
            receive_count=4,
            now=DEADLINE,
        )
    assert outcome.state is ProcessingState.FINALIZED
    context = write.call_args.kwargs["finalization"]
    assert context.reason == reason
    assert context.retry.first_received_at == FIRST
    assert context.retry.deadline == DEADLINE
    assert context.attempted_at == DEADLINE


def test_match_after_deadline_still_wins() -> None:
    final = stored()
    with (
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch("vautyn.process.find_candidates", return_value=[span()]),
        patch(
            "vautyn.process.write_correlation",
            return_value=CorrelationWriteResult(final, False),
        ) as write,
    ):
        outcome = process_correlation(
            raw_event(),
            TABLE,
            retry=RetryContext(FIRST),
            receive_count=8,
            now=DEADLINE + timedelta(seconds=1),
        )
    assert outcome.state is ProcessingState.FINALIZED
    assert outcome.reason == "match"
    assert write.call_args.args[1].status == "match"


def test_ambiguity_finalizes_without_matched_span() -> None:
    final = stored("ambiguous")
    with (
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch(
            "vautyn.process.find_candidates",
            return_value=[span("one"), span("two", seconds=1)],
        ),
        patch(
            "vautyn.process.write_correlation",
            return_value=CorrelationWriteResult(final, False),
        ) as write,
    ):
        outcome = process_correlation(
            raw_event(),
            TABLE,
            retry=RetryContext(FIRST),
            receive_count=1,
            now=FIRST,
        )
    result = write.call_args.args[1]
    assert outcome.state is ProcessingState.FINALIZED
    assert result.status == "ambiguous"
    assert result.match is None
    assert len(result.candidates) == 2
    assert "matched_span_id" not in outcome.record


def test_existing_final_is_successfully_handled_without_processing() -> None:
    original = stored()
    with (
        patch(
            "vautyn.process.read_final_correlation", return_value=original
        ),
        patch("vautyn.process.find_candidates") as find,
        patch("vautyn.process.write_correlation") as write,
    ):
        outcome = process_correlation(
            raw_event(),
            TABLE,
            retry=RetryContext(FIRST),
            receive_count=2,
            now=FIRST,
        )
    assert outcome.state is ProcessingState.ALREADY_FINAL
    assert outcome.record is original
    find.assert_not_called()
    write.assert_not_called()


def test_infrastructure_failure_is_not_converted_to_attribution_outcome() -> None:
    error = ClientError(
        {"Error": {"Code": "ProvisionedThroughputExceededException"}},
        "Query",
    )
    with (
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch("vautyn.process.find_candidates", side_effect=error),
    ):
        with pytest.raises(ClientError) as raised:
            process_correlation(
                raw_event(),
                TABLE,
                retry=RetryContext(FIRST),
                receive_count=1,
                now=FIRST,
            )
    assert raised.value is error


@pytest.mark.parametrize(
    "factory",
    [
        lambda: RetryContext(datetime(2026, 9, 10, 12)),
        lambda: RetryContext(FIRST, timedelta(0)),
        lambda: RetryContext(FIRST, timedelta(seconds=-1)),
    ],
)
def test_invalid_retry_context_is_rejected(factory: Any) -> None:
    with pytest.raises(ValueError):
        factory()


def test_invalid_attempt_time_is_rejected() -> None:
    retry = RetryContext(FIRST)
    with pytest.raises(ValueError):
        decide_attempt(no_match_attempt(), retry, now=datetime(2026, 9, 10))
    with pytest.raises(ValueError):
        decide_attempt(
            no_match_attempt(), retry, now=FIRST - timedelta(seconds=1)
        )
