"""Safe, first-write-wins persistence for final correlation records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Literal

import boto3
from botocore.exceptions import ClientError

from vautyn.correlate import CloudTrailEvent
from vautyn.score import (
    ACTION_MATCH_POINTS,
    AMBIGUITY_MARGIN,
    MATCH_THRESHOLD,
    RESOURCE_MATCH_POINTS,
    TEMPORAL_MAX_POINTS,
    TEMPORAL_WINDOW,
    MatchResult,
    ScoredCandidate,
    event_bucket_resource,
    event_bucket_policy_digest,
    supported_action,
)
from vautyn.spans import isoformat_z

SCHEMA_VERSION = 2
SUPPORTED_SCHEMA_VERSIONS = frozenset({1, SCHEMA_VERSION})
POLICY_VERSION = 3
MAX_CANDIDATE_SUMMARIES = 25
DEFAULT_RETRY_HORIZON = timedelta(minutes=15)
FINAL_STATUSES = frozenset({"match", "ambiguous", "no_match"})
FinalizationReason = Literal[
    "match",
    "ambiguous",
    "no_candidates",
    "candidates_not_attributed",
    "unsupported_action",
]


class CorrelationRecoveryError(RuntimeError):
    """An occupied final key could not be resolved to a valid final record."""


@dataclass(frozen=True)
class RetryContext:
    """Trusted retry clock carried unchanged across delivery attempts."""

    first_received_at: datetime
    retry_horizon: timedelta = DEFAULT_RETRY_HORIZON

    def __post_init__(self) -> None:
        _require_aware(self.first_received_at, "first_received_at")
        if self.retry_horizon <= timedelta(0):
            raise ValueError("retry_horizon must be positive")
        try:
            self.first_received_at + self.retry_horizon
        except OverflowError as exc:
            raise ValueError("retry deadline is outside the datetime range") from exc

    @property
    def deadline(self) -> datetime:
        return self.first_received_at + self.retry_horizon


@dataclass(frozen=True)
class FinalizationContext:
    """Proof and explanation for creating an immutable final record."""

    retry: RetryContext
    attempted_at: datetime
    reason: FinalizationReason

    def __post_init__(self) -> None:
        _require_aware(self.attempted_at, "attempted_at")
        if self.attempted_at < self.retry.first_received_at:
            raise ValueError("attempted_at cannot precede first_received_at")


@dataclass(frozen=True)
class CorrelationWriteResult:
    item: dict[str, Any]
    already_final: bool


def _require_aware(value: datetime, name: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


def _floats_to_decimal(value: Any) -> Any:
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, float):
        return Decimal(str(value))
    if isinstance(value, dict):
        return {key: _floats_to_decimal(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_floats_to_decimal(item) for item in value]
    if isinstance(value, tuple):
        return [_floats_to_decimal(item) for item in value]
    return value


def _span_id(candidate: ScoredCandidate) -> str:
    """Require a span_id. A match record naming no span is unreadable."""
    value = candidate.span.get("span_id")
    if not isinstance(value, str) or not value:
        raise ValueError("correlation candidate missing span_id")
    return value


def _candidate_summary(candidate: ScoredCandidate) -> dict[str, Any]:
    """Summarise one scored candidate.

    eligible and eligibility_reason are read from the scorer's decision, never
    recomputed. Full spans are not embedded: they already live in the table,
    and duplicating them bloats the item and can drift.
    """
    return {
        "span_id": _span_id(candidate),
        "total": candidate.score.total,
        "action_points": candidate.score.action_points,
        "resource_points": candidate.score.resource_points,
        "temporal_points": candidate.score.temporal_points,
        "delta_seconds": candidate.score.delta_seconds,
        "eligible": candidate.eligible,
        "eligibility_reason": candidate.eligibility_reason,
    }


def _validate_result(result: MatchResult) -> None:
    """Refuse to persist a self-contradictory result.

    A record saying status=match with no matched span is unreadable evidence,
    and a no_match or ambiguous record carrying a match is worse. Raise rather
    than assert: asserts are stripped under -O, and this check must not be
    removable in a forensic writer.
    """
    if result.status not in FINAL_STATUSES:
        raise ValueError(f"unsupported correlation status: {result.status!r}")
    if result.status == "match":
        if result.match is None:
            raise ValueError("match result requires matched candidate")
        return
    if result.match is not None:
        raise ValueError(
            f"{result.status} result must not contain matched candidate"
        )


def _validate_finalization(
    result: MatchResult,
    finalization: FinalizationContext,
) -> None:
    _validate_result(result)
    expected_reason = {
        "match": "match",
        "ambiguous": "ambiguous",
    }.get(result.status)
    if expected_reason is not None:
        if finalization.reason != expected_reason:
            raise ValueError(
                f"{result.status} requires finalization reason {expected_reason!r}"
            )
        return
    if finalization.reason == "unsupported_action":
        if result.candidates:
            raise ValueError("unsupported_action must not score candidates")
        return
    if finalization.reason not in {"no_candidates", "candidates_not_attributed"}:
        raise ValueError("no_match requires an unresolved-attribution reason")
    if finalization.attempted_at < finalization.retry.deadline:
        raise ValueError("no_match cannot finalize before retry deadline")
    if finalization.reason == "no_candidates" and result.candidates:
        raise ValueError("no_candidates finalization cannot contain candidates")
    if finalization.reason == "candidates_not_attributed" and not result.candidates:
        raise ValueError("candidates_not_attributed requires scored candidates")


def _scorer_policy() -> dict[str, Any]:
    """Snapshot the policy in force.

    A correlation is only interpretable against the policy that produced it, and
    the policy will change. policy_version exists because scorer behaviour can
    change semantically rather than numerically — the resource gate is proof:
    no combination of the constants below describes it.
    """
    return {
        "policy_version": POLICY_VERSION,
        "action_match_points": ACTION_MATCH_POINTS,
        "resource_match_points": RESOURCE_MATCH_POINTS,
        "temporal_max_points": TEMPORAL_MAX_POINTS,
        "match_threshold": MATCH_THRESHOLD,
        "ambiguity_margin": AMBIGUITY_MARGIN,
        "temporal_window_seconds": TEMPORAL_WINDOW.total_seconds(),
    }


def build_correlation_item(
    event: CloudTrailEvent,
    result: MatchResult,
    *,
    receive_count: int,
    finalization: FinalizationContext,
) -> dict[str, Any]:
    """Build the DynamoDB item. Separated so tests need no live put.

    Note the MatchResult semantics this preserves rather than papers over:
      match     -> result.candidates is the full ranked list
      no_match  -> result.candidates is the full ranked list
      ambiguous -> result.candidates is the qualifying ambiguity set ONLY
    candidate_count_recorded therefore tells a reader how many summaries this
    record actually holds, not how many candidates Stage 1 returned.

    No GSI1PK or GSI1SK. The sparse GSI is for tool_call spans only; correlation
    records appearing as Stage 1 candidates would compound — each correlation
    writing a record that becomes a candidate for the next.
    """
    _validate_finalization(result, finalization)
    if finalization.reason == "unsupported_action" and supported_action(event):
        raise ValueError("supported action cannot finalize as unsupported")
    if isinstance(receive_count, bool) or not isinstance(receive_count, int):
        raise ValueError("receive_count must be a positive integer")
    if receive_count <= 0:
        raise ValueError("receive_count must be a positive integer")
    session_id = event.source_identity
    ordered = sorted(
        result.candidates, key=lambda item: item.score.total, reverse=True
    )
    truncated = len(ordered) > MAX_CANDIDATE_SUMMARIES
    summaries = [
        _candidate_summary(candidate)
        for candidate in ordered[:MAX_CANDIDATE_SUMMARIES]
    ]
    item: dict[str, Any] = {
        "PK": f"SESSION#{session_id}",
        "SK": f"CORRELATION#{event.event_id}",
        "record_type": "correlation",
        "schema_version": SCHEMA_VERSION,
        "status": result.status,
        "terminal": True,
        "receive_count": receive_count,
        "event_id": event.event_id,
        "event_name": event.event_name,
        "event_source": event.event_source,
        "event_time": event.event_time,
        "aws_account": event.aws_account,
        "session_id": session_id,
        "correlated_at": isoformat_z(finalization.attempted_at),
        "first_received_at": isoformat_z(finalization.retry.first_received_at),
        "retry_deadline": isoformat_z(finalization.retry.deadline),
        "finalization_reason": finalization.reason,
        "candidates": summaries,
        "candidate_count_recorded": len(summaries),
        "candidates_truncated": truncated,
        "scorer": _scorer_policy(),
    }
    if (event.event_source, event.event_name) == ("s3.amazonaws.com", "PutBucketPolicy"):
        resource = event_bucket_resource(event)
        if resource is not None:
            item["bucket_name"] = event.request_parameters["bucketName"]
        digest = event_bucket_policy_digest(event)
        if digest is not None:
            item["bucket_policy_sha256"] = digest
    if event.error_code is not None:
        item["error_code"] = event.error_code
    if result.status == "match" and result.match is not None:
        item["matched_span_id"] = _span_id(result.match)
    return _floats_to_decimal(item)


def _validate_existing_final(
    item: Any,
    *,
    expected_pk: str,
    expected_sk: str,
    expected_account: str,
) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise CorrelationRecoveryError("existing correlation is not a record")
    if item.get("PK") != expected_pk or item.get("SK") != expected_sk:
        raise CorrelationRecoveryError("existing correlation has inconsistent identity")
    if item.get("record_type") != "correlation":
        raise CorrelationRecoveryError("existing item is not a correlation record")
    if item.get("terminal") is not True:
        raise CorrelationRecoveryError(
            "legacy provisional correlation requires explicit recovery"
        )
    status = item.get("status")
    if status not in FINAL_STATUSES:
        raise CorrelationRecoveryError("existing correlation has unsupported status")
    matched = item.get("matched_span_id")
    if status == "match":
        if not isinstance(matched, str) or not matched:
            raise CorrelationRecoveryError(
                "existing match is missing matched_span_id"
            )
    elif matched is not None:
        raise CorrelationRecoveryError(
            "existing non-match unexpectedly names a matched span"
        )
    expected_session = expected_pk.removeprefix("SESSION#")
    expected_event = expected_sk.removeprefix("CORRELATION#")
    if (
        item.get("session_id") != expected_session
        or item.get("event_id") != expected_event
        or item.get("aws_account") != expected_account
    ):
        raise CorrelationRecoveryError(
            "existing correlation metadata contradicts its identity"
        )
    schema_version = item.get("schema_version")
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, (int, Decimal))
    ):
        raise CorrelationRecoveryError(
            "existing correlation has invalid schema version"
        )
    try:
        integral_schema_version = int(schema_version)
    except (ValueError, OverflowError) as exc:
        raise CorrelationRecoveryError(
            "existing correlation has invalid schema version"
        ) from exc
    if schema_version != integral_schema_version:
        raise CorrelationRecoveryError(
            "existing correlation has fractional schema version"
        )
    if integral_schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise CorrelationRecoveryError(
            "existing correlation has unsupported schema version"
        )
    if not isinstance(item.get("candidates"), list):
        raise CorrelationRecoveryError("existing correlation has invalid candidates")
    if not isinstance(item.get("scorer"), dict):
        raise CorrelationRecoveryError("existing correlation has invalid scorer evidence")
    if not isinstance(item.get("correlated_at"), str):
        raise CorrelationRecoveryError("existing correlation has invalid timestamp")
    return item


def read_final_correlation(
    event: CloudTrailEvent,
    table_name: str,
) -> dict[str, Any] | None:
    """Read the authoritative final key with strong consistency."""
    pk = f"SESSION#{event.source_identity}"
    sk = f"CORRELATION#{event.event_id}"
    table = boto3.resource("dynamodb").Table(table_name)
    item = table.get_item(
        Key={"PK": pk, "SK": sk},
        ConsistentRead=True,
    ).get("Item")
    if item is None:
        return None
    return _validate_existing_final(
        item,
        expected_pk=pk,
        expected_sk=sk,
        expected_account=event.aws_account,
    )


def write_correlation(
    event: CloudTrailEvent,
    result: MatchResult,
    table_name: str,
    *,
    receive_count: int,
    finalization: FinalizationContext,
) -> CorrelationWriteResult:
    """Create one final record, returning the stored winner on a race."""
    item = build_correlation_item(
        event,
        result,
        receive_count=receive_count,
        finalization=finalization,
    )
    table = boto3.resource("dynamodb").Table(table_name)
    try:
        table.put_item(
            Item=item,
            ConditionExpression="attribute_not_exists(SK)",
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
            existing = table.get_item(
                Key={"PK": item["PK"], "SK": item["SK"]},
                ConsistentRead=True,
            ).get("Item")
            if existing is None:
                raise CorrelationRecoveryError(
                    "conditional conflict but existing correlation is unavailable"
                ) from exc
            stored = _validate_existing_final(
                existing,
                expected_pk=item["PK"],
                expected_sk=item["SK"],
                expected_account=event.aws_account,
            )
            return CorrelationWriteResult(item=stored, already_final=True)
        raise
    return CorrelationWriteResult(item=item, already_final=False)
