"""Reusable correlation orchestration without queue-specific behavior."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Mapping, cast

from vautyn.correlate import CandidatesNotFound, find_candidates, parse_event
from vautyn.record import (
    FinalizationContext,
    FinalizationReason,
    RetryContext,
    read_final_correlation,
    write_correlation,
)
from vautyn.score import MatchResult, select_match, supported_action

UnresolvedReason = Literal["no_candidates", "candidates_not_attributed", "unsupported_action"]


class ProcessingState(str, Enum):
    RETRY = "retry"
    FINALIZED = "finalized"
    ALREADY_FINAL = "already_final"


@dataclass(frozen=True)
class AttributionAttempt:
    result: MatchResult
    unresolved_reason: UnresolvedReason | None = None

    def __post_init__(self) -> None:
        if self.result.status not in {"match", "ambiguous", "no_match"}:
            raise ValueError(
                f"unsupported attribution status: {self.result.status!r}"
            )
        if self.result.status == "no_match":
            if self.unresolved_reason not in {
                "unsupported_action",
                "no_candidates",
                "candidates_not_attributed",
            }:
                raise ValueError("no_match attempt requires an unresolved reason")
            if self.unresolved_reason == "no_candidates" and self.result.candidates:
                raise ValueError("no_candidates attempt cannot contain candidates")
            if (
                self.unresolved_reason == "candidates_not_attributed"
                and not self.result.candidates
            ):
                raise ValueError(
                    "candidates_not_attributed attempt requires scored candidates"
                )
        elif self.unresolved_reason is not None:
            raise ValueError("resolved attempt cannot have an unresolved reason")


@dataclass(frozen=True)
class ProcessingOutcome:
    state: ProcessingState
    reason: str
    deadline: datetime
    record: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.state is ProcessingState.RETRY and self.record is not None:
            raise ValueError("retry outcome cannot contain a final record")
        if self.state is not ProcessingState.RETRY and self.record is None:
            raise ValueError("final outcome requires the stored final record")


def decide_attempt(
    attempt: AttributionAttempt,
    retry: RetryContext,
    *,
    now: datetime,
) -> tuple[ProcessingState, str]:
    """Pure v1 finalization policy for one completed attribution attempt."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if now < retry.first_received_at:
        raise ValueError("now cannot precede first_received_at")
    if attempt.result.status == "match":
        return ProcessingState.FINALIZED, "match"
    if attempt.result.status == "ambiguous":
        return ProcessingState.FINALIZED, "ambiguous"
    if attempt.unresolved_reason is None:
        raise ValueError("no_match attempt requires an unresolved reason")
    if attempt.unresolved_reason == "unsupported_action":
        return ProcessingState.FINALIZED, "unsupported_action"
    if now < retry.deadline:
        return ProcessingState.RETRY, attempt.unresolved_reason
    return ProcessingState.FINALIZED, attempt.unresolved_reason


def process_correlation(
    raw_event: Mapping[str, Any],
    table_name: str,
    *,
    retry: RetryContext,
    receive_count: int,
    now: datetime | None = None,
) -> ProcessingOutcome:
    """Parse, attribute, retry or atomically persist one CloudTrail event."""
    attempted_at = now if now is not None else datetime.now(timezone.utc)
    if attempted_at.tzinfo is None or attempted_at.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if attempted_at < retry.first_received_at:
        raise ValueError("now cannot precede first_received_at")
    if isinstance(receive_count, bool) or not isinstance(receive_count, int):
        raise ValueError("receive_count must be a positive integer")
    if receive_count <= 0:
        raise ValueError("receive_count must be a positive integer")
    event = parse_event(raw_event)

    existing = read_final_correlation(event, table_name)
    if existing is not None:
        return ProcessingOutcome(
            state=ProcessingState.ALREADY_FINAL,
            reason="existing_final",
            deadline=retry.deadline,
            record=existing,
        )

    if not supported_action(event):
        attempt = AttributionAttempt(
            result=MatchResult(status="no_match", match=None, candidates=()),
            unresolved_reason="unsupported_action",
        )
    else:
        try:
            candidates = find_candidates(event, table_name)
        except CandidatesNotFound:
            attempt = AttributionAttempt(
                result=MatchResult(status="no_match", match=None, candidates=()),
                unresolved_reason="no_candidates",
            )
        else:
            result = select_match(event, candidates)
            attempt = AttributionAttempt(
                result=result,
                unresolved_reason=(
                    "candidates_not_attributed"
                    if result.status == "no_match"
                    else None
                ),
            )

    state, reason = decide_attempt(attempt, retry, now=attempted_at)
    if state is ProcessingState.RETRY:
        return ProcessingOutcome(
            state=state,
            reason=reason,
            deadline=retry.deadline,
        )

    write_result = write_correlation(
        event,
        attempt.result,
        table_name,
        receive_count=receive_count,
        finalization=FinalizationContext(
            retry=retry,
            attempted_at=attempted_at,
            reason=cast(FinalizationReason, reason),
        ),
    )
    return ProcessingOutcome(
        state=(
            ProcessingState.ALREADY_FINAL
            if write_result.already_final
            else ProcessingState.FINALIZED
        ),
        reason="existing_final" if write_result.already_final else reason,
        deadline=retry.deadline,
        record=write_result.item,
    )
