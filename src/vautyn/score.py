"""Stage 2 action attribution for Vautyn.

Stage 1 has already determined which session produced a CloudTrail event.

This module ranks tool-call spans from that session and selects a match.

Pure logic: no boto3, no network, no clock reads.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Mapping, Protocol, Sequence

import re

from vautyn.bucket_policy import bucket_policy_sha256, validate_bucket_name
from vautyn.policy import iam_policy_arn


ACTION_MATCH_POINTS = 40.0
RESOURCE_MATCH_POINTS = 40.0
TEMPORAL_MAX_POINTS = 20.0

# Mirrors Stage 1's CORRELATION_WINDOW without importing correlate.py (boto3).
TEMPORAL_WINDOW = timedelta(minutes=15)

MATCH_THRESHOLD = 60.0
AMBIGUITY_MARGIN = 10.0


class CloudTrailEventLike(Protocol):
    event_source: str
    event_name: str
    event_time: str
    request_parameters: Mapping[str, Any]


@dataclass(frozen=True)
class ScoreBreakdown:
    total: float
    action_points: float
    resource_points: float
    temporal_points: float
    delta_seconds: float


@dataclass(frozen=True)
class ScoredCandidate:
    span: Mapping[str, Any]
    score: ScoreBreakdown
    eligible: bool
    eligibility_reason: str | None


@dataclass(frozen=True)
class MatchResult:
    status: Literal["match", "ambiguous", "no_match"]
    match: ScoredCandidate | None
    candidates: tuple[ScoredCandidate, ...]


# Explicit CloudTrail -> Vautyn canonical action mappings.
#
# Future AWS actions should be added deliberately. When an action has a
# meaningful resource identity, its resource extractor/comparator should
# normally ship in the same change as its action mapping.
_ACTION_MAPPINGS: dict[tuple[str, str], tuple[str, str]] = {
    ("s3.amazonaws.com", "PutBucketPolicy"): ("s3", "PutBucketPolicy"),
    (
        "iam.amazonaws.com",
        "AttachRolePolicy",
    ): (
        "iam",
        "AttachRolePolicy",
    ),
}


def _parse_canonical_timestamp(value: str) -> datetime:
    """Convert an already-canonical Vautyn UTC timestamp for arithmetic.

    Strict by design. Stage 1 owns canonicalization; anything not matching the
    exact fixed-width format is a bug, not something to normalize here.

    The length check is necessary because strptime's %f accepts fewer than six
    fractional digits, and a short timestamp would also sort incorrectly
    lexically against full-width timestamps in the Stage 1 GSI range query.
    """
    if len(value) != 27 or not value.endswith("Z"):
        raise ValueError(
            f"non-canonical Vautyn timestamp: {value!r}"
        )

    return datetime.strptime(
        value,
        "%Y-%m-%dT%H:%M:%S.%fZ",
    ).replace(tzinfo=timezone.utc)


def _delta_seconds(
    event_time: str,
    tool_call_time: str,
) -> float:
    event_dt = _parse_canonical_timestamp(event_time)
    span_dt = _parse_canonical_timestamp(tool_call_time)

    return abs(
        (event_dt - span_dt).total_seconds()
    )


def _map_cloudtrail_action(
    event_source: str,
    event_name: str,
) -> tuple[str, str] | None:
    """Explicit CloudTrail -> Vautyn (service, action) mapping."""
    return _ACTION_MAPPINGS.get(
        (event_source, event_name)
    )


def _score_action(
    event: CloudTrailEventLike,
    span: Mapping[str, Any],
) -> float:
    mapped = _map_cloudtrail_action(
        event.event_source,
        event.event_name,
    )

    if mapped is None:
        return 0.0

    service, action = mapped

    if (
        span.get("canonical_service") == service
        and span.get("canonical_action") == action
    ):
        return ACTION_MATCH_POINTS

    return 0.0


def _iam_role_name_from_arn(
    arn: str,
) -> str | None:
    """Extract the final role name from an IAM role ARN structurally."""
    parts = arn.split(":", 5)

    if len(parts) != 6:
        return None

    (
        prefix,
        _partition,
        service,
        _region,
        _account,
        resource,
    ) = parts

    if prefix != "arn" or service != "iam":
        return None

    if not resource.startswith("role/"):
        return None

    remainder = resource[len("role/") :]

    if not remainder:
        return None

    name = remainder.rsplit("/", 1)[-1]

    if not name:
        return None

    return name


def _extract_attach_role_policy_resource(
    request_parameters: Mapping[str, Any],
) -> str | None:
    role_name = request_parameters.get("roleName")

    if isinstance(role_name, str) and role_name:
        return role_name

    return None


def supported_action(event: CloudTrailEventLike) -> bool:
    return (event.event_source, event.event_name) in _ACTION_MAPPINGS


def event_bucket_resource(event: CloudTrailEventLike) -> str | None:
    try:
        return f"arn:aws:s3:::{validate_bucket_name(event.request_parameters.get('bucketName'))}"
    except ValueError:
        return None


def _s3_resource_conflict(event: CloudTrailEventLike) -> bool:
    expected = event_bucket_resource(event)
    for resource in getattr(event, "resources", ()):
        arn = resource.get("ARN")
        if not isinstance(arn, str):
            continue
        parts = arn.split(":", 5)
        if (len(parts) == 6 and parts[0] == "arn" and parts[2] == "s3"
                and parts[3:5] == ["", ""] and parts[5] and "/" not in parts[5]
                and arn != expected):
            return True
    return False


def event_bucket_policy_digest(event: CloudTrailEventLike) -> str | None:
    try:
        return bucket_policy_sha256(event.request_parameters.get("bucketPolicy"))
    except ValueError:
        return None


def _score_resource(
    event: CloudTrailEventLike,
    span: Mapping[str, Any],
) -> float:
    if (event.event_source, event.event_name) == ("s3.amazonaws.com", "PutBucketPolicy"):
        resource = event_bucket_resource(event)
        return RESOURCE_MATCH_POINTS if resource is not None and span.get("primary_resource") == resource else 0.0
    if (
        event.event_source != "iam.amazonaws.com"
        or event.event_name != "AttachRolePolicy"
    ):
        return 0.0

    expected = _extract_attach_role_policy_resource(
        event.request_parameters
    )

    if expected is None:
        return 0.0

    primary = span.get("primary_resource")

    if not isinstance(primary, str):
        return 0.0

    role_name = _iam_role_name_from_arn(primary)

    if role_name is None:
        return 0.0

    if role_name == expected:
        return RESOURCE_MATCH_POINTS

    return 0.0


def _event_resource_available(
    event: CloudTrailEventLike,
) -> bool:
    """Return whether the expected event-side resource can be extracted.

    This helper is deliberately explicit per supported resource mapping.
    A supported mapping whose event resource is missing fails closed rather
    than silently reverting to ungated threshold behavior.
    """
    if (
        event.event_source == "iam.amazonaws.com"
        and event.event_name == "AttachRolePolicy"
    ):
        return (
            _extract_attach_role_policy_resource(
                event.request_parameters
            )
            is not None
        )

    return False


def _span_policy_arn(span: Mapping[str, Any]) -> str | None:
    """Prefer the collector field; read intact arguments on legacy spans only.

    Never fall back from a present but invalid collector field, or from a v2
    span missing that field. Old truncated projections cannot prove policy
    identity; extracting a substring from _truncated_json is not safe.
    """
    if "policy_arn" in span:
        return iam_policy_arn(span["policy_arn"])
    if span.get("normalizer_version", 1) != 1 or span.get("arguments_truncated"):
        return None
    arguments = span.get("arguments")
    if not isinstance(arguments, Mapping):
        return None
    return iam_policy_arn(arguments.get("PolicyArn"))


def _candidate_eligibility(
    event: CloudTrailEventLike,
    score: ScoreBreakdown,
    span: Mapping[str, Any],
) -> tuple[bool, str | None]:
    """Return Stage 2 match eligibility for one scored candidate.

    Resource gating is a correctness boundary, not a scoring adjustment.

    For actions where Vautyn knows the authoritative resource semantics,
    a known resource contradiction must not become a confident attribution
    merely because action and timestamp happen to reach MATCH_THRESHOLD.

    Under eventual Stage 1 GSI visibility, this converts a dangerous case:

        partial candidate visibility -> wrong confident attribution

    into:

        partial candidate visibility -> no_match -> caller may retry

    The mathematical ScoreBreakdown remains unchanged and investigator-visible.
    AttachRolePolicy additionally requires the full policy ARN to agree;
    missing policy evidence cannot establish eligibility.
    """
    if score.action_points != ACTION_MATCH_POINTS:
        return False, "action_identity"
    if (event.event_source, event.event_name) == ("s3.amazonaws.com", "PutBucketPolicy"):
        if event_bucket_resource(event) is None:
            return False, "event_resource_unavailable"
        if _s3_resource_conflict(event):
            return False, "event_resource_conflict"
        if score.resource_points != RESOURCE_MATCH_POINTS:
            return False, "resource_identity"
        event_digest = event_bucket_policy_digest(event)
        if event_digest is None:
            return False, "event_policy_unavailable"
        span_digest = span.get("bucket_policy_sha256")
        if not isinstance(span_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", span_digest):
            return False, "span_policy_unavailable"
        if event_digest != span_digest:
            return False, "policy_identity"
        return True, None

    if not _event_resource_available(event):
        # The action is one for which Vautyn expects an authoritative resource,
        # but this particular event does not provide a usable value.
        #
        # Fail closed rather than silently disabling the resource gate.
        return False, "event_resource_unavailable"

    if score.resource_points != RESOURCE_MATCH_POINTS:
        return False, "resource_identity"

    if (event.event_source, event.event_name) == (
        "iam.amazonaws.com", "AttachRolePolicy"
    ):
        event_policy = iam_policy_arn(event.request_parameters.get("policyArn"))
        if event_policy is None:
            return False, "event_policy_unavailable"
        span_policy = _span_policy_arn(span)
        if span_policy is None:
            return False, "span_policy_unavailable"
        if span_policy != event_policy:
            return False, "policy_identity"

    return True, None


def linear_decay(
    delta: timedelta | float,
    window: timedelta,
) -> float:
    """Linear temporal decay from TEMPORAL_MAX_POINTS to 0 over window.

    This model is under evaluation.

    Across a 900-second window:
      1 second  -> approximately 19.978
      30 seconds -> approximately 19.333

    That is only roughly a 0.64-point spread. Under the current model temporal
    proximity is primarily a tiebreaker among semantically plausible
    candidates rather than a strong discriminating signal.
    """
    if isinstance(delta, timedelta):
        delta_seconds = abs(
            delta.total_seconds()
        )
    else:
        delta_seconds = abs(
            float(delta)
        )

    window_seconds = window.total_seconds()

    if window_seconds <= 0:
        return 0.0

    if delta_seconds >= window_seconds:
        return 0.0

    points = TEMPORAL_MAX_POINTS * (
        1.0
        - delta_seconds / window_seconds
    )

    return max(
        0.0,
        min(
            TEMPORAL_MAX_POINTS,
            points,
        ),
    )


def score_candidate(
    event: CloudTrailEventLike,
    span: Mapping[str, Any],
) -> ScoreBreakdown:
    """Compute the truthful numeric score for one candidate.

    Eligibility is deliberately separate from the arithmetic score. A
    wrong-resource candidate may therefore retain a total of 60 while being
    ineligible for attribution.
    """
    action_points = _score_action(
        event,
        span,
    )

    resource_points = _score_resource(
        event,
        span,
    )

    tool_call_time = span["tool_call_time"]

    if not isinstance(tool_call_time, str):
        raise TypeError(
            "span tool_call_time must be a canonical "
            "Vautyn timestamp string"
        )

    delta_seconds = _delta_seconds(
        event.event_time,
        tool_call_time,
    )

    temporal_points = linear_decay(
        delta_seconds,
        TEMPORAL_WINDOW,
    )

    return ScoreBreakdown(
        total=(
            action_points
            + resource_points
            + temporal_points
        ),
        action_points=action_points,
        resource_points=resource_points,
        temporal_points=temporal_points,
        delta_seconds=delta_seconds,
    )


def rank_candidates(
    event: CloudTrailEventLike,
    spans: Sequence[Mapping[str, Any]],
) -> list[ScoredCandidate]:
    """Score every Stage 1 candidate and attach its eligibility decision."""
    scored: list[ScoredCandidate] = []

    for span in spans:
        breakdown = score_candidate(
            event,
            span,
        )

        eligible, reason = _candidate_eligibility(
            event,
            breakdown,
            span,
        )

        scored.append(
            ScoredCandidate(
                span=span,
                score=breakdown,
                eligible=eligible,
                eligibility_reason=reason,
            )
        )

    scored.sort(
        key=lambda item: item.score.total,
        reverse=True,
    )

    return scored


def select_match(
    event: CloudTrailEventLike,
    spans: Sequence[Mapping[str, Any]],
) -> MatchResult:
    """Select a Stage 2 attribution result.

    Selection operates only on eligible candidates.

    Ineligible candidates remain in the full ranked list for match/no_match
    results so investigators can inspect truthful near-misses and rejection
    reasons.

    Ambiguity is computed relative only to the highest-scoring eligible
    candidate. An ineligible candidate cannot become the top candidate or
    influence the ambiguity margin.
    """
    ranked = rank_candidates(
        event,
        spans,
    )

    if not ranked:
        return MatchResult(
            status="no_match",
            match=None,
            candidates=(),
        )

    eligible_above_threshold = [
        candidate
        for candidate in ranked
        if (
            candidate.eligible
            and candidate.score.total
            >= MATCH_THRESHOLD
        )
    ]

    if not eligible_above_threshold:
        return MatchResult(
            status="no_match",
            match=None,
            candidates=tuple(ranked),
        )

    top_eligible = eligible_above_threshold[0]

    qualifying = [
        candidate
        for candidate in eligible_above_threshold
        if (
            top_eligible.score.total
            - candidate.score.total
            <= AMBIGUITY_MARGIN
        )
    ]

    if len(qualifying) >= 2:
        return MatchResult(
            status="ambiguous",
            match=None,
            candidates=tuple(qualifying),
        )

    return MatchResult(
        status="match",
        match=top_eligible,
        candidates=tuple(ranked),
    )
