"""Stage 1 session attribution for Vautyn.

Given a CloudTrail event delivered via EventBridge, look up candidate spans
by account + SourceIdentity on GSI1. This is a deterministic key lookup.
Stage 2 ranking is out of scope.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from time import monotonic
from typing import Any, Mapping

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError

from vautyn.spans import canonicalize_tool_call_time, isoformat_z
from vautyn.storage_validation import validate_span_item

# Observed tool-call/CloudTrail clock offset was sub-second; 5 seconds is a
# deliberately conservative clock-skew tolerance.
# CloudTrail -> EventBridge probe delivery measured 1.6s to 3.6s across three
# runs on 2026-08-27, which informs retry behavior rather than clock skew.
# The 15-minute window intentionally remains conservative because a wide
# Stage 1 candidate window is safer than silently excluding the correct span.
CORRELATION_WINDOW = timedelta(minutes=15)
CLOCK_SKEW_TOLERANCE = timedelta(seconds=5)
MAX_CANDIDATE_QUERY_PAGES = 20
MAX_CANDIDATE_ITEMS = 1000
MAX_CANDIDATE_QUERY_SECONDS = 5.0


class MissingSourceIdentity(Exception):
    """CloudTrail event has no SourceIdentity; Stage 1 cannot bind it."""


class MalformedSourceIdentity(ValueError):
    """CloudTrail supplied a SourceIdentity value Stage 1 cannot use."""


class CandidatesNotFound(Exception):
    """Valid Stage 1 lookup returned no GSI1 candidates yet (retryable)."""


class CandidateRetrievalError(RuntimeError):
    """Stage 1 could not retrieve a complete, trustworthy candidate set."""


@dataclass(frozen=True)
class CloudTrailEvent:
    event_id: str
    event_name: str
    event_source: str
    event_time: str
    aws_account: str
    source_identity: str
    error_code: str | None
    request_parameters: Mapping[str, Any]
    resources: tuple[Mapping[str, Any], ...] = ()


def _canonical_timestamp_to_datetime(value: str) -> datetime:
    """Convert an already-canonical Vautyn UTC timestamp for arithmetic.

    parse_event owns canonicalization via canonicalize_tool_call_time; this
    only reverses that known format for timedelta math. It is not a general
    timestamp parser and must not be used on untrusted input.
    """
    return datetime.fromisoformat(value.removesuffix("Z") + "+00:00")


def gsi1_bounds(
    event_time: str, window: timedelta = CORRELATION_WINDOW
) -> tuple[str, str]:
    """Return inclusive (lower, upper) GSI1SK bounds as Vautyn timestamps.

    GSI1SK is compared as a string, so both bounds must be emitted through
    isoformat_z to match the fixed-width format used for Span.tool_call_time.
    A formatting difference would silently return wrong results.
    """
    instant = _canonical_timestamp_to_datetime(event_time)
    lower = isoformat_z(instant - window - CLOCK_SKEW_TOLERANCE)
    upper = isoformat_z(instant + CLOCK_SKEW_TOLERANCE)
    return lower, upper


def parse_event(event: Mapping[str, Any]) -> CloudTrailEvent:
    detail = event["detail"]
    session = detail.get("userIdentity", {}).get("sessionContext", {})
    if "sourceIdentity" not in session:
        raise MissingSourceIdentity(
            "CloudTrail event has no SourceIdentity; Stage 1 cannot bind it"
        )
    source_identity = session["sourceIdentity"]
    if not isinstance(source_identity, str) or not source_identity.strip():
        raise MalformedSourceIdentity("CloudTrail SourceIdentity is malformed")

    request_parameters = detail.get("requestParameters")
    if request_parameters is None:
        parameters: Mapping[str, Any] = {}
    else:
        parameters = dict(request_parameters)

    error_code = detail.get("errorCode")
    if error_code is not None:
        error_code = str(error_code)

    return CloudTrailEvent(
        event_id=str(detail["eventID"]),
        event_name=str(detail["eventName"]),
        event_source=str(detail["eventSource"]),
        event_time=canonicalize_tool_call_time(str(detail["eventTime"])),
        aws_account=str(detail["recipientAccountId"]),
        source_identity=source_identity,
        error_code=error_code,
        request_parameters=parameters,
        resources=tuple(r for r in detail.get("resources", []) if isinstance(r, Mapping)) if isinstance(detail.get("resources", []), list) else (),
    )


def find_candidates(
    cloudtrail_event: CloudTrailEvent,
    table_name: str,
    window: timedelta = CORRELATION_WINDOW,
    *,
    clock: Callable[[], float] | None = None,
) -> list[dict[str, Any]]:
    gsi1pk = (
        f"AWSIDENTITY#{cloudtrail_event.aws_account}"
        f"#{cloudtrail_event.source_identity}"
    )
    lower, upper = gsi1_bounds(cloudtrail_event.event_time, window)
    table = boto3.resource("dynamodb").Table(table_name)
    query_kwargs: dict[str, Any] = {
        "IndexName": "GSI1",
        "KeyConditionExpression": (
            Key("GSI1PK").eq(gsi1pk) & Key("GSI1SK").between(lower, upper)
        ),
    }

    # Paginate fully. A single page caps at 1 MB; discarding later pages would
    # hand Stage 2 an incomplete candidate set and produce a confident wrong
    # answer. ConsistentRead is deliberately absent — GSIs do not support it.
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    clock_fn = clock or monotonic
    deadline = clock_fn() + MAX_CANDIDATE_QUERY_SECONDS
    for _ in range(MAX_CANDIDATE_QUERY_PAGES):
        try:
            response = table.query(**query_kwargs)
        except CandidateRetrievalError:
            raise
        except (ClientError, BotoCoreError):
            raise
        except (TypeError, ValueError, KeyError) as exc:
            raise CandidateRetrievalError("candidate query failed") from exc
        if clock_fn() > deadline:
            raise CandidateRetrievalError("candidate query time budget exhausted")
        if not isinstance(response, Mapping):
            raise CandidateRetrievalError("candidate query returned a malformed result")
        page = _candidate_page_items(
            response,
            gsi1pk=gsi1pk,
            lower=lower,
            upper=upper,
            session_id=cloudtrail_event.source_identity,
        )
        if len(items) + len(page) > MAX_CANDIDATE_ITEMS:
            raise CandidateRetrievalError("candidate query item budget exhausted")
        items.extend(page)
        last_key = _candidate_pagination_key(
            response,
            gsi1pk=gsi1pk,
            lower=lower,
            upper=upper,
            session_id=cloudtrail_event.source_identity,
        )
        if last_key is None:
            break
        token = json.dumps(last_key, sort_keys=True, separators=(",", ":"))
        if token in seen:
            raise CandidateRetrievalError("candidate query continuation key repeated")
        seen.add(token)
        query_kwargs["ExclusiveStartKey"] = last_key
    else:
        raise CandidateRetrievalError("candidate query page budget exhausted")

    if not items:
        raise CandidatesNotFound(
            f"no Stage 1 candidates for GSI1PK={gsi1pk} "
            f"between {lower} and {upper}"
        )
    return items


def _candidate_page_items(
    response: Mapping[str, Any],
    *,
    gsi1pk: str,
    lower: str,
    upper: str,
    session_id: str,
) -> list[dict[str, Any]]:
    if "Items" not in response or not isinstance(response["Items"], list):
        raise CandidateRetrievalError("candidate query Items must be a list")
    items: list[dict[str, Any]] = []
    for item in response["Items"]:
        if not isinstance(item, Mapping):
            raise CandidateRetrievalError("candidate query returned a malformed item")
        candidate = dict(item)
        try:
            validate_span_item(candidate)
        except ValueError as exc:
            raise CandidateRetrievalError(
                "candidate query returned a malformed item"
            ) from exc
        if (
            candidate.get("GSI1PK") != gsi1pk
            or not isinstance(candidate.get("GSI1SK"), str)
            or not lower <= candidate["GSI1SK"] <= upper
            or candidate.get("PK") != f"SESSION#{session_id}"
            or not isinstance(candidate.get("SK"), str)
            or not candidate["SK"].startswith("SPAN#")
        ):
            raise CandidateRetrievalError("candidate query returned a foreign item")
        items.append(candidate)
    return items


def _candidate_pagination_key(
    response: Mapping[str, Any],
    *,
    gsi1pk: str,
    lower: str,
    upper: str,
    session_id: str,
) -> dict[str, str] | None:
    if "LastEvaluatedKey" not in response:
        return None
    last = response["LastEvaluatedKey"]
    if last == {}:
        return None
    if not isinstance(last, Mapping) or set(last) != {
        "PK",
        "SK",
        "GSI1PK",
        "GSI1SK",
    }:
        raise CandidateRetrievalError("candidate query continuation key is malformed")
    if (
        last.get("GSI1PK") != gsi1pk
        or not isinstance(last.get("GSI1SK"), str)
        or not lower <= last["GSI1SK"] <= upper
        or last.get("PK") != f"SESSION#{session_id}"
        or not isinstance(last.get("SK"), str)
        or not last["SK"].startswith("SPAN#")
    ):
        raise CandidateRetrievalError("candidate query continuation key is malformed")
    return dict(last)
