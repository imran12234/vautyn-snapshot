"""Account-scoped investigator reads of spans and terminal correlations.

DynamoDB sort keys are SPAN# or CORRELATION#, not event time. This module
queries the session partition, keeps terminal correlations and spans,
sorts by event time, then paginates. Numeric DynamoDB N values are JSON
strings so investigators see the stored decimal rather than a float.

Retry attempt history is not stored on the final record. receive_count is
returned only as diagnostic metadata.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from time import monotonic
from typing import Any, Mapping

SortKey = tuple[int, datetime, str]

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError

from vautyn.session_findings import attach_policy_findings
from vautyn.spans import validate_session_id

DEFAULT_LIMIT = 20
MAX_LIMIT = 100
MAX_PARTITION_ITEMS = 1000
MAX_SESSION_QUERY_PAGES = 20
MAX_SESSION_QUERY_SECONDS = 5.0
NUMERIC_REPRESENTATION = "dynamodb_n_as_string"
FIXTURE_CATALOG = (
    Path(__file__).resolve().parents[2]
    / "tests"
    / "fixtures"
    / "session_read"
    / "catalog.json"
)
FIXTURE_FINDINGS = (
    Path(__file__).resolve().parents[2]
    / "tests"
    / "fixtures"
    / "session_read"
    / "policy_findings.json"
)


class SessionReadError(ValueError):
    """Caller-supplied query parameters are invalid."""


class SessionInspectionError(RuntimeError):
    """Stored session evidence could not be inspected completely and safely."""


def _json_number(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        raise TypeError("not a DynamoDB number")
    if isinstance(value, Decimal):
        text = format(value, "f")
        if "." in text:
            text = text.rstrip("0").rstrip(".")
        return text or "0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return format(Decimal(str(value)), "f")
    if isinstance(value, str):
        Decimal(value)
        return value
    raise TypeError(f"unsupported numeric type {type(value).__name__}")


def dynamodb_to_json(value: Any) -> Any:
    """Documented investigator JSON: DynamoDB N becomes a decimal string."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (Decimal, int, float)):
        return _json_number(value)
    if isinstance(value, dict):
        return {str(key): dynamodb_to_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [dynamodb_to_json(item) for item in value]
    return value


def _item_account(item: Mapping[str, Any]) -> str | None:
    account = item.get("aws_account")
    return account if isinstance(account, str) else None


def _is_span(item: Mapping[str, Any]) -> bool:
    sk = item.get("SK")
    return isinstance(sk, str) and sk.startswith("SPAN#")


def _is_terminal_correlation(item: Mapping[str, Any]) -> bool:
    if item.get("record_type") != "correlation":
        return False
    if item.get("terminal") is not True:
        return False
    sk = item.get("SK")
    return isinstance(sk, str) and sk.startswith("CORRELATION#")


def _timestamp_text(item: Mapping[str, Any]) -> str:
    if _is_span(item):
        value = item.get("tool_call_time")
    else:
        value = item.get("event_time")
    return value if isinstance(value, str) else ""


def _parse_utc(value: str) -> datetime | None:
    raw = value
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _item_sk(item: Mapping[str, Any]) -> str:
    sk = item.get("SK")
    return sk if isinstance(sk, str) else ""


def _sort_key_from_parts(time_value: str, sk: str) -> SortKey:
    instant = _parse_utc(time_value) if time_value else None
    if instant is None:
        return (1, datetime.min.replace(tzinfo=timezone.utc), sk)
    return (0, instant, sk)


def _sort_key(item: Mapping[str, Any]) -> SortKey:
    return _sort_key_from_parts(_timestamp_text(item), _item_sk(item))


def encode_cursor(item: Mapping[str, Any]) -> str:
    payload = {"t": _timestamp_text(item), "sk": _item_sk(item)}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(cursor: str) -> SortKey:
    padding = "=" * ((4 - len(cursor) % 4) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(cursor + padding))
    except (ValueError, json.JSONDecodeError) as exc:
        raise SessionReadError("invalid cursor") from exc
    if not isinstance(payload, dict):
        raise SessionReadError("invalid cursor")
    time_value = payload.get("t")
    sk = payload.get("sk")
    if not isinstance(time_value, str) or not isinstance(sk, str):
        raise SessionReadError("invalid cursor")
    if time_value and _parse_utc(time_value) is None:
        raise SessionReadError("invalid cursor")
    return _sort_key_from_parts(time_value, sk)


def parse_limit(raw: str | None) -> int:
    if raw is None or raw == "":
        return DEFAULT_LIMIT
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise SessionReadError("limit must be an integer") from exc
    if value < 1 or value > MAX_LIMIT:
        raise SessionReadError(f"limit must be between 1 and {MAX_LIMIT}")
    return value


def _span_event(item: Mapping[str, Any]) -> dict[str, Any]:
    arguments = item.get("arguments")
    return {
        "kind": "span",
        "provenance": "agent_telemetry",
        "sort_time": _timestamp_text(item),
        "span_id": item.get("span_id"),
        "session_id": item.get("session_id"),
        "instruction": item.get("instruction"),
        "tool_name": item.get("tool_name"),
        "arguments": dynamodb_to_json(arguments) if isinstance(arguments, dict) else {},
        "tool_call_time": item.get("tool_call_time"),
        "ingested_at": item.get("ingested_at"),
        "collector_owned": {
            "canonical_service": item.get("canonical_service"),
            "canonical_action": item.get("canonical_action"),
            "primary_resource": item.get("primary_resource"),
            "policy_arn": item.get("policy_arn"),
            "bucket_policy_sha256": item.get("bucket_policy_sha256"),
            "raw_s3_key": item.get("raw_s3_key"),
            "raw_s3_version_id": item.get("raw_s3_version_id"),
        },
        "evidence_reference": {
            "s3_key": item.get("raw_s3_key"),
            "s3_version_id": item.get("raw_s3_version_id"),
            "presigned_url": None,
        },
    }


def _unavailable(item: Mapping[str, Any]) -> list[str]:
    missing: list[str] = []
    candidates = item.get("candidates") or []
    if not isinstance(candidates, list):
        return missing
    for candidate in candidates:
        if not isinstance(candidate, Mapping):
            continue
        if candidate.get("eligibility_reason") == "event_resource_unavailable":
            missing.append("cloudtrail_request_parameters")
            break
    return missing


def _correlation_event(item: Mapping[str, Any]) -> dict[str, Any]:
    receive_count = item.get("receive_count")
    return {
        "kind": "correlation",
        "provenance": "vautyn_attribution",
        "sort_time": _timestamp_text(item),
        "event_id": item.get("event_id"),
        "session_id": item.get("session_id"),
        "aws_observation": {
            "event_id": item.get("event_id"),
            "event_name": item.get("event_name"),
            "event_source": item.get("event_source"),
            "event_time": item.get("event_time"),
            "error_code": item.get("error_code"),
            "bucket_name": item.get("bucket_name"),
            "bucket_policy_sha256": item.get("bucket_policy_sha256"),
        },
        "attribution": {
            "status": item.get("status"),
            "finalization_reason": item.get("finalization_reason"),
            "terminal": True,
            "matched_span_id": item.get("matched_span_id"),
            "candidates": dynamodb_to_json(item.get("candidates") or []),
            "candidate_count_recorded": dynamodb_to_json(
                item.get("candidate_count_recorded")
            ),
            "candidates_truncated": item.get("candidates_truncated"),
            "scorer": dynamodb_to_json(item.get("scorer") or {}),
            "correlated_at": item.get("correlated_at"),
        },
        "retry_clock": {
            "first_received_at": item.get("first_received_at"),
            "retry_deadline": item.get("retry_deadline"),
        },
        "receive_count": {
            "value": dynamodb_to_json(receive_count) if receive_count is not None else None,
            "meaning": "diagnostic_metadata",
            "retry_history_inferred": False,
        },
        "unavailable": _unavailable(item),
    }


def present_item(item: Mapping[str, Any]) -> dict[str, Any]:
    if _is_span(item):
        return _span_event(item)
    return _correlation_event(item)


def _filter_account(
    items: list[dict[str, Any]], account: str
) -> list[dict[str, Any]]:
    return [
        item
        for item in items
        if _item_account(item) == account
        and (_is_span(item) or _is_terminal_correlation(item))
    ]


def paginate_items(
    items: list[dict[str, Any]],
    *,
    limit: int,
    cursor: str | None,
) -> tuple[list[dict[str, Any]], str | None]:
    ordered = sorted(items, key=_sort_key)
    if cursor:
        start = decode_cursor(cursor)
        ordered = [item for item in ordered if _sort_key(item) > start]
    page = ordered[:limit]
    next_cursor = encode_cursor(page[-1]) if len(ordered) > limit else None
    return page, next_cursor


def processing_status(items: list[dict[str, Any]]) -> str:
    if any(_is_terminal_correlation(item) for item in items):
        return "terminal"
    if any(_is_span(item) for item in items):
        return "pending"
    return "empty"


def _session_page_items(
    response: Mapping[str, Any], *, partition_key: str
) -> list[dict[str, Any]]:
    if "Items" not in response or not isinstance(response["Items"], list):
        raise SessionInspectionError("session query Items must be a list")
    items: list[dict[str, Any]] = []
    for item in response["Items"]:
        if not isinstance(item, Mapping):
            raise SessionInspectionError("session query returned a malformed item")
        if item.get("PK") != partition_key:
            raise SessionInspectionError("session query returned a foreign item")
        sk = item.get("SK")
        if not isinstance(sk, str) or not sk:
            raise SessionInspectionError("session query returned a malformed item")
        items.append(dict(item))
    return items


def _session_pagination_key(
    response: Mapping[str, Any], *, partition_key: str
) -> dict[str, str] | None:
    if "LastEvaluatedKey" not in response:
        return None
    last = response["LastEvaluatedKey"]
    if last == {}:
        return None
    if not isinstance(last, Mapping) or set(last) != {"PK", "SK"}:
        raise SessionInspectionError("session query continuation key is malformed")
    pk = last.get("PK")
    sk = last.get("SK")
    if pk != partition_key or not isinstance(sk, str) or not sk:
        raise SessionInspectionError("session query continuation key is malformed")
    return {"PK": pk, "SK": sk}


def _session_key_token(key: Mapping[str, str]) -> str:
    return json.dumps(dict(key), sort_keys=True, separators=(",", ":"))


def query_session_partition(
    table_name: str,
    session_id: str,
    *,
    clock: Callable[[], float] | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    table = boto3.resource("dynamodb").Table(table_name)
    partition_key = f"SESSION#{session_id}"
    items: list[dict[str, Any]] = []
    kwargs: dict[str, Any] = {
        "KeyConditionExpression": Key("PK").eq(partition_key),
        "ConsistentRead": True,
    }
    seen: set[str] = set()
    clock_fn = clock or monotonic
    deadline = clock_fn() + MAX_SESSION_QUERY_SECONDS
    for _ in range(MAX_SESSION_QUERY_PAGES):
        try:
            response = table.query(**kwargs)
        except SessionInspectionError:
            raise
        except (ClientError, BotoCoreError, TypeError, ValueError, KeyError) as exc:
            raise SessionInspectionError("session query failed") from exc
        if clock_fn() > deadline:
            raise SessionInspectionError("session query time budget exhausted")
        if not isinstance(response, Mapping):
            raise SessionInspectionError("session query returned a malformed result")
        batch = _session_page_items(response, partition_key=partition_key)
        last = _session_pagination_key(response, partition_key=partition_key)
        remaining = MAX_PARTITION_ITEMS - len(items)
        items.extend(batch[:remaining])
        if len(batch) > remaining or (
            last is not None and len(items) >= MAX_PARTITION_ITEMS
        ):
            return items, True
        if last is None:
            return items, False
        token = _session_key_token(last)
        if token in seen:
            raise SessionInspectionError("session query continuation key repeated")
        seen.add(token)
        kwargs["ExclusiveStartKey"] = last
    raise SessionInspectionError("session query page budget exhausted")


def load_fixture_catalog(path: Path | None = None) -> dict[str, Any]:
    catalog_path = path or FIXTURE_CATALOG
    return json.loads(catalog_path.read_text(encoding="utf-8"))


def fixture_items(session_id: str, catalog: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    payload = catalog or load_fixture_catalog()
    sessions = payload.get("sessions")
    if not isinstance(sessions, dict):
        return []
    record = sessions.get(session_id)
    if not isinstance(record, dict):
        return []
    items = record.get("items")
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, dict)]


def load_finding_fixtures(path: Path | None = None) -> list[dict[str, Any]]:
    findings_path = path or FIXTURE_FINDINGS
    if not findings_path.is_file():
        return []
    payload = json.loads(findings_path.read_text(encoding="utf-8"))
    items = payload.get("items") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, dict)]


def _finding_query(table_name: str):
    table = boto3.resource("dynamodb").Table(table_name)
    return table.query


def read_session(
    session_id: str,
    *,
    account: str,
    limit: int,
    cursor: str | None,
    table_name: str | None,
    store: str,
    finding_items: list[dict[str, Any]] | None = None,
    finding_query: Any | None = None,
) -> dict[str, Any]:
    session_id = validate_session_id(session_id)
    if store == "fixtures":
        raw_items = fixture_items(session_id)
        truncated_scan = False
        findings = finding_items if finding_items is not None else load_finding_fixtures()
        query = None
    elif store == "dynamodb":
        if not table_name:
            raise RuntimeError("VAUTYN_TABLE is required")
        raw_items, truncated_scan = query_session_partition(table_name, session_id)
        findings = finding_items
        query = finding_query or _finding_query(table_name)
    else:
        raise SessionReadError("unsupported session store")
    scoped = _filter_account(raw_items, account)
    status = processing_status(scoped)
    if not scoped:
        return {
            "session_id": session_id,
            "aws_account": account,
            "found": False,
            "processing_status": "empty",
            "numeric_representation": NUMERIC_REPRESENTATION,
            "items": [],
            "next_cursor": None,
            "truncated_scan": truncated_scan,
        }
    page, next_cursor = paginate_items(scoped, limit=limit, cursor=cursor)
    presented = attach_policy_findings(
        [present_item(item) for item in page],
        page,
        account=account,
        query_page=query,
        fixture_items=findings,
    )
    return {
        "session_id": session_id,
        "aws_account": account,
        "found": True,
        "processing_status": status,
        "numeric_representation": NUMERIC_REPRESENTATION,
        "items": presented,
        "next_cursor": next_cursor,
        "truncated_scan": truncated_scan,
    }
