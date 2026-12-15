"""Join persisted policy findings onto investigator session reads.

Reads do not evaluate CloudTrail events. Stored items are validated with
the existing policy-finding record contract.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError

from vautyn.policy_finding import (
    FINDING_SK_PREFIX,
    PolicyFindingRecordError,
    REGION_UNSPECIFIED,
    finding_partition_key,
    validate_policy_finding_item,
)

MAX_FINDING_QUERY_PAGES = 20
MAX_FINDING_ITEMS = 100

QueryPage = Callable[..., Mapping[str, Any]]


class FindingLookupError(RuntimeError):
    """Finding inspection failed. Must not be presented as no stored finding."""


def finding_sk_prefix(event_id: str) -> str:
    if not isinstance(event_id, str) or not event_id or "#" in event_id:
        raise FindingLookupError("CloudTrail event_id is missing or unsafe")
    return f"{FINDING_SK_PREFIX}#{event_id}#"


def _start_key_token(key: Mapping[str, str]) -> str:
    try:
        return json.dumps({"PK": key["PK"], "SK": key["SK"]}, sort_keys=True)
    except (TypeError, ValueError) as exc:
        raise FindingLookupError("finding query continuation key is malformed") from exc


def _require_items(response: Mapping[str, Any]) -> list[Any]:
    if "Items" not in response:
        raise FindingLookupError("finding query Items must be a list")
    page = response["Items"]
    if not isinstance(page, list):
        raise FindingLookupError("finding query Items must be a list")
    return page


def _pagination_key(
    response: Mapping[str, Any],
    *,
    pk: str,
    prefix: str,
) -> dict[str, str] | None:
    """Return the next ExclusiveStartKey, or None at a legitimate end."""
    if "LastEvaluatedKey" not in response:
        return None
    last = response["LastEvaluatedKey"]
    if last == {}:
        return None
    if not isinstance(last, Mapping):
        raise FindingLookupError("finding query continuation key is malformed")
    if set(last) != {"PK", "SK"}:
        raise FindingLookupError("finding query continuation key is malformed")
    key_pk = last["PK"]
    key_sk = last["SK"]
    if not isinstance(key_pk, str) or not isinstance(key_sk, str):
        raise FindingLookupError("finding query continuation key is malformed")
    if key_pk != pk or not key_sk.startswith(prefix):
        raise FindingLookupError("finding query continuation key is malformed")
    return {"PK": key_pk, "SK": key_sk}


def collect_finding_items(
    query_page: QueryPage,
    *,
    account: str,
    event_id: str,
) -> tuple[list[dict[str, Any]], bool]:
    """Paginate FINDING#{event_id}# under ACCOUNT#{account}. Never scans."""
    prefix = finding_sk_prefix(event_id)
    pk = finding_partition_key(account)
    items: list[dict[str, Any]] = []
    start_key: dict[str, str] | None = None
    seen: set[str] = set()
    for _ in range(MAX_FINDING_QUERY_PAGES):
        kwargs: dict[str, Any] = {
            "KeyConditionExpression": Key("PK").eq(pk) & Key("SK").begins_with(prefix),
            "ConsistentRead": True,
        }
        if start_key is not None:
            kwargs["ExclusiveStartKey"] = dict(start_key)
        try:
            response = query_page(**kwargs)
        except FindingLookupError:
            raise
        except (ClientError, BotoCoreError, TypeError, ValueError, KeyError) as exc:
            raise FindingLookupError(
                "finding query is inaccessible or malformed"
            ) from exc
        if not isinstance(response, Mapping):
            raise FindingLookupError("finding query returned a malformed result")
        page = _require_items(response)
        last = _pagination_key(response, pk=pk, prefix=prefix)
        remaining = MAX_FINDING_ITEMS - len(items)
        omitted = len(page) > remaining
        for item in page[:remaining]:
            if not isinstance(item, Mapping):
                raise FindingLookupError("finding query returned a malformed item")
            item_pk = item.get("PK")
            item_sk = item.get("SK")
            if item_pk != pk or not isinstance(item_sk, str) or not item_sk.startswith(prefix):
                raise FindingLookupError("finding query returned a foreign item")
            items.append(dict(item))
        if omitted or (last is not None and len(items) >= MAX_FINDING_ITEMS):
            return items, True
        if last is None:
            return items, False
        token = _start_key_token(last)
        if token in seen:
            raise FindingLookupError("finding query continuation key repeated")
        seen.add(token)
        start_key = last
    return items, True


def _trusted_region(item: Mapping[str, Any]) -> str | None:
    region = item.get("aws_region")
    if isinstance(region, str) and region and region != REGION_UNSPECIFIED:
        return region
    return None


def _region_matches(stored_region: str | None, trusted_region: str | None) -> bool:
    if trusted_region is None:
        return True
    if stored_region is None or stored_region == REGION_UNSPECIFIED:
        return True
    return stored_region == trusted_region


def _query_shaped_items(
    items: Sequence[Mapping[str, Any]],
    *,
    account: str,
    event_id: str,
) -> list[dict[str, Any]]:
    """Keep only ACCOUNT#{account} / FINDING#{event_id}# items. No table scan."""
    prefix = finding_sk_prefix(event_id)
    pk = finding_partition_key(account)
    matched: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise FindingLookupError("finding query returned a malformed item")
        item_pk = item.get("PK")
        item_sk = item.get("SK")
        if item_pk != pk:
            continue
        if not isinstance(item_sk, str) or not item_sk.startswith(prefix):
            continue
        matched.append(dict(item))
    return matched


def select_matching_findings(
    items: Sequence[Mapping[str, Any]],
    *,
    account: str,
    event_id: str,
    trusted_region: str | None,
) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for raw in items:
        try:
            validated = validate_policy_finding_item(raw, allow_decimal=True)
        except PolicyFindingRecordError as exc:
            raise FindingLookupError("stored policy finding is malformed") from exc
        if validated["aws_account"] != account:
            continue
        if validated["event_id"] != event_id:
            continue
        if not _region_matches(validated.get("aws_region"), trusted_region):
            continue
        selected.append(validated)
    selected.sort(
        key=lambda item: (
            str(item.get("rule_id") or ""),
            int(item.get("rule_version") or 0),
            int(item.get("considered_boundary_version") or 0),
            str(item.get("considered_boundary_digest") or ""),
            str(item.get("evaluated_at") or ""),
            str(item.get("finding_id") or ""),
        )
    )
    return selected


def present_finding(item: Mapping[str, Any]) -> dict[str, Any]:
    region = item.get("aws_region")
    return {
        "finding_id": item.get("finding_id"),
        "outcome": item.get("outcome"),
        "reason": item.get("reason"),
        "severity": item.get("severity"),
        "rule_id": item.get("rule_id"),
        "rule_version": str(item["rule_version"]),
        "boundary_version": str(item["considered_boundary_version"]),
        "boundary_digest": item.get("considered_boundary_digest"),
        "boundary_considered": item.get("boundary_considered"),
        "boundary_applicable": item.get("boundary_applicable"),
        "agent_id": item.get("agent_id"),
        "considered_agent_id": item.get("considered_agent_id"),
        "evaluated_at": item.get("evaluated_at"),
        "aws_observation": {
            "account": item.get("aws_account"),
            "event_id": item.get("event_id"),
            "region": region,
            "event_time": item.get("event_time"),
            "event_source": item.get("event_source"),
            "source_identity": item.get("source_identity"),
            "action": item.get("action"),
            "observed_role_name": item.get("observed_role_name"),
            "observed_policy_arn": item.get("observed_policy_arn"),
            "error_code": item.get("error_code"),
            "execution_role_arn": item.get("execution_role_arn"),
        },
        "evidence": {
            "missing": list(item.get("missing_evidence") or []),
            "unsupported": list(item.get("unsupported_evidence") or []),
            "malformed": list(item.get("malformed_evidence") or []),
        },
    }


def empty_policy_findings() -> dict[str, Any]:
    return {
        "status": "not_evaluated",
        "findings": [],
        "incomplete_reason": None,
    }


def present_policy_findings(
    findings: Sequence[Mapping[str, Any]],
    *,
    incomplete: bool = False,
    incomplete_reason: str | None = None,
) -> dict[str, Any]:
    presented = [present_finding(item) for item in findings]
    if incomplete:
        return {
            "status": "incomplete",
            "findings": presented,
            "incomplete_reason": incomplete_reason or "finding_query_truncated",
        }
    if not presented:
        return empty_policy_findings()
    return {
        "status": "stored",
        "findings": presented,
        "incomplete_reason": None,
    }


def lookup_event_findings(
    *,
    account: str,
    event_id: str,
    trusted_region: str | None,
    query_page: QueryPage | None = None,
    fixture_items: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    if fixture_items is not None:
        raw_items = _query_shaped_items(
            fixture_items, account=account, event_id=event_id
        )
        truncated = False
    else:
        if query_page is None:
            raise FindingLookupError("finding query is missing")
        raw_items, truncated = collect_finding_items(
            query_page, account=account, event_id=event_id
        )
    selected = select_matching_findings(
        raw_items,
        account=account,
        event_id=event_id,
        trusted_region=trusted_region,
    )
    return present_policy_findings(
        selected,
        incomplete=truncated,
        incomplete_reason="finding_query_truncated" if truncated else None,
    )


def attach_policy_findings(
    presented: list[dict[str, Any]],
    raw_items: Sequence[Mapping[str, Any]],
    *,
    account: str,
    query_page: QueryPage | None = None,
    fixture_items: Sequence[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Attach policy_findings to correlation events. Spans are unchanged."""
    trusted: dict[str, str | None] = {}
    for item in raw_items:
        if item.get("record_type") != "correlation":
            continue
        event_id = item.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            continue
        region = _trusted_region(item)
        if event_id not in trusted:
            trusted[event_id] = region
        elif trusted[event_id] is None and region is not None:
            trusted[event_id] = region
    cache: dict[str, dict[str, Any]] = {}
    attached: list[dict[str, Any]] = []
    for event in presented:
        if event.get("kind") != "correlation":
            attached.append(event)
            continue
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            copy = dict(event)
            copy["policy_findings"] = empty_policy_findings()
            attached.append(copy)
            continue
        if event_id not in cache:
            cache[event_id] = lookup_event_findings(
                account=account,
                event_id=event_id,
                trusted_region=trusted.get(event_id),
                query_page=query_page,
                fixture_items=fixture_items,
            )
        copy = dict(event)
        copy["policy_findings"] = cache[event_id]
        attached.append(copy)
    return attached
