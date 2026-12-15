"""Part 5.1 mocked finding join. Sanitized local fixtures, not live acceptance."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError

from tests.test_policy_finding import detail_event, record_for, valid_boundary_doc
from vautyn.policy_finding import REGION_UNSPECIFIED, finding_partition_key
from vautyn.session_findings import (
    MAX_FINDING_ITEMS,
    MAX_FINDING_QUERY_PAGES,
    FindingLookupError,
    attach_policy_findings,
    collect_finding_items,
    lookup_event_findings,
    select_matching_findings,
)
from vautyn.session_read import load_finding_fixtures, present_item

ACCOUNT = "123456789012"
POSITIVE_EVENT = "ba924586-edb6-41d5-9c80-ae534cd3fe3f"
UNRELATED_EVENT = "ffffffff-eeee-dddd-cccc-unrelated00001"
FIXTURE_PATH = (
    Path(__file__).resolve().parent / "fixtures" / "session_read" / "policy_findings.json"
)


def _findings() -> list[dict[str, Any]]:
    items = load_finding_fixtures(FIXTURE_PATH)
    assert items, "policy_findings.json must exist for Part 5.1 tests"
    return items


def _finding(*, event_id: str, account: str = ACCOUNT, region: str | None = None) -> dict[str, Any]:
    for item in _findings():
        if item.get("event_id") != event_id:
            continue
        if item.get("aws_account") != account:
            continue
        if region is not None and item.get("aws_region") != region:
            continue
        return dict(item)
    raise AssertionError(f"missing labeled fixture event_id={event_id} account={account}")


def _correlation(
    event_id: str,
    *,
    account: str = ACCOUNT,
    region: str | None = "us-east-1",
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "PK": "SESSION#vlocaltestfindingjoin0000000001",
        "SK": f"CORRELATION#{event_id}",
        "record_type": "correlation",
        "schema_version": "2",
        "terminal": True,
        "status": "match",
        "finalization_reason": "match",
        "receive_count": "1",
        "event_id": event_id,
        "event_name": "AttachRolePolicy",
        "event_source": "iam.amazonaws.com",
        "event_time": "2026-09-16T12:00:02.000000Z",
        "aws_account": account,
        "session_id": "vlocaltestfindingjoin0000000001",
        "matched_span_id": "01LOCALFINDINGJOIN00000000001",
        "correlated_at": "2026-09-16T12:00:05.000000Z",
        "first_received_at": "2026-09-16T12:00:03.000000Z",
        "retry_deadline": "2026-09-16T12:15:03.000000Z",
        "candidate_count_recorded": "1",
        "candidates_truncated": False,
        "candidates": [],
        "scorer": {},
    }
    if region is not None:
        item["aws_region"] = region
    return item


class FakeQuery:
    def __init__(self, pages: list[dict[str, Any]]) -> None:
        self.pages = list(pages)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if not self.pages:
            return {"Items": []}
        return self.pages.pop(0)


def _continuation(sk: str) -> dict[str, str]:
    return {"PK": f"ACCOUNT#{ACCOUNT}", "SK": sk}


def _event_continuation(suffix: str) -> dict[str, str]:
    return _continuation(f"FINDING#{POSITIVE_EVENT}#{suffix}")


@lru_cache(maxsize=1)
def _revision_findings() -> tuple[dict[str, Any], ...]:
    event = detail_event(eventID=POSITIVE_EVENT)
    return tuple(
        record_for(event, valid_boundary_doc(boundary_version=version)).to_item()
        for version in range(1, MAX_FINDING_ITEMS + 2)
    )


def _assert_inspection_error(exc: pytest.ExceptionInfo[FindingLookupError]) -> None:
    assert "not_evaluated" not in str(exc.value)


def test_fixture_file_is_labeled_synthetic_not_live() -> None:
    payload = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert "Not live" in payload["label"]
    assert "123456789012" in payload["label"]
    assert "623242866475" not in payload["label"]


def test_collect_follows_empty_page_continuation() -> None:
    item = _finding(event_id=POSITIVE_EVENT, region="us-east-1")
    start = {"PK": item["PK"], "SK": item["SK"]}
    query = FakeQuery(
        [
            {"Items": [], "LastEvaluatedKey": start},
            {"Items": [item]},
        ]
    )
    items, truncated = collect_finding_items(
        query, account=ACCOUNT, event_id=POSITIVE_EVENT
    )
    assert truncated is False
    assert items == [item]
    assert len(query.calls) == 2
    assert query.calls[1]["ExclusiveStartKey"] == start
    assert query.calls[0]["ConsistentRead"] is True


@pytest.mark.parametrize("page", [{}, {"Items": None}, {"Items": {"PK": "x"}}, {"Items": "nope"}])
def test_collect_rejects_missing_null_or_non_list_items(page: dict[str, Any]) -> None:
    query = FakeQuery([page])
    with pytest.raises(FindingLookupError, match="Items must be a list") as exc:
        collect_finding_items(query, account=ACCOUNT, event_id=POSITIVE_EVENT)
    _assert_inspection_error(exc)
    assert len(query.calls) == 1


@pytest.mark.parametrize(
    "last",
    [
        "not-a-key",
        "",
        None,
        {"unexpected": "value"},
        {"PK": f"ACCOUNT#{ACCOUNT}"},
        {
            "PK": f"ACCOUNT#{ACCOUNT}",
            "SK": f"FINDING#{POSITIVE_EVENT}#us-east-1",
            "GSI1PK": "extra",
        },
        {"PK": 123456789012, "SK": f"FINDING#{POSITIVE_EVENT}#us-east-1"},
        {"PK": f"ACCOUNT#{ACCOUNT}", "SK": ["FINDING", POSITIVE_EVENT]},
        {"PK": "ACCOUNT#210987654321", "SK": f"FINDING#{POSITIVE_EVENT}#us-east-1"},
        {"PK": f"ACCOUNT#{ACCOUNT}", "SK": f"FINDING#{UNRELATED_EVENT}#us-east-1"},
    ],
)
def test_collect_rejects_malformed_continuation_key_without_second_query(
    last: Any,
) -> None:
    query = FakeQuery([{"Items": [], "LastEvaluatedKey": last}])
    with pytest.raises(FindingLookupError, match="malformed") as exc:
        collect_finding_items(query, account=ACCOUNT, event_id=POSITIVE_EVENT)
    _assert_inspection_error(exc)
    assert len(query.calls) == 1
    assert "ExclusiveStartKey" not in query.calls[0]


def test_collect_rejects_repeated_continuation_key() -> None:
    key = _event_continuation("us-east-1")
    query = FakeQuery(
        [
            {"Items": [], "LastEvaluatedKey": key},
            {"Items": [], "LastEvaluatedKey": key},
        ]
    )
    with pytest.raises(FindingLookupError, match="continuation key repeated"):
        collect_finding_items(query, account=ACCOUNT, event_id=POSITIVE_EVENT)
    assert len(query.calls) == 2


def test_collect_rejects_malformed_continuation_key() -> None:
    query = FakeQuery([{"Items": [], "LastEvaluatedKey": "not-a-key"}])
    with pytest.raises(FindingLookupError, match="malformed"):
        collect_finding_items(query, account=ACCOUNT, event_id=POSITIVE_EVENT)


def test_collect_rejects_service_failure() -> None:
    def query(**kwargs: Any) -> dict[str, Any]:
        raise ClientError(
            {"Error": {"Code": "InternalServerError", "Message": "boom"}},
            "Query",
        )

    with pytest.raises(FindingLookupError, match="inaccessible"):
        collect_finding_items(query, account=ACCOUNT, event_id=POSITIVE_EVENT)


def test_collect_rejects_later_page_service_failure() -> None:
    key = _event_continuation("us-east-1")

    def query(**kwargs: Any) -> dict[str, Any]:
        if "ExclusiveStartKey" not in kwargs:
            return {"Items": [], "LastEvaluatedKey": key}
        raise ClientError(
            {"Error": {"Code": "InternalServerError", "Message": "boom"}},
            "Query",
        )

    with pytest.raises(FindingLookupError, match="inaccessible"):
        collect_finding_items(query, account=ACCOUNT, event_id=POSITIVE_EVENT)


def test_empty_mapping_continuation_is_complete() -> None:
    item = _finding(event_id=POSITIVE_EVENT, region="us-east-1")
    query = FakeQuery([{"Items": [item], "LastEvaluatedKey": {}}])
    items, truncated = collect_finding_items(
        query, account=ACCOUNT, event_id=POSITIVE_EVENT
    )
    assert truncated is False
    assert items == [item]
    assert len(query.calls) == 1


def test_collect_marks_page_cap_incomplete() -> None:
    item = _finding(event_id=POSITIVE_EVENT, region="us-east-1")
    leftover = {"PK": item["PK"], "SK": item["SK"] + "-more"}
    pages = [
        {"Items": [item], "LastEvaluatedKey": {"PK": item["PK"], "SK": f"{item['SK']}-{index}"}}
        for index in range(MAX_FINDING_QUERY_PAGES)
    ]
    pages[-1]["LastEvaluatedKey"] = leftover
    query = FakeQuery(pages)
    items, truncated = collect_finding_items(
        query, account=ACCOUNT, event_id=POSITIVE_EVENT
    )
    assert truncated is True
    assert items
    assert len(query.calls) == MAX_FINDING_QUERY_PAGES


def test_lookup_missing_items_is_inspection_failure_not_not_evaluated() -> None:
    query = FakeQuery([{}])
    with pytest.raises(FindingLookupError, match="Items must be a list") as exc:
        lookup_event_findings(
            account=ACCOUNT,
            event_id=POSITIVE_EVENT,
            trusted_region="us-east-1",
            query_page=query,
        )
    _assert_inspection_error(exc)


def test_lookup_unexpected_continuation_is_inspection_failure_not_not_evaluated() -> None:
    query = FakeQuery([{"Items": [], "LastEvaluatedKey": {"unexpected": "value"}}])
    with pytest.raises(FindingLookupError, match="malformed") as exc:
        lookup_event_findings(
            account=ACCOUNT,
            event_id=POSITIVE_EVENT,
            trusted_region="us-east-1",
            query_page=query,
        )
    _assert_inspection_error(exc)
    assert len(query.calls) == 1


def test_exactly_one_hundred_findings_without_continuation_is_stored() -> None:
    items = list(_revision_findings()[:MAX_FINDING_ITEMS])
    query = FakeQuery([{"Items": items}])
    presented = lookup_event_findings(
        account=ACCOUNT,
        event_id=POSITIVE_EVENT,
        trusted_region="us-east-1",
        query_page=query,
    )
    assert presented["status"] == "stored"
    assert presented["incomplete_reason"] is None
    assert len(presented["findings"]) == MAX_FINDING_ITEMS
    versions = [int(item["boundary_version"]) for item in presented["findings"]]
    assert versions == list(range(1, MAX_FINDING_ITEMS + 1))
    assert len(query.calls) == 1


def test_exactly_one_hundred_findings_with_continuation_is_incomplete() -> None:
    items = list(_revision_findings()[:MAX_FINDING_ITEMS])
    leftover = {"PK": items[-1]["PK"], "SK": items[-1]["SK"]}
    query = FakeQuery(
        [
            {"Items": items, "LastEvaluatedKey": leftover},
            {"Items": [dict(_revision_findings()[MAX_FINDING_ITEMS])]},
        ]
    )
    presented = lookup_event_findings(
        account=ACCOUNT,
        event_id=POSITIVE_EVENT,
        trusted_region="us-east-1",
        query_page=query,
    )
    assert presented["status"] == "incomplete"
    assert presented["incomplete_reason"] == "finding_query_truncated"
    assert len(presented["findings"]) == MAX_FINDING_ITEMS
    assert len(query.calls) == 1


def test_malformed_continuation_is_validated_before_item_cap_exit() -> None:
    items = list(_revision_findings()[:MAX_FINDING_ITEMS])
    query = FakeQuery(
        [{"Items": items, "LastEvaluatedKey": {"unexpected": "value"}}]
    )
    with pytest.raises(FindingLookupError, match="malformed") as exc:
        lookup_event_findings(
            account=ACCOUNT,
            event_id=POSITIVE_EVENT,
            trusted_region="us-east-1",
            query_page=query,
        )
    _assert_inspection_error(exc)
    assert len(query.calls) == 1


def test_more_than_one_hundred_findings_on_one_page_is_bounded_incomplete() -> None:
    items = list(_revision_findings())
    assert len(items) == MAX_FINDING_ITEMS + 1
    query = FakeQuery([{"Items": items}])
    presented = lookup_event_findings(
        account=ACCOUNT,
        event_id=POSITIVE_EVENT,
        trusted_region="us-east-1",
        query_page=query,
    )
    assert presented["status"] == "incomplete"
    assert len(presented["findings"]) == MAX_FINDING_ITEMS
    assert "101" not in {
        item["boundary_version"] for item in presented["findings"]
    }


def test_one_hundred_findings_across_pages_without_continuation_is_stored() -> None:
    items = list(_revision_findings()[:MAX_FINDING_ITEMS])
    query = FakeQuery(
        [
            {
                "Items": items[:40],
                "LastEvaluatedKey": {
                    "PK": items[39]["PK"],
                    "SK": items[39]["SK"],
                },
            },
            {
                "Items": items[40:80],
                "LastEvaluatedKey": {
                    "PK": items[79]["PK"],
                    "SK": items[79]["SK"],
                },
            },
            {"Items": items[80:]},
        ]
    )
    presented = lookup_event_findings(
        account=ACCOUNT,
        event_id=POSITIVE_EVENT,
        trusted_region="us-east-1",
        query_page=query,
    )
    assert presented["status"] == "stored"
    assert len(presented["findings"]) == MAX_FINDING_ITEMS
    assert [int(item["boundary_version"]) for item in presented["findings"]] == list(
        range(1, MAX_FINDING_ITEMS + 1)
    )
    assert len(query.calls) == 3


def test_select_rejects_cross_account_unrelated_and_contradictory_region() -> None:
    trusted = "us-east-1"
    selected = select_matching_findings(
        _findings(),
        account=ACCOUNT,
        event_id=POSITIVE_EVENT,
        trusted_region=trusted,
    )
    assert [item["aws_account"] for item in selected] == [ACCOUNT]
    assert [item["event_id"] for item in selected] == [POSITIVE_EVENT]
    assert [item["aws_region"] for item in selected] == [trusted]
    assert UNRELATED_EVENT not in {item["event_id"] for item in selected}
    assert "210987654321" not in {item["aws_account"] for item in selected}


def test_select_keeps_unspecified_region_with_trusted_region() -> None:
    east = _finding(event_id=POSITIVE_EVENT, region="us-east-1")
    event = detail_event(eventID=POSITIVE_EVENT)
    event.pop("awsRegion")
    unspecified = record_for(event).to_item()
    assert REGION_UNSPECIFIED in unspecified["SK"]
    assert "aws_region" not in unspecified
    selected = select_matching_findings(
        [east, unspecified],
        account=ACCOUNT,
        event_id=POSITIVE_EVENT,
        trusted_region="us-east-1",
    )
    regions = {item.get("aws_region") for item in selected}
    assert regions == {"us-east-1", None}


def test_missing_trusted_region_returns_distinct_specified_regions() -> None:
    selected = select_matching_findings(
        _findings(),
        account=ACCOUNT,
        event_id=POSITIVE_EVENT,
        trusted_region=None,
    )
    regions = [item["aws_region"] for item in selected]
    assert regions == ["us-east-1", "us-west-2"]


def test_revisions_are_preserved_in_deterministic_order() -> None:
    selected = select_matching_findings(
        _findings(),
        account=ACCOUNT,
        event_id="aaaaaaaa-bbbb-cccc-dddd-policyrev0001",
        trusted_region="us-east-1",
    )
    assert [item["considered_boundary_version"] for item in selected] == [1, 2]
    assert selected[0]["considered_boundary_digest"] != selected[1]["considered_boundary_digest"]


def test_lookup_fixture_mode_does_not_validate_unrelated_malformed_items() -> None:
    malformed = {
        "PK": finding_partition_key(ACCOUNT),
        "SK": f"FINDING#{UNRELATED_EVENT}#us-east-1#VAUTYN-IAM-001#1#1#00",
        "record_type": "not-a-finding",
    }
    presented = lookup_event_findings(
        account=ACCOUNT,
        event_id=POSITIVE_EVENT,
        trusted_region="us-east-1",
        fixture_items=_findings() + [malformed],
    )
    assert presented["status"] == "stored"
    assert presented["findings"][0]["outcome"] == "within_boundary"


def test_malformed_matching_record_is_inspection_failure() -> None:
    malformed = {
        "PK": finding_partition_key(ACCOUNT),
        "SK": f"FINDING#{POSITIVE_EVENT}#us-east-1#VAUTYN-IAM-001#1#1#00",
        "record_type": "policy_finding",
    }
    with pytest.raises(FindingLookupError, match="malformed"):
        lookup_event_findings(
            account=ACCOUNT,
            event_id=POSITIVE_EVENT,
            trusted_region="us-east-1",
            fixture_items=[malformed],
        )


def test_truncated_query_is_incomplete_not_not_evaluated() -> None:
    query = FakeQuery(
        [
            {
                "Items": [],
                "LastEvaluatedKey": {
                    "PK": f"ACCOUNT#{ACCOUNT}",
                    "SK": f"FINDING#{POSITIVE_EVENT}#{index}",
                },
            }
            for index in range(MAX_FINDING_QUERY_PAGES)
        ]
    )
    presented = lookup_event_findings(
        account=ACCOUNT,
        event_id=POSITIVE_EVENT,
        trusted_region="us-east-1",
        query_page=query,
    )
    assert presented["status"] == "incomplete"
    assert presented["findings"] == []
    assert presented["incomplete_reason"] == "finding_query_truncated"


def test_attach_deduplicates_event_lookups_and_leaves_spans_unchanged() -> None:
    span = {
        "PK": "SESSION#vlocaltestfindingjoin0000000001",
        "SK": "SPAN#01LOCALFINDINGJOIN00000000001",
        "record_type": "span",
        "span_id": "01LOCALFINDINGJOIN00000000001",
        "session_id": "vlocaltestfindingjoin0000000001",
        "aws_account": ACCOUNT,
        "tool_name": "aws_iam_attach_policy",
        "canonical_service": "iam",
        "canonical_action": "AttachRolePolicy",
        "primary_resource": "arn:aws:iam::123456789012:role/example-target-role",
        "policy_arn": "arn:aws:iam::123456789012:policy/example-deny-only-a",
        "arguments": {},
        "instruction": "span",
        "tool_call_time": "2026-09-16T12:00:01.000000Z",
        "ingested_at": "2026-09-16T12:00:01.100000Z",
        "raw_s3_key": "spans/example.json",
        "raw_s3_version_id": "v1",
    }
    first = _correlation(POSITIVE_EVENT)
    second = _correlation(POSITIVE_EVENT)
    second["SK"] = "CORRELATION#duplicate-same-event"
    query = FakeQuery([{"Items": [_finding(event_id=POSITIVE_EVENT, region="us-east-1")]}])
    presented = attach_policy_findings(
        [present_item(span), present_item(first), present_item(second)],
        [span, first, second],
        account=ACCOUNT,
        query_page=query,
    )
    assert "policy_findings" not in presented[0]
    assert presented[1]["policy_findings"]["status"] == "stored"
    assert presented[2]["policy_findings"] is presented[1]["policy_findings"]
    assert len(query.calls) == 1
    assert query.calls[0]["ConsistentRead"] is True
    assert "ExclusiveStartKey" not in query.calls[0]


def test_page_does_not_attach_findings_for_events_not_on_the_page() -> None:
    presented = attach_policy_findings(
        [present_item(_correlation(POSITIVE_EVENT))],
        [_correlation(POSITIVE_EVENT)],
        account=ACCOUNT,
        fixture_items=_findings(),
    )
    findings = presented[0]["policy_findings"]["findings"]
    assert {item["aws_observation"]["event_id"] for item in findings} == {POSITIVE_EVENT}
    assert all(item["outcome"] != "violation" for item in findings)
