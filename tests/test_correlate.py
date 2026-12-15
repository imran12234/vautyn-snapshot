from __future__ import annotations

import unittest
from typing import Any
from unittest.mock import patch

from boto3.dynamodb.conditions import ConditionExpressionBuilder



from vautyn.correlate import (
    CLOCK_SKEW_TOLERANCE,
    CORRELATION_WINDOW,
    CandidateRetrievalError,
    CandidatesNotFound,
    MissingSourceIdentity,
    MalformedSourceIdentity,
    find_candidates,
    gsi1_bounds,
    parse_event,
)

ACCOUNT = "123456789012"
SESSION = "v29bdc2ba510b4925ae9d9f928af8a871"
TABLE = "vautyn-spans"


def candidate_item(
    span_id: str,
    *,
    timestamp: str = "2026-08-27T18:03:57.000000Z",
) -> dict[str, Any]:
    return {
        "PK": f"SESSION#{SESSION}",
        "SK": f"SPAN#{span_id}",
        "GSI1PK": f"AWSIDENTITY#{ACCOUNT}#{SESSION}",
        "GSI1SK": timestamp,
        "span_id": span_id,
    }


def candidate_key(
    span_id: str,
    *,
    timestamp: str = "2026-08-27T18:03:57.000000Z",
) -> dict[str, str]:
    item = candidate_item(span_id, timestamp=timestamp)
    return {key: item[key] for key in ("PK", "SK", "GSI1PK", "GSI1SK")}


def sample_eventbridge_event(**detail_overrides: Any) -> dict[str, Any]:
    detail: dict[str, Any] = {
        "eventID": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        "eventName": "AttachRolePolicy",
        "eventSource": "iam.amazonaws.com",
        "eventTime": "2026-08-27T18:03:57Z",
        "recipientAccountId": ACCOUNT,
        "errorCode": "AccessDenied",
        "requestParameters": {
            "roleName": "target-role",
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
        "userIdentity": {
            "type": "AssumedRole",
            "sessionContext": {
                "sourceIdentity": SESSION,
            },
        },
    }
    detail.update(detail_overrides)
    return {
        "version": "0",
        "id": "eventbridge-id",
        "detail-type": "AWS API Call via CloudTrail",
        "source": "aws.iam",
        "account": ACCOUNT,
        "time": "2026-08-27T18:03:58Z",
        "region": "us-east-1",
        "detail": detail,
    }


def _bound_values(key_condition: Any) -> dict[str, Any]:
    built = ConditionExpressionBuilder().build_expression(key_condition)
    return dict(built.attribute_value_placeholders)


class ParseEventTests(unittest.TestCase):
    def test_valid_event_parses(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        self.assertEqual(parsed.event_id, "a1b2c3d4-e5f6-7890-abcd-ef1234567890")
        self.assertEqual(parsed.event_name, "AttachRolePolicy")
        self.assertEqual(parsed.event_source, "iam.amazonaws.com")
        self.assertEqual(parsed.aws_account, ACCOUNT)
        self.assertEqual(parsed.source_identity, SESSION)
        self.assertEqual(parsed.error_code, "AccessDenied")
        self.assertEqual(parsed.request_parameters["roleName"], "target-role")

    def test_event_time_is_canonicalized(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        self.assertEqual(parsed.event_time, "2026-08-27T18:03:57.000000Z")

    def test_missing_request_parameters_becomes_empty_mapping(self) -> None:
        parsed = parse_event(sample_eventbridge_event(requestParameters=None))
        self.assertEqual(dict(parsed.request_parameters), {})

    def test_missing_source_identity_raises(self) -> None:
        event = sample_eventbridge_event()
        event["detail"]["userIdentity"] = {"sessionContext": {}}
        with self.assertRaises(MissingSourceIdentity):
            parse_event(event)

    def test_whitespace_only_source_identity_is_malformed(self) -> None:
        with self.assertRaises(MalformedSourceIdentity):
            parse_event(
                sample_eventbridge_event(
                    userIdentity={"sessionContext": {"sourceIdentity": "   "}}
                )
            )

    def test_null_source_identity_is_malformed(self) -> None:
        with self.assertRaises(MalformedSourceIdentity):
            parse_event(
                sample_eventbridge_event(
                    userIdentity={"sessionContext": {"sourceIdentity": None}}
                )
            )


class BoundsTests(unittest.TestCase):
    def test_literal_default_window_bounds(self) -> None:
        event_time = "2026-08-27T18:03:57.000000Z"
        lower, upper = gsi1_bounds(event_time)
        self.assertEqual(lower, "2026-08-27T17:48:52.000000Z")
        self.assertEqual(upper, "2026-08-27T18:04:02.000000Z")
        self.assertEqual(CORRELATION_WINDOW.total_seconds(), 15 * 60)
        self.assertEqual(CLOCK_SKEW_TOLERANCE.total_seconds(), 5)


class FindCandidatesTests(unittest.TestCase):
    def test_query_partition_key_and_bounds(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        with patch("vautyn.correlate.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.return_value = {
                "Items": [candidate_item("01TESTSPAN0000000000000000")]
            }
            items = find_candidates(parsed, TABLE)

        self.assertEqual(len(items), 1)
        kwargs = table.query.call_args.kwargs
        self.assertEqual(kwargs["IndexName"], "GSI1")
        self.assertNotIn("ConsistentRead", kwargs)
        values = _bound_values(kwargs["KeyConditionExpression"])
        self.assertIn(
            f"AWSIDENTITY#{ACCOUNT}#{SESSION}", values.values()
        )
        self.assertIn("2026-08-27T17:48:52.000000Z", values.values())
        self.assertIn("2026-08-27T18:04:02.000000Z", values.values())

    def test_zero_results_raises_candidates_not_found(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        with patch("vautyn.correlate.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.return_value = {"Items": []}
            with self.assertRaises(CandidatesNotFound):
                find_candidates(parsed, TABLE)

    def test_paginated_responses_accumulate_all_items(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        page1 = {
            "Items": [candidate_item("span-a")],
            "LastEvaluatedKey": candidate_key("span-a"),
        }
        page2 = {
            "Items": [candidate_item("span-b"), candidate_item("span-c")]
        }
        with patch("vautyn.correlate.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.side_effect = [page1, page2]
            items = find_candidates(parsed, TABLE)

        self.assertEqual(
            [item["span_id"] for item in items], ["span-a", "span-b", "span-c"]
        )
        self.assertEqual(table.query.call_count, 2)
        second_kwargs = table.query.call_args_list[1].kwargs
        self.assertEqual(
            second_kwargs["ExclusiveStartKey"], page1["LastEvaluatedKey"]
        )

    def test_missing_items_is_retrieval_failure(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        with patch("vautyn.correlate.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.return_value = {}
            with self.assertRaisesRegex(CandidateRetrievalError, "Items"):
                find_candidates(parsed, TABLE)

    def test_malformed_response_is_retrieval_failure(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        with patch("vautyn.correlate.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.return_value = []
            with self.assertRaisesRegex(CandidateRetrievalError, "malformed result"):
                find_candidates(parsed, TABLE)

    def test_malformed_item_is_retrieval_failure(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        with patch("vautyn.correlate.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.return_value = {"Items": ["not-an-item"]}
            with self.assertRaisesRegex(CandidateRetrievalError, "malformed item"):
                find_candidates(parsed, TABLE)

    def test_foreign_item_is_retrieval_failure(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        foreign = candidate_item("span-a")
        foreign["PK"] = "SESSION#foreign"
        with patch("vautyn.correlate.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.return_value = {"Items": [foreign]}
            with self.assertRaisesRegex(CandidateRetrievalError, "foreign item"):
                find_candidates(parsed, TABLE)

    def test_foreign_continuation_is_retrieval_failure(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        foreign = candidate_key("span-a")
        foreign["GSI1PK"] = "AWSIDENTITY#123456789012#foreign"
        with patch("vautyn.correlate.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.return_value = {
                "Items": [candidate_item("span-a")],
                "LastEvaluatedKey": foreign,
            }
            with self.assertRaisesRegex(CandidateRetrievalError, "continuation"):
                find_candidates(parsed, TABLE)

    def test_repeated_continuation_is_retrieval_failure(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        key = candidate_key("span-a")
        page = {"Items": [], "LastEvaluatedKey": key}
        with patch("vautyn.correlate.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.side_effect = [page, page]
            with self.assertRaisesRegex(CandidateRetrievalError, "repeated"):
                find_candidates(parsed, TABLE)
        self.assertEqual(table.query.call_count, 2)

    def test_page_budget_exhaustion_is_retrieval_failure(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        pages = [
            {"Items": [], "LastEvaluatedKey": candidate_key(f"span-{index}")}
            for index in range(2)
        ]
        with (
            patch("vautyn.correlate.MAX_CANDIDATE_QUERY_PAGES", 2),
            patch("vautyn.correlate.boto3") as boto3_mod,
        ):
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.side_effect = pages
            with self.assertRaisesRegex(CandidateRetrievalError, "page budget"):
                find_candidates(parsed, TABLE)
        self.assertEqual(table.query.call_count, 2)

    def test_time_budget_exhaustion_is_retrieval_failure(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        ticks = iter([0.0, 6.0])
        with patch("vautyn.correlate.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.return_value = {"Items": []}
            with self.assertRaisesRegex(CandidateRetrievalError, "time budget"):
                find_candidates(parsed, TABLE, clock=lambda: next(ticks))

    def test_item_budget_exhaustion_is_retrieval_failure(self) -> None:
        parsed = parse_event(sample_eventbridge_event())
        with (
            patch("vautyn.correlate.MAX_CANDIDATE_ITEMS", 1),
            patch("vautyn.correlate.boto3") as boto3_mod,
        ):
            table = boto3_mod.resource.return_value.Table.return_value
            table.query.return_value = {
                "Items": [candidate_item("span-a"), candidate_item("span-b")]
            }
            with self.assertRaisesRegex(CandidateRetrievalError, "item budget"):
                find_candidates(parsed, TABLE)


if __name__ == "__main__":
    unittest.main()
