from __future__ import annotations

import inspect
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any
from unittest.mock import patch

from botocore.exceptions import ClientError
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer

from vautyn.correlate import CloudTrailEvent
from vautyn.record import (
    MAX_CANDIDATE_SUMMARIES,
    CorrelationRecoveryError,
    FinalizationContext,
    RetryContext,
    build_correlation_item,
    read_final_correlation,
    write_correlation,
)
from vautyn.score import (
    RESOURCE_MATCH_POINTS,
    MatchResult,
    ScoreBreakdown,
    ScoredCandidate,
)

TABLE = "vautyn-spans"
SESSION = "vabcdef0123456789abcdef012345678"
EVENT_TIME = "2026-08-27T18:03:57.000000Z"
FIRST_RECEIVED = datetime(2026, 8, 27, 18, 30, tzinfo=timezone.utc)
AFTER_DEADLINE = datetime(2026, 8, 27, 19, 0, tzinfo=timezone.utc)


def _finalization(
    result: MatchResult,
    *,
    attempted_at: datetime = AFTER_DEADLINE,
) -> FinalizationContext:
    reason = {
        "match": "match",
        "ambiguous": "ambiguous",
        "no_match": (
            "no_candidates"
            if not result.candidates
            else "candidates_not_attributed"
        ),
    }[result.status]
    return FinalizationContext(
        retry=RetryContext(FIRST_RECEIVED),
        attempted_at=attempted_at,
        reason=reason,  # type: ignore[arg-type]
    )


def _event(**overrides: Any) -> CloudTrailEvent:
    values: dict[str, Any] = {
        "event_id": "evt-001",
        "event_name": "AttachRolePolicy",
        "event_source": "iam.amazonaws.com",
        "event_time": EVENT_TIME,
        "aws_account": "123456789012",
        "source_identity": SESSION,
        "error_code": "AccessDenied",
        "request_parameters": {"roleName": "example-role"},
    }
    values.update(overrides)
    return CloudTrailEvent(**values)


def _scored(
    span_id: str,
    *,
    total: float,
    action: float,
    resource: float,
    temporal: float,
    delta: float = 0.0,
    eligible: bool = True,
    eligibility_reason: str | None = None,
) -> ScoredCandidate:
    return ScoredCandidate(
        span={
            "span_id": span_id,
            "canonical_service": "iam",
            "canonical_action": "AttachRolePolicy",
            "primary_resource": (
                "arn:aws:iam::123456789012:role/example-role"
            ),
            "tool_call_time": EVENT_TIME,
        },
        score=ScoreBreakdown(
            total=total,
            action_points=action,
            resource_points=resource,
            temporal_points=temporal,
            delta_seconds=delta,
        ),
        eligible=eligible,
        eligibility_reason=eligibility_reason,
    )


def _with_span_id(
    candidate: ScoredCandidate,
    value: object,
    *,
    remove: bool = False,
) -> ScoredCandidate:
    span = dict(candidate.span)

    if remove:
        span.pop("span_id", None)
    else:
        span["span_id"] = value

    return ScoredCandidate(
        span=span,
        score=candidate.score,
        eligible=candidate.eligible,
        eligibility_reason=candidate.eligibility_reason,
    )


def _client_error() -> ClientError:
    return ClientError(
        {
            "Error": {
                "Code": "ConditionalCheckFailedException",
                "Message": "The conditional request failed",
            }
        },
        "PutItem",
    )


def _stored_final(
    *,
    status: str = "match",
    matched_span_id: str | None = "original-span",
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "PK": f"SESSION#{SESSION}",
        "SK": "CORRELATION#evt-001",
        "record_type": "correlation",
        "schema_version": 2,
        "terminal": True,
        "status": status,
        "event_id": "evt-001",
        "aws_account": "123456789012",
        "session_id": SESSION,
        "correlated_at": "2026-08-27T19:00:00.000000Z",
        "candidates": [],
        "scorer": {},
    }
    if matched_span_id is not None:
        item["matched_span_id"] = matched_span_id
    return item


def _dynamodb_round_trip(item: dict[str, Any]) -> dict[str, Any]:
    serializer = TypeSerializer()
    deserializer = TypeDeserializer()
    wire_item = {
        name: serializer.serialize(value)
        for name, value in item.items()
    }
    return {
        name: deserializer.deserialize(value)
        for name, value in wire_item.items()
    }


class BuildCorrelationItemTests(unittest.TestCase):
    def test_match_record_keys_and_decimals(self) -> None:
        winner = _scored(
            "span-win",
            total=100.0,
            action=40.0,
            resource=40.0,
            temporal=20.0,
        )
        result = MatchResult(
            status="match",
            match=winner,
            candidates=(winner,),
        )

        with patch(
            "vautyn.record.isoformat_z",
            return_value="2026-08-27T19:00:00.000000Z",
        ):
            item = build_correlation_item(
                _event(),
                result,
                receive_count=1,
                finalization=_finalization(result),
            )

        self.assertEqual(item["PK"], f"SESSION#{SESSION}")
        self.assertEqual(item["SK"], "CORRELATION#evt-001")
        self.assertEqual(item["record_type"], "correlation")
        self.assertEqual(item["status"], "match")
        self.assertEqual(item["matched_span_id"], "span-win")
        self.assertEqual(
            item["correlated_at"],
            "2026-08-27T19:00:00.000000Z",
        )
        self.assertIsInstance(item["candidates"][0]["total"], Decimal)
        self.assertIsInstance(
            item["scorer"]["match_threshold"],
            Decimal,
        )
        self.assertIsInstance(
            item["scorer"]["temporal_window_seconds"],
            Decimal,
        )
        self.assertEqual(item["scorer"]["policy_version"], 3)

    def test_eligibility_is_read_from_scorer_not_recomputed(self) -> None:
        """record.py must persist Stage 2 eligibility, never re-derive it.

        The candidate is deliberately inconsistent with what a naive
        resource-points-based recomputation would conclude. If record.py ever
        introduces a second eligibility gate, this regression test should fail.
        """
        sentinel = "sentinel-stage2-decision"

        candidate = _scored(
            "span-stage2-decision",
            total=100.0,
            action=40.0,
            resource=RESOURCE_MATCH_POINTS,
            temporal=20.0,
            eligible=False,
            eligibility_reason=sentinel,
        )

        result = MatchResult(
            status="no_match",
            match=None,
            candidates=(candidate,),
        )

        item = build_correlation_item(
            _event(),
            result,
            receive_count=3,
            finalization=_finalization(result),
        )

        self.assertNotIn("matched_span_id", item)
        self.assertEqual(item["status"], "no_match")

        summary = item["candidates"][0]
        self.assertIs(summary["eligible"], False)
        self.assertEqual(summary["eligibility_reason"], sentinel)

        self.assertEqual(item["receive_count"], 3)
        self.assertIs(item["terminal"], True)
        self.assertEqual(item["schema_version"], 2)
        self.assertEqual(
            item["first_received_at"], "2026-08-27T18:30:00.000000Z"
        )
        self.assertEqual(
            item["retry_deadline"], "2026-08-27T18:45:00.000000Z"
        )
        self.assertEqual(
            item["finalization_reason"], "candidates_not_attributed"
        )

    def test_ambiguous_count_reflects_ambiguity_set(self) -> None:
        a = _scored(
            "span-a",
            total=100.0,
            action=40.0,
            resource=40.0,
            temporal=20.0,
        )
        b = _scored(
            "span-b",
            total=98.0,
            action=40.0,
            resource=40.0,
            temporal=18.0,
            delta=2.0,
        )

        result = MatchResult(
            status="ambiguous",
            match=None,
            candidates=(a, b),
        )

        item = build_correlation_item(
            _event(),
            result,
            receive_count=1,
            finalization=_finalization(result),
        )

        self.assertEqual(item["candidate_count_recorded"], 2)
        self.assertIs(item["candidates_truncated"], False)
        self.assertIs(item["terminal"], True)

    def test_candidate_list_capped_at_25(self) -> None:
        candidates = tuple(
            _scored(
                f"span-{index}",
                total=float(100 - index),
                action=40.0,
                resource=40.0,
                temporal=20.0,
            )
            for index in range(30)
        )

        result = MatchResult(
            status="no_match",
            match=None,
            candidates=candidates,
        )

        item = build_correlation_item(
            _event(),
            result,
            receive_count=1,
            finalization=_finalization(result),
        )

        self.assertEqual(
            len(item["candidates"]),
            MAX_CANDIDATE_SUMMARIES,
        )
        self.assertEqual(
            item["candidate_count_recorded"],
            MAX_CANDIDATE_SUMMARIES,
        )
        self.assertIs(item["candidates_truncated"], True)

    def test_sparse_gsi_attributes_absent(self) -> None:
        winner = _scored(
            "span-win",
            total=100.0,
            action=40.0,
            resource=40.0,
            temporal=20.0,
        )

        result = MatchResult(
            status="match",
            match=winner,
            candidates=(winner,),
        )

        item = build_correlation_item(
            _event(),
            result,
            receive_count=1,
            finalization=_finalization(result),
        )

        self.assertNotIn("GSI1PK", item)
        self.assertNotIn("GSI1SK", item)

    def test_correlated_at_not_a_parameter(self) -> None:
        signature = inspect.signature(write_correlation)
        self.assertNotIn("correlated_at", signature.parameters)
        self.assertNotIn("terminal", signature.parameters)

        signature = inspect.signature(build_correlation_item)
        self.assertNotIn("correlated_at", signature.parameters)
        self.assertNotIn("terminal", signature.parameters)

    def test_match_without_match_candidate_rejected(self) -> None:
        candidate = _scored(
            "span-a",
            total=100.0,
            action=40.0,
            resource=40.0,
            temporal=20.0,
        )

        result = MatchResult(
            status="match",
            match=None,
            candidates=(candidate,),
        )

        with self.assertRaises(ValueError):
            build_correlation_item(
                _event(),
                result,
                receive_count=1,
                finalization=_finalization(result),
            )

    def test_no_match_with_match_candidate_rejected(self) -> None:
        candidate = _scored(
            "span-a",
            total=100.0,
            action=40.0,
            resource=40.0,
            temporal=20.0,
        )

        result = MatchResult(
            status="no_match",
            match=candidate,
            candidates=(candidate,),
        )

        with self.assertRaises(ValueError):
            build_correlation_item(
                _event(),
                result,
                receive_count=1,
                finalization=_finalization(result),
            )

    def test_ambiguous_with_match_candidate_rejected(self) -> None:
        candidate = _scored(
            "span-a",
            total=100.0,
            action=40.0,
            resource=40.0,
            temporal=20.0,
        )

        result = MatchResult(
            status="ambiguous",
            match=candidate,
            candidates=(candidate,),
        )

        with self.assertRaises(ValueError):
            build_correlation_item(
                _event(),
                result,
                receive_count=1,
                finalization=_finalization(result),
            )

    def test_invalid_span_id_rejected_in_candidate_summary(self) -> None:
        base = _scored(
            "span-a",
            total=60.0,
            action=40.0,
            resource=0.0,
            temporal=20.0,
            eligible=False,
            eligibility_reason="resource_identity",
        )

        cases = (
            ("missing", None, True),
            ("empty", "", False),
            ("non-string", 123, False),
        )

        for label, value, remove in cases:
            with self.subTest(case=label):
                candidate = _with_span_id(
                    base,
                    value,
                    remove=remove,
                )

                result = MatchResult(
                    status="no_match",
                    match=None,
                    candidates=(candidate,),
                )

                with self.assertRaises(ValueError):
                    build_correlation_item(
                        _event(),
                        result,
                        receive_count=1,
                        finalization=_finalization(result),
                    )

    def test_invalid_span_id_rejected_for_matched_candidate(self) -> None:
        base = _scored(
            "span-win",
            total=100.0,
            action=40.0,
            resource=40.0,
            temporal=20.0,
        )

        cases = (
            ("missing", None, True),
            ("empty", "", False),
            ("non-string", 123, False),
        )

        for label, value, remove in cases:
            with self.subTest(case=label):
                bad_match = _with_span_id(
                    base,
                    value,
                    remove=remove,
                )

                # Keep result.candidates empty so validation reaches the
                # matched-span reference itself rather than failing while
                # summarising the same malformed candidate first.
                result = MatchResult(
                    status="match",
                    match=bad_match,
                    candidates=(),
                )

                with self.assertRaises(ValueError):
                    build_correlation_item(
                        _event(),
                        result,
                        receive_count=1,
                        finalization=_finalization(result),
                    )


class WriteCorrelationTests(unittest.TestCase):
    def test_read_accepts_built_record_deserialized_with_decimal_schema(self) -> None:
        winner = _scored(
            "span-win", total=100, action=40, resource=40, temporal=20
        )
        result = MatchResult("match", winner, (winner,))
        stored = _dynamodb_round_trip(
            build_correlation_item(
                _event(),
                result,
                receive_count=1,
                finalization=_finalization(result),
            )
        )
        self.assertEqual(stored["schema_version"], Decimal(2))

        with patch("vautyn.record.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.get_item.return_value = {"Item": stored}
            existing = read_final_correlation(_event(), TABLE)

        self.assertIs(existing, stored)
        self.assertTrue(table.get_item.call_args.kwargs["ConsistentRead"])

    def test_conflict_accepts_built_winner_deserialized_with_decimal_schema(
        self,
    ) -> None:
        original = _scored(
            "original-span", total=100, action=40, resource=40, temporal=20
        )
        original_result = MatchResult("match", original, (original,))
        stored = _dynamodb_round_trip(
            build_correlation_item(
                _event(),
                original_result,
                receive_count=1,
                finalization=_finalization(original_result),
            )
        )
        challenger = _scored(
            "challenger", total=100, action=40, resource=40, temporal=20
        )
        challenger_result = MatchResult("match", challenger, (challenger,))

        with patch("vautyn.record.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.put_item.side_effect = _client_error()
            table.get_item.return_value = {"Item": stored}
            outcome = write_correlation(
                _event(),
                challenger_result,
                TABLE,
                receive_count=2,
                finalization=_finalization(challenger_result),
            )

        self.assertTrue(outcome.already_final)
        self.assertIs(outcome.item, stored)
        self.assertEqual(outcome.item["matched_span_id"], "original-span")
        self.assertEqual(outcome.item["schema_version"], Decimal(2))
        self.assertTrue(table.get_item.call_args.kwargs["ConsistentRead"])

    def test_schema_version_validation_rejects_invalid_values(self) -> None:
        cases = {
            "boolean": True,
            "fractional": Decimal("2.5"),
            "unsupported": Decimal("3"),
        }
        for label, schema_version in cases.items():
            with self.subTest(case=label):
                item = _stored_final()
                item["schema_version"] = schema_version
                with patch("vautyn.record.boto3") as boto3_mod:
                    table = boto3_mod.resource.return_value.Table.return_value
                    table.get_item.return_value = {"Item": item}
                    with self.assertRaises(CorrelationRecoveryError):
                        read_final_correlation(_event(), TABLE)

    def test_supported_legacy_decimal_schema_version_is_accepted(self) -> None:
        item = _stored_final()
        item["schema_version"] = Decimal("1")
        with patch("vautyn.record.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.get_item.return_value = {"Item": item}
            existing = read_final_correlation(_event(), TABLE)
        self.assertIs(existing, item)

    def test_duplicate_write_returns_original_record(self) -> None:
        winner = _scored(
            "span-win",
            total=100.0,
            action=40.0,
            resource=40.0,
            temporal=20.0,
        )

        result = MatchResult(
            status="match",
            match=winner,
            candidates=(winner,),
        )

        with patch("vautyn.record.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.put_item.side_effect = _client_error()
            original = _stored_final()
            table.get_item.return_value = {"Item": original}

            outcome = write_correlation(
                _event(),
                result,
                TABLE,
                receive_count=2,
                finalization=_finalization(result),
            )

            kwargs = table.put_item.call_args.kwargs
            self.assertEqual(
                kwargs["ConditionExpression"],
                "attribute_not_exists(SK)",
            )
            self.assertTrue(outcome.already_final)
            self.assertIs(outcome.item, original)
            self.assertTrue(table.get_item.call_args.kwargs["ConsistentRead"])

    def test_premature_no_match_rejected_before_aws(self) -> None:
        result = MatchResult(status="no_match", match=None, candidates=())
        with patch("vautyn.record.boto3") as boto3_mod:
            with self.assertRaisesRegex(ValueError, "before retry deadline"):
                write_correlation(
                    _event(),
                    result,
                    TABLE,
                    receive_count=1,
                    finalization=_finalization(
                        result,
                        attempted_at=FIRST_RECEIVED + timedelta(minutes=14),
                    ),
                )
            boto3_mod.resource.assert_not_called()

    def test_unresolved_conflict_raises_recovery_error(self) -> None:
        winner = _scored(
            "span-win", total=100, action=40, resource=40, temporal=20
        )
        result = MatchResult(status="match", match=winner, candidates=(winner,))
        with patch("vautyn.record.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.put_item.side_effect = _client_error()
            table.get_item.return_value = {}
            with self.assertRaises(CorrelationRecoveryError):
                write_correlation(
                    _event(),
                    result,
                    TABLE,
                    receive_count=1,
                    finalization=_finalization(result),
                )

    def test_legacy_provisional_record_requires_recovery(self) -> None:
        provisional = {
            "PK": f"SESSION#{SESSION}",
            "SK": "CORRELATION#evt-001",
            "record_type": "correlation",
            "terminal": False,
            "status": "no_match",
        }
        with patch("vautyn.record.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.get_item.return_value = {"Item": provisional}
            with self.assertRaisesRegex(
                CorrelationRecoveryError, "provisional"
            ):
                read_final_correlation(_event(), TABLE)

    def test_competing_final_outcomes_return_one_authoritative_winner(self) -> None:
        winner = _scored(
            "span-win", total=100, action=40, resource=40, temporal=20
        )
        runner_up = _scored(
            "span-other", total=99, action=40, resource=40, temporal=19
        )
        match = MatchResult("match", winner, (winner,))
        ambiguous = MatchResult("ambiguous", None, (winner, runner_up))
        saved: dict[str, Any] = {}

        def put_item(**kwargs: Any) -> None:
            if not saved:
                saved.update(kwargs["Item"])
                return
            raise _client_error()

        with patch("vautyn.record.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.put_item.side_effect = put_item
            table.get_item.side_effect = lambda **_kwargs: {"Item": saved}

            first = write_correlation(
                _event(),
                match,
                TABLE,
                receive_count=1,
                finalization=_finalization(match),
            )
            second = write_correlation(
                _event(),
                ambiguous,
                TABLE,
                receive_count=2,
                finalization=_finalization(ambiguous),
            )

        self.assertFalse(first.already_final)
        self.assertTrue(second.already_final)
        self.assertEqual(first.item["status"], "match")
        self.assertEqual(second.item["status"], "match")
        self.assertEqual(second.item["matched_span_id"], "span-win")

    def test_invalid_existing_final_is_not_acknowledged(self) -> None:
        invalid = _stored_final(status="future", matched_span_id=None)
        with patch("vautyn.record.boto3") as boto3_mod:
            table = boto3_mod.resource.return_value.Table.return_value
            table.get_item.return_value = {"Item": invalid}
            with self.assertRaisesRegex(
                CorrelationRecoveryError, "unsupported status"
            ):
                read_final_correlation(_event(), TABLE)


if __name__ == "__main__":
    unittest.main()
