"""Policy identity regressions across collection, scoring and persistence."""

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from vautyn.correlate import CloudTrailEvent
from vautyn.ingest import ingest
from vautyn.record import FinalizationContext, RetryContext, build_correlation_item
from vautyn.score import select_match
from vautyn.spans import span_from_inbound


ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
READ_ONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"
ACCOUNT = "123456789012"
WHEN = "2026-09-10T12:00:00.000000Z"
INVALID = [None, "", " ", 123, [], {}, "not-an-arn", ADMIN + " ",
           "arn:aws:iam::aws:role/AdministratorAccess", ADMIN + "x" * 2048]


def payload(policy=ADMIN):
    return {
        "session_id": "v-policy-test",
        "span_id": "01J00000000000000000000000",
        "tool_name": "aws_iam_attach_policy",
        "arguments": {"RoleName": "target-role", "PolicyArn": policy},
        "instruction": "attach policy",
        "tool_call_time": WHEN,
    }


def event(policy=ADMIN):
    return CloudTrailEvent(
        event_id="policy-event",
        event_name="AttachRolePolicy",
        event_source="iam.amazonaws.com",
        event_time=WHEN,
        aws_account=ACCOUNT,
        source_identity="v-policy-test",
        error_code="AccessDenied",
        request_parameters={"roleName": "target-role", "policyArn": policy},
    )


def item(policy=ADMIN):
    return span_from_inbound(payload(policy), ACCOUNT).to_item()


def assert_rejected(result, reason):
    assert result.status == "no_match"
    assert result.match is None
    assert len(result.candidates) == 1
    assert result.candidates[0].eligible is False
    assert result.candidates[0].eligibility_reason == reason


def test_policy_mismatch_rejects_perfect_numeric_score_and_records_reason():
    result = select_match(event(), [item(READ_ONLY)])
    assert_rejected(result, "policy_identity")
    assert result.candidates[0].score.total == 100
    finalized_at = datetime(2026, 9, 10, 13, tzinfo=timezone.utc)
    record = build_correlation_item(
        event(),
        result,
        receive_count=1,
        finalization=FinalizationContext(
            retry=RetryContext(
                finalized_at - timedelta(minutes=15),
            ),
            attempted_at=finalized_at,
            reason="candidates_not_attributed",
        ),
    )
    assert record["status"] == "no_match"
    assert record["candidates"][0]["eligibility_reason"] == "policy_identity"
    assert record["scorer"]["policy_version"] == 3
    assert "matched_span_id" not in record


def test_wrong_policy_cannot_win_or_make_correct_policy_ambiguous():
    wrong = item(READ_ONLY)
    # Wrong policy has the highest numerical score; correct policy arrived earlier.
    right = {**item(), "span_id": "right", "tool_call_time": "2026-09-10T11:59:59.000000Z"}
    result = select_match(event(), [wrong, right])
    assert result.status == "match"
    assert result.match.span["span_id"] == "right"
    assert result.candidates[0].eligible is False
    assert len(result.candidates) == 2


def test_same_policy_competing_calls_remain_ambiguous():
    result = select_match(event(), [item(), {**item(), "span_id": "another-call"}])
    assert result.status == "ambiguous"
    assert result.match is None
    assert len(result.candidates) == 2


@pytest.mark.parametrize("policy", [
    ADMIN,
    "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
    "arn:aws:iam::123456789012:policy/team/security/ReadOnly",
    "arn:aws-us-gov:iam::123456789012:policy/team/ReadOnly",
    "arn:aws-cn:iam::123456789012:policy/ReadOnly",
])
def test_full_policy_arn_round_trips_without_normalization(policy):
    stored = item(policy)
    assert stored["policy_arn"] == policy
    assert stored["normalizer_version"] == 3
    assert stored["schema_version"] == 4
    result = select_match(event(policy), [stored])
    assert result.status == "match"
    assert result.match.score.total == 100


@pytest.mark.parametrize("other", [
    "arn:aws:iam::123456789012:policy/team/ReadOnly",
    "arn:aws:iam::999999999999:policy/ReadOnly",
    "arn:aws-us-gov:iam::123456789012:policy/ReadOnly",
    "arn:aws:iam::123456789012:policy/readonly",
])
def test_policy_comparison_preserves_path_account_partition_and_case(other):
    assert_rejected(select_match(event(other), [item(
        "arn:aws:iam::123456789012:policy/ReadOnly"
    )]), "policy_identity")


@pytest.mark.parametrize("bad", INVALID)
def test_invalid_event_policy_fails_closed(bad):
    assert_rejected(select_match(event(bad), [item()]), "event_policy_unavailable")


@pytest.mark.parametrize("bad", INVALID)
def test_invalid_collector_policy_does_not_fall_back_to_valid_arguments(bad):
    stored = {**item(), "policy_arn": bad}
    assert_rejected(select_match(event(), [stored]), "span_policy_unavailable")


def test_missing_event_policy_fails_closed():
    missing = replace(event(), request_parameters={"roleName": "target-role"})
    assert_rejected(select_match(missing, [item()]), "event_policy_unavailable")


def test_v2_missing_collector_policy_does_not_fall_back():
    stored = item()
    del stored["policy_arn"]
    assert_rejected(select_match(event(), [stored]), "span_policy_unavailable")


@pytest.mark.parametrize("versioned", [True, False])
def test_legacy_intact_arguments_are_supported(versioned):
    stored = item()
    del stored["policy_arn"]
    if versioned:
        stored["normalizer_version"] = 1
    else:
        del stored["normalizer_version"]
    assert select_match(event(), [stored]).status == "match"
    stored["arguments"]["PolicyArn"] = READ_ONLY
    assert_rejected(select_match(event(), [stored]), "policy_identity")


@pytest.mark.parametrize("arguments", [{}, {"PolicyArn": None}, {"PolicyArn": " "},
                                         None, [], {"_truncated_json": ADMIN}])
def test_legacy_missing_or_unusable_policy_fails_closed(arguments):
    stored = item()
    del stored["policy_arn"]
    stored.update(normalizer_version=1, arguments=arguments)
    assert_rejected(select_match(event(), [stored]), "span_policy_unavailable")


def test_legacy_truncation_flag_prevents_fallback_even_if_policy_is_present():
    stored = item()
    del stored["policy_arn"]
    stored.update(normalizer_version=1, arguments_truncated=True)
    assert_rejected(select_match(event(), [stored]), "span_policy_unavailable")


def test_large_arguments_preserve_policy_in_evidence_and_dynamodb_and_still_match():
    raw = payload()
    raw["arguments"]["extra"] = "x" * 5000
    with patch("vautyn.evidence.boto3.client") as client, patch("vautyn.spans.boto3.resource") as resource:
        client.return_value.put_object.return_value = {"VersionId": "evidence-version"}
        resource.return_value.Table.return_value.get_item.return_value = {}
        resource.return_value.Table.return_value.query.return_value = {}
        ingest(raw, ACCOUNT, "test-table", "test-bucket")
        evidence = json.loads(client.return_value.put_object.call_args.kwargs["Body"])
        stored = resource.return_value.Table.return_value.put_item.call_args.kwargs["Item"]
    assert evidence["normalization"]["policy_arn"] == ADMIN
    assert evidence["normalization"]["normalizer_version"] == 3
    assert evidence["raw_payload"] == raw
    assert stored["arguments_truncated"] is True
    assert "PolicyArn" not in stored["arguments"]
    assert stored["policy_arn"] == ADMIN
    assert stored["raw_s3_version_id"] == "evidence-version"
    assert select_match(event(), [stored]).status == "match"
    assert_rejected(select_match(event(READ_ONLY), [stored]), "policy_identity")


@pytest.mark.parametrize("bad", INVALID)
def test_invalid_inbound_policy_is_rejected_before_storage(bad):
    with patch("vautyn.ingest.write_evidence") as evidence, patch("vautyn.ingest.write_span") as write:
        with pytest.raises(ValueError, match="valid PolicyArn"):
            ingest(payload(bad), ACCOUNT, "test-table", "test-bucket")
        evidence.assert_not_called()
        write.assert_not_called()


def test_missing_inbound_policy_is_rejected_before_storage():
    raw = payload()
    del raw["arguments"]["PolicyArn"]
    with patch("vautyn.ingest.write_evidence") as evidence, patch("vautyn.ingest.write_span") as write:
        with pytest.raises(ValueError, match="valid PolicyArn"):
            ingest(raw, ACCOUNT, "test-table", "test-bucket")
        evidence.assert_not_called()
        write.assert_not_called()


def test_caller_cannot_supply_collector_policy_field():
    raw = {**payload(), "policy_arn": READ_ONLY}
    with pytest.raises(ValueError, match="collector-owned fields: policy_arn"):
        span_from_inbound(raw, ACCOUNT)
