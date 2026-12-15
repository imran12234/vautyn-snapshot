"""Synthetic Case E contract tests; no historical journal or live AWS access."""

from __future__ import annotations

import copy
import json
import logging
from datetime import timedelta
from unittest.mock import patch

import pytest

from scripts.prepare_part6_1_case_e import main, review_plan
from tests.test_worker_policy_integration import (
    FIRST,
    NOW,
    POLICY_A,
    TARGET_ROLE,
    TABLE_NAME,
    QUEUE_ARN,
    FakeTable,
    client_error,
    correlations,
    detail_event,
    envelope,
    findings,
    policy_arn,
    policy_context,
    role_arn,
    run_handler,
    sqs_record,
)
from vautyn.policy_finding import compute_semantic_digest

UNRELATED_ROLE = "separate-case-e-role"
UNRELATED_SOURCE = "vcaseeseparateidentity00001"


@pytest.fixture(autouse=True)
def no_aws_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("VAUTYN_TABLE", TABLE_NAME)
    monkeypatch.setenv("VAUTYN_CORRELATION_QUEUE_ARN", QUEUE_ARN)
    for key in (
        "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
        "AWS_PROFILE", "VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED",
        "VAUTYN_PART61_CASE_D_AUTHORIZED", "VAUTYN_PART61_CASE_E_AUTHORIZED",
    ):
        monkeypatch.delenv(key, raising=False)


def case_e_event(*, source_identity: str | None = None) -> dict:
    event = detail_event()
    user = copy.deepcopy(event["userIdentity"])
    user["arn"] = (
        f"arn:aws:sts::{event['recipientAccountId']}:"
        f"assumed-role/{UNRELATED_ROLE}/case-e"
    )
    user["principalId"] = "AROAUNRELATED:case-e"
    session = user["sessionContext"]
    session["sessionIssuer"]["arn"] = role_arn(UNRELATED_ROLE)
    session["sessionIssuer"]["userName"] = UNRELATED_ROLE
    if source_identity is None:
        session.pop("sourceIdentity", None)
    else:
        session["sourceIdentity"] = source_identity
    event["userIdentity"] = user
    assert event["eventName"] == "AttachRolePolicy"
    assert event["requestParameters"] == {
        "roleName": TARGET_ROLE,
        "policyArn": policy_arn(POLICY_A),
    }
    return event


def assert_case_e_finding(item: dict) -> None:
    assert item["outcome"] == "cannot_evaluate"
    assert item["reason"] == "no_applicable_boundary"
    assert item["boundary_applicable"] is False
    assert item["action"] == "iam:AttachRolePolicy"
    # Applicability stops before resource extraction; request parameters are
    # valid in the synthetic event but are not invented as finding evidence.
    assert "observed_role_name" not in item
    assert "observed_policy_arn" not in item
    assert item["execution_role_arn"] == role_arn(UNRELATED_ROLE)
    assert "agent_id" not in item
    assert "severity" not in item
    assert "violation" not in item.values()


def test_missing_source_identity_completes_after_new_finding_and_duplicate(caplog):
    table = FakeTable()
    event = case_e_event()
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    result = run_handler(
        [sqs_record("case-e", body=envelope(event))],
        table,
        context=policy_context(table),
    )
    assert result == {"batchItemFailures": []}
    assert_case_e_finding(findings(table)[0])
    assert "source_identity" not in findings(table)[0]
    assert correlations(table) == []
    assert len(table.put_calls) == 1
    assert any(
        getattr(record, "category", None) == "attribution_skipped"
        and getattr(record, "attribution_state", None) == "skipped"
        and getattr(record, "attribution_reason", None) == "source_identity_absent"
        and getattr(record, "finding_status", None) == "created"
        and getattr(record, "message_completed", None) is True
        for record in caplog.records
    )

    original = copy.deepcopy(findings(table)[0])
    later = run_handler(
        [sqs_record("case-e-later", body=envelope(event), receive_count="2")],
        table,
        context=policy_context(table),
        clock=FIRST + timedelta(minutes=16),
    )
    assert later == {"batchItemFailures": []}
    assert len(findings(table)) == 1
    assert findings(table)[0] == original
    assert correlations(table) == []
    assert any(
        getattr(record, "category", None) == "attribution_skipped"
        and getattr(record, "finding_status", None) == "already_present"
        and getattr(record, "message_completed", None) is True
        for record in caplog.records
    )
    assert not any(
        getattr(record, "category", None) in {"finalized", "already_final"}
        for record in caplog.records
    )


def test_skip_does_not_read_or_overwrite_an_existing_correlation():
    table = FakeTable()
    key = ("SESSION#independent-session", "CORRELATION#other-event")
    prior = {"record_type": "correlation", "status": "match", "version": 1}
    table.items[key] = copy.deepcopy(prior)
    result = run_handler(
        [sqs_record("case-e", body=envelope(case_e_event()))],
        table,
        context=policy_context(table),
    )
    assert result == {"batchItemFailures": []}
    assert table.items[key] == prior
    assert len(table.put_calls) == 1  # policy finding only
    assert len(findings(table)) == 1


def test_distinct_source_identity_has_no_false_match_and_finalizes_after_deadline():
    table = FakeTable()
    event = case_e_event(source_identity=UNRELATED_SOURCE)
    record = sqs_record("case-e", body=envelope(event))
    before = run_handler([record], table, context=policy_context(table))
    assert before == {"batchItemFailures": [{"itemIdentifier": "case-e"}]}
    assert_case_e_finding(findings(table)[0])
    assert correlations(table) == []

    after = run_handler(
        [sqs_record("case-e-later", body=envelope(event), receive_count="2")],
        table,
        context=policy_context(table),
        clock=FIRST + timedelta(minutes=16),
    )
    assert after == {"batchItemFailures": []}
    assert len(findings(table)) == 1
    assert len(correlations(table)) == 1
    assert correlations(table)[0]["status"] == "no_match"
    assert correlations(table)[0]["finalization_reason"] == "no_candidates"
    assert "matched_span_id" not in correlations(table)[0]


@pytest.mark.parametrize("after_commit", [False, True])
def test_finding_write_failure_never_acknowledges_or_correlates(after_commit):
    table = FakeTable()
    error = client_error("InternalServerError")
    if after_commit:
        table.put_error_after_commit = error
    else:
        table.put_error = error
    event = case_e_event(source_identity=UNRELATED_SOURCE)
    result = run_handler(
        [sqs_record("uncertain", body=envelope(event))],
        table,
        context=policy_context(table),
    )
    assert result == {"batchItemFailures": [{"itemIdentifier": "uncertain"}]}
    assert len(table.put_calls) == 1
    assert correlations(table) == []
    assert len(findings(table)) == (1 if after_commit else 0)

    if after_commit:
        original = copy.deepcopy(findings(table)[0])
        table.put_error_after_commit = None
        recovered = run_handler(
            [sqs_record("recovered", body=envelope(event), receive_count="2")],
            table,
            context=policy_context(table),
        )
        # This event has a distinct valid SourceIdentity, so finding recovery
        # succeeds but delayed-telemetry attribution still retries.
        assert recovered == {
            "batchItemFailures": [{"itemIdentifier": "recovered"}]
        }
        assert findings(table)[0] == original
        assert correlations(table) == []


def test_uncertain_committed_missing_identity_recovers_and_completes(caplog):
    table = FakeTable()
    table.put_error_after_commit = client_error("InternalServerError")
    event = case_e_event()
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    first = run_handler(
        [sqs_record("uncertain", body=envelope(event))],
        table,
        context=policy_context(table),
    )
    assert first == {"batchItemFailures": [{"itemIdentifier": "uncertain"}]}
    original = copy.deepcopy(findings(table)[0])
    assert correlations(table) == []
    table.put_error_after_commit = None
    recovered = run_handler(
        [sqs_record("recovered", body=envelope(event), receive_count="2")],
        table,
        context=policy_context(table),
    )
    assert recovered == {"batchItemFailures": []}
    assert findings(table)[0] == original
    assert correlations(table) == []
    assert any(
        getattr(record, "category", None) == "attribution_skipped"
        and getattr(record, "finding_status", None) == "already_present"
        for record in caplog.records
    )


def test_confirmed_rejection_does_not_acknowledge_or_correlate():
    table = FakeTable()
    table.put_error = client_error("AccessDenied")
    event = case_e_event()
    result = run_handler(
        [sqs_record("rejected", body=envelope(event))],
        table,
        context=policy_context(table),
    )
    assert result == {"batchItemFailures": [{"itemIdentifier": "rejected"}]}
    assert len(table.put_calls) == 1
    assert findings(table) == []
    assert correlations(table) == []


@pytest.mark.parametrize("collision", ["conflict", "unusable"])
def test_collision_failure_does_not_acknowledge_or_repair(collision):
    table = FakeTable()
    event = case_e_event()
    assert run_handler(
        [sqs_record("first", body=envelope(event))],
        table,
        context=policy_context(table),
    ) == {"batchItemFailures": []}
    stored = findings(table)[0]
    key = (stored["PK"], stored["SK"])
    altered = copy.deepcopy(stored)
    if collision == "conflict":
        altered["error_code"] = "AccessDenied"
        altered["semantic_digest"] = compute_semantic_digest(altered)
    else:
        altered["evaluated_at"] = "not-a-timestamp"
    table.items[key] = altered
    result = run_handler(
        [sqs_record("collision", body=envelope(event), receive_count="2")],
        table,
        context=policy_context(table),
    )
    assert result == {"batchItemFailures": [{"itemIdentifier": "collision"}]}
    assert table.items[key] == altered
    assert correlations(table) == []


@pytest.mark.parametrize(
    "defect", ["contradictory", "unsupported", "iam_user", "blank_source", "null_source"]
)
def test_invalid_identity_or_action_is_not_acknowledged_as_skip(defect, caplog):
    table = FakeTable()
    event = case_e_event()
    if defect == "contradictory":
        event["userIdentity"]["accountId"] = "999999999999"
        expected_reason = "malformed_aws_identity"
    elif defect == "unsupported":
        event["eventName"] = "DetachRolePolicy"
        expected_reason = "unsupported_action"
    elif defect == "iam_user":
        event["userIdentity"]["type"] = "IAMUser"
        expected_reason = "unsupported_identity_type"
    elif defect == "blank_source":
        event["userIdentity"]["sessionContext"]["sourceIdentity"] = "   "
        expected_reason = "no_applicable_boundary"
    else:
        event["userIdentity"]["sessionContext"]["sourceIdentity"] = None
        expected_reason = "no_applicable_boundary"
    result = run_handler(
        [sqs_record("invalid", body=envelope(event))],
        table,
        context=policy_context(table),
    )
    assert result == {"batchItemFailures": [{"itemIdentifier": "invalid"}]}
    assert findings(table)[0]["reason"] == expected_reason
    assert correlations(table) == []
    assert not any(
        getattr(record, "category", None) == "attribution_skipped"
        for record in caplog.records
    )


def test_missing_identity_in_attribution_only_mode_still_fails():
    table = FakeTable()
    event = case_e_event()
    result = run_handler([sqs_record("attribution-only", body=envelope(event))], table)
    assert result == {
        "batchItemFailures": [{"itemIdentifier": "attribution-only"}]
    }
    assert findings(table) == []
    assert correlations(table) == []


def test_batch_acknowledges_skip_and_retries_valid_identity():
    table = FakeTable()
    missing = case_e_event()
    valid = case_e_event(source_identity=UNRELATED_SOURCE)
    valid["eventID"] = "case-e-other-event-id"
    result = run_handler(
        [
            sqs_record("skipped", body=envelope(missing)),
            sqs_record("delayed", body=envelope(valid)),
        ],
        table,
        context=policy_context(table),
    )
    assert result == {"batchItemFailures": [{"itemIdentifier": "delayed"}]}
    assert len(findings(table)) == 2
    assert correlations(table) == []


def test_review_only_isolated_from_other_authorization(monkeypatch, capsys):
    monkeypatch.setenv("VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED", "1")
    monkeypatch.setenv("VAUTYN_PART61_CASE_D_AUTHORIZED", "1")
    with patch("boto3.client", side_effect=AssertionError("AWS client constructed")), patch(
        "boto3.resource", side_effect=AssertionError("AWS resource constructed")
    ):
        assert main(["--review-only"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output == review_plan()
    assert output["state"] == "prepared_not_executed"
    assert output["proposed_maximum_operations"]["attach_role_policy"] == 1
    assert output["proposed_maximum_operations"]["collector_posts"] == 0
    with pytest.raises(SystemExit):
        main(["--execute"])
