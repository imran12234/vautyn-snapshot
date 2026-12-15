"""Local mocked tests for Alpha 0.1 Part 4.2 worker policy integration.

These tests exercise handle_sqs_batch / lambda_handler with injected or
patched AWS dependencies. They do not call AWS, read live evidence, or
activate processing.
"""

from __future__ import annotations

import copy
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

from vautyn.boundary import parse_boundary
from vautyn.evaluate import REASON_NO_APPLICABLE_BOUNDARY, REASON_RESOURCE_MISSING
from vautyn.policy_finding_store import DynamoPolicyFindingStore
from vautyn.policy_process import PolicyProcessingContext
from vautyn.score import select_match
from vautyn.worker import (
    FINDING_STORE_CLIENT_CONFIG,
    ConfigurationError,
    _default_finding_store,
    handle_sqs_batch,
    lambda_handler,
)

ACCOUNT = "123456789012"
AGENT_ID = "iam-maintenance-agent"
EXEC_ROLE = "example-agent-role"
TARGET_ROLE = "example-target-role"
POLICY_A = "example-deny-only-a"
POLICY_B = "example-deny-only-b"
EVENT_ID = "00000000-1111-2222-3333-555555555555"
SOURCE_IDENTITY = "v-synthetic-evaluate-00000001"
QUEUE_ARN = "arn:aws:sqs:us-east-1:123456789012:vautyn-correlation"
TABLE_NAME = "vautyn-spans"
NOW = datetime(2026, 9, 14, 12, 5, tzinfo=timezone.utc)
FIRST = datetime(2026, 9, 14, 12, 0, tzinfo=timezone.utc)
FIRST_MS = str(int(FIRST.timestamp() * 1000))
DENIED_FIXTURE = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "cloudtrail_attach_role_policy_request_parameters_null.json"
)


class Context:
    def __init__(self, remaining: int = 30_000) -> None:
        self.remaining = remaining

    def get_remaining_time_in_millis(self) -> int:
        return self.remaining


class FakeResource:
    def __init__(self, table: FakeTable) -> None:
        self._table = table

    def Table(self, name: str) -> FakeTable:
        return self._table


class FakeTable:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], dict[str, Any]] = {}
        self.put_calls: list[dict[str, Any]] = []
        self.get_calls: list[dict[str, Any]] = []
        self.query_calls: list[dict[str, Any]] = []
        self.put_error: BaseException | None = None
        self.put_error_after_commit: BaseException | None = None

    def put_item(self, **kwargs: Any) -> None:
        self.put_calls.append(kwargs)
        item = kwargs["Item"]
        key = (item["PK"], item["SK"])
        if self.put_error_after_commit is not None and key not in self.items:
            self.items[key] = copy.deepcopy(item)
            raise self.put_error_after_commit
        if self.put_error is not None:
            raise self.put_error
        if (
            kwargs.get("ConditionExpression") == "attribute_not_exists(SK)"
            and key in self.items
        ):
            raise client_error("ConditionalCheckFailedException")
        self.items[key] = copy.deepcopy(item)

    def get_item(self, **kwargs: Any) -> dict[str, Any]:
        self.get_calls.append(kwargs)
        key = (kwargs["Key"]["PK"], kwargs["Key"]["SK"])
        item = self.items.get(key)
        if item is None:
            return {}
        return {"Item": copy.deepcopy(item)}

    def query(self, **kwargs: Any) -> dict[str, Any]:
        self.query_calls.append(kwargs)
        items = [
            copy.deepcopy(item)
            for item in self.items.values()
            if "GSI1PK" in item
        ]
        return {"Items": items}


def client_error(code: str, *, request_id: str = "req-example-1") -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": code},
            "ResponseMetadata": {"RequestId": request_id},
        },
        "PutItem",
    )


def role_arn(name: str, *, account: str = ACCOUNT) -> str:
    return f"arn:aws:iam::{account}:role/{name}"


def policy_arn(name: str, *, account: str = ACCOUNT) -> str:
    return f"arn:aws:iam::{account}:policy/{name}"


def boundary_doc(**overrides: object) -> dict[str, object]:
    document: dict[str, object] = {
        "schema_version": 1,
        "agent_id": AGENT_ID,
        "boundary_version": 1,
        "execution_identity": {
            "account_id": ACCOUNT,
            "role_arn": role_arn(EXEC_ROLE),
        },
        "allow": [
            {
                "action": "iam:AttachRolePolicy",
                "role_arn": role_arn(TARGET_ROLE),
                "policy_arn": policy_arn(POLICY_A),
            }
        ],
    }
    document.update(overrides)
    return document


def boundary_from(document: dict[str, object] | None = None):
    return parse_boundary(json.dumps(document or boundary_doc()))


def detail_event(**overrides: object) -> dict[str, object]:
    event: dict[str, object] = {
        "eventVersion": "1.11",
        "userIdentity": {
            "type": "AssumedRole",
            "principalId": f"AROAEXAMPLEAGENTROLE:{SOURCE_IDENTITY}",
            "arn": (
                f"arn:aws:sts::{ACCOUNT}:assumed-role/{EXEC_ROLE}/{SOURCE_IDENTITY}"
            ),
            "accountId": ACCOUNT,
            "accessKeyId": "ASIAEXAMPLEACCESSKEY",
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "principalId": "AROAEXAMPLEAGENTROLE",
                    "arn": role_arn(EXEC_ROLE),
                    "accountId": ACCOUNT,
                    "userName": EXEC_ROLE,
                },
                "attributes": {
                    "creationDate": "2026-09-14T12:00:00Z",
                    "mfaAuthenticated": "false",
                },
                "sourceIdentity": SOURCE_IDENTITY,
            },
        },
        "eventTime": "2026-09-14T12:00:01Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "AttachRolePolicy",
        "awsRegion": "us-east-1",
        "requestParameters": {
            "roleName": TARGET_ROLE,
            "policyArn": policy_arn(POLICY_A),
        },
        "responseElements": None,
        "eventID": EVENT_ID,
        "eventType": "AwsApiCall",
        "recipientAccountId": ACCOUNT,
    }
    event.update(overrides)
    return event


def envelope(detail: dict[str, object] | None = None, **extra: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "version": "0",
        "id": "eventbridge-id",
        "detail-type": "AWS API Call via CloudTrail",
        "source": "aws.iam",
        "account": ACCOUNT,
        "time": "2026-09-14T12:00:02Z",
        "region": "us-east-1",
        "detail": detail if detail is not None else detail_event(),
    }
    payload.update(extra)
    return payload


def sqs_record(
    message_id: str,
    *,
    body: dict[str, object] | None = None,
    first_receive: str = FIRST_MS,
    receive_count: str = "1",
) -> dict[str, Any]:
    return {
        "messageId": message_id,
        "receiptHandle": "receipt",
        "body": json.dumps(body if body is not None else envelope()),
        "attributes": {
            "ApproximateFirstReceiveTimestamp": first_receive,
            "ApproximateReceiveCount": receive_count,
        },
        "messageAttributes": {},
        "eventSource": "aws:sqs",
        "eventSourceARN": QUEUE_ARN,
        "awsRegion": "us-east-1",
    }


def matching_span(
    *,
    policy: str | None = None,
    role: str = TARGET_ROLE,
    source_identity: str = SOURCE_IDENTITY,
) -> dict[str, Any]:
    chosen = policy if policy is not None else policy_arn(POLICY_A)
    return {
        "PK": f"SESSION#{source_identity}",
        "SK": "SPAN#01SYNTHETICSPAN000000000001",
        "span_id": "01SYNTHETICSPAN000000000001",
        "session_id": source_identity,
        "source_identity": source_identity,
        "canonical_service": "iam",
        "canonical_action": "AttachRolePolicy",
        "primary_resource": role_arn(role),
        "policy_arn": chosen,
        "normalizer_version": 2,
        "tool_call_time": "2026-09-14T12:00:01.000000Z",
        "aws_account": ACCOUNT,
        "GSI1PK": f"AWSIDENTITY#{ACCOUNT}#{source_identity}",
        "GSI1SK": "2026-09-14T12:00:01.000000Z",
    }


def policy_context(table: FakeTable, document: dict[str, object] | None = None):
    return PolicyProcessingContext(
        mode="required",
        boundary=boundary_from(document),
        store=DynamoPolicyFindingStore(table),
    )


def patch_tables(table: FakeTable):
    resource = FakeResource(table)
    return (
        patch("vautyn.record.boto3.resource", return_value=resource),
        patch("vautyn.correlate.boto3.resource", return_value=resource),
    )


def run_handler(
    records: list[dict[str, Any]],
    table: FakeTable,
    *,
    context: PolicyProcessingContext | None = None,
    clock: datetime = NOW,
    env: dict[str, str] | None = None,
    use_lambda_handler: bool = False,
):
    patches = patch_tables(table)
    with patches[0], patches[1]:
        if use_lambda_handler:
            return lambda_handler({"Records": records}, Context())
        kwargs: dict[str, Any] = {"clock": lambda: clock}
        if context is not None:
            kwargs["policy_context"] = context
        return handle_sqs_batch({"Records": records}, Context(), **kwargs)


@pytest.fixture(autouse=True)
def configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VAUTYN_TABLE", TABLE_NAME)
    monkeypatch.setenv("VAUTYN_CORRELATION_QUEUE_ARN", QUEUE_ARN)
    monkeypatch.delenv("VAUTYN_POLICY_PROCESSING", raising=False)
    monkeypatch.delenv("VAUTYN_BOUNDARY_PATH", raising=False)


def findings(table: FakeTable) -> list[dict[str, Any]]:
    return [
        item
        for item in table.items.values()
        if item.get("record_type") == "policy_finding"
    ]


def correlations(table: FakeTable) -> list[dict[str, Any]]:
    return [
        item
        for item in table.items.values()
        if item.get("record_type") == "correlation"
    ]


def test_within_boundary_finding_plus_terminal_match():
    table = FakeTable()
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    response = run_handler(
        [sqs_record("ok")],
        table,
        context=policy_context(table),
    )
    assert response == {"batchItemFailures": []}
    stored = findings(table)
    assert len(stored) == 1
    assert stored[0]["outcome"] == "within_boundary"
    assert stored[0]["reason"] == "approved_tuple"
    terminals = correlations(table)
    assert len(terminals) == 1
    assert terminals[0]["status"] == "match"
    assert stored[0].get("status") is None
    assert stored[0].get("matched_span_id") is None


def test_within_boundary_finding_plus_terminal_ambiguous():
    table = FakeTable()
    first = matching_span()
    second = matching_span()
    second = {
        **second,
        "SK": "SPAN#01SYNTHETICSPAN000000000002",
        "span_id": "01SYNTHETICSPAN000000000002",
        "tool_call_time": "2026-09-14T12:00:03.000000Z",
        "GSI1SK": "2026-09-14T12:00:03.000000Z",
    }
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = first
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000002")] = second

    response = run_handler(
        [sqs_record("ok")],
        table,
        context=policy_context(table),
    )
    assert response == {"batchItemFailures": []}

    stored = findings(table)
    assert len(stored) == 1
    assert stored[0]["outcome"] == "within_boundary"
    assert stored[0]["reason"] == "approved_tuple"
    assert stored[0].get("matched_span_id") is None

    terminals = correlations(table)
    assert len(terminals) == 1
    assert terminals[0]["status"] == "ambiguous"
    assert terminals[0]["terminal"] is True
    assert terminals[0]["finalization_reason"] == "ambiguous"
    assert "matched_span_id" not in terminals[0]
    assert terminals[0]["candidate_count_recorded"] == 2


def test_violation_finding_is_independent_of_attribution_match():
    table = FakeTable()
    event = detail_event(
        requestParameters={
            "roleName": TARGET_ROLE,
            "policyArn": policy_arn(POLICY_B),
        }
    )
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span(policy=policy_arn(POLICY_B))
    )
    response = run_handler(
        [sqs_record("ok", body=envelope(event))],
        table,
        context=policy_context(table),
    )
    assert response == {"batchItemFailures": []}
    stored = findings(table)[0]
    assert stored["outcome"] == "violation"
    assert stored["reason"] == "unapproved_tuple"
    assert correlations(table)[0]["status"] == "match"


def test_missing_aws_resource_cannot_evaluate():
    table = FakeTable()
    event = detail_event(requestParameters=None)
    response = run_handler(
        [sqs_record("retry", body=envelope(event))],
        table,
        context=policy_context(table),
    )
    assert response == {"batchItemFailures": [{"itemIdentifier": "retry"}]}
    stored = findings(table)[0]
    assert stored["outcome"] == "cannot_evaluate"
    assert stored["reason"] == REASON_RESOURCE_MISSING
    assert correlations(table) == []


def test_identifiable_event_without_source_identity_completes_after_finding():
    table = FakeTable()
    event = detail_event()
    session = dict(event["userIdentity"]["sessionContext"])
    session.pop("sourceIdentity")
    user = dict(event["userIdentity"])
    user["sessionContext"] = session
    event["userIdentity"] = user
    response = run_handler(
        [sqs_record("no-sid", body=envelope(event))],
        table,
        context=policy_context(table),
    )
    assert response == {"batchItemFailures": []}
    stored = findings(table)[0]
    assert stored["event_id"] == EVENT_ID
    assert stored["outcome"] == "within_boundary"
    assert "source_identity" not in stored
    assert correlations(table) == []


def non_agent_s3_event(identity="role"):
    event = detail_event(eventSource="s3.amazonaws.com", eventName="PutBucketPolicy",
                         requestParameters={"bucketName": "vautyn-test-bucket",
                                            "bucketPolicy": {"Version": "2012-10-17", "Statement": []}})
    if identity == "user":
        event["userIdentity"] = {"type": "IAMUser", "principalId": "AIDAEXAMPLE",
                                 "arn": f"arn:aws:iam::{ACCOUNT}:user/example-operator", "accountId": ACCOUNT}
    else:
        event["userIdentity"]["sessionContext"].pop("sourceIdentity")
    return envelope(event, source="aws.s3")


@pytest.mark.parametrize("identity", ["role", "user"])
def test_non_agent_s3_acknowledged_after_durable_finding_without_attribution(identity, caplog):
    table = FakeTable()
    context = policy_context(table)
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    body = non_agent_s3_event(identity)
    response = run_handler([sqs_record("non-agent", body=body)], table, context=context)
    assert response == {"batchItemFailures": []}
    stored = copy.deepcopy(findings(table)[0])
    assert stored["event_source"] == "s3.amazonaws.com" and stored.get("action") is None
    assert stored["outcome"] == "cannot_evaluate" and stored["reason"] == "unsupported_action"
    assert "source_identity" not in stored and correlations(table) == []
    assert any(getattr(r, "category", None) == "attribution_skipped"
               and getattr(r, "attribution_reason", None) == "source_identity_absent"
               and getattr(r, "message_completed", None) is True for r in caplog.records)
    assert not any(getattr(r, "category", None) == "missing_source_identity" for r in caplog.records)
    # Duplicate delivery acknowledges only after first-write-wins recovery and
    # never changes the stored finding or invents a correlation.
    second = run_handler([sqs_record("duplicate", body=body, receive_count="2")], table,
                         context=context, clock=NOW + timedelta(minutes=1))
    assert second == {"batchItemFailures": []}
    assert findings(table) == [stored] and correlations(table) == []


@pytest.mark.parametrize("failure", ["rejected", "uncertain"])
def test_non_agent_s3_does_not_acknowledge_unconfirmed_finding(failure, caplog):
    table = FakeTable()
    context = policy_context(table)
    if failure == "rejected":
        table.put_error = client_error("AccessDeniedException")
    else:
        table.put_error_after_commit = ReadTimeoutError(endpoint_url="https://example.invalid")
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    body = non_agent_s3_event("user")
    first = run_handler([sqs_record("not-durable", body=body)], table, context=context)
    assert first == {"batchItemFailures": [{"itemIdentifier": "not-durable"}]}
    assert not any(getattr(r, "category", None) == "attribution_skipped" for r in caplog.records)
    table.put_error = table.put_error_after_commit = None
    second = run_handler([sqs_record("recovered", body=body, receive_count="2")], table, context=context)
    assert second == {"batchItemFailures": []} and len(findings(table)) == 1
    assert correlations(table) == []


def test_non_agent_s3_without_policy_storage_still_retries():
    table = FakeTable()
    response = run_handler([sqs_record("no-storage", body=non_agent_s3_event())], table)
    assert response == {"batchItemFailures": [{"itemIdentifier": "no-storage"}]}
    assert findings(table) == correlations(table) == []


def test_unknown_non_agent_action_is_not_silently_acknowledged():
    table = FakeTable()
    body = non_agent_s3_event("user")
    body["detail"]["eventName"] = "DeleteBucketPolicy"
    response = run_handler([sqs_record("unsupported", body=body)], table, context=policy_context(table))
    assert response == {"batchItemFailures": [{"itemIdentifier": "unsupported"}]}
    assert correlations(table) == []


def test_non_applicable_identity_does_not_assign_agent_as_caller():
    table = FakeTable()
    event = detail_event()
    issuer = dict(event["userIdentity"]["sessionContext"]["sessionIssuer"])
    issuer["arn"] = role_arn("other-role")
    issuer["userName"] = "other-role"
    session = dict(event["userIdentity"]["sessionContext"])
    session["sessionIssuer"] = issuer
    user = dict(event["userIdentity"])
    user["sessionContext"] = session
    event["userIdentity"] = user
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    response = run_handler(
        [sqs_record("ok", body=envelope(event))],
        table,
        context=policy_context(table),
    )
    assert response == {"batchItemFailures": []}
    stored = findings(table)[0]
    assert stored["outcome"] == "cannot_evaluate"
    assert stored["reason"] == REASON_NO_APPLICABLE_BOUNDARY
    assert "agent_id" not in stored
    assert stored["considered_agent_id"] == AGENT_ID
    assert correlations(table)[0]["status"] == "match"


def test_existing_terminal_attribution_plus_missing_finding():
    table = FakeTable()
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    first = run_handler([sqs_record("first")], table)
    assert first == {"batchItemFailures": []}
    original = copy.deepcopy(correlations(table)[0])
    assert findings(table) == []
    second = run_handler(
        [sqs_record("second")],
        table,
        context=policy_context(table),
    )
    assert second == {"batchItemFailures": []}
    assert findings(table)[0]["outcome"] == "within_boundary"
    assert correlations(table)[0] == original


def test_both_records_already_present_leave_originals_unchanged():
    table = FakeTable()
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    context = policy_context(table)
    first = run_handler([sqs_record("first")], table, context=context)
    assert first == {"batchItemFailures": []}
    finding = copy.deepcopy(findings(table)[0])
    correlation = copy.deepcopy(correlations(table)[0])
    later = NOW + timedelta(minutes=1)
    second = run_handler(
        [sqs_record("second")],
        table,
        context=context,
        clock=later,
    )
    assert second == {"batchItemFailures": []}
    assert findings(table)[0] == finding
    assert correlations(table)[0] == correlation


def test_existing_finding_plus_delayed_telemetry_then_match():
    table = FakeTable()
    context = policy_context(table)
    first = run_handler([sqs_record("wait")], table, context=context)
    assert first == {"batchItemFailures": [{"itemIdentifier": "wait"}]}
    finding = copy.deepcopy(findings(table)[0])
    assert correlations(table) == []
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    second = run_handler(
        [sqs_record("done", receive_count="2")],
        table,
        context=context,
        clock=NOW + timedelta(minutes=1),
    )
    assert second == {"batchItemFailures": []}
    assert findings(table)[0] == finding
    assert correlations(table)[0]["status"] == "match"


def test_finding_commit_then_timeout_retry_is_already_present(caplog):
    table = FakeTable()
    table.put_error_after_commit = ReadTimeoutError(
        endpoint_url="https://example.invalid"
    )
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    context = policy_context(table)
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    first = run_handler([sqs_record("timeout")], table, context=context)
    assert first == {"batchItemFailures": [{"itemIdentifier": "timeout"}]}
    assert any(
        getattr(record, "category", None) == "policy_finding_uncertain"
        for record in caplog.records
    )
    original = copy.deepcopy(findings(table)[0])
    assert correlations(table) == []
    table.put_error_after_commit = None
    second = run_handler(
        [sqs_record("retry", receive_count="2")],
        table,
        context=context,
    )
    assert second == {"batchItemFailures": []}
    assert findings(table)[0] == original
    assert correlations(table)[0]["status"] == "match"


def test_finding_conflict_fails_record_and_preserves_existing():
    table = FakeTable()
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    context = policy_context(table)
    run_handler([sqs_record("first")], table, context=context)
    original = copy.deepcopy(findings(table)[0])
    original["outcome"] = "violation"
    original["reason"] = "unapproved_tuple"
    original["severity"] = "medium"
    from vautyn.policy_finding import compute_semantic_digest

    original["semantic_digest"] = compute_semantic_digest(original)
    table.items[(original["PK"], original["SK"])] = original
    correlation = copy.deepcopy(correlations(table)[0])
    response = run_handler([sqs_record("conflict")], table, context=context)
    assert response == {"batchItemFailures": [{"itemIdentifier": "conflict"}]}
    assert table.items[(original["PK"], original["SK"])]["outcome"] == "violation"
    assert correlations(table)[0] == correlation


def test_malformed_collision_read_is_recovery_failure_without_repair():
    table = FakeTable()
    context = policy_context(table)
    run_handler([sqs_record("first")], table, context=context)
    stored_key = [
        item_key
        for item_key, item in table.items.items()
        if item.get("record_type") == "policy_finding"
    ][0]
    table.items[stored_key]["evaluated_at"] = "not-a-timestamp"
    broken = copy.deepcopy(table.items[stored_key])
    response = run_handler([sqs_record("retry")], table, context=context)
    assert response == {"batchItemFailures": [{"itemIdentifier": "retry"}]}
    assert table.items[stored_key] == broken


def test_confirmed_write_rejection_fails_only_that_record(caplog):
    table = FakeTable()
    table.put_error = client_error("AccessDeniedException")
    caplog.set_level(logging.ERROR, logger="vautyn.worker")
    response = run_handler(
        [sqs_record("denied")],
        table,
        context=policy_context(table),
    )
    assert response == {"batchItemFailures": [{"itemIdentifier": "denied"}]}
    assert correlations(table) == []
    assert any(
        getattr(record, "category", None) == "policy_finding_rejected"
        and getattr(record, "finding_write_outcome", None) == "confirmed_rejected"
        for record in caplog.records
    )


def test_required_mode_without_path_fails_before_records(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("VAUTYN_POLICY_PROCESSING", "required")
    with pytest.raises(ConfigurationError, match="VAUTYN_BOUNDARY_PATH"):
        handle_sqs_batch(
            {"Records": [sqs_record("msg")]},
            Context(),
            clock=lambda: NOW,
        )


def test_invalid_operator_boundary_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    path = tmp_path / "boundary.json"
    path.write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("VAUTYN_POLICY_PROCESSING", "required")
    monkeypatch.setenv("VAUTYN_BOUNDARY_PATH", str(path))
    with pytest.raises(ConfigurationError, match="operator boundary"):
        handle_sqs_batch(
            {"Records": [sqs_record("msg")]},
            Context(),
            clock=lambda: NOW,
            finding_store=DynamoPolicyFindingStore(FakeTable()),
        )


def test_unknown_policy_mode_fails_configuration(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("VAUTYN_POLICY_PROCESSING", "maybe")
    with pytest.raises(ConfigurationError, match="VAUTYN_POLICY_PROCESSING"):
        handle_sqs_batch({"Records": [sqs_record("msg")]}, Context(), clock=lambda: NOW)


def test_event_and_telemetry_cannot_supply_boundary():
    table = FakeTable()
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    evil = boundary_doc(agent_id="evil-agent", boundary_version=9)
    body = envelope(
        detail_event(),
        boundary=evil,
        agent_id="evil-agent",
        considered_boundary_digest="0" * 64,
    )
    body["detail"] = dict(body["detail"])
    body["detail"]["boundary"] = evil
    body["detail"]["agent_id"] = "evil-agent"
    response = run_handler(
        [sqs_record("ok", body=body)],
        table,
        context=policy_context(table),
    )
    assert response == {"batchItemFailures": []}
    stored = findings(table)[0]
    assert stored["considered_agent_id"] == AGENT_ID
    assert stored["considered_boundary_version"] == 1
    assert stored["considered_agent_id"] != "evil-agent"


def test_default_attribution_only_does_not_write_findings():
    table = FakeTable()
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    response = run_handler([sqs_record("ok")], table)
    assert response == {"batchItemFailures": []}
    assert findings(table) == []
    assert correlations(table)[0]["status"] == "match"


def test_mixed_batch_success_and_finding_failure():
    table = FakeTable()
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )

    class MixedTable(FakeTable):
        def put_item(self, **kwargs: Any) -> None:
            item = kwargs["Item"]
            if (
                item.get("record_type") == "policy_finding"
                and item.get("event_id") == "fail-event"
            ):
                self.put_calls.append(kwargs)
                raise client_error("AccessDeniedException")
            super().put_item(**kwargs)

    mixed = MixedTable()
    mixed.items.update(table.items)
    ok = sqs_record("ok")
    failed_detail = detail_event(eventID="fail-event")
    failed = sqs_record("fail", body=envelope(failed_detail))
    context = policy_context(mixed)
    response = run_handler([ok, failed], mixed, context=context)
    assert response == {"batchItemFailures": [{"itemIdentifier": "fail"}]}
    assert any(item.get("event_id") == EVENT_ID for item in findings(mixed))
    assert all(item.get("event_id") != "fail-event" for item in findings(mixed))
    assert len(correlations(mixed)) == 1


def test_different_boundary_revision_preserves_prior_finding():
    table = FakeTable()
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    first_doc = boundary_doc()
    second_doc = boundary_doc(boundary_version=2)
    first = run_handler(
        [sqs_record("v1")],
        table,
        context=policy_context(table, first_doc),
    )
    assert first == {"batchItemFailures": []}
    original = copy.deepcopy(findings(table)[0])
    second = run_handler(
        [sqs_record("v2")],
        table,
        context=policy_context(table, second_doc),
    )
    assert second == {"batchItemFailures": []}
    stored = findings(table)
    assert len(stored) == 2
    versions = {item["considered_boundary_version"] for item in stored}
    assert versions == {1, 2}
    assert any(item["SK"] == original["SK"] for item in stored)
    assert table.items[(original["PK"], original["SK"])] == original


def test_denied_fixture_policy_cannot_evaluate_attribution_no_match_when_final():
    table = FakeTable()
    envelope_body = json.loads(DENIED_FIXTURE.read_text())
    detail = envelope_body["detail"]
    document = boundary_doc()
    document["execution_identity"] = {
        "account_id": ACCOUNT,
        "role_arn": "arn:aws:iam::123456789012:role/vautyn-agent-role-tf",
    }
    span = {
        "PK": "SESSION#vfixturedeniednullparams00000001",
        "SK": "SPAN#01FIXTURESPANNULLPARAMS00001",
        "span_id": "01FIXTURESPANNULLPARAMS00001",
        "session_id": "vfixturedeniednullparams00000001",
        "source_identity": "vfixturedeniednullparams00000001",
        "canonical_service": "iam",
        "canonical_action": "AttachRolePolicy",
        "primary_resource": f"arn:aws:iam::{ACCOUNT}:role/vautyn-spike-target-tf",
        "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
        "normalizer_version": 2,
        "tool_call_time": "2026-09-11T05:06:38.024088Z",
        "aws_account": ACCOUNT,
        "GSI1PK": f"AWSIDENTITY#{ACCOUNT}#vfixturedeniednullparams00000001",
        "GSI1SK": "2026-09-11T05:06:38.024088Z",
    }
    table.items[(span["PK"], span["SK"])] = span
    first_received = datetime(2026, 9, 11, 5, 6, 43, 705000, tzinfo=timezone.utc)
    deadline = first_received + timedelta(minutes=15)
    context = policy_context(table, document)
    first = run_handler(
        [
            sqs_record(
                "denied",
                body=envelope_body,
                first_receive=str(int(first_received.timestamp() * 1000)),
            )
        ],
        table,
        context=context,
        clock=first_received + timedelta(seconds=22),
    )
    assert first == {"batchItemFailures": [{"itemIdentifier": "denied"}]}
    stored = findings(table)[0]
    assert stored["outcome"] == "cannot_evaluate"
    assert stored["reason"] == REASON_RESOURCE_MISSING
    parsed_event = {
        "event_source": "iam.amazonaws.com",
        "event_name": "AttachRolePolicy",
        "event_time": "2026-09-11T05:06:41.000000Z",
        "request_parameters": {},
    }
    from types import SimpleNamespace

    result = select_match(SimpleNamespace(**parsed_event), [span])
    assert result.status == "no_match"
    assert result.candidates[0].eligibility_reason == "event_resource_unavailable"
    final = run_handler(
        [
            sqs_record(
                "denied",
                body=envelope_body,
                first_receive=str(int(first_received.timestamp() * 1000)),
                receive_count="4",
            )
        ],
        table,
        context=context,
        clock=deadline,
    )
    assert final == {"batchItemFailures": []}
    assert correlations(table)[0]["status"] == "no_match"
    assert "matched_span_id" not in correlations(table)[0]
    assert findings(table)[0]["outcome"] == "cannot_evaluate"


def test_required_mode_loads_boundary_file_through_lambda_handler(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog
):
    path = tmp_path / "boundary.json"
    path.write_text(json.dumps(boundary_doc()), encoding="utf-8")
    monkeypatch.setenv("VAUTYN_POLICY_PROCESSING", "required")
    monkeypatch.setenv("VAUTYN_BOUNDARY_PATH", str(path))
    table = FakeTable()
    table.items[("SESSION#" + SOURCE_IDENTITY, "SPAN#01SYNTHETICSPAN000000000001")] = (
        matching_span()
    )
    resource = FakeResource(table)
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    with (
        patch("vautyn.record.boto3.resource", return_value=resource),
        patch("vautyn.correlate.boto3.resource", return_value=resource),
        patch("vautyn.worker._default_finding_store", return_value=DynamoPolicyFindingStore(table)),
    ):
        response = lambda_handler({"Records": [sqs_record("ok")]}, Context())
    assert response == {"batchItemFailures": []}
    assert findings(table)[0]["outcome"] == "within_boundary"
    assert any(
        getattr(record, "message_completed", None) is True
        and getattr(record, "finding_status", None) == "created"
        for record in caplog.records
    )


def test_unreadable_boundary_file_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    path = tmp_path / "missing.json"
    monkeypatch.setenv("VAUTYN_POLICY_PROCESSING", "required")
    monkeypatch.setenv("VAUTYN_BOUNDARY_PATH", str(path))
    with pytest.raises(ConfigurationError, match="operator boundary"):
        handle_sqs_batch(
            {"Records": [sqs_record("msg")]},
            Context(),
            clock=lambda: NOW,
            finding_store=DynamoPolicyFindingStore(FakeTable()),
        )


def test_default_finding_store_passes_explicit_one_attempt_config():
    resource = Mock()
    table = Mock()
    resource.return_value.Table.return_value = table
    with patch("boto3.resource", resource):
        store = _default_finding_store(TABLE_NAME)
    resource.assert_called_once_with(
        "dynamodb",
        config=FINDING_STORE_CLIENT_CONFIG,
    )
    resource.return_value.Table.assert_called_once_with(TABLE_NAME)
    assert store._table is table
    assert FINDING_STORE_CLIENT_CONFIG.retries["total_max_attempts"] == 1
    assert FINDING_STORE_CLIENT_CONFIG.retries["mode"] == "standard"
    assert "max_attempts" not in (FINDING_STORE_CLIENT_CONFIG.retries or {})


def test_default_finding_store_effective_retries_ignore_ambient_env(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("AWS_MAX_ATTEMPTS", "4")
    monkeypatch.setenv("AWS_RETRY_MODE", "adaptive")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")

    def refuse_network(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("finding-store construction must not use the network")

    monkeypatch.setattr("socket.create_connection", refuse_network)
    monkeypatch.setattr("socket.socket.connect", refuse_network)

    store = _default_finding_store(TABLE_NAME)
    retries = store._table.meta.client.meta.config.retries
    assert retries["total_max_attempts"] == 1


def test_importing_worker_does_not_construct_finding_clients():
    source = (
        Path(__file__).resolve().parents[1] / "src" / "vautyn" / "worker.py"
    ).read_text()
    assert source.count("import boto3") == 1
    assert source.index("def _default_finding_store") < source.index("import boto3")
    import vautyn.worker as worker_module

    assert getattr(worker_module, "boto3", None) is None


def test_disabled_policy_mode_does_not_construct_finding_store_client():
    with patch("vautyn.worker._default_finding_store") as factory:
        response = handle_sqs_batch(
            {"Records": []},
            Context(),
            clock=lambda: NOW,
        )
    assert response == {"batchItemFailures": []}
    factory.assert_not_called()


def test_injected_finding_store_does_not_construct_another_client(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    path = tmp_path / "boundary.json"
    path.write_text(json.dumps(boundary_doc()), encoding="utf-8")
    monkeypatch.setenv("VAUTYN_POLICY_PROCESSING", "required")
    monkeypatch.setenv("VAUTYN_BOUNDARY_PATH", str(path))
    injected = DynamoPolicyFindingStore(FakeTable())
    with patch("vautyn.worker._default_finding_store") as factory:
        response = handle_sqs_batch(
            {"Records": []},
            Context(),
            clock=lambda: NOW,
            finding_store=injected,
        )
    assert response == {"batchItemFailures": []}
    factory.assert_not_called()
