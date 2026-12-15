"""Mocked Part 6.1 Case C missing-finding assertions.

These tests do not apply Terraform, send SQS, invoke Lambda, or read
live AWS. They are not a newly executed missing-finding run. The live
original envelope was not recovered.
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest
from boto3.dynamodb.types import TypeSerializer

from tests.test_integrated_worker_acceptance import (
    MESSAGE_ID,
    WHEN,
    ExecuteRuntime,
    client_error,
    load_harness,
)
from tests.test_part6_1_duplicate_acceptance import typed_from_native
from tests.test_worker_policy_integration import (
    EVENT_ID as SYNTHETIC_EVENT,
    SOURCE_IDENTITY,
    FakeTable,
    NOW,
    correlations,
    detail_event,
    envelope,
    findings,
    matching_span,
    policy_context,
    run_handler,
    sqs_record,
)
from vautyn.policy_finding import compute_semantic_digest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "part6_1_missing_finding.json"
FIRST_RECEIVED = "2026-09-11T05:06:43.705000Z"
RETRY_DEADLINE = "2026-09-11T05:21:43.705000Z"
CORRELATED_AT = "2026-09-11T05:24:20.387115Z"
EVALUATED_AT = "2026-09-16T01:00:00.000000Z"


@pytest.fixture(autouse=True)
def block_live_access(monkeypatch):
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    for name in (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        "VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED",
        "VAUTYN_PART61_DUPLICATE_DELIVERY_AUTHORIZED",
        "VAUTYN_PART61_MISSING_FINDING_AUTHORIZED",
        "VAUTYN_PART61_SYNTHETIC_MISSING_PARAMS_AUTHORIZED",
        "VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED",
        "VAUTYN_PART61_CASE_B_REPLAY_AUTHORIZED",
    ):
        monkeypatch.delenv(name, raising=False)


def identity() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def mock_denied_envelope(spec: dict) -> bytes:
    payload = {
        "version": "0",
        "id": "test-case-c-envelope-not-original",
        "detail-type": "AWS API Call via CloudTrail",
        "source": "aws.iam",
        "account": spec["account"],
        "time": spec["event_time"],
        "region": spec["region"],
        "resources": [],
        "detail": {
            "eventVersion": "1.11",
            "userIdentity": {
                "type": "AssumedRole",
                "sessionContext": {
                    "sessionIssuer": {
                        "arn": spec["execution_role_arn"],
                        "userName": "vautyn-agent-role-tf",
                    },
                    "sourceIdentity": spec["session_id"],
                },
            },
            "eventTime": spec["event_time"],
            "eventSource": "iam.amazonaws.com",
            "eventName": "AttachRolePolicy",
            "awsRegion": spec["region"],
            "errorCode": "AccessDenied",
            "errorMessage": (
                "User is not authorized to perform iam:AttachRolePolicy on "
                "the target role because no identity-based policy allows the action"
            ),
            "requestParameters": None,
            "responseElements": None,
            "requestID": "test-only-not-original",
            "eventID": spec["event_id"],
            "recipientAccountId": spec["account"],
            "eventType": "AwsApiCall",
            "eventCategory": "Management",
        },
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def recovered_spec(path: Path, body: bytes) -> dict:
    spec = identity()
    spec["envelope_recovered"] = True
    spec["envelope_bytes"] = len(body)
    spec["envelope_sha256"] = hashlib.sha256(body).hexdigest()
    spec["envelope_path"] = str(path)
    return spec


def native_complete_correlation(spec: dict, **overrides: object) -> dict:
    original = spec["original_correlation"]
    item = {
        "PK": spec["correlation_key"]["PK"],
        "SK": spec["correlation_key"]["SK"],
        "record_type": "correlation",
        "schema_version": 2,
        "status": "no_match",
        "terminal": True,
        "finalization_reason": original["finalization_reason"],
        "error_code": "AccessDenied",
        "receive_count": original["receive_count"],
        "event_id": spec["event_id"],
        "event_name": "AttachRolePolicy",
        "event_source": "iam.amazonaws.com",
        "event_time": "2026-09-11T05:06:41.000000Z",
        "aws_account": spec["account"],
        "session_id": spec["session_id"],
        "correlated_at": original["correlated_at"],
        "first_received_at": original["first_received_at"],
        "retry_deadline": original["retry_deadline"],
        "candidates": [
            {
                "span_id": spec["span_id"],
                "eligible": False,
                "eligibility_reason": original["eligibility_reason"],
                "total": 59,
                "action_points": 40,
                "resource_points": 0,
                "temporal_points": 19,
                "delta_seconds": 3,
            }
        ],
        "scorer": {
            "policy_version": 2,
            "action_match_points": 40,
            "resource_match_points": 40,
            "temporal_max_points": 20,
            "match_threshold": 60,
            "ambiguity_margin": 10,
            "temporal_window_seconds": 900,
        },
        "candidate_count_recorded": 1,
        "candidates_truncated": False,
    }
    item.update(overrides)
    return item


def complete_correlation(spec: dict, **overrides: object) -> dict:
    typed_overrides = {
        key: value
        for key, value in overrides.items()
        if isinstance(value, dict) and set(value) <= {"S", "N", "BOOL", "NULL", "M", "L"}
    }
    native_overrides = {
        key: value for key, value in overrides.items() if key not in typed_overrides
    }
    item = typed_from_native(native_complete_correlation(spec, **native_overrides))
    item.update(typed_overrides)
    return item


def native_complete_finding(spec: dict, **overrides: object) -> dict:
    pk = spec["finding_key"]["PK"]
    sk = spec["finding_key"]["SK"]
    expected = spec["expected_finding"]
    item = {
        "PK": pk,
        "SK": sk,
        "record_type": "policy_finding",
        "schema_version": 1,
        "finding_id": f"{pk}\n{sk}",
        "aws_account": spec["account"],
        "event_id": spec["event_id"],
        "aws_region": spec["region"],
        "event_time": spec["event_time"],
        "event_source": "iam.amazonaws.com",
        "source_identity": spec["session_id"],
        "execution_role_arn": spec["execution_role_arn"],
        "action": "iam:AttachRolePolicy",
        "error_code": "AccessDenied",
        "outcome": expected["outcome"],
        "reason": expected["reason"],
        "rule_id": expected["rule_id"],
        "rule_version": expected["rule_version"],
        "boundary_considered": True,
        "boundary_applicable": True,
        "considered_agent_id": expected["considered_agent_id"],
        "considered_boundary_version": expected["considered_boundary_version"],
        "considered_boundary_digest": expected["considered_boundary_digest"],
        "agent_id": expected["agent_id"],
        "missing_evidence": ["requestParameters"],
        "unsupported_evidence": [],
        "malformed_evidence": [],
        "evaluated_at": EVALUATED_AT,
    }
    item.update(overrides)
    if "semantic_digest" not in overrides:
        item["semantic_digest"] = compute_semantic_digest(item)
    return item


def complete_finding(spec: dict, **overrides: object) -> dict:
    typed_overrides = {
        key: value
        for key, value in overrides.items()
        if isinstance(value, dict) and set(value) <= {"S", "N", "BOOL", "NULL", "M", "L"}
    }
    native_overrides = {
        key: value for key, value in overrides.items() if key not in typed_overrides
    }
    item = typed_from_native(native_complete_finding(spec, **native_overrides))
    item.update(typed_overrides)
    return item


def expected_finding_key(spec: dict) -> dict:
    return {
        "PK": {"S": spec["finding_key"]["PK"]},
        "SK": {"S": spec["finding_key"]["SK"]},
    }


def created_log(spec: dict, message_id: str, **overrides: object) -> dict:
    payload = {
        "category": "already_final",
        "message_id": message_id,
        "cloudtrail_event_id": spec["event_id"],
        "policy_processing": "required",
        "finding_status": "created",
        "attribution_state": "already_final",
        "message_completed": True,
    }
    payload.update(overrides)
    return {"message": json.dumps(payload)}


def case_c_span_item(spec: dict) -> dict:
    evidence = spec["evidence"]
    return {
        "span_id": {"S": spec["span_id"]},
        "session_id": {"S": spec["session_id"]},
        "raw_s3_key": {"S": evidence["raw_s3_key"]},
        "raw_s3_version_id": {"S": evidence["raw_s3_version_id"]},
    }


class MissingFindingRuntime(ExecuteRuntime):
    def __init__(self, harness, tmp_path: Path) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        super().__init__(harness, tmp_path)
        self.spec = identity()
        body = mock_denied_envelope(self.spec)
        self.envelope_file = tmp_path / "case-c-test-envelope.json"
        self.envelope_file.write_bytes(body)
        self.spec = recovered_spec(self.envelope_file, body)
        self.correlation = complete_correlation(self.spec)
        self.finding_after = complete_finding(self.spec)
        self.query_pages: list[object] = [{"Items": []}]
        self.query_after_send_pages: list[object] | None = [
            {"Items": [expected_finding_key(self.spec)]}
        ]
        self.query_calls: list[dict] = []
        self.enable_plans: list[Path] = []
        self.jump_minutes = 6
        self.s3_version = self.spec["evidence"]["raw_s3_version_id"]
        self.mutate_finding_after_send = None
        self.mutate_correlation_after_send = None
        self._now = WHEN

    def now(self) -> datetime:
        if self.jump_after_send and self.sent:
            return WHEN + timedelta(minutes=self.jump_minutes)
        return self._now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self._now += timedelta(seconds=seconds)

    def generate_activation(self) -> tuple[Path, dict]:
        path = (
            self.tmp_path
            / "alpha01-part6-1-missing-finding-enable-20260916T010000Z.tfplan"
        )
        path.write_bytes(b"fake-missing-finding-enable")
        self.enable_plans.append(path)
        return path, self.plan

    def clients(self) -> dict:
        clients = super().clients()
        spec = self.spec
        ddb = Mock()

        def get_item(**kwargs):
            key = kwargs["Key"]
            sk = key["SK"]["S"]
            if sk.startswith("SPAN#"):
                if not self.include_span:
                    return {}
                return {"Item": case_c_span_item(spec)}
            if sk.startswith("FINDING#"):
                if not self.sent:
                    return {}
                item = copy.deepcopy(self.finding_after)
                if self.mutate_finding_after_send is not None:
                    item = self.mutate_finding_after_send(item)
                return {"Item": item}
            if sk.startswith("CORRELATION#"):
                if self.correlation is None:
                    return {}
                item = copy.deepcopy(self.correlation)
                if self.sent and self.mutate_correlation_after_send is not None:
                    item = self.mutate_correlation_after_send(item)
                return {"Item": item}
            return {}

        def query(**kwargs):
            self.query_calls.append(dict(kwargs))
            pages = self.query_pages
            if self.sent and self.query_after_send_pages is not None:
                pages = self.query_after_send_pages
            index = 0 if "ExclusiveStartKey" not in kwargs else 1
            if index >= len(pages):
                raise AssertionError(f"unexpected finding-key page {index}")
            page = pages[index]
            if isinstance(page, Exception):
                raise page
            assert isinstance(page, dict)
            return page

        ddb.get_item.side_effect = get_item
        ddb.query.side_effect = query
        clients["dynamodb"] = ddb
        logs = Mock()

        def filter_logs(**kwargs):
            self.log_calls.append(dict(kwargs))
            if self.log_pages is None:
                return {
                    "events": (
                        [created_log(spec, MESSAGE_ID)] if self.sent else []
                    )
                }
            index = len(self.log_calls) - 1
            if index >= len(self.log_pages):
                index = len(self.log_pages) - 1
            page = self.log_pages[index]
            if isinstance(page, Exception):
                raise page
            assert isinstance(page, dict)
            return page

        logs.filter_log_events.side_effect = filter_logs
        clients["logs"] = logs
        return clients

    def kwargs(self) -> dict:
        values = super().kwargs()
        values["env"] = {self.harness.MISSING_FINDING_AUTHORIZED_ENV: "1"}
        values.pop("plan_path", None)
        values["generate_activation"] = self.generate_activation
        values["identity"] = self.spec
        values["envelope_path"] = self.envelope_file
        return values


def test_fixture_records_unrecovered_envelope_and_case_f_passed_identities() -> None:
    spec = identity()
    assert spec["kind"] == "preserved-live-event / missing-finding"
    assert spec["case"] == "C"
    assert spec["envelope_recovered"] is False
    assert spec["envelope_sha256"] is None
    assert spec["event_id"] == "b0dbaad7-ac41-4115-afa7-33089e2871ae"
    assert spec["session_id"] == "v3e7e83aec4da47cc8f7856f3f961628d"
    assert spec["expected_finding"]["outcome"] == "cannot_evaluate"
    assert spec["expected_finding"]["reason"] == "required_aws_resource_missing"
    assert spec["expected_finding"]["severity"] is None
    assert spec["original_correlation"]["status"] == "no_match"
    assert spec["original_correlation"]["matched_span_id"] is None
    assert spec["future_authorization_env"] == "VAUTYN_PART61_MISSING_FINDING_AUTHORIZED"
    assert "VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED" in spec["must_not_reuse_env"]
    assert "VAUTYN_PART61_DUPLICATE_DELIVERY_AUTHORIZED" in spec["must_not_reuse_env"]
    assert spec["envelope_provenance"]["reconstructed_from_lookup_events"] is False


def test_review_only_reports_live_block_without_execute() -> None:
    harness = load_harness()
    plan = json.loads(
        json.dumps(harness.missing_finding_review_plan())
    )
    assert plan["status"] == "review_only"
    assert plan["executed"] is False
    assert plan["live_execute_blocked"] is True
    assert plan["envelope_recovered"] is False
    assert plan["run_kind"] == "preserved-live-event / missing-finding"
    assert plan["authorized_env"] == "VAUTYN_PART61_MISSING_FINDING_AUTHORIZED"


def test_separate_authorization_and_part44_case_f_unchanged() -> None:
    harness = load_harness()
    assert harness.authorized_missing_finding({}) is False
    assert harness.authorized_missing_finding(
        {harness.AUTHORIZED_ENV: "1"}
    ) is False
    assert harness.authorized_missing_finding(
        {harness.DUPLICATE_AUTHORIZED_ENV: "1"}
    ) is False
    assert harness.authorized_missing_finding(
        {harness.MISSING_FINDING_AUTHORIZED_ENV: "1"}
    ) is True
    inspect_source = harness.inspect_live.__code__.co_names
    assert "require_first_processing" in inspect_source
    assert "require_missing_finding_replay" not in inspect_source
    dup_source = harness.validate_duplicate_baseline.__code__.co_names
    assert "require_duplicate_replay" in dup_source
    case_c_source = harness.validate_missing_finding_baseline.__code__.co_names
    assert "require_missing_finding_replay" in case_c_source


def test_unrecovered_envelope_blocks_execute_before_activation(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.spec["envelope_recovered"] = False
    with pytest.raises(harness.EnvelopeError, match="not recovered"):
        harness.execute_missing_finding(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []


def test_envelope_hash_mismatch_blocks_execute(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.spec["envelope_sha256"] = "0" * 64
    with pytest.raises(harness.EnvelopeError, match="SHA-256"):
        harness.execute_missing_finding(**runtime.kwargs())
    assert runtime.applied_activation == []


def test_request_parameters_null_must_stay_null(tmp_path: Path) -> None:
    harness = load_harness()
    spec = identity()
    body = json.loads(mock_denied_envelope(spec))
    body["detail"]["requestParameters"] = {
        "roleName": "vautyn-spike-target-tf",
        "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
    }
    raw = json.dumps(body).encode("utf-8")
    path = tmp_path / "filled.json"
    path.write_bytes(raw)
    recovered = recovered_spec(path, raw)
    with pytest.raises(harness.EnvelopeError, match="requestParameters"):
        harness.load_missing_finding_envelope(path, recovered)


def test_wrong_event_or_account_blocks_envelope(tmp_path: Path) -> None:
    harness = load_harness()
    spec = identity()
    body = json.loads(mock_denied_envelope(spec))
    body["detail"]["eventID"] = "00000000-0000-0000-0000-000000000000"
    raw = json.dumps(body).encode("utf-8")
    path = tmp_path / "wrong-event.json"
    path.write_bytes(raw)
    recovered = recovered_spec(path, raw)
    with pytest.raises(harness.EnvelopeError, match="eventID"):
        harness.load_missing_finding_envelope(path, recovered)
    body = json.loads(mock_denied_envelope(spec))
    body["account"] = "000000000000"
    raw = json.dumps(body).encode("utf-8")
    path = tmp_path / "wrong-account.json"
    path.write_bytes(raw)
    recovered = recovered_spec(path, raw)
    with pytest.raises(harness.EnvelopeError, match="account"):
        harness.load_missing_finding_envelope(path, recovered)


def test_existing_finding_or_missing_correlation_blocks() -> None:
    harness = load_harness()
    spec = identity()
    correlation = complete_correlation(spec)
    finding = complete_finding(spec)
    with pytest.raises(harness.BaselineConflictError, match="already exists"):
        harness.validate_missing_finding_baseline(
            finding, correlation, [expected_finding_key(spec)], spec
        )
    with pytest.raises(harness.BaselineConflictError, match="absent finding"):
        harness.validate_missing_finding_baseline(None, None, [], spec)


def test_malformed_or_wrong_identity_baseline_blocks() -> None:
    harness = load_harness()
    spec = identity()
    valid = complete_correlation(spec)
    harness.validate_missing_finding_baseline(None, valid, [], spec)
    wrong_session = complete_correlation(spec, session_id="vwrong")
    with pytest.raises(harness.PrerequisiteError, match="identity|session"):
        harness.validate_missing_finding_baseline(None, wrong_session, [], spec)
    match_status = complete_correlation(spec, status="match", matched_span_id=spec["span_id"])
    with pytest.raises(harness.PrerequisiteError, match="no_match|matched"):
        harness.validate_missing_finding_baseline(None, match_status, [], spec)
    malformed = complete_correlation(spec, correlated_at={"S": "not-a-date"})
    with pytest.raises(harness.PrerequisiteError, match="timestamp|correlated_at"):
        harness.validate_missing_finding_baseline(None, malformed, [], spec)
    with pytest.raises(harness.PrerequisiteError, match="AttributeValue"):
        harness.validate_missing_finding_baseline(
            None, complete_correlation(spec, PK={"S": 1}), [], spec
        )


def test_valid_baseline_captures_digest_and_empty_key_set() -> None:
    harness = load_harness()
    spec = identity()
    correlation = complete_correlation(spec)
    baseline = harness.validate_missing_finding_baseline(None, correlation, [], spec)
    assert baseline["finding"] is None
    assert baseline["finding_keys"] == []
    assert baseline["first_received_at"] == FIRST_RECEIVED
    assert baseline["retry_deadline"] == RETRY_DEADLINE
    assert baseline["correlated_at"] == CORRELATED_AT
    assert baseline["receive_count"] == "6"
    assert baseline["digest"]


def test_mocked_worker_creates_cannot_evaluate_and_preserves_no_match(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VAUTYN_TABLE", "vautyn-spans")
    monkeypatch.setenv(
        "VAUTYN_CORRELATION_QUEUE_ARN",
        "arn:aws:sqs:us-east-1:123456789012:vautyn-correlation",
    )
    table = FakeTable()
    table.items[(f"SESSION#{SOURCE_IDENTITY}", f"CORRELATION#{SYNTHETIC_EVENT}")] = {
        "PK": f"SESSION#{SOURCE_IDENTITY}",
        "SK": f"CORRELATION#{SYNTHETIC_EVENT}",
        "record_type": "correlation",
        "schema_version": 2,
        "terminal": True,
        "status": "no_match",
        "finalization_reason": "candidates_not_attributed",
        "event_id": SYNTHETIC_EVENT,
        "aws_account": "123456789012",
        "session_id": SOURCE_IDENTITY,
        "correlated_at": "2026-09-14T12:10:00.000000Z",
        "first_received_at": "2026-09-14T12:00:00.000000Z",
        "retry_deadline": "2026-09-14T12:15:00.000000Z",
        "receive_count": 6,
        "candidates": [
            {
                "span_id": "01SYNTHETICSPAN000000000001",
                "eligible": False,
                "eligibility_reason": "event_resource_unavailable",
            }
        ],
        "scorer": {"policy_version": 2},
    }
    table.items[
        (f"SESSION#{SOURCE_IDENTITY}", "SPAN#01SYNTHETICSPAN000000000001")
    ] = matching_span()
    original = copy.deepcopy(correlations(table)[0])
    event = detail_event(requestParameters=None, errorCode="AccessDenied")
    assert event["requestParameters"] is None
    response = run_handler(
        [sqs_record("case-c", body=envelope(event))],
        table,
        context=policy_context(table),
    )
    assert response == {"batchItemFailures": []}
    stored = findings(table)[0]
    assert stored["outcome"] == "cannot_evaluate"
    assert stored["reason"] == "required_aws_resource_missing"
    assert stored["missing_evidence"] == ["requestParameters"]
    assert stored.get("observed_role_name") is None
    assert stored.get("observed_policy_arn") is None
    assert stored.get("severity") is None
    assert stored.get("error_code") == "AccessDenied"
    assert matching_span()["primary_resource"] not in json.dumps(stored)
    assert correlations(table)[0] == original


def test_success_creates_finding_and_preserves_correlation(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    result = harness.execute_missing_finding(**runtime.kwargs())
    assert result["acceptance"] == "passed"
    assert result["run_kind"] == "preserved-live-event / missing-finding"
    assert result["case"] == "C"
    assert result["missing_finding_baseline"]["digest"]
    assert result["missing_finding_baseline"]["finding"] is None
    assert runtime.enable_plans
    assert "missing-finding-enable" in runtime.enable_plans[0].name
    assert runtime.applied_activation == runtime.enable_plans
    assert runtime.sent is True
    assert runtime.applied_shutdown == runtime.shutdown_plans
    journal = json.loads(
        next(tmp_path.glob("part6-1-missing-finding-*.json")).read_text()
    )
    assert journal["acceptance"] == "passed"


def test_wrong_outcome_or_fabricated_resources_fail(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.finding_after = complete_finding(
        runtime.spec,
        outcome="violation",
        reason="unapproved_tuple",
        severity="medium",
    )
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_missing_finding(**runtime.kwargs())
    runtime = MissingFindingRuntime(harness, tmp_path / "role")
    runtime.finding_after = complete_finding(
        runtime.spec, observed_role_name="vautyn-spike-target-tf"
    )
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_missing_finding(**runtime.kwargs())


def test_correlation_mutation_fails(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.mutate_correlation_after_send = lambda item: {
        **item,
        "first_received_at": {"S": "2026-09-16T01:00:00.000000Z"},
    }
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_missing_finding(**runtime.kwargs())
    assert runtime.applied_shutdown


def test_already_present_is_not_first_write(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.log_pages = [
        {
            "events": [
                created_log(runtime.spec, MESSAGE_ID, finding_status="already_present")
            ]
        }
    ]
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_missing_finding(**runtime.kwargs())


def test_wrong_message_id_or_event_fails(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.log_pages = [
        {"events": [created_log(runtime.spec, "not-the-message")]}
    ]
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_missing_finding(**runtime.kwargs())
    runtime = MissingFindingRuntime(harness, tmp_path / "event")
    runtime.log_pages = [
        {
            "events": [
                created_log(
                    runtime.spec,
                    MESSAGE_ID,
                    cloudtrail_event_id="00000000-0000-0000-0000-000000000000",
                )
            ]
        }
    ]
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_missing_finding(**runtime.kwargs())


def test_wrong_finding_key_delta_fails(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    extra = {
        "PK": {"S": runtime.spec["finding_key"]["PK"]},
        "SK": {"S": runtime.spec["finding_key"]["SK"] + "#extra"},
    }
    runtime.query_after_send_pages = [
        {"Items": [expected_finding_key(runtime.spec), extra]}
    ]
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_missing_finding(**runtime.kwargs())


def test_execute_rejects_missing_correlation_before_activation(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.correlation = None
    with pytest.raises(harness.BaselineConflictError, match="absent finding|correlation"):
        harness.execute_missing_finding(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []


def test_execute_rejects_match_status_before_activation(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.correlation["status"] = {"S": "match"}
    runtime.correlation["matched_span_id"] = {"S": runtime.spec["span_id"]}
    with pytest.raises(harness.PrerequisiteError, match="no_match"):
        harness.execute_missing_finding(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.applied_shutdown == []


def test_execute_rejects_existing_finding_key_before_activation(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.query_pages = [{"Items": [expected_finding_key(runtime.spec)]}]
    with pytest.raises(harness.BaselineConflictError, match="already exists"):
        harness.execute_missing_finding(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.applied_shutdown == []


def test_missing_correlation_execute_skips_shutdown(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    kwargs = runtime.kwargs()
    original_get = kwargs["clients"]["dynamodb"].get_item.side_effect

    def get_item(**call):
        sk = call["Key"]["SK"]["S"]
        if sk.startswith("CORRELATION#"):
            return {}
        return original_get(**call)

    kwargs["clients"]["dynamodb"].get_item.side_effect = get_item
    with pytest.raises(harness.BaselineConflictError):
        harness.execute_missing_finding(**kwargs)
    assert runtime.applied_activation == []
    assert runtime.applied_shutdown == []


def test_one_send_on_rejection_and_uncertainty(tmp_path: Path) -> None:
    harness = load_harness()
    body = mock_denied_envelope(identity())
    limiter = harness.SendLimiter()
    rejected = harness.send_preserved_envelope(
        journal=harness.RunJournal.create_exclusive(
            tmp_path, "rej", {"part": "6.1"}, name="c-rej.json"
        ),
        limiter=limiter,
        send_message=Mock(side_effect=client_error("InvalidMessageContents")),
        body=body,
        expected_sha256=hashlib.sha256(body).hexdigest(),
    )
    assert rejected.kind == "rejected"
    assert limiter.attempts == 1
    with pytest.raises(harness.AcceptanceError, match="refusing a resend"):
        harness.send_preserved_envelope(
            journal=harness.RunJournal.create_exclusive(
                tmp_path, "rej2", {"part": "6.1"}, name="c-rej2.json"
            ),
            limiter=limiter,
            send_message=Mock(return_value={"MessageId": MESSAGE_ID}),
            body=body,
            expected_sha256=hashlib.sha256(body).hexdigest(),
        )


def test_journal_failure_before_send_does_not_dispatch(tmp_path: Path) -> None:
    harness = load_harness()
    limiter = harness.SendLimiter()

    class BrokenJournal(harness.RunJournal):
        def begin(self, operation):  # type: ignore[no-untyped-def]
            raise harness.JournalError("cannot journal attempting")

    broken = BrokenJournal.create_exclusive(
        tmp_path, "brk", {"part": "6.1"}, name="c-brk.json"
    )
    send = Mock(return_value={"MessageId": MESSAGE_ID})
    with pytest.raises(harness.JournalError):
        harness.send_preserved_envelope(
            journal=broken,
            limiter=limiter,
            send_message=send,
            body=mock_denied_envelope(identity()),
            expected_sha256=hashlib.sha256(mock_denied_envelope(identity())).hexdigest(),
        )
    send.assert_not_called()
    assert limiter.attempts == 1


def test_observation_timeout_and_shutdown_failure(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.jump_after_send = True
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_missing_finding(**runtime.kwargs())
    assert runtime.applied_shutdown
    runtime = MissingFindingRuntime(harness, tmp_path / "shut")
    runtime.shutdown_error = RuntimeError("shutdown apply failed")
    with pytest.raises(harness.ShutdownError, match="shutdown failed"):
        harness.execute_missing_finding(**runtime.kwargs())


def test_activation_failure_still_shuts_down(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.apply_error = harness.AcceptanceError("apply failed midway")
    with pytest.raises(harness.AcceptanceError, match="apply failed midway"):
        harness.execute_missing_finding(**runtime.kwargs())
    assert runtime.applied_activation
    assert runtime.sent is False
    assert runtime.applied_shutdown


def test_pagination_deadline_failure(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = MissingFindingRuntime(harness, tmp_path)
    runtime.query_pages = [
        {
            "Items": [],
            "LastEvaluatedKey": {
                "PK": {"S": f"ACCOUNT#{runtime.spec['account']}"},
                "SK": {"S": f"FINDING#{runtime.spec['event_id']}#page"},
            },
        },
        harness.PrerequisiteError("later page failed"),
    ]
    with pytest.raises(harness.PrerequisiteError, match="later page failed"):
        harness.execute_missing_finding(**runtime.kwargs())
    assert runtime.applied_activation == []


def test_cli_rejects_combined_modes() -> None:
    harness = load_harness()
    with pytest.raises(SystemExit):
        harness.main(["--duplicate-delivery", "--missing-finding"])


def test_acceptance_helpers_reject_wrong_outcome_resources_and_logs() -> None:
    harness = load_harness()
    spec = identity()
    correlation = complete_correlation(spec)
    baseline = harness.validate_missing_finding_baseline(None, correlation, [], spec)
    send = harness.SendResult(
        kind="success",
        attempted_at="2026-09-16T01:00:00.000000Z",
        envelope_sha256="abc",
        message_id=MESSAGE_ID,
    )
    logs = [created_log(spec, MESSAGE_ID)]
    finding = complete_finding(spec)
    keys = [expected_finding_key(spec)]
    kwargs = dict(
        correlation=correlation,
        finding_keys=keys,
        logs=logs,
        send=send,
        source={"visible": 0, "in_flight": 0, "delayed": 0},
        dlq={"visible": 2, "in_flight": 0, "delayed": 0},
        dlq_baseline={"visible": 2, "in_flight": 0, "delayed": 0},
        baseline=baseline,
        spec=spec,
    )
    harness.evaluate_missing_finding_acceptance(finding=finding, **kwargs)
    with pytest.raises(harness.AcceptanceError, match="cannot_evaluate"):
        harness.evaluate_missing_finding_acceptance(
            finding=complete_finding(
                spec,
                outcome="violation",
                reason="unapproved_tuple",
                severity="medium",
            ),
            **kwargs,
        )
    with pytest.raises(harness.AcceptanceError, match="role from telemetry"):
        harness.evaluate_missing_finding_acceptance(
            finding=complete_finding(spec, observed_role_name="vautyn-spike-target-tf"),
            **kwargs,
        )
    with pytest.raises(harness.AcceptanceError, match="already_present"):
        harness.missing_finding_log_assertions(
            [created_log(spec, MESSAGE_ID, finding_status="already_present")],
            message_id=MESSAGE_ID,
            event_id=spec["event_id"],
        )
    with pytest.raises(harness.AcceptanceError, match="finding-key set"):
        harness.evaluate_missing_finding_acceptance(
            finding=finding,
            **{
                **kwargs,
                "finding_keys": keys
                + [
                    {
                        "PK": {"S": spec["finding_key"]["PK"]},
                        "SK": {"S": spec["finding_key"]["SK"] + "#extra"},
                    }
                ],
            },
        )
    harness = load_harness()
    both = harness.existing_record_baseline(
        {"finding": {"x": 1}, "correlation": {"y": 1}}
    )
    with pytest.raises(harness.BaselineConflictError, match="duplicate"):
        harness.require_first_processing(both)
    harness.require_duplicate_replay(both)
    with pytest.raises(harness.BaselineConflictError, match="already exists"):
        harness.require_missing_finding_replay(both)
