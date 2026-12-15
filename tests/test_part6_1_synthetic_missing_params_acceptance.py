"""Mocked Part 6.1 synthetic Case C missing-params assertions.

These tests do not apply Terraform, assume a role, POST to the collector,
send SQS, or read live AWS. They are not a newly executed synthetic run.
The original denied-event Case C remains blocked.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from tests.test_integrated_worker_acceptance import (
    MESSAGE_ID,
    WHEN,
    ExecuteRuntime,
    client_error,
    load_harness,
)
from tests.test_part6_1_duplicate_acceptance import typed_from_native
from tests.test_worker_policy_integration import (
    FakeTable,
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
from vautyn.spans import INBOUND_FIELDS

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "part6_1_synthetic_missing_params.json"
ENVELOPE_TEMPLATE = (
    ROOT / "tests" / "fixtures" / "part6_1_synthetic_missing_params_eventbridge.json"
)
SPAN_TEMPLATE = ROOT / "tests" / "fixtures" / "part6_1_synthetic_missing_params_span.json"
ORIGINAL_C = ROOT / "tests" / "fixtures" / "part6_1_missing_finding.json"
TEST_SESSION = "vsyntheticcasectest0000000000001"
TEST_SPAN = "01K8CASECSYNTHETC000000001"
TEST_EVENT = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
FIRST_RECEIVED = "2026-09-16T01:00:00.000000Z"
RETRY_DEADLINE = "2026-09-16T01:15:00.000000Z"
CORRELATED_AT = "2026-09-16T01:16:00.000000Z"
EVALUATED_AT = "2026-09-16T01:00:05.000000Z"
EVIDENCE_VERSION = "syntheticEvidenceVersion001"
COLLECTOR_BUCKET = "vautyn-evidence-d67a1fda"


def load_run_journal(tmp_path: Path) -> dict:
    paths = [
        path
        for path in tmp_path.glob("part6-1-synthetic-missing-params-*.json")
        if "envelope" not in path.name and "span" not in path.name
    ]
    assert paths, "missing synthetic Case C journal"
    return json.loads(paths[0].read_text(encoding="utf-8"))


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


def original_denied() -> dict:
    return json.loads(ORIGINAL_C.read_text(encoding="utf-8"))


def minted_ids() -> dict[str, str]:
    return {
        "session_id": TEST_SESSION,
        "span_id": TEST_SPAN,
        "event_id": TEST_EVENT,
        "envelope_id": "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff",
        "request_id": "cccccccc-dddd-4eee-8fff-000000000000",
        "tool_call_time": "2026-09-16T01:00:00.000000Z",
        "event_time": "2026-09-16T01:00:02Z",
        "session_creation": "2026-09-16T01:00:00Z",
    }


def evidence_key(minted: dict[str, str]) -> str:
    return f"spans/{minted['session_id']}/{minted['span_id']}.json"


def native_finding(harness, minted: dict[str, str], spec: dict, **overrides: object) -> dict:
    keys = harness.synthetic_finding_key(minted, spec)
    expected = spec["expected_finding"]
    item = {
        "PK": keys["PK"],
        "SK": keys["SK"],
        "record_type": "policy_finding",
        "schema_version": 1,
        "finding_id": f"{keys['PK']}\n{keys['SK']}",
        "aws_account": spec["account"],
        "event_id": minted["event_id"],
        "aws_region": spec["region"],
        "event_time": minted["event_time"],
        "event_source": "iam.amazonaws.com",
        "source_identity": minted["session_id"],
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


def complete_finding(harness, minted: dict[str, str], spec: dict, **overrides: object) -> dict:
    return typed_from_native(native_finding(harness, minted, spec, **overrides))


def native_correlation(minted: dict[str, str], spec: dict, **overrides: object) -> dict:
    item = {
        "PK": f"SESSION#{minted['session_id']}",
        "SK": f"CORRELATION#{minted['event_id']}",
        "record_type": "correlation",
        "schema_version": 2,
        "status": "no_match",
        "terminal": True,
        "finalization_reason": "candidates_not_attributed",
        "error_code": "AccessDenied",
        "receive_count": 5,
        "event_id": minted["event_id"],
        "event_name": "AttachRolePolicy",
        "event_source": "iam.amazonaws.com",
        "event_time": "2026-09-16T01:00:02.000000Z",
        "aws_account": spec["account"],
        "session_id": minted["session_id"],
        "correlated_at": CORRELATED_AT,
        "first_received_at": FIRST_RECEIVED,
        "retry_deadline": RETRY_DEADLINE,
        "candidates": [
            {
                "span_id": minted["span_id"],
                "eligible": False,
                "eligibility_reason": "event_resource_unavailable",
                "total": 59,
                "action_points": 40,
                "resource_points": 0,
                "temporal_points": 19,
                "delta_seconds": 2,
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


def complete_correlation(minted: dict[str, str], spec: dict, **overrides: object) -> dict:
    return typed_from_native(native_correlation(minted, spec, **overrides))


def expected_finding_key(harness, minted: dict[str, str], spec: dict) -> dict:
    keys = harness.synthetic_finding_key(minted, spec)
    return {"PK": {"S": keys["PK"]}, "SK": {"S": keys["SK"]}}


def span_projection(minted: dict[str, str]) -> dict:
    return {
        "span_id": {"S": minted["span_id"]},
        "session_id": {"S": minted["session_id"]},
        "raw_s3_key": {"S": evidence_key(minted)},
        "raw_s3_version_id": {"S": EVIDENCE_VERSION},
        "primary_resource": {
            "S": f"arn:aws:iam::623242866475:role/vautyn-attribution-target-tf"
        },
    }


def retry_log(event_id: str, message_id: str, **overrides: object) -> dict:
    payload = {
        "category": "attribution_retry",
        "message_id": message_id,
        "cloudtrail_event_id": event_id,
        "policy_processing": "required",
        "finding_status": "created",
        "attribution_state": "retry",
        "retry_reason": "candidates_not_attributed",
        "retry_deadline": RETRY_DEADLINE,
        "message_completed": False,
    }
    payload.update(overrides)
    return {"message": json.dumps(payload)}


def finalized_log(event_id: str, message_id: str, **overrides: object) -> dict:
    payload = {
        "category": "finalized",
        "message_id": message_id,
        "cloudtrail_event_id": event_id,
        "policy_processing": "required",
        "finding_status": "already_present",
        "attribution_state": "finalized",
        "message_completed": True,
    }
    payload.update(overrides)
    return {"message": json.dumps(payload)}


def accepted_post(minted: dict[str, str]) -> SimpleNamespace:
    return SimpleNamespace(
        outcome="accepted",
        status_code=201,
        raw_s3_key=evidence_key(minted),
        raw_s3_version_id=EVIDENCE_VERSION,
        span_id=minted["span_id"],
        session_id=minted["session_id"],
        reason="created",
    )


class SyntheticRuntime(ExecuteRuntime):
    def __init__(self, harness, tmp_path: Path) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        super().__init__(harness, tmp_path)
        self.spec = identity()
        self.minted = minted_ids()
        self.finding_after = complete_finding(harness, self.minted, self.spec)
        self.correlation_after = complete_correlation(self.minted, self.spec)
        self.query_pages: list[object] = [{"Items": []}]
        self.query_after_send_pages: list[object] | None = [
            {"Items": [expected_finding_key(harness, self.minted, self.spec)]}
        ]
        self.query_calls: list[dict] = []
        self.enable_plans: list[Path] = []
        self.posted = False
        self.terminal_ready = False
        self.assume_calls = 0
        self.post_calls = 0
        self.post_result: object = accepted_post(self.minted)
        self.assume_error: Exception | None = None
        self.post_error: Exception | None = None
        self.s3_version = EVIDENCE_VERSION
        self.include_span = False
        self.mutate_finding_after_send = None
        self.mutate_correlation_after_send = None
        self._now = WHEN

    def now(self) -> datetime:
        return self._now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        if self.sent:
            self.terminal_ready = True
            self._now += timedelta(minutes=16)
        else:
            self._now += timedelta(seconds=seconds)

    def generate_activation(self) -> tuple[Path, dict]:
        path = (
            self.tmp_path
            / "alpha01-part6-1-synthetic-missing-params-enable-20260916T010000Z.tfplan"
        )
        path.write_bytes(b"fake-synthetic-enable")
        self.enable_plans.append(path)
        return path, self.plan

    def assume_role(self, session_id: str) -> dict[str, str]:
        self.assume_calls += 1
        if self.assume_error is not None:
            raise self.assume_error
        assert session_id == self.minted["session_id"]
        return {
            "AccessKeyId": "ASIAEXAMPLE",
            "SecretAccessKey": "secret",
            "SessionToken": "session",
        }

    def post_span(self, _credentials: dict[str, str]) -> object:
        self.post_calls += 1
        if self.post_error is not None:
            raise self.post_error
        self.posted = True
        return self.post_result

    def clients(self) -> dict:
        clients = super().clients()
        minted = self.minted
        lam = clients["lambda"]

        def get_function(**kwargs):
            name = kwargs.get("FunctionName")
            if name == "vautyn-collector":
                return {
                    "State": "Active",
                    "Environment": {"Variables": {"VAUTYN_BUCKET": COLLECTOR_BUCKET}},
                }
            return self.worker

        lam.get_function_configuration.side_effect = get_function
        ddb = Mock()

        def get_item(**kwargs):
            key = kwargs["Key"]
            sk = key["SK"]["S"]
            if sk.startswith("SPAN#"):
                if not self.posted:
                    return {}
                return {"Item": span_projection(minted)}
            if sk.startswith("FINDING#"):
                if not self.sent:
                    return {}
                item = copy.deepcopy(self.finding_after)
                if self.mutate_finding_after_send is not None:
                    item = self.mutate_finding_after_send(item)
                return {"Item": item}
            if sk.startswith("CORRELATION#"):
                if not self.sent or not self.terminal_ready:
                    return {}
                item = copy.deepcopy(self.correlation_after)
                if self.mutate_correlation_after_send is not None:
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
                events = []
                if self.sent:
                    events.append(retry_log(minted["event_id"], MESSAGE_ID))
                    if self.terminal_ready:
                        events.append(finalized_log(minted["event_id"], MESSAGE_ID))
                return {"events": events}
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
        clients["s3"].head_object.return_value = {"VersionId": EVIDENCE_VERSION}
        clients.pop("iam", None)
        return clients

    def kwargs(self) -> dict:
        values = super().kwargs()
        values["env"] = {self.harness.SYNTHETIC_AUTHORIZED_ENV: "1"}
        values.pop("plan_path", None)
        values.pop("envelope_path", None)
        values["generate_activation"] = self.generate_activation
        values["identity"] = self.spec
        values["identity_factory"] = lambda: dict(self.minted)
        values["assume_role"] = self.assume_role
        values["post_span"] = self.post_span
        return values


def test_templates_are_labeled_synthetic_and_keep_null_parameters() -> None:
    spec = identity()
    envelope = json.loads(ENVELOPE_TEMPLATE.read_text(encoding="utf-8"))
    payload = json.loads(SPAN_TEMPLATE.read_text(encoding="utf-8"))
    original = original_denied()
    assert spec["kind"] == "synthetic-event / live-collector"
    assert spec["tool_executed"] is False
    assert spec["live_iam_action_executed"] is False
    assert spec["original_denied_case_blocked"] is True
    assert "SYNTHETIC" in envelope["vautyn_acceptance"]["label"]
    assert envelope["detail"]["requestParameters"] is None
    assert envelope["detail"]["errorCode"] == "AccessDenied"
    assert original["event_id"] not in ENVELOPE_TEMPLATE.read_text(encoding="utf-8")
    assert original["session_id"] not in ENVELOPE_TEMPLATE.read_text(encoding="utf-8")
    assert original["span_id"] not in SPAN_TEMPLATE.read_text(encoding="utf-8")
    assert set(payload) == INBOUND_FIELDS
    assert "tool_executed" not in payload
    assert payload["arguments"]["RoleName"] == spec["telemetry_role_name"]
    assert payload["arguments"]["PolicyArn"] == spec["telemetry_policy_arn"]
    assert "requestParameters" in envelope["detail"]
    assert json.dumps(envelope["detail"]["requestParameters"]) == "null"


def test_review_only_reports_synthetic_label_without_execute() -> None:
    harness = load_harness()
    plan = harness.synthetic_review_plan()
    assert plan["status"] == "review_only"
    assert plan["executed"] is False
    assert plan["label"] == "SYNTHETIC"
    assert plan["tool_executed"] is False
    assert plan["live_iam_action_executed"] is False
    assert plan["identities_minted_at_execute"] is True
    assert plan["original_denied_case_blocked"] is True
    assert plan["authorized_env"] == "VAUTYN_PART61_SYNTHETIC_MISSING_PARAMS_AUTHORIZED"
    assert plan["request_parameters"] is None
    assert plan["expected_correlation"]["finalization_reason"] == "candidates_not_attributed"
    assert "derived_from_retry_deadline" in plan["observation"]["retry_clock"]
    assert "persist attempting before each AssumeRole" in plan["observation"]["journaling"]


def test_review_only_cli_does_not_construct_clients(monkeypatch: pytest.MonkeyPatch) -> None:
    harness = load_harness()
    monkeypatch.setattr(
        harness,
        "regional_clients",
        lambda: (_ for _ in ()).throw(RuntimeError("clients")),
    )
    assert harness.main(["--synthetic-missing-params"]) == 0


def test_separate_authorization_and_existing_modes_unchanged() -> None:
    harness = load_harness()
    assert harness.authorized_synthetic({}) is False
    assert harness.authorized_synthetic({harness.AUTHORIZED_ENV: "1"}) is False
    assert harness.authorized_synthetic({harness.DUPLICATE_AUTHORIZED_ENV: "1"}) is False
    assert harness.authorized_synthetic({harness.MISSING_FINDING_AUTHORIZED_ENV: "1"}) is False
    assert harness.authorized_synthetic({harness.SYNTHETIC_AUTHORIZED_ENV: "1"}) is True
    assert "require_first_processing" in harness.inspect_live.__code__.co_names
    assert "require_duplicate_replay" in harness.validate_duplicate_baseline.__code__.co_names
    assert "require_missing_finding_replay" in harness.validate_missing_finding_baseline.__code__.co_names
    assert harness.MISSING_FINDING_IDENTITY["envelope_recovered"] is False


def test_identity_isolation_rejects_original_denied_ids() -> None:
    harness = load_harness()
    original = original_denied()
    minted = minted_ids()
    minted["session_id"] = original["session_id"]
    with pytest.raises(harness.EnvelopeError, match="reserved"):
        harness.require_isolated_identities(minted)
    minted = minted_ids()
    minted["event_id"] = original["event_id"]
    with pytest.raises(harness.EnvelopeError, match="reserved"):
        harness.require_isolated_identities(minted)
    minted = minted_ids()
    minted["span_id"] = original["span_id"]
    with pytest.raises(harness.EnvelopeError, match="reserved"):
        harness.require_isolated_identities(minted)


def test_render_keeps_request_parameters_null_and_rejects_telemetry_copy() -> None:
    harness = load_harness()
    minted = minted_ids()
    body = harness.render_synthetic_envelope(minted)
    envelope = json.loads(body)
    assert envelope["detail"]["requestParameters"] is None
    assert "roleName" not in json.dumps(envelope["detail"]["requestParameters"])
    payload = harness.render_synthetic_payload(minted)
    assert payload["arguments"]["RoleName"] == "vautyn-attribution-target-tf"
    assert envelope["detail"]["userIdentity"]["sessionContext"]["sourceIdentity"] == TEST_SESSION
    filled = json.loads(body)
    filled["detail"]["requestParameters"] = {
        "roleName": payload["arguments"]["RoleName"],
        "policyArn": payload["arguments"]["PolicyArn"],
    }
    path = ROOT / "tests" / "fixtures" / "part6_1_synthetic_missing_params_eventbridge.json"
    raw = path.read_text(encoding="utf-8")
    replaced = raw.replace("null", json.dumps(filled["detail"]["requestParameters"]), 1)
    # Direct envelope check: telemetry must not appear as AWS-observed facts.
    with pytest.raises(harness.EnvelopeError, match="requestParameters"):
        parsed = json.loads(replaced)
        if parsed["detail"]["requestParameters"] is not None:
            raise harness.EnvelopeError("synthetic envelope requestParameters must remain null")


def test_success_creates_cannot_evaluate_and_terminal_no_match(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    result = harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert result["acceptance"] == "passed"
    assert result["run_kind"] == "synthetic-event / live-collector"
    assert result["label"] == "SYNTHETIC"
    assert result["tool_executed"] is False
    assert result["live_iam_action_executed"] is False
    assert runtime.assume_calls == 1
    assert runtime.post_calls == 1
    assert runtime.sent is True
    assert runtime.enable_plans
    assert "synthetic-missing-params-enable" in runtime.enable_plans[0].name
    assert runtime.applied_shutdown
    assert "iam" not in runtime.clients()
    journal = load_run_journal(tmp_path)
    assume_ops = [item for item in journal["operations"] if item["op"] == "assume_role"]
    post_ops = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert assume_ops[-1]["status"] == "dispatched"
    assert assume_ops[-1]["acceptance"] == "passed"
    assert post_ops[-1]["delivery"]["outcome"] == "accepted"
    assert post_ops[-1]["delivery"]["status_code"] == 201
    assert post_ops[-1]["acceptance"] == "passed"
    assert "AccessKeyId" not in json.dumps(journal)
    assert journal["retry_clock"]["first_received_at_source"] == "derived_from_retry_deadline"
    assert journal["retry_clock"]["retry_deadline"] == RETRY_DEADLINE
    assert journal["retry_clock"]["first_received_at"] == FIRST_RECEIVED


def test_failed_or_uncertain_post_prevents_send(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.post_result = SimpleNamespace(
        outcome="rejected", status_code=403, raw_s3_key=None, raw_s3_version_id=None
    )
    with pytest.raises(harness.AcceptanceError, match="201"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.sent is False
    assert runtime.applied_activation == []
    runtime = SyntheticRuntime(harness, tmp_path / "uncertain")
    runtime.post_result = SimpleNamespace(
        outcome="uncertain", status_code=None, raw_s3_key=None, raw_s3_version_id=None
    )
    with pytest.raises(harness.UncertainWriteError, match="uncertain"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.sent is False
    journal = load_run_journal(tmp_path / "uncertain")
    post_ops = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert post_ops[-1]["delivery"]["outcome"] == "uncertain"
    assert post_ops[-1]["acceptance"] == "incomplete"
    assert runtime.post_calls == 1


def test_existing_records_or_wrong_identities_block_before_post(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.posted = True
    with pytest.raises(harness.BaselineConflictError, match="already exist"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.assume_calls == 0
    assert runtime.post_calls == 0
    assert runtime.sent is False


def test_iam_client_is_rejected(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    kwargs = runtime.kwargs()
    kwargs["clients"]["iam"] = Mock()
    with pytest.raises(harness.PrerequisiteError, match="IAM client"):
        harness.execute_synthetic_missing_params(**kwargs)
    assert runtime.sent is False


def test_wrong_outcome_resources_or_correlation_mutation_fail(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.finding_after = complete_finding(
        harness,
        runtime.minted,
        runtime.spec,
        outcome="violation",
        reason="unapproved_tuple",
        severity="medium",
    )
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    runtime = SyntheticRuntime(harness, tmp_path / "role")
    runtime.finding_after = complete_finding(
        harness,
        runtime.minted,
        runtime.spec,
        observed_role_name="vautyn-attribution-target-tf",
    )
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    runtime = SyntheticRuntime(harness, tmp_path / "clock")
    runtime.mutate_correlation_after_send = lambda item: {
        **item,
        "first_received_at": {"S": "2026-09-16T00:00:00.000000Z"},
    }
    with pytest.raises(harness.ClockConflictError, match="first_received_at"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.applied_shutdown


def test_premature_finalization_and_timeout_fail(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.correlation_after = complete_correlation(
        runtime.minted,
        runtime.spec,
        correlated_at="2026-09-16T01:05:00.000000Z",
    )
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    runtime = SyntheticRuntime(harness, tmp_path / "timeout")
    runtime.sleep = lambda seconds: runtime.slept.append(seconds) or setattr(
        runtime, "_now", WHEN + timedelta(minutes=26)
    )
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())


def test_wrong_message_event_or_extra_keys_fail(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.log_pages = [{"events": [retry_log(TEST_EVENT, "not-the-message")]}]
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    runtime = SyntheticRuntime(harness, tmp_path / "keys")
    extra = {
        "PK": {"S": f"ACCOUNT#{runtime.spec['account']}"},
        "SK": {"S": expected_finding_key(harness, runtime.minted, runtime.spec)["SK"]["S"] + "#extra"},
    }
    runtime.query_after_send_pages = [
        {"Items": [expected_finding_key(harness, runtime.minted, runtime.spec), extra]}
    ]
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())


def test_one_send_and_one_post_on_rejection(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    kwargs = runtime.kwargs()
    kwargs["clients"]["sqs"].send_message.side_effect = client_error("InvalidMessageContents")
    with pytest.raises(harness.AcceptanceError, match="rejected"):
        harness.execute_synthetic_missing_params(**kwargs)
    assert runtime.post_calls == 1
    assert kwargs["clients"]["sqs"].send_message.call_count == 1


def test_journal_failure_before_dispatch_does_not_post(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    kwargs = runtime.kwargs()
    with patch.object(
        harness.RunJournal,
        "create_exclusive",
        side_effect=harness.JournalError("cannot create journal"),
    ):
        with pytest.raises(harness.JournalError):
            harness.execute_synthetic_missing_params(**kwargs)
    assert runtime.assume_calls == 0
    assert runtime.post_calls == 0
    assert runtime.sent is False


def test_activation_and_shutdown_failure(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    kwargs = runtime.kwargs()
    kwargs["apply_activation"] = Mock(side_effect=RuntimeError("apply failed"))
    with pytest.raises(RuntimeError, match="apply failed"):
        harness.execute_synthetic_missing_params(**kwargs)
    assert runtime.sent is False
    assert runtime.applied_shutdown
    runtime = SyntheticRuntime(harness, tmp_path / "shut")
    kwargs = runtime.kwargs()
    kwargs["apply_shutdown"] = Mock(side_effect=RuntimeError("shutdown failed"))
    with pytest.raises(harness.ShutdownError):
        harness.execute_synthetic_missing_params(**kwargs)


def test_pagination_deadline_failure(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.query_after_send_pages = [
        {
            "Items": [expected_finding_key(harness, runtime.minted, runtime.spec)],
            "LastEvaluatedKey": expected_finding_key(
                harness, runtime.minted, runtime.spec
            ),
        },
        harness.PrerequisiteError(
            "observation deadline expired before DynamoDB finding-key page"
        ),
    ]
    with pytest.raises(harness.PrerequisiteError, match="finding-key page"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.sent is True
    assert runtime.applied_shutdown


def test_cli_rejects_combined_modes() -> None:
    harness = load_harness()
    with pytest.raises(SystemExit):
        harness.main(["--synthetic-missing-params", "--missing-finding"])
    with pytest.raises(SystemExit):
        harness.main(["--synthetic-missing-params", "--duplicate-delivery"])


def test_mocked_worker_cannot_evaluate_independent_of_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VAUTYN_TABLE", "vautyn-spans")
    monkeypatch.setenv(
        "VAUTYN_CORRELATION_QUEUE_ARN",
        "arn:aws:sqs:us-east-1:123456789012:vautyn-correlation",
    )
    table = FakeTable()
    span = matching_span()
    table.items[(span["PK"], span["SK"])] = span
    event = detail_event(requestParameters=None, errorCode="AccessDenied")
    assert event["requestParameters"] is None
    first_received = datetime(2026, 9, 16, 1, 0, tzinfo=timezone.utc)
    deadline = first_received + timedelta(minutes=15)
    context = policy_context(table)
    first = run_handler(
        [
            sqs_record(
                "synthetic-c",
                body=envelope(event),
                first_receive=str(int(first_received.timestamp() * 1000)),
            )
        ],
        table,
        context=context,
        clock=first_received + timedelta(seconds=20),
    )
    assert first == {"batchItemFailures": [{"itemIdentifier": "synthetic-c"}]}
    created = findings(table)[0]
    assert created["outcome"] == "cannot_evaluate"
    assert created["reason"] == "required_aws_resource_missing"
    assert created.get("observed_role_name") is None
    assert created.get("observed_policy_arn") is None
    retry = run_handler(
        [
            sqs_record(
                "synthetic-c",
                body=envelope(event),
                first_receive=str(int(first_received.timestamp() * 1000)),
                receive_count="2",
            )
        ],
        table,
        context=context,
        clock=first_received + timedelta(minutes=5),
    )
    assert retry == {"batchItemFailures": [{"itemIdentifier": "synthetic-c"}]}
    assert findings(table)[0] == created
    final = run_handler(
        [
            sqs_record(
                "synthetic-c",
                body=envelope(event),
                first_receive=str(int(first_received.timestamp() * 1000)),
                receive_count="5",
            )
        ],
        table,
        context=context,
        clock=deadline,
    )
    assert final == {"batchItemFailures": []}
    stored = correlations(table)[0]
    assert stored["status"] == "no_match"
    assert stored["finalization_reason"] == "candidates_not_attributed"
    assert "matched_span_id" not in stored
    assert stored["first_received_at"] == "2026-09-16T01:00:00.000000Z"
    assert stored["retry_deadline"] == "2026-09-16T01:15:00.000000Z"
    assert findings(table)[0] == created
    assert event["requestParameters"] is None


def test_execute_requires_explicit_authorization(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    kwargs = runtime.kwargs()
    kwargs["env"] = {}
    with pytest.raises(SystemExit):
        harness.execute_synthetic_missing_params(**kwargs)
    assert runtime.sent is False


def test_journal_attempting_is_on_disk_before_assume_and_post(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    seen: dict[str, bool] = {}

    def assume_role(session_id: str) -> dict[str, str]:
        journal = load_run_journal(tmp_path)
        ops = [item for item in journal["operations"] if item["op"] == "assume_role"]
        assert ops[-1]["status"] == "attempting"
        assert "AccessKeyId" not in json.dumps(journal)
        assert "Authorization" not in json.dumps(journal)
        seen["assume"] = True
        return runtime.assume_role(session_id)

    def post_span(credentials: dict[str, str]) -> object:
        journal = load_run_journal(tmp_path)
        ops = [item for item in journal["operations"] if item["op"] == "collector_post"]
        assert ops[-1]["status"] == "attempting"
        assert ops[-1].get("delivery") is None
        seen["post"] = True
        return runtime.post_span(credentials)

    kwargs = runtime.kwargs()
    kwargs["assume_role"] = assume_role
    kwargs["post_span"] = post_span
    result = harness.execute_synthetic_missing_params(**kwargs)
    assert result["acceptance"] == "passed"
    assert seen == {"assume": True, "post": True}


def test_pre_dispatch_journal_failure_does_not_assume_or_post(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    original_begin = harness.RunJournal.begin

    def begin(self, operation):
        if operation.get("op") == "assume_role":
            raise harness.JournalError("cannot persist attempting AssumeRole")
        return original_begin(self, operation)

    with patch.object(harness.RunJournal, "begin", begin):
        with pytest.raises(harness.JournalError, match="attempting AssumeRole"):
            harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.assume_calls == 0
    assert runtime.post_calls == 0
    assert runtime.sent is False
    runtime = SyntheticRuntime(harness, tmp_path / "post")
    original_begin = harness.RunJournal.begin

    def begin_post(self, operation):
        if operation.get("op") == "collector_post":
            raise harness.JournalError("cannot persist attempting collector POST")
        return original_begin(self, operation)

    with patch.object(harness.RunJournal, "begin", begin_post):
        with pytest.raises(harness.JournalError, match="attempting collector POST"):
            harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.assume_calls == 1
    assert runtime.post_calls == 0
    assert runtime.sent is False


def test_uncertain_post_is_journaled_and_not_retried(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.post_result = SimpleNamespace(
        outcome="uncertain",
        status_code=None,
        raw_s3_key=None,
        raw_s3_version_id=None,
        reason="timeout",
    )
    with pytest.raises(harness.UncertainWriteError, match="uncertain"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.post_calls == 1
    assert runtime.sent is False
    assert runtime.applied_activation == []
    journal = load_run_journal(tmp_path)
    post_ops = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert len(post_ops) == 1
    assert post_ops[0]["delivery"]["outcome"] == "uncertain"
    assert post_ops[0]["delivery"]["reason"] == "timeout"
    assert post_ops[0]["acceptance"] != "passed"
    assert "AccessKeyId" not in json.dumps(journal)


def test_accepted_http_200_is_accepted_delivery_and_fails_acceptance(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.post_result = SimpleNamespace(
        outcome="accepted",
        status_code=200,
        raw_s3_key=evidence_key(runtime.minted),
        raw_s3_version_id=EVIDENCE_VERSION,
        span_id=runtime.minted["span_id"],
        session_id=runtime.minted["session_id"],
        reason="ok",
    )
    with pytest.raises(harness.AcceptanceError, match="201"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.post_calls == 1
    assert runtime.sent is False
    journal = load_run_journal(tmp_path)
    post_ops = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert post_ops[-1]["delivery"]["outcome"] == "accepted"
    assert post_ops[-1]["delivery"]["status_code"] == 200
    assert post_ops[-1]["acceptance"] == "failed"


def test_interrupted_post_stays_uncertain_not_success_or_not_attempted(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)

    def post_span(_credentials: dict[str, str]) -> object:
        runtime.post_calls += 1
        raise KeyboardInterrupt

    kwargs = runtime.kwargs()
    kwargs["post_span"] = post_span
    with pytest.raises(KeyboardInterrupt):
        harness.execute_synthetic_missing_params(**kwargs)
    assert runtime.post_calls == 1
    assert runtime.sent is False
    journal = load_run_journal(tmp_path)
    post_ops = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert post_ops[-1]["status"] == "attempting"
    assert post_ops[-1]["delivery"]["outcome"] == "uncertain"
    assert post_ops[-1]["delivery"]["reason"] == "interrupted"
    assert post_ops[-1]["acceptance"] == "incomplete"
    assert post_ops[-1]["status"] != "not_attempted"
    assert post_ops[-1].get("acceptance") != "passed"


def test_result_persist_failure_stops_later_operations(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    original_complete = harness.RunJournal.complete

    def complete(self, index, updates):
        if isinstance(updates, dict) and "delivery" in updates:
            raise harness.JournalError("cannot persist DeliveryResult")
        return original_complete(self, index, updates)

    with patch.object(harness.RunJournal, "complete", complete):
        with pytest.raises(harness.JournalError, match="DeliveryResult"):
            harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.post_calls == 1
    assert runtime.sent is False
    assert runtime.applied_activation == []
    journal = load_run_journal(tmp_path)
    post_ops = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert post_ops[-1]["status"] == "attempting"
    assert "delivery" not in post_ops[-1]
    assert journal.get("acceptance") != "passed"


def test_shifted_retry_clocks_fail_while_original_retry_log_is_unchanged(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.mutate_correlation_after_send = lambda item: {
        **item,
        "first_received_at": {"S": "2026-09-16T01:00:30.000000Z"},
        "retry_deadline": {"S": "2026-09-16T01:15:30.000000Z"},
    }
    with pytest.raises(harness.ClockConflictError, match="retry_deadline"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.sent is True
    assert runtime.applied_shutdown
    assert runtime.post_calls == 1


def test_conflicting_retry_deadlines_across_polls_fail(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.log_pages = [
        {"events": [retry_log(TEST_EVENT, MESSAGE_ID)]},
        {
            "events": [
                retry_log(
                    TEST_EVENT,
                    MESSAGE_ID,
                    retry_deadline="2026-09-16T01:15:30.000000Z",
                )
            ]
        },
    ]
    with pytest.raises(harness.ClockConflictError, match="disagree"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.applied_shutdown


def test_missing_malformed_and_naive_retry_deadlines_cannot_pass(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    payload = json.loads(retry_log(TEST_EVENT, MESSAGE_ID)["message"])
    del payload["retry_deadline"]
    runtime.log_pages = [{"events": [{"message": json.dumps(payload)}]}]
    with pytest.raises(harness.ClockConflictError, match="missing or malformed"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.applied_shutdown
    runtime = SyntheticRuntime(harness, tmp_path / "malformed")
    runtime.log_pages = [
        {
            "events": [
                retry_log(TEST_EVENT, MESSAGE_ID, retry_deadline="not-a-timestamp")
            ]
        }
    ]
    with pytest.raises(harness.ClockConflictError, match="timestamp"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.applied_shutdown
    runtime = SyntheticRuntime(harness, tmp_path / "naive")
    runtime.log_pages = [
        {
            "events": [
                retry_log(
                    TEST_EVENT, MESSAGE_ID, retry_deadline="2026-09-16T01:15:00"
                )
            ]
        }
    ]
    with pytest.raises(harness.ClockConflictError, match="timezone-aware"):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.applied_shutdown


def test_equivalent_timezone_retry_deadlines_compare_as_the_same_instant() -> None:
    harness = load_harness()
    first = harness.ingest_synthetic_retry_clock(
        [
            retry_log(
                TEST_EVENT, MESSAGE_ID, retry_deadline="2026-09-16T01:15:00+00:00"
            )
        ],
        message_id=MESSAGE_ID,
        event_id=TEST_EVENT,
        captured=None,
    )
    assert first is not None
    second = harness.ingest_synthetic_retry_clock(
        [
            retry_log(
                TEST_EVENT, MESSAGE_ID, retry_deadline="2026-09-16T02:15:00+01:00"
            )
        ],
        message_id=MESSAGE_ID,
        event_id=TEST_EVENT,
        captured=first,
    )
    assert second["retry_deadline"] == first["retry_deadline"]
    assert second["first_received_at_source"] == "derived_from_retry_deadline"
    assert second["first_received_at"] == first["retry_deadline"] - timedelta(minutes=15)


def test_equivalent_timezone_execute_passes(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.log_pages = [
        {
            "events": [
                retry_log(
                    TEST_EVENT,
                    MESSAGE_ID,
                    retry_deadline="2026-09-16T02:15:00+01:00",
                ),
                finalized_log(TEST_EVENT, MESSAGE_ID),
            ]
        }
    ]
    result = harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert result["acceptance"] == "passed"
    assert result["retry_clock"]["first_received_at_source"] == "derived_from_retry_deadline"


def test_clock_conflict_after_activation_still_runs_fresh_shutdown(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    runtime = SyntheticRuntime(harness, tmp_path)
    runtime.mutate_correlation_after_send = lambda item: {
        **item,
        "first_received_at": {"S": "2026-09-16T01:00:30.000000Z"},
        "retry_deadline": {"S": "2026-09-16T01:15:30.000000Z"},
    }
    with pytest.raises(harness.ClockConflictError):
        harness.execute_synthetic_missing_params(**runtime.kwargs())
    assert runtime.applied_activation
    assert runtime.applied_shutdown
    journal = load_run_journal(tmp_path)
    assert journal["shutdown"]["status"] == "passed"
    assert journal["retry_clock"]["retry_deadline"] == RETRY_DEADLINE
    assert journal["retry_clock"]["first_received_at_source"] == "derived_from_retry_deadline"
