"""Mocked Part 6.1 Case B wrong-policy assertions.

These tests do not apply Terraform, AssumeRole, POST to the collector,
call AttachRolePolicy, send SQS, invoke Lambda, or read live AWS. They
are not a newly executed Case B run.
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
from botocore.exceptions import ClientError

from tests.test_integrated_worker_acceptance import (
    MESSAGE_ID,
    WHEN,
    ExecuteRuntime,
    disable_plan,
    enable_with_worker,
    load_harness,
)
from tests.test_part6_1_duplicate_acceptance import typed_from_native
from tests.test_validate_case_b_iam_plan import (
    create_policy,
    update_attach,
)
from scripts.validate_case_b_iam_plan import (
    ATTACH_ADDRESS,
    POLICY_ADDRESS,
    CaseBPlanError,
)
from vautyn.policy_finding import (
    compute_semantic_digest,
    finding_partition_key,
    finding_sort_key,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "part6_1_wrong_policy.json"
TEMPLATE = ROOT / "tests" / "fixtures" / "part6_1_wrong_policy_eventbridge.json"
EVALUATED_AT = "2026-09-16T01:00:05.000000Z"
TEST_SESSION = "vcasebwrongpolicy000000000000001"
TEST_SPAN = "01CASEBWRONGPOLICYSPAN0000001"
TEST_EVENT = "cbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
TEST_REQUEST = "dbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
TEST_ENVELOPE = "ebbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
BOUNDARY_DIGEST = "82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7"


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
        "VAUTYN_INDEPENDENT_AGENT_LIVE_AUTHORIZED",
    ):
        monkeypatch.delenv(name, raising=False)


def identity() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def minted() -> dict[str, str]:
    return {
        "session_id": TEST_SESSION,
        "span_id": TEST_SPAN,
        "event_id": TEST_EVENT,
        "request_id": TEST_REQUEST,
        "envelope_id": TEST_ENVELOPE,
        "event_time": "2026-09-16T01:00:02Z",
        "session_creation": "2026-09-16T01:00:00Z",
    }


def finding_keys_for(event_id: str) -> dict[str, str]:
    return {
        "PK": f"ACCOUNT#623242866475",
        "SK": finding_sort_key(
            event_id=event_id,
            aws_region="us-east-1",
            rule_id="VAUTYN-IAM-001",
            rule_version=1,
            boundary_version=1,
            boundary_digest=BOUNDARY_DIGEST,
        ),
    }


def mock_envelope(spec: dict, **detail_overrides: object) -> bytes:
    ids = minted()
    raw = TEMPLATE.read_text(encoding="utf-8")
    for key, value in ids.items():
        raw = raw.replace(f"__{key.upper()}__", value)
    payload = json.loads(raw)
    detail = payload["detail"]
    detail.update(detail_overrides)
    payload["detail"] = detail
    payload["account"] = spec["account"]
    payload["region"] = spec["region"]
    payload["id"] = ids["envelope_id"]
    payload["time"] = ids["event_time"]
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def recovered_spec(path: Path, body: bytes, **overrides: object) -> dict:
    spec = identity()
    ids = minted()
    keys = finding_keys_for(ids["event_id"])
    spec.update(
        {
            "envelope_recovered": True,
            "iam_ready": True,
            "live_execute_blocked": False,
            "envelope_path": str(path),
            "envelope_bytes": len(body),
            "envelope_sha256": hashlib.sha256(body).hexdigest(),
            "event_id": ids["event_id"],
            "request_id": ids["request_id"],
            "event_time": ids["event_time"],
            "session_id": ids["session_id"],
            "span_id": ids["span_id"],
            "finding_key": keys,
            "correlation_key": {
                "PK": f"SESSION#{ids['session_id']}",
                "SK": f"CORRELATION#{ids['event_id']}",
            },
            "span_key": {
                "PK": f"SESSION#{ids['session_id']}",
                "SK": f"SPAN#{ids['span_id']}",
            },
            "evidence": {
                "bucket": "vautyn-evidence-d67a1fda",
                "raw_s3_key": f"spans/{ids['session_id']}/{ids['span_id']}.json",
                "raw_s3_version_id": "case-b-test-version",
            },
        }
    )
    spec.update(overrides)
    return spec


def native_complete_finding(spec: dict, **overrides: object) -> dict:
    expected = spec["expected_finding"]
    pk = spec["finding_key"]["PK"]
    sk = spec["finding_key"]["SK"]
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
        "observed_role_name": spec["role_name"],
        "observed_policy_arn": spec["policy_arn"],
        "outcome": expected["outcome"],
        "reason": expected["reason"],
        "severity": expected["severity"],
        "rule_id": expected["rule_id"],
        "rule_version": expected["rule_version"],
        "boundary_considered": True,
        "boundary_applicable": True,
        "considered_agent_id": expected["considered_agent_id"],
        "considered_boundary_version": expected["considered_boundary_version"],
        "considered_boundary_digest": expected["considered_boundary_digest"],
        "agent_id": expected["agent_id"],
        "missing_evidence": [],
        "unsupported_evidence": [],
        "malformed_evidence": [],
        "evaluated_at": EVALUATED_AT,
    }
    item.update(overrides)
    item["PK"] = finding_partition_key(item["aws_account"])
    item["SK"] = finding_sort_key(
        event_id=item["event_id"],
        aws_region=item.get("aws_region"),
        rule_id=item["rule_id"],
        rule_version=item["rule_version"],
        boundary_version=item["considered_boundary_version"],
        boundary_digest=item["considered_boundary_digest"],
    )
    item["finding_id"] = f'{item["PK"]}\n{item["SK"]}'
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


def native_complete_correlation(spec: dict, **overrides: object) -> dict:
    item = {
        "PK": spec["correlation_key"]["PK"],
        "SK": spec["correlation_key"]["SK"],
        "record_type": "correlation",
        "schema_version": 2,
        "status": "match",
        "terminal": True,
        "receive_count": 1,
        "event_id": spec["event_id"],
        "event_name": "AttachRolePolicy",
        "event_source": "iam.amazonaws.com",
        "event_time": spec["event_time"],
        "aws_account": spec["account"],
        "session_id": spec["session_id"],
        "correlated_at": "2026-09-16T01:00:06.000000Z",
        "first_received_at": "2026-09-16T01:00:04.000000Z",
        "retry_deadline": "2026-09-16T01:15:04.000000Z",
        "matched_span_id": spec["span_id"],
        "candidates": [
            {
                "span_id": spec["span_id"],
                "eligible": True,
                "eligibility_reason": None,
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


def expected_finding_key(spec: dict) -> dict:
    return {
        "PK": {"S": spec["finding_key"]["PK"]},
        "SK": {"S": spec["finding_key"]["SK"]},
    }


def created_log(spec: dict, message_id: str, **overrides: object) -> dict:
    payload = {
        "category": "finalized",
        "message_id": message_id,
        "cloudtrail_event_id": spec["event_id"],
        "policy_processing": "required",
        "finding_status": "created",
        "attribution_state": "finalized",
        "message_completed": True,
    }
    payload.update(overrides)
    return {"message": json.dumps(payload)}


def preserved_case_b_iam_resources() -> list[dict]:
    policy_after = create_policy()["change"]["after"]
    attach_after = update_attach()["change"]["after"]
    return [
        {"address": POLICY_ADDRESS, "values": policy_after},
        {"address": ATTACH_ADDRESS, "values": attach_after},
    ]


def preserved_case_b_iam_changes() -> list[dict]:
    policy_after = create_policy()["change"]["after"]
    attach_after = update_attach()["change"]["after"]
    return [
        {
            "address": POLICY_ADDRESS,
            "change": {
                "actions": ["no-op"],
                "before": policy_after,
                "after": policy_after,
            },
        },
        {
            "address": ATTACH_ADDRESS,
            "change": {
                "actions": ["no-op"],
                "before": attach_after,
                "after": attach_after,
            },
        },
    ]


def with_preserved_case_b_iam(plan: dict) -> dict:
    payload = copy.deepcopy(plan)
    payload["resource_changes"].extend(preserved_case_b_iam_changes())
    payload["planned_values"]["root_module"]["resources"].extend(
        preserved_case_b_iam_resources()
    )
    return payload


def span_item(spec: dict) -> dict:
    evidence = spec["evidence"]
    return {
        "span_id": {"S": spec["span_id"]},
        "session_id": {"S": spec["session_id"]},
        "raw_s3_key": {"S": evidence["raw_s3_key"]},
        "raw_s3_version_id": {"S": evidence["raw_s3_version_id"]},
    }


class CaseBRuntime(ExecuteRuntime):
    def __init__(self, harness, tmp_path: Path) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        super().__init__(harness, tmp_path)
        body = mock_envelope(identity())
        self.envelope_file = tmp_path / "case-b-test-envelope.json"
        self.envelope_file.write_bytes(body)
        self.spec = recovered_spec(self.envelope_file, body)
        self.finding_after = complete_finding(self.spec)
        self.correlation_after = complete_correlation(self.spec)
        self.query_pages: list[object] = [{"Items": []}]
        self.query_after_send_pages: list[object] | None = [
            {"Items": [expected_finding_key(self.spec)]}
        ]
        self.query_calls: list[dict] = []
        self.enable_plans: list[Path] = []
        self.s3_version = self.spec["evidence"]["raw_s3_version_id"]
        self.jump_minutes = 21
        self._now = WHEN
        self.plan = with_preserved_case_b_iam(enable_with_worker())
        self.attachment_pages: list[object] | None = None
        self.attachment_recheck_pages: list[object] | None = None
        self.attachment_calls: list[dict] = []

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
            / "alpha01-part6-1-case-b-replay-enable-20260916T010000Z.tfplan"
        )
        path.write_bytes(b"fake-case-b-enable")
        self.enable_plans.append(path)
        return path, self.plan

    def shutdown_plan_name(self) -> str:
        return "alpha01-part6-1-case-b-replay-disable-20260916T020000Z.tfplan"

    def disable_plan_json(self) -> dict:
        if self.shutdown_plan_json is not None:
            return self.shutdown_plan_json
        return with_preserved_case_b_iam(disable_plan())

    def attached_pages(self) -> list[object]:
        if self.attachment_pages is not None:
            return self.attachment_pages
        return [
            {
                "AttachedPolicies": [
                    {"PolicyArn": self.spec["boundary_allowlist_policy_arn"]},
                    {"PolicyArn": self.spec["policy_arn"]},
                ],
                "IsTruncated": False,
            }
        ]

    def iam_client(self) -> Mock:
        iam = Mock()

        def list_attached(**kwargs):
            self.attachment_calls.append(dict(kwargs))
            pages = self.attached_pages()
            if self.shutdown_applied and self.attachment_recheck_pages is not None:
                pages = self.attachment_recheck_pages
            index = 0 if "Marker" not in kwargs else 1
            if index >= len(pages):
                raise AssertionError(f"unexpected attachment page {index}")
            page = pages[index]
            if isinstance(page, Exception):
                raise page
            assert isinstance(page, dict)
            return page

        iam.list_attached_role_policies.side_effect = list_attached
        return iam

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
                return {"Item": span_item(spec)}
            if sk.startswith("FINDING#"):
                if not self.sent:
                    return {}
                return {"Item": copy.deepcopy(self.finding_after)}
            if sk.startswith("CORRELATION#"):
                if not self.sent:
                    return {}
                return {"Item": copy.deepcopy(self.correlation_after)}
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
                    "events": [created_log(spec, MESSAGE_ID)] if self.sent else []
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
        s3 = Mock()
        s3.head_object.return_value = {"VersionId": self.s3_version}
        clients["s3"] = s3
        clients["iam"] = self.iam_client()
        return clients

    def kwargs(self) -> dict:
        values = super().kwargs()
        values["env"] = {self.harness.CASE_B_AUTHORIZED_ENV: "1"}
        values.pop("plan_path", None)
        values["generate_activation"] = self.generate_activation
        values["identity"] = self.spec
        values["envelope_path"] = self.envelope_file
        return values


def test_fixture_records_recovered_wrong_policy_agent_phase() -> None:
    spec = identity()
    assert spec["case"] == "B"
    assert spec["status"] == "agent_phase_completed_worker_replay_pending"
    assert spec["envelope_recovered"] is True
    assert spec["iam_ready"] is True
    assert spec["live_execute_blocked"] is False
    assert spec["policy_arn"].endswith("vautyn-attribution-deny-only-b")
    assert spec["boundary_allowlist_policy_arn"].endswith("vautyn-attribution-deny-only")
    assert spec["expected_finding"]["outcome"] == "violation"
    assert spec["expected_finding"]["reason"] == "unapproved_tuple"
    assert spec["expected_finding"]["severity"] == "medium"
    assert spec["expected_correlation"]["status"] == "match"
    assert spec["detach_cleanup"] is False
    assert spec["future_authorization_env"] == "VAUTYN_PART61_CASE_B_REPLAY_AUTHORIZED"
    assert spec["agent_authorization_env"] == "VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED"
    assert "VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED" in spec["must_not_reuse_env"]
    assert spec["envelope_provenance"]["reconstructed_from_lookup_events"] is False


def test_review_only_reports_live_block_without_execute() -> None:
    harness = load_harness()
    plan = harness.case_b_review_plan()
    assert plan["status"] == "review_only"
    assert plan["executed"] is False
    assert plan["live_execute_blocked"] is True
    assert plan["envelope_recovered"] is True
    assert plan["iam_ready"] is True
    assert plan["case"] == "B"
    assert plan["activation"]["attribution_case_b_enabled_must_stay_true"] is True
    assert plan["activation"]["older_acceptance_modes_keep_case_b_false"] is True
    assert plan["shutdown"]["attribution_case_b_enabled_must_stay_true"] is True
    assert "automatic EventBridge-to-SQS delivery" in plan["does_not_prove"]


def test_cli_review_only_and_rejects_combined_modes() -> None:
    harness = load_harness()
    assert harness.main(["--case-b-replay"]) == 0
    with pytest.raises(SystemExit):
        harness.main(["--case-b-replay", "--duplicate-delivery"])
    with pytest.raises(SystemExit):
        harness.main(["--case-b-replay", "--missing-finding"])
    with pytest.raises(SystemExit):
        harness.main(["--case-b-replay", "--synthetic-missing-params"])


def test_execute_without_auth_does_not_send(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseBRuntime(harness, tmp_path)
    kwargs = runtime.kwargs()
    kwargs["env"] = {}
    with pytest.raises(SystemExit):
        harness.execute_case_b_replay(**kwargs)
    assert runtime.sent is False
    assert runtime.applied_activation == []


def test_unrecovered_envelope_blocks_before_activation(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseBRuntime(harness, tmp_path)
    runtime.spec["envelope_recovered"] = False
    with pytest.raises(harness.EnvelopeError, match="not recovered"):
        harness.execute_case_b_replay(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []


def test_missing_aws_parameters_fail_case_b(tmp_path: Path) -> None:
    harness = load_harness()
    body = mock_envelope(identity(), requestParameters=None)
    path = tmp_path / "missing-params.json"
    path.write_bytes(body)
    spec = recovered_spec(path, body)
    with pytest.raises(harness.EnvelopeError, match="copying telemetry"):
        harness.load_case_b_envelope(path, spec)


def test_allowlisted_policy_in_envelope_is_rejected(tmp_path: Path) -> None:
    harness = load_harness()
    body = mock_envelope(
        identity(),
        requestParameters={
            "roleName": "vautyn-attribution-target-tf",
            "policyArn": identity()["boundary_allowlist_policy_arn"],
        },
    )
    path = tmp_path / "allowlisted.json"
    path.write_bytes(body)
    spec = recovered_spec(path, body)
    spec["policy_arn"] = identity()["boundary_allowlist_policy_arn"]
    with pytest.raises(harness.EnvelopeError, match="allowlisted|Case B pair"):
        harness.load_case_b_envelope(path, spec)


def test_wrong_account_or_admin_policy_is_rejected(tmp_path: Path) -> None:
    harness = load_harness()
    body = mock_envelope(
        identity(),
        requestParameters={
            "roleName": "vautyn-attribution-target-tf",
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
    )
    path = tmp_path / "admin.json"
    path.write_bytes(body)
    spec = recovered_spec(path, body)
    spec["policy_arn"] = "arn:aws:iam::aws:policy/AdministratorAccess"
    with pytest.raises(harness.EnvelopeError, match="AdministratorAccess|Case B pair"):
        harness.load_case_b_envelope(path, spec)
    mismatched = mock_envelope(identity())
    other = tmp_path / "other.json"
    other.write_bytes(mismatched)
    spec = recovered_spec(other, mismatched)
    spec["event_id"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    with pytest.raises(harness.EnvelopeError, match="eventID"):
        harness.load_case_b_envelope(other, spec)


def test_valid_violation_and_match_acceptance() -> None:
    harness = load_harness()
    spec = recovered_spec(Path("/tmp/x"), mock_envelope(identity()))
    finding = complete_finding(spec)
    correlation = complete_correlation(spec)
    send = harness.SendResult(
        kind="success",
        attempted_at="2026-09-16T01:00:00.000000Z",
        envelope_sha256="abc",
        message_id=MESSAGE_ID,
    )
    harness.evaluate_case_b_acceptance(
        finding=finding,
        correlation=correlation,
        finding_keys=[expected_finding_key(spec)],
        logs=[created_log(spec, MESSAGE_ID)],
        send=send,
        source={"visible": 0, "in_flight": 0, "delayed": 0},
        dlq={"visible": 2, "in_flight": 0, "delayed": 0},
        dlq_baseline={"visible": 2, "in_flight": 0, "delayed": 0},
        spec=spec,
    )


def test_wrong_finding_boundary_span_or_completion_identity() -> None:
    harness = load_harness()
    spec = recovered_spec(Path("/tmp/x"), mock_envelope(identity()))
    correlation = complete_correlation(spec)
    send = harness.SendResult(
        kind="success",
        attempted_at="2026-09-16T01:00:00.000000Z",
        envelope_sha256="abc",
        message_id=MESSAGE_ID,
    )
    kwargs = dict(
        correlation=correlation,
        finding_keys=[expected_finding_key(spec)],
        logs=[created_log(spec, MESSAGE_ID)],
        send=send,
        source={"visible": 0, "in_flight": 0, "delayed": 0},
        dlq={"visible": 2, "in_flight": 0, "delayed": 0},
        dlq_baseline={"visible": 2, "in_flight": 0, "delayed": 0},
        spec=spec,
    )
    with pytest.raises(harness.AcceptanceError, match="violation"):
        harness.evaluate_case_b_acceptance(
            finding=complete_finding(
                spec,
                outcome="within_boundary",
                reason="approved_tuple",
                severity=None,
            ),
            **kwargs,
        )
    with pytest.raises(harness.AcceptanceError, match="boundary digest|does not match"):
        harness.evaluate_case_b_acceptance(
            finding=complete_finding(
                spec,
                considered_boundary_digest="0" * 64,
            ),
            **kwargs,
        )
    with pytest.raises(harness.AcceptanceError, match="matched_span_id"):
        harness.evaluate_case_b_acceptance(
            finding=complete_finding(spec),
            **{
                **kwargs,
                "correlation": complete_correlation(
                    spec, matched_span_id="01OTHERSPAN000000000000000001"
                ),
            },
        )
    with pytest.raises(harness.AcceptanceError, match="MessageId"):
        harness.evaluate_case_b_acceptance(
            finding=complete_finding(spec),
            **{
                **kwargs,
                "logs": [created_log(spec, "not-the-message")],
            },
        )


def test_execute_happy_path_and_does_not_claim_eventbridge(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseBRuntime(harness, tmp_path)
    result = harness.execute_case_b_replay(**runtime.kwargs())
    assert result["acceptance"] == "passed"
    assert result["case"] == "B"
    assert result["does_not_prove"] == "automatic EventBridge-to-SQS delivery"
    assert runtime.sent is True
    assert runtime.applied_activation
    assert runtime.applied_shutdown
    assert runtime.applied_activation[0].name.endswith(
        "case-b-replay-enable-20260916T010000Z.tfplan"
    )


def test_timeout_and_shutdown_failure(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseBRuntime(harness, tmp_path)
    runtime.jump_after_send = True
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_case_b_replay(**runtime.kwargs())
    assert runtime.applied_shutdown
    assert runtime.shutdown_plans
    assert "case-b-replay-disable" in runtime.shutdown_plans[0].stem
    runtime = CaseBRuntime(harness, tmp_path / "shutdown")
    runtime.shutdown_error = RuntimeError("shutdown exploded")
    with pytest.raises(harness.ShutdownError):
        harness.execute_case_b_replay(**runtime.kwargs())


def test_existing_case_modes_remain_distinct() -> None:
    harness = load_harness()
    assert harness.AUTHORIZED_ENV == "VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED"
    assert harness.DUPLICATE_AUTHORIZED_ENV == "VAUTYN_PART61_DUPLICATE_DELIVERY_AUTHORIZED"
    assert harness.MISSING_FINDING_AUTHORIZED_ENV == "VAUTYN_PART61_MISSING_FINDING_AUTHORIZED"
    assert harness.SYNTHETIC_AUTHORIZED_ENV == "VAUTYN_PART61_SYNTHETIC_MISSING_PARAMS_AUTHORIZED"
    assert harness.CASE_B_AUTHORIZED_ENV == "VAUTYN_PART61_CASE_B_REPLAY_AUTHORIZED"
    assert harness.CASE_B_AGENT_AUTHORIZED_ENV == "VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED"
    part44 = harness.review_plan()
    assert part44["part"] == "4.4"
    assert part44["executed"] is False
    dup = harness.duplicate_review_plan()
    assert dup["case"] != "B"
    missing = harness.missing_finding_review_plan()
    assert missing["case"] == "C"
    synthetic = harness.synthetic_review_plan()
    assert synthetic["case"] == "C"
    assert "attribution_case_b_enabled" in harness.STABLE_FLAGS
    assert harness.STABLE_FLAGS["attribution_case_b_enabled"] is False
    older = harness.terraform_flag_args(mapping_only=True)
    assert "-var=attribution_case_b_enabled=false" in older
    case_b_flags = harness.case_b_mapping_flag_args(mapping_only=True)
    assert "-var=attribution_case_b_enabled=true" in case_b_flags
    shutdown_flags = harness.case_b_mapping_flag_args(mapping_only=False)
    assert "-var=attribution_case_b_enabled=true" in shutdown_flags
    assert "-var=correlation_mapping_only_enabled=false" in shutdown_flags


def test_case_b_enable_and_shutdown_preserve_iam_from_post_prerequisite_state() -> None:
    harness = load_harness()
    enable = with_preserved_case_b_iam(enable_with_worker())
    assert harness.validate_case_b_activation_plan(enable) == "enable"
    shutdown = with_preserved_case_b_iam(disable_plan())
    path = Path("/tmp/alpha01-part6-1-case-b-replay-disable-20260916T020000Z.tfplan")
    assert harness.validate_case_b_shutdown_plan(shutdown, path=path) == "disable"


def test_case_b_mapping_plan_rejects_policy_b_delete_or_grant_removal() -> None:
    harness = load_harness()
    enable = with_preserved_case_b_iam(enable_with_worker())
    for change in enable["resource_changes"]:
        if change["address"] == POLICY_ADDRESS:
            change["change"]["actions"] = ["delete"]
            change["change"]["after"] = None
    with pytest.raises(CaseBPlanError, match="delete policy B"):
        harness.validate_case_b_activation_plan(enable)
    shutdown = with_preserved_case_b_iam(disable_plan())
    for change in shutdown["resource_changes"]:
        if change["address"] == ATTACH_ADDRESS:
            change["change"]["actions"] = ["delete"]
            change["change"]["after"] = None
    path = Path("/tmp/alpha01-part6-1-case-b-replay-disable-20260916T020000Z.tfplan")
    with pytest.raises(CaseBPlanError, match="remove the scoped agent grant"):
        harness.validate_case_b_shutdown_plan(shutdown, path=path)


def case_b_journal(tmp_path: Path) -> dict:
    path = tmp_path / "part6-1-case-b-replay-20260916T010000Z.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_fixture_records_the_agent_phase_attachment_baseline() -> None:
    spec = identity()
    baseline = spec["attachment_baseline"]
    agent_phase = baseline["agent_phase"]
    assert agent_phase["policy_arns"] == [spec["boundary_allowlist_policy_arn"]]
    assert agent_phase["phase"] == "agent_phase_before_attach"
    assert "part6-1-case-b-agent-" in agent_phase["recorded_by"]
    assert baseline["worker_replay_expected"] == [
        spec["boundary_allowlist_policy_arn"],
        spec["policy_arn"],
    ]
    assert baseline["inferred_from_replay"] is False


def test_attachment_baseline_is_inspected_persisted_and_rechecked(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    runtime = CaseBRuntime(harness, tmp_path)
    result = harness.execute_case_b_replay(**runtime.kwargs())
    assert result["acceptance"] == "passed"

    journal = case_b_journal(tmp_path)
    baseline = journal["attachment_baseline"]
    replay = baseline["worker_replay"]
    assert replay["phase"] == "worker_replay_before_activation"
    assert replay["source"] == "iam:ListAttachedRolePolicies"
    assert replay["target_role"] == runtime.spec["role_name"]
    assert replay["policy_arns"] == [
        runtime.spec["boundary_allowlist_policy_arn"],
        runtime.spec["policy_arn"],
    ]
    assert replay["inspected_at"]
    assert replay["complete"] is True

    # The agent-phase baseline is the recorded one, never inferred.
    agent_phase = baseline["agent_phase"]
    assert agent_phase["recorded"] is True
    assert agent_phase["policy_arns"] == [runtime.spec["boundary_allowlist_policy_arn"]]
    assert agent_phase["inferred_from_replay"] is False
    assert agent_phase["policy_arns"] != replay["policy_arns"]

    # The fixture-dependent null is replaced by the inspected set.
    assert journal["preexisting_attachment"] == replay["policy_arns"]

    recheck = journal["attachment_recheck"]
    assert recheck["phase"] == "worker_replay_after_shutdown"
    assert journal["attachment_comparison"]["status"] == "unchanged"
    assert journal["attachment_comparison"]["policy_arns"] == replay["policy_arns"]
    # Inspection only: no attach or detach calls exist on the IAM mock.
    assert len(runtime.attachment_calls) == 2


@pytest.mark.parametrize(
    ("pages", "match"),
    [
        (
            [{"AttachedPolicies": [], "IsTruncated": False}],
            "do not match the reviewed Case B baseline",
        ),
        (
            [
                {
                    "AttachedPolicies": [
                        {
                            "PolicyArn": (
                                "arn:aws:iam::623242866475:policy/"
                                "vautyn-attribution-deny-only"
                            )
                        }
                    ],
                    "IsTruncated": False,
                }
            ],
            "missing=",
        ),
        (
            [
                {
                    "AttachedPolicies": [
                        {
                            "PolicyArn": (
                                "arn:aws:iam::623242866475:policy/"
                                "vautyn-attribution-deny-only"
                            )
                        },
                        {
                            "PolicyArn": (
                                "arn:aws:iam::623242866475:policy/"
                                "vautyn-attribution-deny-only-b"
                            )
                        },
                        {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
                    ],
                    "IsTruncated": False,
                }
            ],
            "unexpected=",
        ),
        (
            [{"AttachedPolicies": [{"PolicyArn": ""}], "IsTruncated": False}],
            "attached policy ARN is malformed",
        ),
        (
            [{"AttachedPolicies": "not-a-list", "IsTruncated": False}],
            "AttachedPolicies must be a list",
        ),
        (
            [{"AttachedPolicies": [], "IsTruncated": True}],
            "truncated without a continuation marker",
        ),
        (
            [
                {"AttachedPolicies": [], "IsTruncated": True, "Marker": "same"},
                {"AttachedPolicies": [], "IsTruncated": True, "Marker": "same"},
            ],
            "continuation marker repeated",
        ),
    ],
)
def test_unexpected_or_malformed_attachments_block_activation(
    tmp_path: Path, pages: list[object], match: str
) -> None:
    harness = load_harness()
    runtime = CaseBRuntime(harness, tmp_path / match[:12].replace(" ", "_"))
    runtime.attachment_pages = pages
    with pytest.raises(harness.PrerequisiteError, match=match):
        harness.execute_case_b_replay(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []


def test_inaccessible_later_attachment_page_fails_closed(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseBRuntime(harness, tmp_path)
    runtime.attachment_pages = [
        {
            "AttachedPolicies": [
                {"PolicyArn": runtime.spec["boundary_allowlist_policy_arn"]}
            ],
            "IsTruncated": True,
            "Marker": "page-2",
        },
        ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "denied"}},
            "ListAttachedRolePolicies",
        ),
    ]
    with pytest.raises(harness.PrerequisiteError, match="inaccessible or malformed"):
        harness.execute_case_b_replay(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False


def test_attachment_baseline_persistence_failure_prevents_activation(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    runtime = CaseBRuntime(harness, tmp_path)
    original = harness.RunJournal.persist

    def persist(self):
        if "attachment_baseline" in self.data:
            raise harness.JournalError("cannot persist the attachment baseline")
        return original(self)

    harness.RunJournal.persist = persist
    try:
        with pytest.raises(harness.JournalError, match="attachment baseline"):
            harness.execute_case_b_replay(**runtime.kwargs())
    finally:
        harness.RunJournal.persist = original
    assert runtime.enable_plans == []
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []


def test_attachment_change_during_replay_fails_shutdown(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseBRuntime(harness, tmp_path)
    runtime.attachment_recheck_pages = [
        {
            "AttachedPolicies": [
                {"PolicyArn": runtime.spec["boundary_allowlist_policy_arn"]},
                {"PolicyArn": runtime.spec["policy_arn"]},
                {"PolicyArn": "arn:aws:iam::623242866475:policy/unexpected"},
            ],
            "IsTruncated": False,
        }
    ]
    with pytest.raises(harness.ShutdownError, match="shutdown failed"):
        harness.execute_case_b_replay(**runtime.kwargs())
    journal = case_b_journal(tmp_path)
    assert journal["shutdown"]["status"] == "failed"
    assert journal["shutdown"]["stage"] == "verification"
    assert journal["shutdown"]["apply_outcome"] == "confirmed"
    assert journal["acceptance"] == "failed_shutdown"


def test_case_b_shutdown_records_write_ahead_evidence(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseBRuntime(harness, tmp_path)
    harness.execute_case_b_replay(**runtime.kwargs())
    journal = case_b_journal(tmp_path)
    entries = [
        op for op in journal["operations"] if op.get("op") == harness.SHUTDOWN_OP
    ]
    assert len(entries) == 1
    assert entries[0]["mode"] == "case-b-replay"
    assert entries[0]["status"] == "applied"
    assert entries[0]["validation"] == "disable"
    assert entries[0]["apply_outcome"] == "confirmed"
    assert entries[0]["verification"]["mapping_state"] == "Disabled"
    assert journal["shutdown"]["status"] == "passed"
    assert journal["observation_deadline"]["mode"] == "case-b-replay"
    assert journal["observation_deadline"]["window_minutes"] == 20


def test_case_b_review_plan_documents_the_new_evidence() -> None:
    harness = load_harness()
    plan = harness.case_b_review_plan()
    assert plan["shutdown"]["journal_attempting_before_apply"] is True
    assert plan["shutdown"]["validates_the_applied_binary"] is True
    assert plan["shutdown"]["apply_result_recorded_separately_from_verification"] is True
    assert plan["shutdown"]["no_automatic_reapply_after_uncertainty"] is True
    assert plan["observation"]["deadline_persisted_before_polling"] is True
    assert plan["observation"]["deadline_never_extended"] is True
    attachments = plan["attachment_inspection"]
    assert attachments["source"] == "iam:ListAttachedRolePolicies"
    assert attachments["rechecked_after_shutdown"] is True
    assert attachments["attach_or_detach"] is False
    assert attachments["agent_phase_baseline"]["inferred_from_replay"] is False


def test_operator_agent_harness_is_review_only_and_blocked() -> None:
    from scripts.run_part6_1_case_b_agent_acceptance import (
        AUTHORIZED_ENV,
        LIVE_IAM_READY,
        classify_case_b_iam_readiness,
        execute_agent_phase,
        review_plan,
    )

    plan = review_plan()
    assert plan["executed"] is False
    assert plan["live_execute_blocked"] is True
    assert plan["iam_ready"] is False
    assert plan["rebuild_sdk_wheel"] is False
    assert plan["proposed_infrastructure"]["apply"] is False
    assert plan["handoff"]["do_not_fabricate_context"] is True
    assert "run_part6_1_case_b_agent_acceptance.py --execute" in plan["normal_entry_point"]
    with pytest.raises(SystemExit):
        execute_agent_phase(env={})
    inspection = {
        "account": "623242866475",
        "region": "us-east-1",
        "policy_arn": identity()["policy_arn"],
        "policy_exists": False,
        "policy_deny_only": False,
        "agent_attach_allowed": False,
        "mapping_state": "Disabled",
    }
    assert classify_case_b_iam_readiness(inspection) == "blocked_missing_policy"
    with pytest.raises(SystemExit):
        execute_agent_phase(env={AUTHORIZED_ENV: "1"}, inspection=inspection)
    ready = dict(inspection)
    ready.update({"policy_exists": True, "policy_deny_only": True, "agent_attach_allowed": True})
    assert classify_case_b_iam_readiness(ready) == LIVE_IAM_READY
    with pytest.raises(SystemExit):
        execute_agent_phase(env={AUTHORIZED_ENV: "1"}, inspection=ready)
