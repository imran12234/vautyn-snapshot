"""Mocked Part 6.1 Case F duplicate-delivery assertions.

These tests do not apply Terraform, send SQS, invoke Lambda, or read
live AWS. They are not a newly executed duplicate-delivery run.
"""

from __future__ import annotations

import copy
import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import Mock

import pytest
from boto3.dynamodb.types import TypeSerializer

from tests.test_integrated_worker_acceptance import (
    LIVE_ENVELOPE,
    MESSAGE_ID,
    WHEN,
    ExecuteRuntime,
    client_error,
    completed_log,
    correlation_item,
    enable_with_worker,
    finding_item,
    load_harness,
)
from tests.test_worker_policy_integration import (
    QUEUE_ARN,
    TABLE_NAME,
    FakeTable,
    NOW,
    correlations,
    findings,
    matching_span,
    policy_context,
    run_handler,
    sqs_record,
)
from vautyn.policy_finding import compute_semantic_digest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "part6_1_duplicate_delivery.json"
PART44 = ROOT / "tests" / "fixtures" / "part4_4_preserved_live_event.json"
PART44_ENABLE = (
    ROOT / "build" / "terraform" / "alpha01-part4-4-mapping-only-enable-20260916.tfplan"
)
EVALUATED_AT = "2026-09-16T06:38:55.576591Z"
FIRST_RECEIVED = "2026-09-16T06:38:33.203000Z"
RETRY_DEADLINE = "2026-09-16T06:53:33.203000Z"
CORRELATED_AT = "2026-09-16T06:38:55.576591Z"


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


def _require_envelope() -> None:
    if not LIVE_ENVELOPE.is_file():
        pytest.skip("gitignored envelope absent")


def typed_from_native(item: dict) -> dict:
    serializer = TypeSerializer()
    return {key: serializer.serialize(value) for key, value in item.items()}


def native_complete_finding(harness, **overrides: object) -> dict:
    pk = harness.FINDING_KEY["PK"]
    sk = harness.FINDING_KEY["SK"]
    expected = identity()["original_finding"]
    item = {
        "PK": pk,
        "SK": sk,
        "record_type": "policy_finding",
        "schema_version": 1,
        "finding_id": f"{pk}\n{sk}",
        "aws_account": harness.ACCOUNT,
        "event_id": harness.EVENT_ID,
        "aws_region": harness.REGION,
        "event_time": harness.EVENT_TIME,
        "event_source": "iam.amazonaws.com",
        "source_identity": harness.SESSION,
        "execution_role_arn": json.loads(PART44.read_text(encoding="utf-8"))[
            "execution_role_arn"
        ],
        "action": "iam:AttachRolePolicy",
        "observed_role_name": harness.ROLE_NAME,
        "observed_policy_arn": harness.POLICY_ARN,
        "outcome": expected["outcome"],
        "reason": expected["reason"],
        "rule_id": "VAUTYN-IAM-001",
        "rule_version": 1,
        "boundary_considered": True,
        "boundary_applicable": True,
        "considered_agent_id": "vautyn-agent-role-tf",
        "considered_boundary_version": 1,
        "considered_boundary_digest": harness.BOUNDARY_DIGEST,
        "agent_id": "vautyn-agent-role-tf",
        "missing_evidence": [],
        "unsupported_evidence": [],
        "malformed_evidence": [],
        "evaluated_at": EVALUATED_AT,
    }
    item.update(overrides)
    if "semantic_digest" not in overrides:
        item["semantic_digest"] = compute_semantic_digest(item)
    return item


def complete_finding(harness, **overrides: object) -> dict:
    typed_overrides = {
        key: value
        for key, value in overrides.items()
        if isinstance(value, dict) and set(value) <= {"S", "N", "BOOL", "NULL", "M", "L"}
    }
    native_overrides = {
        key: value for key, value in overrides.items() if key not in typed_overrides
    }
    item = typed_from_native(native_complete_finding(harness, **native_overrides))
    item.update(typed_overrides)
    return item


def native_complete_correlation(harness, **overrides: object) -> dict:
    item = {
        "PK": harness.CORRELATION_KEY["PK"],
        "SK": harness.CORRELATION_KEY["SK"],
        "record_type": "correlation",
        "schema_version": 2,
        "status": "match",
        "terminal": True,
        "receive_count": 1,
        "event_id": harness.EVENT_ID,
        "event_name": "AttachRolePolicy",
        "event_source": "iam.amazonaws.com",
        "event_time": harness.EVENT_TIME,
        "aws_account": harness.ACCOUNT,
        "session_id": harness.SESSION,
        "correlated_at": CORRELATED_AT,
        "first_received_at": FIRST_RECEIVED,
        "retry_deadline": RETRY_DEADLINE,
        "matched_span_id": harness.SPAN,
        "candidates": [
            {
                "span_id": harness.SPAN,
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


def complete_correlation(harness, **overrides: object) -> dict:
    typed_overrides = {
        key: value
        for key, value in overrides.items()
        if isinstance(value, dict) and set(value) <= {"S", "N", "BOOL", "NULL", "M", "L"}
    }
    native_overrides = {
        key: value for key, value in overrides.items() if key not in typed_overrides
    }
    item = typed_from_native(native_complete_correlation(harness, **native_overrides))
    item.update(typed_overrides)
    return item


def finding_key_item(harness) -> dict:
    return {
        "PK": {"S": harness.FINDING_KEY["PK"]},
        "SK": {"S": harness.FINDING_KEY["SK"]},
    }


def duplicate_completed_log(harness, message_id: str, **overrides: object) -> dict:
    payload = {
        "category": "already_final",
        "message_id": message_id,
        "cloudtrail_event_id": harness.EVENT_ID,
        "policy_processing": "required",
        "finding_status": "already_present",
        "attribution_state": "already_final",
        "message_completed": True,
    }
    payload.update(overrides)
    return {"message": json.dumps(payload)}


def duplicate_journal_path(tmp_path: Path) -> Path:
    return tmp_path / "part6-1-duplicate-delivery-20260916T010000Z.json"


def load_duplicate_journal(tmp_path: Path) -> dict:
    return json.loads(duplicate_journal_path(tmp_path).read_text(encoding="utf-8"))


class DuplicateRuntime(ExecuteRuntime):
    def __init__(self, harness, tmp_path: Path) -> None:
        tmp_path.mkdir(parents=True, exist_ok=True)
        super().__init__(harness, tmp_path)
        self.finding = complete_finding(harness)
        self.correlation = complete_correlation(harness)
        self.query_pages: list[object] = [{"Items": [finding_key_item(harness)]}]
        self.query_after_send_pages: list[object] | None = None
        self.query_calls: list[dict] = []
        self.enable_plans: list[Path] = []
        self.jump_minutes = 6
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
            / "alpha01-part6-1-mapping-only-enable-20260916T010000Z.tfplan"
        )
        path.write_bytes(b"fake-duplicate-enable")
        self.enable_plans.append(path)
        return path, self.plan

    def clients(self) -> dict:
        clients = super().clients()
        harness = self.harness
        ddb = Mock()

        def get_item(**kwargs):
            key = kwargs["Key"]
            sk = key["SK"]["S"]
            if sk.startswith("SPAN#"):
                if not self.include_span:
                    return {}
                from tests.test_integrated_worker_acceptance import span_item

                return {"Item": span_item(harness)}
            if sk.startswith("FINDING#"):
                item = copy.deepcopy(self.finding)
                if self.sent and self.mutate_finding_after_send is not None:
                    item = self.mutate_finding_after_send(item)
                return {"Item": item}
            if sk.startswith("CORRELATION#"):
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
                        [duplicate_completed_log(harness, MESSAGE_ID)]
                        if self.sent
                        else []
                    )
                }
            index = len(self.log_calls) - 1
            if index >= len(self.log_pages):
                raise AssertionError(f"unexpected log page {index}")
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
        values["env"] = {self.harness.DUPLICATE_AUTHORIZED_ENV: "1"}
        values.pop("plan_path", None)
        values["generate_activation"] = self.generate_activation
        return values


def test_duplicate_fixture_reuses_part4_4_envelope_identity() -> None:
    duplicate = identity()
    original = json.loads(PART44.read_text(encoding="utf-8"))
    assert duplicate["part"] == "6.1"
    assert duplicate["status"] == "prepared_not_executed"
    assert duplicate["kind"] == "preserved-live-event / duplicate-delivery"
    assert duplicate["envelope_sha256"] == original["envelope_sha256"]
    assert duplicate["envelope_bytes"] == original["envelope_bytes"]
    assert duplicate["envelope_path"] == original["envelope_path"]
    assert duplicate["event_id"] == original["event_id"]
    assert duplicate["finding_key"] == original["finding_key"]
    assert duplicate["correlation_key"] == original["correlation_key"]
    assert duplicate["original_finding"]["evaluated_at"] == EVALUATED_AT
    assert duplicate["original_correlation"]["first_received_at"] == FIRST_RECEIVED
    assert (
        duplicate["future_authorization_env"]
        == "VAUTYN_PART61_DUPLICATE_DELIVERY_AUTHORIZED"
    )
    assert (
        duplicate["must_not_reuse_env"] == "VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED"
    )


def test_harness_execute_still_rejects_existing_records() -> None:
    harness = load_harness()
    both = harness.existing_record_baseline(
        {"finding": {"event_id": {"S": harness.EVENT_ID}}, "correlation": {"x": 1}}
    )
    assert both["proposed_run"] == "duplicate handling"
    with pytest.raises(harness.BaselineConflictError, match="duplicate"):
        harness.require_first_processing(both)
    harness.require_duplicate_replay(both)
    assert harness.AUTHORIZED_ENV == "VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED"
    inspect_source = harness.inspect_live.__code__.co_names
    assert "require_first_processing" in inspect_source
    assert "require_duplicate_replay" not in inspect_source


def test_duplicate_replay_rejects_missing_or_partial_records() -> None:
    harness = load_harness()
    empty = harness.existing_record_baseline({"finding": None, "correlation": None})
    with pytest.raises(harness.BaselineConflictError, match="duplicate handling"):
        harness.require_duplicate_replay(empty)
    finding_only = harness.existing_record_baseline(
        {"finding": {"event_id": {"S": harness.EVENT_ID}}, "correlation": None}
    )
    with pytest.raises(harness.BaselineConflictError, match="partial-state"):
        harness.require_duplicate_replay(finding_only)


def test_require_duplicate_replay_is_not_complete_baseline() -> None:
    harness = load_harness()
    finding = finding_item(harness)
    correlation = correlation_item(harness, first_received=FIRST_RECEIVED)
    presence = harness.existing_record_baseline(
        {"finding": finding, "correlation": correlation}
    )
    harness.require_duplicate_replay(presence)
    with pytest.raises(harness.PrerequisiteError, match="policy finding|malformed"):
        harness.validate_duplicate_baseline(finding, correlation, [finding_key_item(harness)])


def test_mocked_worker_duplicate_preserves_original_timestamps_and_logs(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("VAUTYN_TABLE", TABLE_NAME)
    monkeypatch.setenv("VAUTYN_CORRELATION_QUEUE_ARN", QUEUE_ARN)
    monkeypatch.delenv("VAUTYN_POLICY_PROCESSING", raising=False)
    monkeypatch.delenv("VAUTYN_BOUNDARY_PATH", raising=False)
    table = FakeTable()
    table.items[
        ("SESSION#v-synthetic-evaluate-00000001", "SPAN#01SYNTHETICSPAN000000000001")
    ] = matching_span()
    context = policy_context(table)
    first = run_handler([sqs_record("first")], table, context=context)
    assert first == {"batchItemFailures": []}
    finding = copy.deepcopy(findings(table)[0])
    correlation = copy.deepcopy(correlations(table)[0])
    assert finding["evaluated_at"]
    assert correlation["first_received_at"]

    caplog.set_level(logging.INFO, logger="vautyn.worker")
    later = NOW + timedelta(minutes=5)
    second = run_handler(
        [sqs_record("replay")],
        table,
        context=context,
        clock=later,
    )
    assert second == {"batchItemFailures": []}
    assert findings(table)[0] == finding
    assert correlations(table)[0] == correlation
    assert findings(table)[0]["evaluated_at"] == finding["evaluated_at"]
    assert correlations(table)[0]["first_received_at"] == correlation["first_received_at"]
    assert correlations(table)[0]["retry_deadline"] == correlation["retry_deadline"]
    assert len(findings(table)) == 1
    assert len(correlations(table)) == 1

    extras = [
        record
        for record in caplog.records
        if getattr(record, "message_id", None) == "replay"
    ]
    assert extras
    replay_log = extras[-1]
    assert getattr(replay_log, "finding_status", None) == "already_present"
    assert getattr(replay_log, "attribution_state", None) == "already_final"
    assert getattr(replay_log, "message_completed", None) is True
    assert getattr(replay_log, "policy_processing", None) == "required"
    assert getattr(replay_log, "category", None) == "already_final"


def test_review_only_defaults_are_separate(capsys) -> None:
    harness = load_harness()
    assert harness.main([]) == 0
    part44 = json.loads(capsys.readouterr().out)
    assert part44["part"] == "4.4"
    assert part44["status"] == "review_only"
    assert part44["executed"] is False
    assert harness.main(["--duplicate-delivery"]) == 0
    duplicate = json.loads(capsys.readouterr().out)
    assert duplicate["part"] == "6.1"
    assert duplicate["case"] == "F"
    assert duplicate["run_kind"] == "preserved-live-event / duplicate-delivery"
    assert duplicate["status"] == "review_only"
    assert duplicate["executed"] is False
    assert duplicate["authorized_env"] == harness.DUPLICATE_AUTHORIZED_ENV
    assert duplicate["must_not_reuse_env"] == harness.AUTHORIZED_ENV
    assert duplicate["observation"]["window_minutes"] == 5
    assert "part4-4-mapping-only-enable" in duplicate["activation"]["do_not_reuse_part44_enable_plan"]
    assert "--duplicate-delivery --execute" in duplicate["future_command"]
    assert duplicate["future_writes"]["sqs_send_message"] == 1


def test_duplicate_authorization_is_separate_from_part44(capsys) -> None:
    harness = load_harness()
    with pytest.raises(SystemExit) as exc:
        harness.execute_duplicate_delivery(env={})
    assert exc.value.code == 1
    assert "VAUTYN_PART61" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        harness.execute_duplicate_delivery(env={harness.AUTHORIZED_ENV: "1"})
    assert "VAUTYN_PART61" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        harness.execute(env={harness.DUPLICATE_AUTHORIZED_ENV: "1"})
    assert "VAUTYN_PART44" in capsys.readouterr().err


def test_part44_execute_still_rejects_existing_records_live_path(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.finding_before = True
    runtime.correlation_before = True
    kwargs = runtime.kwargs()
    kwargs["env"] = {
        harness.AUTHORIZED_ENV: "1",
        harness.DUPLICATE_AUTHORIZED_ENV: "1",
    }
    with pytest.raises(harness.BaselineConflictError, match="duplicate"):
        harness.execute(**kwargs)
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []


def test_missing_partial_and_malformed_baselines_block_activation(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = DuplicateRuntime(harness, tmp_path)
    runtime.finding = None  # type: ignore[assignment]
    clients = runtime.clients()

    def get_item(**kwargs):
        sk = kwargs["Key"]["SK"]["S"]
        if sk.startswith("SPAN#"):
            from tests.test_integrated_worker_acceptance import span_item

            return {"Item": span_item(harness)}
        return {}

    clients["dynamodb"].get_item.side_effect = get_item
    kwargs = runtime.kwargs()
    kwargs["clients"] = clients
    with pytest.raises(harness.BaselineConflictError, match="duplicate handling"):
        harness.execute_duplicate_delivery(**kwargs)
    assert runtime.applied_activation == []
    assert runtime.enable_plans == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []

    runtime = DuplicateRuntime(harness, tmp_path / "partial")
    clients = runtime.clients()

    def finding_only(**kwargs):
        sk = kwargs["Key"]["SK"]["S"]
        if sk.startswith("SPAN#"):
            from tests.test_integrated_worker_acceptance import span_item

            return {"Item": span_item(harness)}
        if sk.startswith("FINDING#"):
            return {"Item": complete_finding(harness)}
        return {}

    clients["dynamodb"].get_item.side_effect = finding_only
    kwargs = runtime.kwargs()
    kwargs["clients"] = clients
    with pytest.raises(harness.BaselineConflictError, match="partial-state"):
        harness.execute_duplicate_delivery(**kwargs)
    assert runtime.applied_activation == []

    runtime = DuplicateRuntime(harness, tmp_path / "malformed")
    runtime.finding = complete_finding(harness, evaluated_at={"S": "2026-09-16T00:00:00.000000Z"})
    with pytest.raises(harness.PrerequisiteError, match="evaluated_at"):
        harness.execute_duplicate_delivery(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.enable_plans == []


def test_finding_key_set_capture_across_pages() -> None:
    harness = load_harness()
    first = finding_key_item(harness)
    deadline = WHEN + timedelta(minutes=5)
    empty_then = [
        {"Items": [], "LastEvaluatedKey": first},
        {"Items": [first]},
    ]
    calls: list[dict] = []

    def pager(**kwargs):
        calls.append(kwargs)
        return empty_then[0 if "ExclusiveStartKey" not in kwargs else 1]

    keys = harness.collect_finding_keys(pager, deadline=deadline, clock=lambda: WHEN)
    assert keys == [first]
    assert len(calls) == 2
    assert "ExclusiveStartKey" not in calls[0]
    assert calls[0]["ConsistentRead"] is True
    assert calls[0]["TableName"] == harness.TABLE
    assert calls[0]["ProjectionExpression"] == "PK, SK"
    assert calls[1]["ExclusiveStartKey"] == first
    assert calls[1]["KeyConditionExpression"] == calls[0]["KeyConditionExpression"]


def test_malformed_and_repeated_finding_continuation_keys_fail() -> None:
    harness = load_harness()
    first = finding_key_item(harness)
    deadline = WHEN + timedelta(minutes=5)

    def malformed(**_kwargs):
        return {"Items": [first], "LastEvaluatedKey": "token"}

    with pytest.raises(harness.PrerequisiteError, match="malformed"):
        harness.collect_finding_keys(malformed, deadline=deadline, clock=lambda: WHEN)

    def repeated(**kwargs):
        return {"Items": [first], "LastEvaluatedKey": first}

    with pytest.raises(harness.PrerequisiteError, match="repeated"):
        harness.collect_finding_keys(repeated, deadline=deadline, clock=lambda: WHEN)

    def later_fail(**kwargs):
        if "ExclusiveStartKey" in kwargs:
            raise client_error("AccessDenied", "Query")
        return {"Items": [first], "LastEvaluatedKey": first}

    with pytest.raises(harness.PrerequisiteError, match="inaccessible or malformed"):
        harness.collect_finding_keys(later_fail, deadline=deadline, clock=lambda: WHEN)


def test_finding_key_deadline_expiry_never_passes() -> None:
    harness = load_harness()
    clock = {"now": WHEN}

    def now() -> datetime:
        clock["now"] = WHEN + timedelta(minutes=6)
        return clock["now"]

    with pytest.raises(harness.PrerequisiteError, match="deadline"):
        harness.collect_finding_keys(
            lambda **_kwargs: {"Items": [finding_key_item(harness)]},
            deadline=WHEN + timedelta(minutes=5),
            clock=now,
        )


def test_mutation_outside_headline_fields_fails_comparison() -> None:
    harness = load_harness()
    finding = complete_finding(harness)
    correlation = complete_correlation(harness)
    keys = [finding_key_item(harness)]
    baseline = harness.validate_duplicate_baseline(finding, correlation, keys)
    mutated = copy.deepcopy(finding)
    mutated["observed_role_name"] = {"S": "not-the-original-role"}
    send = harness.SendResult(
        kind="success",
        attempted_at=harness.isoformat_z(WHEN),
        envelope_sha256=harness.ENVELOPE_SHA256,
        message_id=MESSAGE_ID,
    )
    with pytest.raises(harness.AcceptanceError, match="complete finding item"):
        harness.evaluate_duplicate_acceptance(
            finding=mutated,
            correlation=correlation,
            finding_keys=keys,
            logs=[duplicate_completed_log(harness, MESSAGE_ID)],
            send=send,
            source={"visible": 0, "in_flight": 0, "delayed": 0},
            dlq={"visible": 2, "in_flight": 0, "delayed": 0},
            dlq_baseline={"visible": 2, "in_flight": 0, "delayed": 0},
            baseline=baseline,
        )
    extra = copy.deepcopy(finding)
    extra["note"] = {"S": "unrelated-field"}
    with pytest.raises(harness.AcceptanceError, match="complete finding item"):
        harness.evaluate_duplicate_acceptance(
            finding=extra,
            correlation=correlation,
            finding_keys=keys,
            logs=[duplicate_completed_log(harness, MESSAGE_ID)],
            send=send,
            source={"visible": 0, "in_flight": 0, "delayed": 0},
            dlq={"visible": 2, "in_flight": 0, "delayed": 0},
            dlq_baseline={"visible": 2, "in_flight": 0, "delayed": 0},
            baseline=baseline,
        )


def test_timestamp_receive_count_boundary_and_key_changes_fail() -> None:
    harness = load_harness()
    finding = complete_finding(harness)
    correlation = complete_correlation(harness)
    keys = [finding_key_item(harness)]
    baseline = harness.validate_duplicate_baseline(finding, correlation, keys)
    send = harness.SendResult(
        kind="success",
        attempted_at=harness.isoformat_z(WHEN),
        envelope_sha256=harness.ENVELOPE_SHA256,
        message_id=MESSAGE_ID,
    )
    empty = {"visible": 0, "in_flight": 0, "delayed": 0}
    dlq = {"visible": 2, "in_flight": 0, "delayed": 0}
    logs = [duplicate_completed_log(harness, MESSAGE_ID)]
    kwargs = dict(
        logs=logs,
        send=send,
        source=empty,
        dlq=dlq,
        dlq_baseline=dlq,
        baseline=baseline,
        finding_keys=keys,
    )
    with pytest.raises(harness.AcceptanceError, match="evaluated_at"):
        harness.evaluate_duplicate_acceptance(
            finding=complete_finding(harness, evaluated_at={"S": "2026-09-16T07:00:00.000000Z"}),
            correlation=correlation,
            **kwargs,
        )
    with pytest.raises(harness.AcceptanceError, match="first_received_at"):
        harness.evaluate_duplicate_acceptance(
            finding=finding,
            correlation=complete_correlation(
                harness, first_received_at={"S": harness.isoformat_z(WHEN)}
            ),
            **kwargs,
        )
    with pytest.raises(harness.AcceptanceError, match="receive_count"):
        harness.evaluate_duplicate_acceptance(
            finding=finding,
            correlation=complete_correlation(harness, receive_count={"N": "2"}),
            **kwargs,
        )
    with pytest.raises(harness.AcceptanceError, match="boundary digest"):
        harness.evaluate_duplicate_acceptance(
            finding=complete_finding(
                harness, considered_boundary_digest={"S": "0" * 64}
            ),
            correlation=correlation,
            **kwargs,
        )
    extra_key = {
        "PK": {"S": harness.FINDING_KEY["PK"]},
        "SK": {"S": harness.FINDING_KEY["SK"] + "x"},
    }
    with pytest.raises(harness.AcceptanceError, match="finding-key set"):
        harness.evaluate_duplicate_acceptance(
            finding=finding,
            correlation=correlation,
            finding_keys=[finding_key_item(harness), extra_key],
            logs=logs,
            send=send,
            source=empty,
            dlq=dlq,
            dlq_baseline=dlq,
            baseline=baseline,
        )


def test_duplicate_clock_preserves_original_timestamps() -> None:
    harness = load_harness()
    finding = complete_finding(harness)
    correlation = complete_correlation(harness)
    keys = [finding_key_item(harness)]
    baseline = harness.validate_duplicate_baseline(finding, correlation, keys)
    send = harness.SendResult(
        kind="success",
        attempted_at="2026-09-16T07:00:00.000000Z",
        envelope_sha256=harness.ENVELOPE_SHA256,
        message_id=MESSAGE_ID,
    )
    assert FIRST_RECEIVED < send.attempted_at
    harness.evaluate_duplicate_acceptance(
        finding=finding,
        correlation=correlation,
        finding_keys=keys,
        logs=[duplicate_completed_log(harness, MESSAGE_ID)],
        send=send,
        source={"visible": 0, "in_flight": 0, "delayed": 0},
        dlq={"visible": 2, "in_flight": 0, "delayed": 0},
        dlq_baseline={"visible": 2, "in_flight": 0, "delayed": 0},
        baseline=baseline,
    )
    with pytest.raises(harness.AcceptanceError, match="copied earlier clock"):
        harness.correlation_assertions(correlation, send=send)


def test_wrong_message_id_event_or_first_processing_logs_fail() -> None:
    harness = load_harness()
    with pytest.raises(harness.AcceptanceError, match="MessageId"):
        harness.duplicate_log_assertions(
            [duplicate_completed_log(harness, "00000000-0000-0000-0000-000000000000")],
            message_id=MESSAGE_ID,
        )
    with pytest.raises(harness.AcceptanceError, match="already_present"):
        harness.duplicate_log_assertions(
            [completed_log(harness, MESSAGE_ID)],
            message_id=MESSAGE_ID,
        )
    wrong_event = duplicate_completed_log(
        harness, MESSAGE_ID, cloudtrail_event_id="00000000-1111-2222-3333-444444444444"
    )
    with pytest.raises(harness.AcceptanceError, match="already_present / already_final"):
        harness.duplicate_log_assertions([wrong_event], message_id=MESSAGE_ID)
    payload = harness.duplicate_log_assertions(
        [duplicate_completed_log(harness, MESSAGE_ID)],
        message_id=MESSAGE_ID,
    )
    assert payload["finding_status"] == "already_present"
    assert payload["attribution_state"] == "already_final"


def test_one_send_including_rejection_uncertainty_and_journal_failure(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    body = LIVE_ENVELOPE.read_bytes()
    limiter = harness.SendLimiter()
    rejected = harness.send_preserved_envelope(
        journal=harness.RunJournal.create_exclusive(
            tmp_path, "rej", {"part": "6.1"}, name="dup-rej.json"
        ),
        limiter=limiter,
        send_message=Mock(side_effect=client_error("InvalidMessageContents")),
        body=body,
    )
    assert rejected.kind == "rejected"
    assert limiter.attempts == 1
    with pytest.raises(harness.AcceptanceError, match="refusing a resend"):
        harness.send_preserved_envelope(
            journal=harness.RunJournal.create_exclusive(
                tmp_path, "rej2", {"part": "6.1"}, name="dup-rej2.json"
            ),
            limiter=limiter,
            send_message=Mock(return_value={"MessageId": MESSAGE_ID}),
            body=body,
        )

    limiter = harness.SendLimiter()
    uncertain = harness.send_preserved_envelope(
        journal=harness.RunJournal.create_exclusive(
            tmp_path, "unc", {"part": "6.1"}, name="dup-unc.json"
        ),
        limiter=limiter,
        send_message=Mock(return_value={"ResponseMetadata": {"HTTPStatusCode": 200}}),
        body=body,
    )
    assert uncertain.kind == "uncertain"
    assert limiter.attempts == 1

    class BrokenJournal(harness.RunJournal):
        def begin(self, operation):  # type: ignore[no-untyped-def]
            raise harness.JournalError("cannot journal attempting")

    limiter = harness.SendLimiter()
    broken = BrokenJournal.create_exclusive(
        tmp_path, "brk", {"part": "6.1"}, name="dup-brk.json"
    )
    send = Mock(return_value={"MessageId": MESSAGE_ID})
    with pytest.raises(harness.JournalError):
        harness.send_preserved_envelope(
            journal=broken,
            limiter=limiter,
            send_message=send,
            body=body,
        )
    send.assert_not_called()
    assert limiter.attempts == 1


def test_duplicate_success_persists_baseline_and_uses_fresh_enable(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = DuplicateRuntime(harness, tmp_path)
    result = harness.execute_duplicate_delivery(**runtime.kwargs())
    assert result["acceptance"] == "passed"
    assert result["run_kind"] == "preserved-live-event / duplicate-delivery"
    assert result["part"] == "6.1"
    assert result["duplicate_baseline"]["digest"]
    assert result["duplicate_baseline"]["evaluated_at"] == EVALUATED_AT
    assert result["duplicate_baseline"]["first_received_at"] == FIRST_RECEIVED
    assert runtime.enable_plans
    assert "part6-1-mapping-only-enable" in runtime.enable_plans[0].name
    assert runtime.applied_activation == runtime.enable_plans
    assert runtime.sent is True
    assert runtime.applied_shutdown == runtime.shutdown_plans
    journal = load_duplicate_journal(tmp_path)
    assert journal["acceptance"] == "passed"
    assert "accesskey" not in json.dumps(journal).lower()


def test_refuses_part44_enable_plan(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = DuplicateRuntime(harness, tmp_path)

    def generate_old() -> tuple[Path, dict]:
        return PART44_ENABLE, enable_with_worker()

    kwargs = runtime.kwargs()
    kwargs["generate_activation"] = generate_old
    with pytest.raises(harness.PrerequisiteError, match="Part 4.4 enable"):
        harness.execute_duplicate_delivery(**kwargs)
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []


def test_activation_failure_shuts_down(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = DuplicateRuntime(harness, tmp_path)
    runtime.apply_error = harness.AcceptanceError("apply failed midway")
    with pytest.raises(harness.AcceptanceError, match="apply failed midway"):
        harness.execute_duplicate_delivery(**runtime.kwargs())
    assert runtime.applied_activation == runtime.enable_plans
    assert runtime.sent is False
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_observation_failure_and_timeout_shut_down(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = DuplicateRuntime(harness, tmp_path)
    runtime.mutate_finding_after_send = lambda item: {
        **item,
        "note": {"S": "mutated-after-send"},
    }
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_duplicate_delivery(**runtime.kwargs())
    assert runtime.sent is True
    assert runtime.applied_shutdown == runtime.shutdown_plans
    journal = load_duplicate_journal(tmp_path)
    assert journal["shutdown"]["status"] == "passed"
    assert journal["acceptance"] == "failed"

    runtime = DuplicateRuntime(harness, tmp_path / "timeout")
    runtime.jump_after_send = True
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute_duplicate_delivery(**runtime.kwargs())
    assert runtime.sent is True
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_finding_query_pagination_failure_during_observation_shuts_down(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = DuplicateRuntime(harness, tmp_path)
    runtime.query_after_send_pages = [
        {
            "Items": [finding_key_item(harness)],
            "LastEvaluatedKey": finding_key_item(harness),
        },
        client_error("AccessDenied", "Query"),
    ]
    with pytest.raises(harness.PrerequisiteError, match="inaccessible or malformed"):
        harness.execute_duplicate_delivery(**runtime.kwargs())
    assert runtime.sent is True
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_failed_shutdown_prevents_overall_pass(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = DuplicateRuntime(harness, tmp_path)
    runtime.shutdown_error = RuntimeError("shutdown apply failed")
    with pytest.raises(harness.ShutdownError, match="shutdown failed"):
        harness.execute_duplicate_delivery(**runtime.kwargs())
    journal = load_duplicate_journal(tmp_path)
    assert journal["acceptance"] == "failed_shutdown"
    assert journal["shutdown"]["status"] == "failed"
    assert runtime.sent is True


def test_pre_activation_failure_does_not_apply(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = DuplicateRuntime(harness, tmp_path)
    runtime.include_span = False
    with pytest.raises(harness.PrerequisiteError, match="span projection is missing"):
        harness.execute_duplicate_delivery(**runtime.kwargs())
    assert runtime.enable_plans == []
    assert runtime.applied_activation == []
    assert runtime.applied_shutdown == []
    journal = load_duplicate_journal(tmp_path)
    assert journal["shutdown"]["status"] == "skipped"
    assert journal["acceptance"] == "blocked"


def test_uncertain_send_does_not_resend_and_shuts_down(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = DuplicateRuntime(harness, tmp_path)
    kwargs = runtime.kwargs()
    clients = kwargs["clients"]
    clients["sqs"].send_message.side_effect = lambda **_kwargs: {
        "ResponseMetadata": {"HTTPStatusCode": 200}
    }
    with pytest.raises(harness.AcceptanceError, match="uncertain"):
        harness.execute_duplicate_delivery(**kwargs)
    assert clients["sqs"].send_message.call_count == 1
    assert runtime.applied_shutdown == runtime.shutdown_plans


def _assert_baseline_blocked(harness, finding, correlation, match: str) -> None:
    with pytest.raises(harness.PrerequisiteError, match=match):
        harness.validate_duplicate_baseline(
            finding, correlation, [finding_key_item(harness)]
        )


def test_invalid_missing_and_mismatched_semantic_digests_fail() -> None:
    harness = load_harness()
    correlation = complete_correlation(harness)
    invalid = complete_finding(harness, semantic_digest={"S": "invalid"})
    _assert_baseline_blocked(harness, invalid, correlation, "semantic_digest")
    missing = complete_finding(harness)
    missing.pop("semantic_digest")
    _assert_baseline_blocked(harness, missing, correlation, "semantic_digest")
    mismatched = complete_finding(harness, semantic_digest={"S": "0" * 64})
    _assert_baseline_blocked(harness, mismatched, correlation, "semantic_digest")
    message = ""
    with pytest.raises(harness.PrerequisiteError) as raised:
        harness.validate_duplicate_baseline(
            mismatched, correlation, [finding_key_item(harness)]
        )
    message = str(raised.value)
    assert "0" * 64 not in message
    assert "semantic_digest" in message


def test_invalid_missing_and_naive_timestamps_fail() -> None:
    harness = load_harness()
    finding = complete_finding(harness)
    _assert_baseline_blocked(
        harness,
        finding,
        complete_correlation(harness, correlated_at={"S": "not-a-date"}),
        "correlated_at|timestamp",
    )
    missing_correlated = complete_correlation(harness)
    missing_correlated.pop("correlated_at")
    _assert_baseline_blocked(
        harness, finding, missing_correlated, "correlated_at|timestamp"
    )
    missing_evaluated = complete_finding(harness)
    missing_evaluated.pop("evaluated_at")
    _assert_baseline_blocked(
        harness, missing_evaluated, complete_correlation(harness), "evaluated_at"
    )
    _assert_baseline_blocked(
        harness,
        complete_finding(
            harness, evaluated_at={"S": "2026-09-16T06:38:55.576591"}
        ),
        complete_correlation(harness),
        "timezone-aware",
    )
    _assert_baseline_blocked(
        harness,
        finding,
        complete_correlation(
            harness, first_received_at={"S": "2026-09-16T06:38:33.203000"}
        ),
        "timezone-aware",
    )
    _assert_baseline_blocked(
        harness,
        finding,
        complete_correlation(
            harness, correlated_at={"S": "2026-09-16T06:38:55.576591"}
        ),
        "timezone-aware",
    )


def test_malformed_receive_counts_fail() -> None:
    harness = load_harness()
    finding = complete_finding(harness)
    cases = [
        ({"N": "not-a-number"}, "malformed"),
        ({"N": "1.5"}, "fractional"),
        ({"BOOL": True}, "positive integer|malformed"),
        ({"N": "Infinity"}, "finite|malformed"),
        ({"N": "NaN"}, "finite|malformed"),
        ({"N": "0"}, "positive integer"),
        ({"N": "-1"}, "positive integer"),
    ]
    for value, match in cases:
        _assert_baseline_blocked(
            harness,
            finding,
            complete_correlation(harness, receive_count=value),
            match,
        )
    missing = complete_correlation(harness)
    missing.pop("receive_count")
    _assert_baseline_blocked(harness, finding, missing, "receive_count")


def test_malformed_attribute_values_and_contradictory_identities_fail() -> None:
    harness = load_harness()
    finding = complete_finding(harness)
    correlation = complete_correlation(harness)
    bad_pk = complete_finding(harness)
    bad_pk["PK"] = {"S": 1}
    _assert_baseline_blocked(harness, bad_pk, correlation, "AttributeValue")
    extra_type = complete_finding(harness)
    extra_type["event_id"] = {"S": harness.EVENT_ID, "N": "1"}
    _assert_baseline_blocked(harness, extra_type, correlation, "AttributeValue")
    missing_type = complete_finding(harness)
    missing_type.pop("record_type")
    _assert_baseline_blocked(harness, missing_type, correlation, "policy finding")
    _assert_baseline_blocked(
        harness,
        complete_finding(harness, aws_account={"S": "000000000000"}),
        correlation,
        "keys do not match|identity",
    )
    _assert_baseline_blocked(
        harness,
        finding,
        complete_correlation(harness, session_id={"S": "v-not-the-session"}),
        "contradicts its identity",
    )


def test_decimal_numbers_are_preserved_without_float_conversion() -> None:
    harness = load_harness()
    precise = "1.234567890123456789012345678"
    decoded = harness.deserialize_typed_item(
        {"score": {"N": precise}, "count": {"N": "1"}},
        label="probe",
    )
    assert type(decoded["score"]) is Decimal
    assert decoded["score"] == Decimal(precise)
    assert str(decoded["score"]) == precise
    assert type(decoded["count"]) is Decimal
    assert decoded["count"] == Decimal("1")
    assert not isinstance(decoded["score"], float)
    finding = complete_finding(harness)
    correlation = complete_correlation(harness)
    baseline = harness.validate_duplicate_baseline(
        finding, correlation, [finding_key_item(harness)]
    )
    native = harness.deserialize_typed_item(baseline["finding"], label="finding")
    assert type(native["schema_version"]) is Decimal
    assert native["schema_version"] == Decimal("1")
    assert baseline["finding"] is finding
    assert baseline["correlation"] is correlation


def test_valid_complete_records_pass_baseline_and_exact_comparison() -> None:
    harness = load_harness()
    finding = complete_finding(harness)
    correlation = complete_correlation(harness)
    keys = [finding_key_item(harness)]
    baseline = harness.validate_duplicate_baseline(finding, correlation, keys)
    send = harness.SendResult(
        kind="success",
        attempted_at="2026-09-16T07:00:00.000000Z",
        envelope_sha256=harness.ENVELOPE_SHA256,
        message_id=MESSAGE_ID,
    )
    harness.evaluate_duplicate_acceptance(
        finding=copy.deepcopy(finding),
        correlation=copy.deepcopy(correlation),
        finding_keys=keys,
        logs=[duplicate_completed_log(harness, MESSAGE_ID)],
        send=send,
        source={"visible": 0, "in_flight": 0, "delayed": 0},
        dlq={"visible": 2, "in_flight": 0, "delayed": 0},
        dlq_baseline={"visible": 2, "in_flight": 0, "delayed": 0},
        baseline=baseline,
    )


def _blocked_execute(harness, tmp_path: Path, mutate, match: str) -> None:
    _require_envelope()
    runtime = DuplicateRuntime(harness, tmp_path)
    mutate(runtime)
    with pytest.raises(harness.PrerequisiteError, match=match):
        harness.execute_duplicate_delivery(**runtime.kwargs())
    assert runtime.enable_plans == []
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []
    journal = load_duplicate_journal(tmp_path)
    assert journal["shutdown"]["status"] == "skipped"
    assert journal["acceptance"] == "blocked"


@pytest.mark.parametrize(
    "mutate,match",
    [
        (
            lambda rt, h: setattr(
                rt, "finding", complete_finding(h, semantic_digest={"S": "invalid"})
            ),
            "semantic_digest",
        ),
        (
            lambda rt, h: rt.finding.__delitem__("semantic_digest"),
            "semantic_digest",
        ),
        (
            lambda rt, h: rt.finding.__setitem__("semantic_digest", {"S": "0" * 64}),
            "semantic_digest",
        ),
        (
            lambda rt, h: rt.correlation.__setitem__(
                "correlated_at", {"S": "not-a-date"}
            ),
            "correlated_at|timestamp",
        ),
        (
            lambda rt, h: rt.correlation.__setitem__(
                "receive_count", {"N": "not-a-number"}
            ),
            "malformed",
        ),
        (
            lambda rt, h: rt.correlation.__setitem__("receive_count", {"N": "1.5"}),
            "fractional",
        ),
        (
            lambda rt, h: rt.correlation.__setitem__("receive_count", {"BOOL": True}),
            "positive integer|malformed",
        ),
        (
            lambda rt, h: rt.correlation.__setitem__("receive_count", {"N": "Infinity"}),
            "finite|malformed",
        ),
        (
            lambda rt, h: rt.correlation.__setitem__("receive_count", {"N": "0"}),
            "positive integer",
        ),
        (
            lambda rt, h: rt.finding.__setitem__("PK", {"S": 1}),
            "AttributeValue",
        ),
    ],
)
def test_execute_rejects_malformed_baseline_before_activation(
    tmp_path: Path, mutate, match: str
) -> None:
    harness = load_harness()
    _blocked_execute(
        harness, tmp_path, lambda runtime: mutate(runtime, harness), match
    )
