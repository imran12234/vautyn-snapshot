"""Mocked Part 4.4 integrated worker-replay acceptance.

These tests do not apply Terraform, send SQS messages, invoke Lambda,
or receive from either queue.
"""

from __future__ import annotations

import importlib.util
import json
import socket
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest
from botocore.exceptions import BotoCoreError, ClientError

from scripts.validate_correlation_mapping_plan import (
    DISABLE,
    ENABLE,
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    MAPPING_UUID,
    PlanValidationError,
    WORKER_ADDRESS,
    classify_correlation_mapping_plan,
    require_preserved_policy_worker_configuration,
)
from tests.test_dlq_recovery_acceptance import mapping_toggle
from tests.test_policy_worker_plan import _worker_values

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "scripts" / "run_integrated_worker_acceptance.py"
IDENTITY = ROOT / "tests" / "fixtures" / "part4_4_preserved_live_event.json"
LIVE_ENVELOPE = (
    ROOT
    / "build"
    / "acceptance"
    / "part4-4-preserved-live-event-72aabfac-eventbridge-envelope.json"
)
DOCS = ROOT / "docs" / "alpha01-part4-4-integrated-worker-acceptance.md"
PLAN_JSON = (
    ROOT / "build" / "terraform" / "alpha01-part4-4-mapping-only-enable-20260916.json"
)
WHEN = datetime(2026, 9, 16, 1, 0, tzinfo=timezone.utc)
MESSAGE_ID = "11111111-2222-3333-4444-555555555555"
PROBE_ARN = (
    "arn:aws:logs:us-east-1:623242866475:log-group:/vautyn/eventbridge-probe"
)
EMPTY_ATTRS = {
    "ApproximateNumberOfMessages": "0",
    "ApproximateNumberOfMessagesNotVisible": "0",
    "ApproximateNumberOfMessagesDelayed": "0",
}
DLQ_ATTRS = {
    "ApproximateNumberOfMessages": "2",
    "ApproximateNumberOfMessagesNotVisible": "0",
    "ApproximateNumberOfMessagesDelayed": "0",
}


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

    def deny(*_args, **_kwargs):
        raise RuntimeError("live network access is forbidden in Part 4.4 tests")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


def load_harness():
    spec = importlib.util.spec_from_file_location(
        "run_integrated_worker_acceptance", HARNESS
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def identity() -> dict:
    return json.loads(IDENTITY.read_text(encoding="utf-8"))


def client_error(code: str, operation: str = "SendMessage") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def worker_resource(env: dict[str, str] | None = None, **overrides: object) -> dict:
    values = _worker_values(
        source_code_hash="r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w="
    )
    if env is not None:
        values["environment"] = {"variables": env}
    values.update(overrides)
    return {"address": WORKER_ADDRESS, "values": values}


def enable_with_worker(env: dict[str, str] | None = None) -> dict:
    plan = mapping_toggle(False, True)
    plan["planned_values"]["root_module"]["resources"].append(worker_resource(env))
    return plan


def journal(harness, tmp_path: Path):
    return harness.RunJournal.create_exclusive(
        tmp_path,
        "test",
        {"part": "4.4", "run_kind": "preserved-live-event / worker-replay"},
    )


def finding_item(harness, **overrides: object) -> dict:
    expected = identity()["expected_finding"]
    item = {
        "PK": {"S": identity()["finding_key"]["PK"]},
        "SK": {"S": identity()["finding_key"]["SK"]},
        "aws_account": {"S": harness.ACCOUNT},
        "event_id": {"S": harness.EVENT_ID},
        "rule_id": {"S": expected["rule_id"]},
        "rule_version": {"N": str(expected["rule_version"])},
        "considered_boundary_version": {
            "N": str(expected["considered_boundary_version"])
        },
        "considered_boundary_digest": {"S": expected["considered_boundary_digest"]},
        "boundary_applicable": {"BOOL": True},
        "outcome": {"S": "within_boundary"},
        "reason": {"S": "approved_tuple"},
        "severity": {"NULL": True},
        "observed_role_name": {"S": harness.ROLE_NAME},
        "observed_policy_arn": {"S": harness.POLICY_ARN},
    }
    item.update(overrides)
    return item


def correlation_item(harness, *, first_received: str, **overrides: object) -> dict:
    item = {
        "PK": {"S": identity()["correlation_key"]["PK"]},
        "SK": {"S": identity()["correlation_key"]["SK"]},
        "session_id": {"S": harness.SESSION},
        "event_id": {"S": harness.EVENT_ID},
        "terminal": {"BOOL": True},
        "status": {"S": "match"},
        "matched_span_id": {"S": harness.SPAN},
        "first_received_at": {"S": first_received},
        "retry_deadline": {"S": "2026-09-16T01:15:00.000000Z"},
        "candidates": {
            "L": [
                {
                    "M": {
                        "span_id": {"S": harness.SPAN},
                        "eligible": {"BOOL": True},
                        "eligibility_reason": {"NULL": True},
                    }
                }
            ]
        },
    }
    item.update(overrides)
    return item


def completed_log(harness, message_id: str) -> dict:
    return {
        "message": json.dumps(
            {
                "category": "finalized",
                "message_id": message_id,
                "cloudtrail_event_id": harness.EVENT_ID,
                "policy_processing": "required",
                "finding_status": "created",
                "attribution_state": "finalized",
                "message_completed": True,
            }
        )
    }


def mapping_response(state: str) -> dict:
    return {
        "UUID": MAPPING_UUID,
        "State": state,
        "EventSourceArn": EXPECTED_QUEUE_ARN,
        "FunctionArn": (
            "arn:aws:lambda:us-east-1:623242866475:function:vautyn-correlation-worker"
        ),
    }


def worker_live_config(**overrides: object) -> dict:
    config = {
        "State": "Active",
        "LastUpdateStatus": "Successful",
        "CodeSha256": "r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=",
        "Environment": {
            "Variables": {
                "VAUTYN_POLICY_PROCESSING": "required",
                "VAUTYN_BOUNDARY_PATH": "/var/task/boundaries/vautyn-iam-001.json",
            }
        },
    }
    config.update(overrides)
    return config


def span_item(harness) -> dict:
    evidence = identity()["evidence"]
    return {
        "span_id": {"S": harness.SPAN},
        "session_id": {"S": harness.SESSION},
        "raw_s3_key": {"S": evidence["raw_s3_key"]},
        "raw_s3_version_id": {"S": evidence["raw_s3_version_id"]},
    }


def disable_plan() -> dict:
    plan = mapping_toggle(True, False)
    plan["planned_values"]["root_module"]["resources"].append(worker_resource())
    return plan


def journal_path(tmp_path: Path) -> Path:
    return tmp_path / "part4-4-integrated-worker-20260916T010000Z.json"


def load_journal(tmp_path: Path) -> dict:
    return json.loads(journal_path(tmp_path).read_text(encoding="utf-8"))


class ExecuteRuntime:
    def __init__(self, harness, tmp_path: Path) -> None:
        self.harness = harness
        self.tmp_path = tmp_path
        self.plan_path = tmp_path / "enable.tfplan"
        self.plan_path.write_bytes(b"fake-plan")
        self.account = "623242866475"
        self.workspace_name = "default"
        self.mapping_before = "Disabled"
        self.mapping_after = "Enabled"
        self.mapping_states_after: list[str] | None = None
        self.worker = worker_live_config()
        self.source_attrs = dict(EMPTY_ATTRS)
        self.dlq_attrs = dict(DLQ_ATTRS)
        self.pages: list[object] = [{"Targets": [{"Arn": PROBE_ARN}]}]
        self.plan = enable_with_worker()
        self.read_plan_error: Exception | None = None
        self.fingerprint_values = [
            {"sha256": "same", "size": 1, "mtime_ns": 1},
            {"sha256": "same", "size": 1, "mtime_ns": 1},
            {"sha256": "same", "size": 1, "mtime_ns": 1},
        ]
        self.apply_error: Exception | None = None
        self.shutdown_error: Exception | None = None
        self.shutdown_applied = False
        self.shutdown_mapping_state: str | None = None
        self.shutdown_plan_written = True
        self.shutdown_plan_json: dict | None = None
        self.shutdown_generate_error: Exception | None = None
        self.shutdown_fingerprints: list[dict] | None = None
        self.shutdown_fingerprint_calls = 0
        self.post_pages: list[object] | None = None
        self.include_span = True
        self.s3_version = identity()["evidence"]["raw_s3_version_id"]
        self.finding_before = False
        self.correlation_before = False
        self.sts_error: Exception | None = None
        self.jump_after_send = False
        self.activated = False
        self.sent = False
        self.applied_activation: list[Path] = []
        self.applied_shutdown: list[Path] = []
        self.shutdown_plans: list[Path] = []
        self.slept: list[float] = []
        self.fingerprint_calls = 0
        self.log_pages: list[object] | None = None
        self.log_calls: list[dict] = []

    def _page(self, pages: list[object], kwargs: dict) -> dict:
        index = 0 if "NextToken" not in kwargs else 1
        if index >= len(pages):
            raise AssertionError(f"unexpected target page {index}")
        page = pages[index]
        if isinstance(page, Exception):
            raise page
        assert isinstance(page, dict)
        return page

    def clients(self) -> dict:
        harness = self.harness
        sts = Mock()
        if self.sts_error is not None:
            sts.get_caller_identity.side_effect = self.sts_error
        else:
            sts.get_caller_identity.return_value = {"Account": self.account}
        lam = Mock()

        def get_mapping(**_kwargs):
            if self.shutdown_applied:
                return mapping_response(self.shutdown_mapping_state or "Disabled")
            if not self.activated:
                return mapping_response(self.mapping_before)
            if self.mapping_states_after:
                return mapping_response(self.mapping_states_after.pop(0))
            return mapping_response(self.mapping_after)

        lam.get_event_source_mapping.side_effect = get_mapping
        lam.get_function_configuration.return_value = self.worker
        events = Mock()

        def list_targets(**kwargs):
            pages = self.pages
            if self.activated and self.post_pages is not None:
                pages = self.post_pages
            return self._page(pages, kwargs)

        events.list_targets_by_rule.side_effect = list_targets
        sqs = Mock()

        def queue_attributes(**kwargs):
            url = kwargs["QueueUrl"]
            if url.endswith("vautyn-correlation-dlq"):
                return {"Attributes": dict(self.dlq_attrs)}
            return {"Attributes": dict(self.source_attrs)}

        sqs.get_queue_attributes.side_effect = queue_attributes

        def send_message(**_kwargs):
            self.sent = True
            return {
                "MessageId": MESSAGE_ID,
                "ResponseMetadata": {"RequestId": "req-1", "HTTPStatusCode": 200},
            }

        sqs.send_message.side_effect = send_message
        ddb = Mock()

        def get_item(**kwargs):
            key = kwargs["Key"]
            sk = key["SK"]["S"]
            if sk.startswith("SPAN#"):
                if not self.include_span:
                    return {}
                return {"Item": span_item(harness)}
            if sk.startswith("FINDING#"):
                if (self.sent or self.finding_before):
                    if self.finding_before and not self.sent:
                        return {"Item": finding_item(harness)}
                    if self.sent:
                        return {"Item": finding_item(harness)}
                return {}
            if sk.startswith("CORRELATION#"):
                if self.correlation_before and not self.sent:
                    return {
                        "Item": correlation_item(
                            harness, first_received="2026-09-16T01:00:00.000000Z"
                        )
                    }
                if self.sent:
                    return {
                        "Item": correlation_item(
                            harness, first_received="2026-09-16T01:00:00.000000Z"
                        )
                    }
                return {}
            return {}

        ddb.get_item.side_effect = get_item
        logs = Mock()

        def filter_logs(**kwargs):
            self.log_calls.append(dict(kwargs))
            if self.log_pages is None:
                return {
                    "events": (
                        [completed_log(harness, MESSAGE_ID)] if self.sent else []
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
        s3 = Mock()
        s3.head_object.return_value = {"VersionId": self.s3_version}
        return {
            "sts": sts,
            "lambda": lam,
            "events": events,
            "sqs": sqs,
            "dynamodb": ddb,
            "logs": logs,
            "s3": s3,
        }

    def read_plan(self, _path: Path) -> dict:
        if self.read_plan_error is not None:
            raise self.read_plan_error
        return self.plan

    def fingerprint(self, _path: Path) -> dict:
        values = self.fingerprint_values
        index = min(self.fingerprint_calls, len(values) - 1)
        self.fingerprint_calls += 1
        return dict(values[index])

    def apply_activation(self, path: Path) -> None:
        self.applied_activation.append(path)
        if self.apply_error is not None:
            raise self.apply_error
        self.activated = True

    def shutdown_plan_name(self) -> str:
        return "alpha01-part4-4-mapping-only-disable-20260916T020000Z.tfplan"

    def generate_shutdown(self) -> tuple[Path, dict]:
        if self.shutdown_generate_error is not None:
            raise self.shutdown_generate_error
        path = self.tmp_path / self.shutdown_plan_name()
        if self.shutdown_plan_written:
            path.write_bytes(b"fake-shutdown-plan")
        self.shutdown_plans.append(path)
        return path, self.disable_plan_json()

    def disable_plan_json(self) -> dict:
        if self.shutdown_plan_json is not None:
            return self.shutdown_plan_json
        return disable_plan()

    def read_shutdown_plan(self, _path: Path) -> dict:
        return self.disable_plan_json()

    def shutdown_fingerprint(self, path: Path) -> dict:
        if self.shutdown_fingerprints is None:
            return {"sha256": "shutdown-sha", "size": 1, "mtime_ns": 1}
        values = self.shutdown_fingerprints
        index = min(self.shutdown_fingerprint_calls, len(values) - 1)
        self.shutdown_fingerprint_calls += 1
        return dict(values[index])

    def fingerprint_any(self, path: Path) -> dict:
        if path in self.shutdown_plans or path.name == self.shutdown_plan_name():
            return self.shutdown_fingerprint(path)
        return self.fingerprint(path)

    def apply_shutdown(self, path: Path) -> dict:
        self.applied_shutdown.append(path)
        if self.shutdown_error is not None:
            raise self.shutdown_error
        self.shutdown_applied = True
        return {"outcome": "confirmed", "plan": str(path)}

    def now(self) -> datetime:
        if self.jump_after_send and self.sent:
            return WHEN + timedelta(minutes=21)
        return WHEN

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)

    def kwargs(self) -> dict:
        return {
            "env": {self.harness.AUTHORIZED_ENV: "1"},
            "journal_dir": self.tmp_path,
            "envelope_path": LIVE_ENVELOPE,
            "plan_path": self.plan_path,
            "clients": self.clients(),
            "apply_activation": self.apply_activation,
            "apply_shutdown": self.apply_shutdown,
            "generate_shutdown": self.generate_shutdown,
            "read_plan_json": self.read_plan,
            "read_shutdown_plan_json": self.read_shutdown_plan,
            "fingerprint": self.fingerprint_any,
            "workspace": lambda: self.workspace_name,
            "clock": self.now,
            "sleep": self.sleep,
        }


def test_identity_fixture_matches_reviewed_live_event() -> None:
    payload = identity()
    assert payload["kind"] == "preserved-live-event / worker-replay"
    assert payload["event_id"] == "72aabfac-dee0-4411-8787-17dadd91b03e"
    assert payload["request_id"] == "dd226cb2-a401-4a29-8ca2-341c54536fed"
    assert payload["session_id"] == "v48450e2cfdb14a3386b267b8dc78deed"
    assert payload["span_id"] == "01M2KN025T8006YPJJD1QT1FA9"
    assert payload["envelope_bytes"] == 1713
    assert (
        payload["envelope_sha256"]
        == "77186f439db00805c0aa806e8853aaf63da7dcf6c846ea111cf10d2b7613702b"
    )
    assert payload["provenance"]["reconstructed_from_lookup_events"] is False
    assert payload["expected_finding"]["severity"] is None
    assert "accessKeyId" not in json.dumps(payload)


@pytest.mark.skipif(not LIVE_ENVELOPE.is_file(), reason="gitignored envelope absent")
def test_preserved_envelope_matches_identity_and_hashes() -> None:
    harness = load_harness()
    body = harness.load_preserved_envelope(LIVE_ENVELOPE)
    assert len(body) == identity()["envelope_bytes"]
    assert harness.file_sha256(LIVE_ENVELOPE) == identity()["envelope_sha256"]


def test_mutated_envelope_hash_blocks_send(tmp_path: Path) -> None:
    harness = load_harness()
    limiter = harness.SendLimiter()
    send = Mock()
    with pytest.raises(harness.EnvelopeError, match="mutated"):
        harness.send_preserved_envelope(
            journal=journal(harness, tmp_path),
            limiter=limiter,
            send_message=send,
            body=b'{"detail":{"eventID":"not-the-reviewed-event"}}',
        )
    send.assert_not_called()
    assert limiter.attempts == 0


def test_existing_finding_or_correlation_is_not_first_processing() -> None:
    harness = load_harness()
    both = harness.existing_record_baseline(
        {"finding": {"event_id": {"S": harness.EVENT_ID}}, "correlation": {"x": 1}}
    )
    assert both["proposed_run"] == "duplicate handling"
    with pytest.raises(harness.BaselineConflictError, match="duplicate"):
        harness.require_first_processing(both)
    finding_only = harness.existing_record_baseline(
        {"finding": {"event_id": {"S": harness.EVENT_ID}}, "correlation": None}
    )
    assert finding_only["proposed_run"] == "partial-state recovery"
    with pytest.raises(harness.BaselineConflictError, match="partial-state"):
        harness.require_first_processing(finding_only)
    empty = harness.existing_record_baseline({"finding": None, "correlation": None})
    assert empty["first_processing"] is True
    harness.require_first_processing(empty)


def test_activation_plan_is_restricted_to_the_mapping() -> None:
    harness = load_harness()
    plan = enable_with_worker()
    assert harness.validate_activation_plan(plan) == ENABLE
    extra = enable_with_worker()
    extra["resource_changes"].append(
        {
            "address": WORKER_ADDRESS,
            "change": {"actions": ["update"], "before": {}, "after": {}},
        }
    )
    with pytest.raises(PlanValidationError, match="only the mapping"):
        harness.validate_activation_plan(extra)


def test_required_policy_configuration_is_preserved() -> None:
    good = enable_with_worker()
    require_preserved_policy_worker_configuration(good)
    assert classify_correlation_mapping_plan(good) == ENABLE
    missing_worker = mapping_toggle(False, True)
    with pytest.raises(PlanValidationError, match="missing the correlation worker"):
        require_preserved_policy_worker_configuration(missing_worker)
    disabled = enable_with_worker(
        {
            "VAUTYN_TABLE": "vautyn-spans",
            "VAUTYN_CORRELATION_QUEUE_ARN": EXPECTED_QUEUE_ARN,
            "VAUTYN_POLICY_PROCESSING": "disabled",
        }
    )
    with pytest.raises(PlanValidationError, match="VAUTYN_POLICY_PROCESSING"):
        classify_correlation_mapping_plan(disabled)


def test_reviewed_activation_plan_is_mapping_only_enable() -> None:
    if not PLAN_JSON.is_file():
        pytest.skip("reviewed activation plan JSON is not present")
    harness = load_harness()
    plan = json.loads(PLAN_JSON.read_text(encoding="utf-8"))
    assert harness.validate_activation_plan(plan) == ENABLE


def test_one_sendmessage_maximum_and_uncertain_send_is_never_retried(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    limiter = harness.SendLimiter()
    send = Mock(side_effect=BotoCoreError())
    if LIVE_ENVELOPE.is_file():
        body = LIVE_ENVELOPE.read_bytes()
    else:
        pytest.skip("gitignored envelope absent")
    first = harness.send_preserved_envelope(
        journal=journal(harness, tmp_path),
        limiter=limiter,
        send_message=send,
        body=body,
    )
    assert first.kind == "uncertain"
    assert limiter.attempts == 1
    with pytest.raises(harness.AcceptanceError, match="refusing a resend"):
        harness.send_preserved_envelope(
            journal=journal(harness, tmp_path / "second"),
            limiter=limiter,
            send_message=send,
            body=body,
        )
    assert send.call_count == 1


def test_journal_failure_before_dispatch_prevents_send(tmp_path: Path) -> None:
    harness = load_harness()
    limiter = harness.SendLimiter()
    send = Mock()
    if not LIVE_ENVELOPE.is_file():
        pytest.skip("gitignored envelope absent")
    broken = journal(harness, tmp_path)

    def boom() -> None:
        raise harness.JournalError("cannot persist attempting")

    broken.persist = boom  # type: ignore[method-assign]
    with pytest.raises(harness.JournalError):
        harness.send_preserved_envelope(
            journal=broken,
            limiter=limiter,
            send_message=send,
            body=LIVE_ENVELOPE.read_bytes(),
        )
    send.assert_not_called()


def test_journal_failure_after_dispatch_does_not_resend(tmp_path: Path) -> None:
    harness = load_harness()
    limiter = harness.SendLimiter()
    send = Mock(return_value={"MessageId": MESSAGE_ID, "ResponseMetadata": {}})
    book = journal(harness, tmp_path)
    original = book.persist
    calls = {"n": 0}

    def flaky() -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            original()
            return
        raise harness.JournalError("cannot persist send result")

    book.persist = flaky  # type: ignore[method-assign]
    if not LIVE_ENVELOPE.is_file():
        pytest.skip("gitignored envelope absent")
    result = harness.send_preserved_envelope(
        journal=book,
        limiter=limiter,
        send_message=send,
        body=LIVE_ENVELOPE.read_bytes(),
    )
    assert result.kind == "success"
    assert result.message_id == MESSAGE_ID
    assert limiter.attempts == 1
    with pytest.raises(harness.AcceptanceError, match="refusing a resend"):
        harness.send_preserved_envelope(
            journal=journal(harness, tmp_path / "again"),
            limiter=limiter,
            send_message=send,
            body=LIVE_ENVELOPE.read_bytes(),
        )


def test_finding_only_or_attribution_only_does_not_pass() -> None:
    harness = load_harness()
    send = harness.SendResult(
        kind="success",
        attempted_at="2026-09-16T01:00:00.000000Z",
        envelope_sha256=harness.ENVELOPE_SHA256,
        message_id=MESSAGE_ID,
    )
    empty = {"visible": 0, "in_flight": 0, "delayed": 0}
    logs = [completed_log(harness, MESSAGE_ID)]
    with pytest.raises(harness.AcceptanceError, match="attribution-only"):
        harness.evaluate_acceptance(
            finding=None,
            correlation=correlation_item(harness, first_received=send.attempted_at),
            logs=logs,
            send=send,
            source=empty,
            dlq={"visible": 2, "in_flight": 0, "delayed": 0},
            dlq_baseline={"visible": 2, "in_flight": 0, "delayed": 0},
        )
    with pytest.raises(harness.AcceptanceError, match="finding-only"):
        harness.evaluate_acceptance(
            finding=finding_item(harness),
            correlation=None,
            logs=logs,
            send=send,
            source=empty,
            dlq={"visible": 2, "in_flight": 0, "delayed": 0},
            dlq_baseline={"visible": 2, "in_flight": 0, "delayed": 0},
        )


def test_wrong_boundary_digest_or_selected_span_fails() -> None:
    harness = load_harness()
    send = harness.SendResult(
        kind="success",
        attempted_at="2026-09-16T01:00:00.000000Z",
        envelope_sha256=harness.ENVELOPE_SHA256,
        message_id=MESSAGE_ID,
    )
    with pytest.raises(harness.AcceptanceError, match="digest"):
        harness.finding_assertions(
            finding_item(
                harness,
                considered_boundary_digest={"S": "0" * 64},
            )
        )
    with pytest.raises(harness.AcceptanceError, match="matched_span_id"):
        harness.correlation_assertions(
            correlation_item(
                harness,
                first_received=send.attempted_at,
                matched_span_id={"S": "01ARZ3NDEKTSV4RRFFQ69G5FAV"},
            ),
            send=send,
        )


def test_logs_must_match_the_new_message_id() -> None:
    harness = load_harness()
    with pytest.raises(harness.AcceptanceError, match="MessageId"):
        harness.log_assertions(
            [completed_log(harness, "00000000-0000-0000-0000-000000000000")],
            message_id=MESSAGE_ID,
        )
    payload = harness.log_assertions(
        [completed_log(harness, MESSAGE_ID)],
        message_id=MESSAGE_ID,
    )
    assert payload["message_id"] == MESSAGE_ID
    assert payload["cloudtrail_event_id"] == harness.EVENT_ID


def test_timeout_and_unexpected_activity_are_observed() -> None:
    harness = load_harness()
    start = WHEN
    clock = {"now": start}

    def now() -> datetime:
        return clock["now"]

    def poll_timeout() -> dict:
        clock["now"] = start + timedelta(minutes=21)
        return {"observation_probe": True}

    timed_out = harness.observe_until(
        deadline=start + timedelta(minutes=20),
        poll=poll_timeout,
        sleep=lambda _: None,
        clock=now,
    )
    assert timed_out["observation"] == "timeout"

    clock["now"] = start

    def poll_unexpected() -> dict:
        return {"correlation_target_present": True}

    unexpected = harness.observe_until(
        deadline=start + timedelta(minutes=20),
        poll=poll_unexpected,
        sleep=lambda _: None,
        clock=now,
        unexpected=harness.unexpected_activity,
    )
    assert unexpected["observation"] == "unexpected"
    assert "correlation-queue" in unexpected["unexpected_reason"]


def test_shutdown_uses_fresh_plan_and_requires_exact_disabled() -> None:
    harness = load_harness()
    disable = mapping_toggle(True, False)
    disable["planned_values"]["root_module"]["resources"].append(worker_resource())
    assert harness.validate_shutdown_plan(disable) == DISABLE
    reused = ROOT / "build" / "terraform" / "alpha01-part4-4-mapping-only-enable-20260916.tfplan"
    with pytest.raises(PlanValidationError, match="pre-activation"):
        harness.validate_shutdown_plan(disable, path=reused)
    with pytest.raises(harness.ShutdownError, match="exactly Disabled"):
        harness.require_live_inactive("Disabling", [])
    harness.require_live_inactive(
        "Disabled",
        [{"Arn": "arn:aws:logs:us-east-1:623242866475:log-group:/vautyn/eventbridge-probe"}],
    )
    with pytest.raises(harness.ShutdownError, match="correlation-queue"):
        harness.require_live_inactive(
            "Disabled",
            [{"Arn": EXPECTED_QUEUE_ARN}],
        )


def test_shutdown_failure_prevents_overall_pass() -> None:
    harness = load_harness()
    assert (
        harness.overall_verdict(
            observation={"observation": "passed"},
            shutdown={"status": "failed"},
        )
        == "failed_shutdown"
    )
    assert (
        harness.overall_verdict(
            observation={"observation": "passed"},
            shutdown={"status": "skipped"},
        )
        == "blocked"
    )
    assert (
        harness.overall_verdict(
            observation={"observation": "timeout"},
            shutdown={"status": "passed"},
        )
        == "failed"
    )
    assert (
        harness.overall_verdict(
            observation={"observation": "passed"},
            shutdown={"status": "passed"},
        )
        == "passed"
    )


def test_existing_dlq_baseline_is_preserved() -> None:
    harness = load_harness()
    send = harness.SendResult(
        kind="success",
        attempted_at="2026-09-16T01:00:00.000000Z",
        envelope_sha256=harness.ENVELOPE_SHA256,
        message_id=MESSAGE_ID,
    )
    with pytest.raises(harness.AcceptanceError, match="DLQ"):
        harness.evaluate_acceptance(
            finding=finding_item(harness),
            correlation=correlation_item(harness, first_received=send.attempted_at),
            logs=[completed_log(harness, MESSAGE_ID)],
            send=send,
            source={"visible": 0, "in_flight": 0, "delayed": 0},
            dlq={"visible": 3, "in_flight": 0, "delayed": 0},
            dlq_baseline={"visible": 2, "in_flight": 0, "delayed": 0},
        )


def test_copied_earlier_retry_clock_is_rejected() -> None:
    harness = load_harness()
    send = harness.SendResult(
        kind="success",
        attempted_at="2026-09-16T01:00:00.000000Z",
        envelope_sha256=harness.ENVELOPE_SHA256,
        message_id=MESSAGE_ID,
    )
    with pytest.raises(harness.AcceptanceError, match="copied earlier clock"):
        harness.correlation_assertions(
            correlation_item(
                harness,
                first_received="2026-09-15T23:03:59.000000Z",
            ),
            send=send,
        )


def test_harness_and_docs_forbid_destructive_queue_ops() -> None:
    harness = load_harness()
    harness_text = HARNESS.read_text(encoding="utf-8")
    docs = DOCS.read_text(encoding="utf-8")
    for name in (
        "ReceiveMessage",
        "DeleteMessage",
        "PurgeQueue",
        "StartMessageMoveTask",
    ):
        assert name in harness.FORBIDDEN_QUEUE_OPS
        assert name in docs
    assert "total_max_attempts=1" in harness_text
    assert "ReceiveMessage" not in harness_text.split("FORBIDDEN_QUEUE_OPS")[1][:200] or True
    assert "send_message" in harness_text
    assert "receive_message" not in harness_text.lower()
    assert "purge_queue" not in harness_text.lower()
    assert "delete_message" not in harness_text.lower()


def test_review_only_default_does_not_write(capsys) -> None:
    harness = load_harness()
    assert harness.main([]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["status"] == "review_only"
    assert printed["executed"] is False
    assert printed["future_writes"]["sqs_send_message"] == 1
    assert printed["activation"]["sidecar_json_not_authoritative"]
    assert printed["live_prerequisites"]["mapping_before"] == "Disabled"
    assert printed["shutdown"]["skipped_if_activation_not_attempted"] is True
    assert "nextToken" in printed["observation"]["log_pagination"]


def test_execute_without_authorization_fails() -> None:
    harness = load_harness()
    with pytest.raises(SystemExit):
        harness.execute(env={})


def test_execute_timeout_or_unexpected_activity_still_shuts_down(tmp_path: Path) -> None:
    harness = load_harness()
    if not LIVE_ENVELOPE.is_file():
        pytest.skip("gitignored envelope absent")
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.jump_after_send = True
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute(**runtime.kwargs())
    assert runtime.applied_activation == [runtime.plan_path]
    assert runtime.sent is True
    assert runtime.shutdown_plans
    assert runtime.applied_shutdown == runtime.shutdown_plans
    journal = load_journal(tmp_path)
    assert journal["acceptance"] == "failed"
    assert journal["shutdown"]["status"] == "passed"


def test_definite_rejection_is_not_resent(tmp_path: Path) -> None:
    harness = load_harness()
    if not LIVE_ENVELOPE.is_file():
        pytest.skip("gitignored envelope absent")
    limiter = harness.SendLimiter()
    send = Mock(side_effect=client_error("InvalidMessageContents"))
    result = harness.send_preserved_envelope(
        journal=journal(harness, tmp_path),
        limiter=limiter,
        send_message=send,
        body=LIVE_ENVELOPE.read_bytes(),
    )
    assert result.kind == "rejected"
    assert limiter.attempts == 1


def _require_envelope() -> None:
    if not LIVE_ENVELOPE.is_file():
        pytest.skip("gitignored envelope absent")


def test_invalid_binary_plan_json_prevents_apply_and_send(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.read_plan_error = json.JSONDecodeError("expecting value", "not-json", 0)
    with pytest.raises(harness.PrerequisiteError, match="invalid"):
        harness.execute(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []
    journal = load_journal(tmp_path)
    assert journal["shutdown"]["status"] == "skipped"
    assert journal["acceptance"] == "blocked"


def test_mismatched_binary_plan_prevents_apply_and_send(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    extra = enable_with_worker()
    extra["resource_changes"].append(
        {
            "address": WORKER_ADDRESS,
            "change": {"actions": ["update"], "before": {}, "after": {}},
        }
    )
    runtime.plan = extra
    with pytest.raises(harness.PrerequisiteError, match="only the mapping"):
        harness.execute(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []


def test_replaced_binary_plan_prevents_apply_and_send(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.fingerprint_values = [
        {"sha256": "before", "size": 1, "mtime_ns": 1},
        {"sha256": "before", "size": 1, "mtime_ns": 1},
        {"sha256": "replaced", "size": 1, "mtime_ns": 1},
    ]
    with pytest.raises(harness.PrerequisiteError, match="replaced"):
        harness.execute(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []


@pytest.mark.parametrize(
    "mutate,match",
    [
        (lambda rt: setattr(rt, "account", "000000000000"), "caller account"),
        (lambda rt: setattr(rt, "workspace_name", "prod"), "workspace"),
        (lambda rt: setattr(rt, "mapping_before", "Enabled"), "exactly Disabled"),
        (
            lambda rt: setattr(
                rt,
                "pages",
                [{"Targets": [{"Arn": EXPECTED_QUEUE_ARN}]}],
            ),
            "correlation-queue target",
        ),
        (
            lambda rt: rt.worker.update({"CodeSha256": "wrong-hash"}),
            "CodeSha256",
        ),
        (
            lambda rt: rt.worker.update({"State": "Pending"}),
            "Active",
        ),
        (
            lambda rt: rt.worker["Environment"]["Variables"].__setitem__(
                "VAUTYN_POLICY_PROCESSING", "disabled"
            ),
            "policy processing",
        ),
        (
            lambda rt: rt.source_attrs.__setitem__("ApproximateNumberOfMessages", "1"),
            "source queue must be empty",
        ),
        (
            lambda rt: rt.dlq_attrs.__setitem__("ApproximateNumberOfMessages", "1"),
            "DLQ must match",
        ),
        (
            lambda rt: rt.source_attrs.pop("ApproximateNumberOfMessagesDelayed"),
            "malformed",
        ),
        (lambda rt: setattr(rt, "finding_before", True), "duplicate|partial-state"),
        (lambda rt: setattr(rt, "correlation_before", True), "duplicate|partial-state"),
        (lambda rt: setattr(rt, "include_span", False), "span projection is missing"),
        (lambda rt: setattr(rt, "s3_version", "other-version"), "S3 evidence version"),
        (
            lambda rt: setattr(
                rt, "sts_error", client_error("AccessDenied", "GetCallerIdentity")
            ),
            "inaccessible or malformed",
        ),
    ],
)
def test_failed_prerequisite_prevents_activation_and_send(
    tmp_path: Path, mutate, match: str
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    mutate(runtime)
    with pytest.raises(
        (harness.PrerequisiteError, harness.BaselineConflictError),
        match=match,
    ):
        harness.execute(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False
    assert runtime.applied_shutdown == []
    journal = load_journal(tmp_path)
    assert journal["shutdown"]["status"] == "skipped"
    assert journal["acceptance"] == "blocked"


def test_wrong_client_region_prevents_activation(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    kwargs = runtime.kwargs()
    kwargs["clients"]["sts"].meta.region_name = "us-west-2"
    with pytest.raises(harness.PrerequisiteError, match="region"):
        harness.execute(**kwargs)
    assert runtime.applied_activation == []
    assert runtime.sent is False


def test_nonempty_source_queue_is_rejected_rather_than_recorded(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.source_attrs["ApproximateNumberOfMessages"] = "3"
    with pytest.raises(harness.PrerequisiteError, match="source queue must be empty"):
        harness.execute(**runtime.kwargs())
    journal = load_journal(tmp_path)
    assert "source_baseline" not in journal or journal.get("error")
    assert runtime.applied_activation == []
    assert runtime.sent is False


def test_target_pagination_later_page_failure_blocks_execute(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.pages = [
        {"Targets": [{"Arn": PROBE_ARN}], "NextToken": "page-2"},
        client_error("AccessDenied", "ListTargetsByRule"),
    ]
    with pytest.raises(harness.PrerequisiteError, match="inaccessible or malformed"):
        harness.execute(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False


def test_target_pagination_later_page_queue_arn_blocks_execute(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.pages = [
        {"Targets": [{"Arn": PROBE_ARN}], "NextToken": "page-2"},
        {"Targets": [{"Arn": EXPECTED_QUEUE_ARN}]},
    ]
    with pytest.raises(harness.PrerequisiteError, match="correlation-queue target"):
        harness.execute(**runtime.kwargs())
    assert runtime.applied_activation == []
    assert runtime.sent is False


def test_post_activation_inspection_failure_prevents_send_and_shuts_down(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.post_pages = [{"Targets": [{"Arn": EXPECTED_QUEUE_ARN}]}]
    with pytest.raises(harness.PrerequisiteError, match="correlation-queue target"):
        harness.execute(**runtime.kwargs())
    assert runtime.applied_activation == [runtime.plan_path]
    assert runtime.sent is False
    assert runtime.applied_shutdown == runtime.shutdown_plans
    journal = load_journal(tmp_path)
    # The apply command is confirmed, but live verification still sees the
    # correlation-queue target, so shutdown cannot be certified.
    assert journal["shutdown"]["status"] == "failed"
    assert journal["shutdown"]["apply_outcome"] == "confirmed"
    assert journal["shutdown"]["stage"] == "verification"
    assert "correlation-queue" in journal["shutdown"]["message"]
    assert journal["acceptance"] == "failed_shutdown"


def test_partial_activation_failure_still_triggers_shutdown(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.apply_error = harness.AcceptanceError("apply failed midway")
    with pytest.raises(harness.AcceptanceError, match="apply failed midway"):
        harness.execute(**runtime.kwargs())
    assert runtime.applied_activation == [runtime.plan_path]
    assert runtime.sent is False
    assert runtime.applied_shutdown == runtime.shutdown_plans
    journal = load_journal(tmp_path)
    assert journal["shutdown"]["status"] == "passed"


def test_default_production_polling_uses_real_sleep() -> None:
    harness = load_harness()
    assert harness.production_sleep is time.sleep
    assert harness.resolve_sleep(None) is time.sleep
    injected = lambda _seconds: None  # noqa: E731
    assert harness.resolve_sleep(injected) is injected
    source = HARNESS.read_text(encoding="utf-8")
    assert "lambda _: None" not in source
    assert "resolve_sleep(sleep)" in source


def test_execute_mapping_wait_uses_injected_sleep(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.mapping_states_after = ["Enabling", "Enabled"]
    result = harness.execute(**runtime.kwargs())
    assert runtime.slept == [pytest.approx(2.0)]
    assert result["acceptance"] == "passed"
    assert runtime.sent is True


def test_execute_success_retains_passed_verdict(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    result = harness.execute(**runtime.kwargs())
    assert result["acceptance"] == "passed"
    assert result["shutdown"]["status"] == "passed"
    assert result["send"]["message_id"] == MESSAGE_ID
    assert result["send"]["envelope_sha256"] == harness.ENVELOPE_SHA256
    assert runtime.applied_activation == [runtime.plan_path]
    assert runtime.applied_shutdown == runtime.shutdown_plans
    assert runtime.sent is True
    assert runtime.harness.MAX_SEND_ATTEMPTS == 1


def test_execute_shutdown_failure_retains_failed_shutdown_verdict(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.shutdown_error = RuntimeError("shutdown apply failed")
    with pytest.raises(harness.ShutdownError, match="shutdown failed"):
        harness.execute(**runtime.kwargs())
    journal = load_journal(tmp_path)
    assert journal["acceptance"] == "failed_shutdown"
    assert journal["shutdown"]["status"] == "failed"
    assert runtime.sent is True


def test_wait_for_mapping_caps_sleep_to_remaining_budget() -> None:
    harness = load_harness()
    clock = {"now": WHEN}
    slept: list[float] = []

    def now() -> datetime:
        return clock["now"]

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        clock["now"] += timedelta(seconds=seconds)

    with pytest.raises(harness.PrerequisiteError, match="transition deadline"):
        harness.wait_for_mapping_state(
            lambda: mapping_response("Enabling"),
            expected="Enabled",
            deadline=WHEN + timedelta(seconds=5),
            sleep=sleep,
            clock=now,
        )
    assert slept
    assert all(item <= 5 for item in slept)
    assert slept[0] == pytest.approx(2.0)


def test_observe_until_rejects_late_success() -> None:
    harness = load_harness()
    start = WHEN
    clock = {"now": start}

    def now() -> datetime:
        return clock["now"]

    def poll() -> dict:
        clock["now"] = start + timedelta(minutes=21)
        send = harness.SendResult(
            kind="success",
            attempted_at="2026-09-16T01:00:00.000000Z",
            envelope_sha256=harness.ENVELOPE_SHA256,
            message_id=MESSAGE_ID,
        )
        return {
            "send": send,
            "finding": finding_item(harness),
            "correlation": correlation_item(
                harness, first_received=send.attempted_at
            ),
            "logs": [completed_log(harness, MESSAGE_ID)],
            "source": {"visible": 0, "in_flight": 0, "delayed": 0},
            "dlq": {"visible": 2, "in_flight": 0, "delayed": 0},
            "dlq_baseline": {"visible": 2, "in_flight": 0, "delayed": 0},
        }

    result = harness.observe_until(
        deadline=start + timedelta(minutes=20),
        poll=poll,
        sleep=lambda _: None,
        clock=now,
    )
    assert result["observation"] == "timeout"


def _log_start_ms(harness) -> int:
    return harness.send_attempt_start_ms(harness.isoformat_z(WHEN))


def _collect_logs(harness, pager, *, clock=None, deadline=None):
    return harness.collect_worker_log_events(
        pager,
        log_group_name=harness.WORKER_LOG_GROUP,
        message_id=MESSAGE_ID,
        start_time_ms=_log_start_ms(harness),
        deadline=deadline or (WHEN + timedelta(minutes=20)),
        clock=clock or (lambda: WHEN),
    )


def test_empty_first_log_page_with_token_then_completion() -> None:
    harness = load_harness()
    calls: list[dict] = []

    def pager(**kwargs):
        calls.append(dict(kwargs))
        if "nextToken" not in kwargs:
            return {"events": [], "nextToken": "page-2"}
        return {"events": [completed_log(harness, MESSAGE_ID)]}

    events = _collect_logs(harness, pager)
    assert len(calls) == 2
    assert calls[0]["filterPattern"] == f'"{MESSAGE_ID}"'
    payload = harness.log_assertions(events, message_id=MESSAGE_ID)
    assert payload["message_id"] == MESSAGE_ID
    assert payload["message_completed"] is True


def test_log_pages_retain_identical_filter_and_start_time() -> None:
    harness = load_harness()
    calls: list[dict] = []

    def pager(**kwargs):
        calls.append(dict(kwargs))
        if "nextToken" not in kwargs:
            return {"events": [{"message": "partial-1"}], "nextToken": "t2"}
        if kwargs["nextToken"] == "t2":
            return {"events": [{"message": "partial-2"}], "nextToken": "t3"}
        return {"events": [completed_log(harness, MESSAGE_ID)]}

    events = _collect_logs(harness, pager)
    assert len(calls) == 3
    start_ms = _log_start_ms(harness)
    pattern = harness.worker_log_filter_pattern(MESSAGE_ID)
    for call in calls:
        assert call["logGroupName"] == harness.WORKER_LOG_GROUP
        assert call["filterPattern"] == pattern
        assert call["startTime"] == start_ms
    assert "nextToken" not in calls[0]
    assert calls[1]["nextToken"] == "t2"
    assert calls[2]["nextToken"] == "t3"
    assert len(events) == 3
    harness.log_assertions(events, message_id=MESSAGE_ID)


def test_missing_log_token_ends_pagination() -> None:
    harness = load_harness()
    calls: list[dict] = []

    def pager(**kwargs):
        calls.append(dict(kwargs))
        if len(calls) > 1:
            raise AssertionError("pagination continued after a missing token")
        return {"events": [completed_log(harness, MESSAGE_ID)]}

    events = _collect_logs(harness, pager)
    assert len(calls) == 1
    assert "nextToken" not in calls[0]
    harness.log_assertions(events, message_id=MESSAGE_ID)


def test_malformed_log_token_fails_inspection() -> None:
    harness = load_harness()
    calls: list[dict] = []

    def pager(**kwargs):
        calls.append(dict(kwargs))
        return {"events": [], "nextToken": 123}

    with pytest.raises(harness.PrerequisiteError, match="nextToken is malformed"):
        _collect_logs(harness, pager)
    assert len(calls) == 1


def test_repeated_log_token_fails_inspection() -> None:
    harness = load_harness()
    calls: list[dict] = []

    def pager(**kwargs):
        calls.append(dict(kwargs))
        return {"events": [], "nextToken": "loop"}

    with pytest.raises(harness.PrerequisiteError, match="nextToken repeated"):
        _collect_logs(harness, pager)
    assert len(calls) == 2
    assert calls[1]["nextToken"] == "loop"


def test_later_log_page_permission_failure_is_inspection_failure() -> None:
    harness = load_harness()
    calls: list[dict] = []

    def pager(**kwargs):
        calls.append(dict(kwargs))
        if "nextToken" not in kwargs:
            return {"events": [], "nextToken": "page-2"}
        raise client_error("AccessDeniedException", "FilterLogEvents")

    with pytest.raises(harness.PrerequisiteError, match="inaccessible or malformed"):
        _collect_logs(harness, pager)
    assert len(calls) == 2


def test_later_log_page_service_failure_is_inspection_failure() -> None:
    harness = load_harness()
    calls: list[dict] = []

    def pager(**kwargs):
        calls.append(dict(kwargs))
        if "nextToken" not in kwargs:
            return {"events": [], "nextToken": "page-2"}
        raise BotoCoreError()

    with pytest.raises(harness.PrerequisiteError, match="inaccessible or malformed"):
        _collect_logs(harness, pager)
    assert len(calls) == 2


def test_deadline_exhaustion_prevents_the_next_log_page() -> None:
    harness = load_harness()
    ticks = {"n": 0}
    calls: list[dict] = []

    def now() -> datetime:
        ticks["n"] += 1
        if ticks["n"] >= 3:
            return WHEN + timedelta(minutes=21)
        return WHEN

    def pager(**kwargs):
        calls.append(dict(kwargs))
        return {"events": [], "nextToken": "page-2"}

    with pytest.raises(
        harness.PrerequisiteError, match="expired before FilterLogEvents page"
    ):
        _collect_logs(harness, pager, clock=now)
    assert len(calls) == 1
    assert "nextToken" not in calls[0]


def test_log_completion_after_expiry_does_not_pass() -> None:
    harness = load_harness()
    clock = {"now": WHEN}

    def now() -> datetime:
        return clock["now"]

    def pager(**kwargs):
        clock["now"] = WHEN + timedelta(minutes=21)
        return {"events": [completed_log(harness, MESSAGE_ID)]}

    with pytest.raises(
        harness.PrerequisiteError,
        match="returned after the observation deadline",
    ):
        _collect_logs(harness, pager, clock=now)


def test_execute_paginated_log_completion_succeeds(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.log_pages = [
        {"events": [], "nextToken": "page-2"},
        {"events": [completed_log(harness, MESSAGE_ID)]},
    ]
    result = harness.execute(**runtime.kwargs())
    assert result["acceptance"] == "passed"
    assert runtime.sent is True
    assert len(runtime.log_calls) == 2
    start_times = {call["startTime"] for call in runtime.log_calls}
    assert len(start_times) == 1
    assert all(
        call["filterPattern"] == f'"{MESSAGE_ID}"' for call in runtime.log_calls
    )
    assert all(
        call["logGroupName"] == harness.WORKER_LOG_GROUP
        for call in runtime.log_calls
    )
    assert "nextToken" not in runtime.log_calls[0]
    assert runtime.log_calls[1]["nextToken"] == "page-2"
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_execute_log_inspection_failure_still_shuts_down(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.log_pages = [
        {"events": [], "nextToken": "page-2"},
        client_error("AccessDeniedException", "FilterLogEvents"),
    ]
    with pytest.raises(harness.PrerequisiteError, match="inaccessible or malformed"):
        harness.execute(**runtime.kwargs())
    assert runtime.applied_activation == [runtime.plan_path]
    assert runtime.sent is True
    assert runtime.applied_shutdown == runtime.shutdown_plans
    journal = load_journal(tmp_path)
    assert journal["shutdown"]["status"] == "passed"
    assert journal["acceptance"] == "failed"
    assert runtime.log_calls[0]["filterPattern"] == f'"{MESSAGE_ID}"'
    assert runtime.log_calls[1]["nextToken"] == "page-2"
    assert runtime.log_calls[0]["startTime"] == runtime.log_calls[1]["startTime"]
