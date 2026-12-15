"""Mocked Part 6.1 Case D competing-eligible-spans execution harness.

Case D is not executed here. These tests drive ``execute_case_d()`` with
injected clients and write callables so they never assume a role, POST to
the collector, call AttachRolePolicy, apply Terraform, or read live AWS.
They lock authorization, write caps/order, partial failures, unexpected
correlation results, observation timeout, journal persistence failures,
and mandatory full-pipeline shutdown.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest

from scripts.validate_correlation_mapping_plan import (
    EXPECTED_QUEUE_ARN,
    MAPPING_UUID,
)
from tests.test_competing_call_acceptance import (
    full_envelope_target,
    mapping_change,
    pipeline_plan,
    target_create,
    target_delete,
)
from tests.test_integrated_worker_acceptance import (
    DLQ_ATTRS,
    EMPTY_ATTRS,
    PROBE_ARN,
    load_harness,
    worker_live_config,
)
from tests.test_part6_1_duplicate_acceptance import typed_from_native
from vautyn.policy_finding import compute_semantic_digest
from vautyn.transport import DeliveryResult

ROOT = Path(__file__).resolve().parents[1]
WHEN = datetime(2026, 9, 17, 1, 0, tzinfo=timezone.utc)
SESSION = "vcasedexecution000000000000001"
SPAN_1 = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
SPAN_2 = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
EVENT_1 = "cased-event-0001"
EVENT_2 = "cased-event-0002"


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
        "VAUTYN_PART61_CASE_D_AUTHORIZED",
        "VAUTYN_COMPETING_CALL_AUTHORIZED",
        "VAUTYN_COLLECTOR_URL",
    ):
        monkeypatch.delenv(name, raising=False)


def case_d_enable_plan() -> dict:
    values = full_envelope_target()
    plan = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[mapping_change(False, True), target_create(values)],
    )
    plan["planned_values"]["root_module"]["resources"][1]["values"] = values
    return plan


def case_d_disable_plan() -> dict:
    return pipeline_plan(
        mapping_enabled=False,
        include_target=False,
        changes=[mapping_change(True, False), target_delete()],
    )


def correlation_item(harness, event_id: str, *, status: str = "ambiguous") -> dict:
    item = {
        "PK": {"S": f"SESSION#{SESSION}"},
        "SK": {"S": f"CORRELATION#{event_id}"},
        "session_id": {"S": SESSION},
        "event_id": {"S": event_id},
        "event_name": {"S": "AttachRolePolicy"},
        "event_source": {"S": "iam.amazonaws.com"},
        "status": {"S": status},
        "terminal": {"BOOL": True},
        "finalization_reason": {"S": status},
        "candidate_count_recorded": {"N": "2"},
        "candidates": {
            "L": [
                {"M": {"span_id": {"S": SPAN_1}, "eligible": {"BOOL": True}}},
                {"M": {"span_id": {"S": SPAN_2}, "eligible": {"BOOL": True}}},
            ]
        },
    }
    if status == "match":
        item["matched_span_id"] = {"S": SPAN_1}
    return item


def finding_item(harness, event_id: str) -> dict:
    spec = harness.case_d_spec()
    key = harness.case_d_finding_key(event_id, spec)
    native = {
        "PK": key["PK"],
        "SK": key["SK"],
        "record_type": "policy_finding",
        "schema_version": 1,
        "finding_id": f"{key['PK']}\n{key['SK']}",
        "aws_account": harness.ACCOUNT,
        "event_id": event_id,
        "aws_region": harness.REGION,
        "event_time": "2026-09-17T01:00:00Z",
        "event_source": "iam.amazonaws.com",
        "source_identity": SESSION,
        "execution_role_arn": spec["execution_role_arn"],
        "action": "iam:AttachRolePolicy",
        "observed_role_name": harness.ROLE_NAME,
        "observed_policy_arn": harness.POLICY_ARN,
        "outcome": "within_boundary",
        "reason": "approved_tuple",
        "rule_id": spec["rule_id"],
        "rule_version": spec["rule_version"],
        "boundary_considered": True,
        "boundary_applicable": True,
        "considered_agent_id": "vautyn-agent-role-tf",
        "considered_boundary_version": spec["boundary_version"],
        "considered_boundary_digest": spec["boundary_digest"],
        "agent_id": "vautyn-agent-role-tf",
        "missing_evidence": [],
        "unsupported_evidence": [],
        "malformed_evidence": [],
        "evaluated_at": "2026-09-17T01:00:05.000000Z",
    }
    native["semantic_digest"] = compute_semantic_digest(native)
    return typed_from_native(native)


def delivery(span_id: str) -> DeliveryResult:
    return DeliveryResult(
        outcome="accepted",
        reason="accepted",
        session_id=SESSION,
        span_id=span_id,
        status_code=201,
        raw_s3_key=f"spans/{SESSION}/{span_id}.json",
        raw_s3_version_id=f"version-{span_id[-4:]}",
        request_id=f"req-{span_id[-2:]}",
    )


class CaseDRuntime:
    def __init__(self, harness, tmp_path: Path) -> None:
        self.harness = harness
        self.tmp_path = tmp_path
        self.activated = False
        self.shutdown_applied = False
        self.mapping_state = "Disabled"
        self.assume_calls = 0
        self.posts: list[str] = []
        self.attaches: list[str] = []
        self.order: list[str] = []
        self.applied_activation: list[Path] = []
        self.applied_shutdown: list[Path] = []
        self.shutdown_plans: list[Path] = []
        self.post_fail_on: str | None = None
        self.attach_fail_on: str | None = None
        self.attach_uncertain_on: str | None = None
        self.apply_activation_error: Exception | None = None
        self.correlation_target_after_enable = True
        self.journal_fail_after = 0
        self.journal_calls = 0
        self.correlations: dict[str, dict] = {}
        self.findings: dict[str, dict] = {}
        self.correlation_status_override: dict[str, str] = {}
        self.jump_after_write = False
        self.clock_now = WHEN

    def clients(self) -> dict:
        harness = self.harness
        sts = Mock()
        sts.get_caller_identity.return_value = {"Account": harness.ACCOUNT}
        sts.assume_role.return_value = {
            "AssumedRoleUser": {"Arn": f"arn:aws:sts::{harness.ACCOUNT}:assumed-role/agent/{SESSION}"},
            "Credentials": {
                "AccessKeyId": "ASIATEST",
                "SecretAccessKey": "secret",
                "SessionToken": "token",
            },
        }

        lam = Mock()

        def get_mapping(**_kwargs):
            return {
                "UUID": MAPPING_UUID,
                "State": self.mapping_state,
                "EventSourceArn": EXPECTED_QUEUE_ARN,
                "FunctionArn": (
                    "arn:aws:lambda:us-east-1:623242866475:function:vautyn-correlation-worker"
                ),
            }

        lam.get_event_source_mapping.side_effect = get_mapping
        lam.get_function_configuration.return_value = worker_live_config()

        events = Mock()

        def list_targets(**kwargs):
            targets = [{"Arn": PROBE_ARN}]
            if (
                self.activated
                and not self.shutdown_applied
                and self.correlation_target_after_enable
            ):
                targets.append({"Arn": EXPECTED_QUEUE_ARN})
            return {"Targets": targets}

        events.list_targets_by_rule.side_effect = list_targets

        sqs = Mock()

        def queue_attributes(**kwargs):
            url = kwargs["QueueUrl"]
            if url.endswith("vautyn-correlation-dlq"):
                return {"Attributes": dict(DLQ_ATTRS)}
            return {"Attributes": dict(EMPTY_ATTRS)}

        sqs.get_queue_attributes.side_effect = queue_attributes

        iam = Mock()
        iam.list_attached_role_policies.return_value = {
            "AttachedPolicies": [{"PolicyArn": harness.POLICY_ARN}],
            "IsTruncated": False,
        }

        ddb = Mock()

        def get_item(**kwargs):
            key = kwargs["Key"]
            pk = key["PK"]["S"]
            sk = key["SK"]["S"]
            if sk.startswith("FINDING#"):
                event_id = sk.split("#")[1]
                item = self.findings.get(event_id)
                return {"Item": item} if item else {}
            return {}

        ddb.get_item.side_effect = get_item

        def query(**kwargs):
            expr = kwargs["ExpressionAttributeValues"]
            pk = expr[":pk"]["S"]
            prefix = expr[":prefix"]["S"]
            items = [
                item
                for event_id, item in self.correlations.items()
                if f"SESSION#{SESSION}" == pk and f"CORRELATION#{event_id}".startswith(prefix)
            ]
            return {"Items": items}

        ddb.query.side_effect = query

        return {
            "sts": sts,
            "lambda": lam,
            "events": events,
            "sqs": sqs,
            "dynamodb": ddb,
            "iam": iam,
        }

    def fingerprint(self, _path: Path) -> dict:
        return {"sha256": "case-d-sha", "size": 1, "mtime_ns": 1}

    def enable_plan(self) -> dict:
        return case_d_enable_plan()

    def disable_plan(self) -> dict:
        return case_d_disable_plan()

    def generate_activation(self) -> tuple[Path, dict]:
        path = self.tmp_path / "alpha01-part6-1-case-d-pipeline-enable-20260917T010000Z.tfplan"
        return path, self.enable_plan()

    def generate_shutdown(self) -> tuple[Path, dict]:
        path = self.tmp_path / "alpha01-part6-1-case-d-pipeline-disable-20260917T020000Z.tfplan"
        self.shutdown_plans.append(path)
        return path, self.disable_plan()

    def read_plan(self, _path: Path) -> dict:
        return self.enable_plan()

    def read_shutdown_plan(self, _path: Path) -> dict:
        return self.disable_plan()

    def apply_activation(self, path: Path) -> None:
        self.applied_activation.append(path)
        if self.apply_activation_error is not None:
            raise self.apply_activation_error
        self.activated = True
        self.mapping_state = "Enabled"

    def apply_shutdown(self, path: Path) -> dict:
        self.applied_shutdown.append(path)
        self.shutdown_applied = True
        self.mapping_state = "Disabled"
        return {"outcome": "confirmed", "plan": str(path)}

    def assume_role(self, session_id: str) -> dict:
        self.assume_calls += 1
        self.order.append("assume")
        return {
            "AccessKeyId": "ASIATEST",
            "SecretAccessKey": "secret",
            "SessionToken": "token",
        }

    def post_span(self, span_id: str, tool_call_time: str, credentials: dict):
        self.order.append(f"post:{span_id}")
        if self.post_fail_on == span_id:
            return DeliveryResult(
                outcome="rejected",
                reason="identity_conflict",
                session_id=SESSION,
                span_id=span_id,
                status_code=409,
            )
        self.posts.append(span_id)
        return delivery(span_id)

    def attach_policy(self, span_id: str, credentials: dict):
        self.order.append(f"attach:{span_id}")
        if self.attach_uncertain_on == span_id:
            return self.harness.CaseDAttachResult(
                kind="uncertain", span_id=span_id, message="interrupted"
            )
        if self.attach_fail_on == span_id:
            return self.harness.CaseDAttachResult(
                kind="rejected", span_id=span_id, http_status=403, message="denied"
            )
        self.attaches.append(span_id)
        return self.harness.CaseDAttachResult(
            kind="success",
            span_id=span_id,
            request_id=f"req-{span_id[-2:]}",
            http_status=200,
            retry_count=0,
        )

    def now(self) -> datetime:
        return self.clock_now

    def sleep(self, seconds: float) -> None:
        self.clock_now += timedelta(seconds=seconds)

    def kwargs(self) -> dict:
        env = {self.harness.CASE_D_AUTHORIZED_ENV: "1"}
        return {
            "env": env,
            "journal_dir": self.tmp_path,
            "clients": self.clients(),
            "apply_activation": self.apply_activation,
            "apply_shutdown": self.apply_shutdown,
            "generate_activation": self.generate_activation,
            "generate_shutdown": self.generate_shutdown,
            "read_plan_json": self.read_plan,
            "read_shutdown_plan_json": self.read_shutdown_plan,
            "fingerprint": self.fingerprint,
            "workspace": lambda: "default",
            "clock": self.now,
            "sleep": self.sleep,
            "identity_factory": lambda: {"session_id": SESSION, "span_ids": [SPAN_1, SPAN_2]},
            "assume_role": self.assume_role,
            "post_span": self.post_span,
            "attach_policy": self.attach_policy,
        }

    def kwargs_live_helpers(self, *, iam_factory, transport_factory) -> dict:
        """Run the default (non-injected) write helpers with fake transports."""
        kwargs = self.kwargs()
        kwargs.pop("assume_role")
        kwargs.pop("post_span")
        kwargs.pop("attach_policy")
        kwargs["collector_url"] = "https://collector.example.test"
        kwargs["iam_factory"] = iam_factory
        kwargs["transport_factory"] = transport_factory
        return kwargs

    def two_events_ambiguous(self) -> None:
        self.correlations = {
            EVENT_1: correlation_item(self.harness, EVENT_1),
            EVENT_2: correlation_item(self.harness, EVENT_2),
        }
        self.findings = {
            EVENT_1: finding_item(self.harness, EVENT_1),
            EVENT_2: finding_item(self.harness, EVENT_2),
        }


class FakeTransport:
    def __init__(self, **kwargs: object) -> None:
        self.calls: list[str] = []

    def send(self, call) -> DeliveryResult:
        self.calls.append(call.span_id)
        return delivery(call.span_id)


def fake_iam_factory():
    iam = Mock()
    iam.attach_role_policy.return_value = {
        "ResponseMetadata": {"RequestId": "req-attach", "HTTPStatusCode": 200}
    }
    return iam


def load_journal(tmp_path: Path) -> dict:
    paths = list(tmp_path.glob("part6-1-case-d-*.json"))
    assert len(paths) == 1, f"expected one Case D journal, got {paths}"
    return json.loads(paths[0].read_text(encoding="utf-8"))


def test_execute_requires_authorization(monkeypatch, tmp_path: Path) -> None:
    harness = load_harness()
    monkeypatch.delenv(harness.CASE_D_AUTHORIZED_ENV, raising=False)
    with pytest.raises(SystemExit):
        harness.execute_case_d(journal_dir=tmp_path)


def test_case_d_iam_client_accepts_only_the_global_credential_scope() -> None:
    harness = load_harness()
    iam = Mock()
    iam.meta.region_name = "aws-global"
    harness.require_client_region(iam, label="iam")

    sts = Mock()
    sts.meta.region_name = "aws-global"
    with pytest.raises(harness.PrerequisiteError, match="region"):
        harness.require_client_region(sts, label="sts")

    wrong = Mock()
    wrong.meta.region_name = "eu-west-1"
    with pytest.raises(harness.PrerequisiteError, match="region"):
        harness.require_client_region(wrong, label="iam")


def test_review_only_still_makes_no_writes(capsys) -> None:
    harness = load_harness()
    assert harness.main(["--case-d"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["status"] == "review_only"
    assert printed["executed"] is False


def test_full_success_writes_in_order_and_shuts_down(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.two_events_ambiguous()
    result = harness.execute_case_d(**runtime.kwargs())

    assert result["acceptance"] == "passed"
    assert result["shutdown"]["status"] == "passed"
    assert runtime.assume_calls == 1
    assert runtime.posts == [SPAN_1, SPAN_2]
    assert runtime.attaches == [SPAN_1, SPAN_2]
    # Both POSTs precede either attach.
    assert runtime.order == [
        "assume",
        f"post:{SPAN_1}",
        f"post:{SPAN_2}",
        f"attach:{SPAN_1}",
        f"attach:{SPAN_2}",
    ]
    assert len(runtime.applied_activation) == 1
    assert runtime.applied_shutdown == runtime.shutdown_plans

    journal = load_journal(tmp_path)
    assert journal["shutdown"]["mapping_state"] == "Disabled"
    assert journal["observation"]["status"] == "passed"


def test_write_caps_are_enforced(tmp_path: Path) -> None:
    harness = load_harness()
    caps = harness.CaseDWriteCaps()
    caps.assume()
    with pytest.raises(harness.AcceptanceError, match="AssumeRole cap"):
        caps.assume()
    caps.post()
    caps.post()
    with pytest.raises(harness.AcceptanceError, match="POST cap"):
        caps.post()
    caps.attach()
    caps.attach()
    with pytest.raises(harness.AcceptanceError, match="AttachRolePolicy cap"):
        caps.attach()


def test_second_post_failure_prevents_attach_and_still_shuts_down(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.post_fail_on = SPAN_2
    with pytest.raises(harness.AcceptanceError):
        harness.execute_case_d(**runtime.kwargs())
    assert runtime.posts == [SPAN_1]
    assert runtime.attaches == []
    assert len(runtime.applied_activation) == 1
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_second_attach_failure_still_shuts_down(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.two_events_ambiguous()
    runtime.attach_fail_on = SPAN_2
    with pytest.raises(harness.AcceptanceError):
        harness.execute_case_d(**runtime.kwargs())
    assert runtime.posts == [SPAN_1, SPAN_2]
    assert runtime.attaches == [SPAN_1]
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_unexpected_match_correlation_is_preserved_and_fails(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.correlations = {
        EVENT_1: correlation_item(harness, EVENT_1, status="match"),
        EVENT_2: correlation_item(harness, EVENT_2),
    }
    runtime.findings = {
        EVENT_1: finding_item(harness, EVENT_1),
        EVENT_2: finding_item(harness, EVENT_2),
    }
    with pytest.raises(harness.WrongOutcomeError, match="not ambiguous"):
        harness.execute_case_d(**runtime.kwargs())
    # Shutdown still ran after a wrong outcome.
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_no_match_correlation_is_preserved_and_fails(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.correlations = {
        EVENT_1: correlation_item(harness, EVENT_1, status="no_match"),
        EVENT_2: correlation_item(harness, EVENT_2),
    }
    runtime.findings = {
        EVENT_1: finding_item(harness, EVENT_1),
        EVENT_2: finding_item(harness, EVENT_2),
    }
    with pytest.raises(harness.WrongOutcomeError, match="not ambiguous"):
        harness.execute_case_d(**runtime.kwargs())
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_observation_timeout_without_correlations_fails(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    # No correlations ever arrive -> observe_case_d_until should timeout.
    with pytest.raises(harness.AcceptanceError, match="timeout|observation failed"):
        harness.execute_case_d(**runtime.kwargs())
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_journal_failure_before_dispatch_prevents_write(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    original = harness.RunJournal.begin
    seen = {"posts": 0}

    def begin(self, operation):
        if operation.get("op") == "collector_post":
            seen["posts"] += 1
            if seen["posts"] == 2:
                raise harness.JournalError("disk full")
        return original(self, operation)

    harness.RunJournal.begin = begin
    try:
        with pytest.raises(harness.JournalError, match="disk full"):
            harness.execute_case_d(**runtime.kwargs())
    finally:
        harness.RunJournal.begin = original

    # First POST dispatched, second prevented, no attaches.
    assert runtime.posts == [SPAN_1]
    assert runtime.attaches == []
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_shutdown_is_full_pipeline_disable(tmp_path: Path) -> None:
    harness = load_harness()
    assert (
        harness.validate_case_d_pipeline_shutdown(
            case_d_disable_plan(), path=Path("alpha01-part6-1-case-d-pipeline-disable-x.tfplan")
        )
        == harness.DISABLE
    )
    assert harness.validate_case_d_pipeline_enable(
        case_d_enable_plan(), path=Path("alpha01-part6-1-case-d-pipeline-enable-x.tfplan")
    ) == harness.ENABLE
    # Mapping-only classification must be rejected as Case D activation.
    with pytest.raises(harness.PrerequisiteError):
        harness.validate_case_d_pipeline_enable(
            pipeline_plan(
                mapping_enabled=True,
                include_target=False,
                changes=[mapping_change(False, True)],
            ),
            path=Path("alpha01-part6-1-case-d-pipeline-enable-x.tfplan"),
        )


def test_case_d_observation_window_unchanged() -> None:
    harness = load_harness()
    assert harness.CASE_D_OBSERVATION_WINDOW == timedelta(minutes=20)


def test_case_d_plans_preserve_case_b_iam(tmp_path: Path) -> None:
    harness = load_harness()
    for enabled in (True, False):
        args = harness.case_d_pipeline_flag_args(enabled=enabled)
        assert "-var=attribution_case_b_enabled=true" in args
        assert "-var=correlation_mapping_only_enabled=false" in args
        assert f"-var=correlation_pipeline_enabled={'true' if enabled else 'false'}" in args


def test_live_write_helpers_do_not_double_count_caps(tmp_path: Path) -> None:
    harness = load_harness()
    journal = harness.RunJournal.create_exclusive(tmp_path, "caps", {"part": "6.1"})
    caps = harness.CaseDWriteCaps()
    sts = Mock()
    sts.assume_role.return_value = {
        "AssumedRoleUser": {
            "Arn": f"arn:aws:sts::{harness.ACCOUNT}:assumed-role/agent/{SESSION}"
        },
        "Credentials": {
            "AccessKeyId": "ASIATEST",
            "SecretAccessKey": "secret",
            "SessionToken": "token",
        },
    }

    harness.dispatch_case_d_assume(
        journal, caps, SESSION, lambda: harness.assume_case_d_role(sts, SESSION)
    )
    assert caps.assume_calls == 1

    harness.dispatch_case_d_post(
        journal,
        caps,
        span_id=SPAN_1,
        post=lambda: harness.post_case_d_span(
            session_id=SESSION,
            span_id=SPAN_1,
            tool_call_time="2026-09-17T01:00:00.000000Z",
            credentials={"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"},
            target_role=harness.CASE_D_TARGET_ROLE,
            policy_arn=harness.CASE_D_POLICY_ARN,
            collector_url="https://collector.example.test",
            transport_factory=lambda **kwargs: FakeTransport(**kwargs),
        ),
    )
    assert caps.span_posts == 1

    harness.dispatch_case_d_attach(
        journal,
        caps,
        span_id=SPAN_1,
        attach=lambda: harness.attach_case_d_policy(
            credentials={"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"},
            target_role=harness.CASE_D_TARGET_ROLE,
            policy_arn=harness.CASE_D_POLICY_ARN,
            span_id=SPAN_1,
            iam_factory=fake_iam_factory,
        ),
    )
    assert caps.attach_calls == 1


def test_full_flow_through_default_write_helpers(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.two_events_ambiguous()
    result = harness.execute_case_d(
        **runtime.kwargs_live_helpers(
            iam_factory=fake_iam_factory,
            transport_factory=lambda **kwargs: FakeTransport(**kwargs),
        )
    )
    assert result["acceptance"] == "passed"
    assert result["shutdown"]["status"] == "passed"
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_observation_rejects_wrong_event_name(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.correlations = {
        EVENT_1: correlation_item(harness, EVENT_1),
        EVENT_2: correlation_item(harness, EVENT_2),
    }
    runtime.correlations[EVENT_2]["event_name"] = {"S": "PutRolePolicy"}
    runtime.findings = {
        EVENT_1: finding_item(harness, EVENT_1),
        EVENT_2: finding_item(harness, EVENT_2),
    }
    with pytest.raises(harness.WrongOutcomeError, match="AttachRolePolicy"):
        harness.execute_case_d(**runtime.kwargs())
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_observation_rejects_unexpected_candidate_spans(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.two_events_ambiguous()
    runtime.correlations[EVENT_2]["candidates"] = {
        "L": [
            {"M": {"span_id": {"S": SPAN_1}}},
            {"M": {"span_id": {"S": "01FOREIGNSPAN0000000000000"}}},
        ]
    }
    with pytest.raises(harness.WrongOutcomeError, match="minted spans"):
        harness.execute_case_d(**runtime.kwargs())
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_ambiguous_activation_apply_still_shuts_down(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.apply_activation_error = harness.UncertainWriteError("terraform apply timed out")
    with pytest.raises(harness.UncertainWriteError):
        harness.execute_case_d(**runtime.kwargs())
    assert runtime.applied_activation
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_uncertain_attach_is_not_resent_and_shuts_down(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.two_events_ambiguous()
    runtime.attach_uncertain_on = SPAN_2
    with pytest.raises(harness.UncertainWriteError):
        harness.execute_case_d(**runtime.kwargs())
    assert runtime.attaches == [SPAN_1]
    assert runtime.order.count(f"attach:{SPAN_2}") == 1
    assert runtime.applied_shutdown == runtime.shutdown_plans


def test_missing_collector_url_fails_before_activation(tmp_path: Path) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    kwargs = runtime.kwargs()
    kwargs.pop("post_span")
    kwargs["collector_url"] = ""
    with pytest.raises(harness.PrerequisiteError, match="VAUTYN_COLLECTOR_URL"):
        harness.execute_case_d(**kwargs)
    assert runtime.applied_activation == []
    assert runtime.applied_shutdown == []


def test_absent_correlation_target_after_enable_fails_and_shuts_down(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    runtime = CaseDRuntime(harness, tmp_path)
    runtime.correlation_target_after_enable = False
    with pytest.raises(harness.PrerequisiteError, match="target is absent"):
        harness.execute_case_d(**runtime.kwargs())
    assert runtime.applied_activation
    assert runtime.applied_shutdown == runtime.shutdown_plans
