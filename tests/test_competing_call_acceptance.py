"""Review-only competing-call / ambiguity acceptance.

Live CloudTrail processing is not activated here. These tests lock the
existing scorer rule, the bounded harness, and the pipeline plan scope.
Do not change MATCH_THRESHOLD, AMBIGUITY_MARGIN, or resource gates.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from botocore.config import Config

from scripts.validate_correlation_mapping_plan import (
    ALREADY_INACTIVE,
    DISABLE,
    ENABLE,
    EVENT_RULE_NAME,
    EXPECTED_FUNCTION_ARN,
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    MAPPING_UUID,
    PlanValidationError,
    classify_correlation_mapping_plan,
)
from scripts.validate_correlation_pipeline_plan import (
    EXPECTED_TARGET_ADDRESS,
    EXPECTED_TARGET_ID,
    TARGET_ADDRESS_PREFIX,
    classify_correlation_pipeline_plan,
)
from vautyn.correlate import parse_event
from vautyn.process import ProcessingState, process_correlation
from vautyn.record import CorrelationWriteResult, RetryContext, build_correlation_item
from vautyn.score import (
    AMBIGUITY_MARGIN,
    MATCH_THRESHOLD,
    TEMPORAL_WINDOW,
    linear_decay,
    score_candidate,
    select_match,
)

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "scripts" / "run_competing_call_acceptance.py"
DOCS = ROOT / "docs" / "milestone23-acceptance.md"
WORKER_TF = (ROOT / "infra" / "correlation_worker.tf").read_text()
VARIABLES_TF = (ROOT / "infra" / "variables.tf").read_text()
TIMELINE = (ROOT / "web" / "src" / "Timeline.tsx").read_text()
APP = (ROOT / "web" / "src" / "App.tsx").read_text()

ACCOUNT = "623242866475"
ROLE_NAME = "vautyn-attribution-target-tf"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{ROLE_NAME}"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/vautyn-attribution-deny-only"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
EVENT_TIME = "2026-09-12T06:00:00.000000Z"
FIRST = datetime(2026, 9, 12, 6, 0, 5, tzinfo=timezone.utc)

FORBIDDEN_SESSIONS = {
    "v6275e6533ee24722955c7e185bd11a06",
    "v3e7e83aec4da47cc8f7856f3f961628d",
    "vsyntheticdelayedtelemetry00000001",
    "vsyntheticterminalnocand000000001",
    "vlocaltestambiguity00000000000001",
}
DENIED_SESSION = "v3e7e83aec4da47cc8f7856f3f961628d"


def load_harness():
    spec = importlib.util.spec_from_file_location("run_competing_call_acceptance", HARNESS)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def attach_event(
    *,
    event_time: str = EVENT_TIME,
    event_id: str = "competing-event-1",
    session: str = "vcompetingcalltest000000000000001",
    policy_arn: str = POLICY_ARN,
) -> dict:
    return {
        "version": "0",
        "id": "envelope",
        "source": "aws.iam",
        "account": ACCOUNT,
        "time": event_time,
        "region": "us-east-1",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventID": event_id,
            "eventName": "AttachRolePolicy",
            "eventSource": "iam.amazonaws.com",
            "eventTime": event_time.replace(".000000Z", "Z"),
            "recipientAccountId": ACCOUNT,
            "userIdentity": {
                "sessionContext": {"sourceIdentity": session},
            },
            "requestParameters": {
                "roleName": ROLE_NAME,
                "policyArn": policy_arn,
            },
        },
    }


def span(
    span_id: str,
    tool_call_time: str,
    *,
    policy_arn: str = POLICY_ARN,
    role_arn: str = ROLE_ARN,
) -> dict:
    return {
        "span_id": span_id,
        "canonical_service": "iam",
        "canonical_action": "AttachRolePolicy",
        "primary_resource": role_arn,
        "policy_arn": policy_arn,
        "tool_call_time": tool_call_time,
        "normalizer_version": 2,
    }


def shift(base: str, seconds: int) -> str:
    instant = datetime.fromisoformat(base.removesuffix("Z") + "+00:00")
    moved = instant + timedelta(seconds=seconds)
    return moved.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def mapping_values(enabled: bool) -> dict:
    return {
        "enabled": enabled,
        "uuid": MAPPING_UUID,
        "id": MAPPING_UUID,
        "event_source_arn": EXPECTED_QUEUE_ARN,
        "function_name": EXPECTED_FUNCTION_ARN,
        "batch_size": 5,
        "maximum_batching_window_in_seconds": 1,
        "function_response_types": ["ReportBatchItemFailures"],
        "scaling_config": [{"maximum_concurrency": 5}],
    }


def target_values() -> dict:
    return {
        "arn": EXPECTED_QUEUE_ARN,
        "rule": EVENT_RULE_NAME,
        "target_id": EXPECTED_TARGET_ID,
    }


def pipeline_plan(
    *,
    mapping_enabled: bool,
    include_target: bool,
    changes: list | None,
) -> dict:
    resources = [
        {
            "address": MAPPING_ADDRESS,
            "values": mapping_values(mapping_enabled),
        }
    ]
    if include_target:
        resources.append(
            {
                "address": EXPECTED_TARGET_ADDRESS,
                "values": target_values(),
            }
        )
    return {
        "planned_values": {"root_module": {"resources": resources, "child_modules": []}},
        "resource_changes": changes or [],
    }


def mapping_change(enabled_from: bool, enabled_to: bool) -> dict:
    return {
        "address": MAPPING_ADDRESS,
        "change": {
            "actions": ["update"],
            "before": mapping_values(enabled_from),
            "after": mapping_values(enabled_to),
            "after_unknown": {"last_modified": True, "state": True},
        },
    }


def target_create(after: dict | None = None, **after_overrides: object) -> dict:
    values = target_values()
    if after is not None:
        values = after
    values.update(after_overrides)
    return {
        "address": EXPECTED_TARGET_ADDRESS,
        "change": {
            "actions": ["create"],
            "before": None,
            "after": values,
        },
    }


def target_delete(before: dict | None = None) -> dict:
    return {
        "address": EXPECTED_TARGET_ADDRESS,
        "change": {
            "actions": ["delete"],
            "before": before or target_values(),
            "after": None,
        },
    }


def test_ambiguity_rule_constants_are_unchanged() -> None:
    assert MATCH_THRESHOLD == 60.0
    assert AMBIGUITY_MARGIN == 10.0
    assert TEMPORAL_WINDOW == timedelta(minutes=15)


def test_sequential_same_role_same_policy_spans_are_ambiguous() -> None:
    parsed = parse_event(attach_event())
    first = span("01COMPETINGSPAN00000000000001", EVENT_TIME)
    second = span("01COMPETINGSPAN00000000000002", shift(EVENT_TIME, 2))
    result = select_match(parsed, [first, second])
    assert result.status == "ambiguous"
    assert result.match is None
    assert len(result.candidates) == 2
    assert all(candidate.eligible is True for candidate in result.candidates)
    totals = [candidate.score.total for candidate in result.candidates]
    assert min(totals) >= MATCH_THRESHOLD
    assert max(totals) - min(totals) <= AMBIGUITY_MARGIN
    closer = score_candidate(parsed, first)
    farther = score_candidate(parsed, second)
    assert closer.action_points == 40.0
    assert closer.resource_points == 40.0
    assert farther.action_points == 40.0
    assert farther.resource_points == 40.0
    assert closer.total == pytest.approx(100.0)
    assert farther.total == pytest.approx(80.0 + linear_decay(2, TEMPORAL_WINDOW))
    assert closer.total - farther.total == pytest.approx(2 / 45)
    assert closer.total - farther.total < 0.05


def test_each_of_two_events_sees_both_eligible_spans() -> None:
    first_event = parse_event(attach_event(event_id="event-a"))
    second_event = parse_event(
        attach_event(event_id="event-b", event_time=shift(EVENT_TIME, 3))
    )
    spans = [
        span("01COMPETINGSPAN00000000000001", EVENT_TIME),
        span("01COMPETINGSPAN00000000000002", shift(EVENT_TIME, 3)),
    ]
    for event in (first_event, second_event):
        result = select_match(event, spans)
        assert result.status == "ambiguous"
        assert result.match is None
        assert {item.span["span_id"] for item in result.candidates} == {
            "01COMPETINGSPAN00000000000001",
            "01COMPETINGSPAN00000000000002",
        }


def test_margin_boundary_stays_inclusive_then_selects() -> None:
    parsed = parse_event(attach_event())
    at_margin = select_match(
        parsed,
        [
            span("01COMPETINGSPAN00000000000001", EVENT_TIME),
            span("01COMPETINGSPAN00000000000002", shift(EVENT_TIME, 450)),
        ],
    )
    assert at_margin.status == "ambiguous"
    assert at_margin.match is None
    beyond = select_match(
        parsed,
        [
            span("01COMPETINGSPAN00000000000001", EVENT_TIME),
            span("01COMPETINGSPAN00000000000002", shift(EVENT_TIME, 451)),
        ],
    )
    assert beyond.status == "match"
    assert beyond.match is not None
    assert beyond.match.span["span_id"] == "01COMPETINGSPAN00000000000001"


def test_wrong_policy_cannot_create_ambiguity() -> None:
    parsed = parse_event(attach_event())
    result = select_match(
        parsed,
        [
            span("01COMPETINGSPAN00000000000001", EVENT_TIME, policy_arn=ADMIN),
            span("01COMPETINGSPAN00000000000002", EVENT_TIME),
        ],
    )
    assert result.status == "match"
    assert result.match is not None
    assert result.match.span["span_id"] == "01COMPETINGSPAN00000000000002"
    assert result.candidates[0].eligible is False


def test_ambiguity_finalizes_immediately_without_winner() -> None:
    from vautyn.record import FinalizationContext

    envelope = attach_event()
    parsed = parse_event(envelope)
    first = span("01COMPETINGSPAN00000000000001", EVENT_TIME)
    second = span("01COMPETINGSPAN00000000000002", shift(EVENT_TIME, 2))
    scored = select_match(parsed, [first, second])
    retry = RetryContext(FIRST)
    record = build_correlation_item(
        parsed,
        scored,
        receive_count=1,
        finalization=FinalizationContext(retry=retry, attempted_at=FIRST, reason="ambiguous"),
    )
    assert record["status"] == "ambiguous"
    assert record["terminal"] is True
    assert record["finalization_reason"] == "ambiguous"
    assert "matched_span_id" not in record
    assert record["candidate_count_recorded"] == 2

    with (
        patch("vautyn.process.read_final_correlation", return_value=None),
        patch("vautyn.process.find_candidates", return_value=[first, second]),
        patch(
            "vautyn.process.write_correlation",
            return_value=CorrelationWriteResult(record, False),
        ),
    ):
        outcome = process_correlation(
            envelope, "vautyn-spans", retry=retry, receive_count=1, now=FIRST
        )
    assert outcome.state is ProcessingState.FINALIZED
    assert outcome.reason == "ambiguous"
    assert "matched_span_id" not in outcome.record


def collector_success(span_id: str, tool_call_time: str, harness):
    return harness.simulate_agent.CollectorPostResult(
        kind="success",
        span_id=span_id,
        tool_call_time=tool_call_time,
        status_code=201,
        raw_s3_key=f"spans/session/{span_id}.json",
        raw_s3_version_id=f"version-{span_id[-4:]}",
    )


def authorize_harness(harness, monkeypatch) -> None:
    monkeypatch.setenv(harness.AUTHORIZED_ENV, "1")
    env = {
        "VAUTYN_AGENT_ROLE_ARN": "arn:aws:iam::623242866475:role/vautyn-agent-role-tf",
        "VAUTYN_TARGET_ROLE": "vautyn-spike-target-tf",
        "VAUTYN_COLLECTOR_URL": "https://collector.test",
        "VAUTYN_SIGV4_REGION": "us-east-1",
    }
    monkeypatch.setenv("VAUTYN_ATTRIBUTION_TARGET_ROLE", ROLE_NAME)
    monkeypatch.setenv("VAUTYN_ATTRIBUTION_POLICY_ARN", POLICY_ARN)
    monkeypatch.setattr(harness.simulate_agent, "load_required_env", lambda: env)
    monkeypatch.setattr(
        harness.simulate_agent, "generate_session_id", lambda: "vcompetingcalltest000000000000001"
    )
    span_ids = iter(["01COMPETINGSPAN00000000000001", "01COMPETINGSPAN00000000000002"])
    monkeypatch.setattr(harness.simulate_agent, "generate_span_id", lambda: next(span_ids))
    monkeypatch.setattr(
        harness,
        "assume_agent_role",
        lambda *_args, **_kwargs: {
            "Credentials": {
                "AccessKeyId": "ASIATEST",
                "SecretAccessKey": "secret",
                "SessionToken": "token",
            }
        },
    )


def read_journal(directory: Path, session: str = "vcompetingcalltest000000000000001") -> dict:
    return json.loads((directory / f"competing-call-run-{session}.json").read_text())


def test_harness_review_mode_does_not_call_aws(monkeypatch) -> None:
    harness = load_harness()
    assume = MagicMock()
    post = MagicMock()
    attach = MagicMock()
    monkeypatch.setattr(harness, "assume_agent_role", assume)
    monkeypatch.setattr(harness.simulate_agent, "emit_telemetry", post)
    monkeypatch.setattr(harness, "attach_deny_only", attach)
    assert harness.main([]) == 0
    assume.assert_not_called()
    post.assert_not_called()
    attach.assert_not_called()
    plan = harness.review_plan()
    assert plan["bounded_calls"]["collector_span_posts"] == 2
    assert plan["bounded_calls"]["iam_attach_role_policy"] == 2
    assert plan["bounded_calls"]["sts_assume_role"] == 1
    assert plan["order"] == [
        "assume once",
        "POST span 1",
        "POST span 2",
        "AttachRolePolicy 1",
        "AttachRolePolicy 2",
    ]
    assert "AdministratorAccess" in plan["never"]
    assert plan["denied_scenario_1"].startswith(DENIED_SESSION)


def test_harness_execute_requires_authorization_env(monkeypatch) -> None:
    harness = load_harness()
    monkeypatch.delenv(harness.AUTHORIZED_ENV, raising=False)
    assume = MagicMock()
    monkeypatch.setattr(harness, "assume_agent_role", assume)
    with pytest.raises(SystemExit):
        harness.execute()
    assume.assert_not_called()


def test_harness_execute_posts_both_spans_before_either_attach(
    monkeypatch, tmp_path: Path
) -> None:
    harness = load_harness()
    authorize_harness(harness, monkeypatch)
    order: list[str] = []

    def assume(*_args, **_kwargs):
        order.append("assume")
        return {
            "Credentials": {
                "AccessKeyId": "ASIATEST",
                "SecretAccessKey": "secret",
                "SessionToken": "token",
            }
        }

    def post(_env, **kwargs):
        order.append(f"post:{kwargs['span_id']}")
        return collector_success(kwargs["span_id"], kwargs["tool_call_time"], harness)

    def attach(*_args, **kwargs):
        order.append(f"attach:{kwargs['span_id']}")
        return harness.AttachAttemptResult(
            kind="success",
            span_id=kwargs["span_id"],
            request_started_at="2026-09-12T06:00:00.000000Z",
            response_received_at="2026-09-12T06:00:00.100000Z",
            request_id=f"req-{kwargs['span_id'][-2:]}",
            http_status=200,
            retry_count=0,
        )

    monkeypatch.setattr(harness, "assume_agent_role", assume)
    monkeypatch.setattr(harness.simulate_agent, "post_collector_span", post)
    monkeypatch.setattr(harness, "attach_deny_only", attach)
    assert harness.execute(evidence_dir=tmp_path) == 0
    assert order == [
        "assume",
        "post:01COMPETINGSPAN00000000000001",
        "post:01COMPETINGSPAN00000000000002",
        "attach:01COMPETINGSPAN00000000000001",
        "attach:01COMPETINGSPAN00000000000002",
    ]
    journal = read_journal(tmp_path)
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    attaches = [item for item in journal["operations"] if item["op"] == "attach_role_policy"]
    assert [item["span_id"] for item in posts] == [
        "01COMPETINGSPAN00000000000001",
        "01COMPETINGSPAN00000000000002",
    ]
    assert [item["span_id"] for item in attaches] == [
        "01COMPETINGSPAN00000000000001",
        "01COMPETINGSPAN00000000000002",
    ]
    assert all(item["raw_s3_key"] for item in posts)
    assert all(item["raw_s3_version_id"] for item in posts)
    assert all(item["retry_count"] == 0 for item in attaches)
    assert "Credentials" not in json.dumps(journal)
    assert "ASIATEST" not in json.dumps(journal)


def test_second_post_failure_preserves_first_success(monkeypatch, tmp_path: Path) -> None:
    harness = load_harness()
    authorize_harness(harness, monkeypatch)
    attach = MagicMock()
    monkeypatch.setattr(harness, "attach_deny_only", attach)

    def post(_env, **kwargs):
        if kwargs["span_id"].endswith("1"):
            return collector_success(kwargs["span_id"], kwargs["tool_call_time"], harness)
        return harness.simulate_agent.CollectorPostResult(
            kind="rejected",
            span_id=kwargs["span_id"],
            tool_call_time=kwargs["tool_call_time"],
            status_code=409,
            message="collector detected conflicting content for this span identity",
        )

    monkeypatch.setattr(harness.simulate_agent, "post_collector_span", post)
    with pytest.raises(SystemExit):
        harness.execute(evidence_dir=tmp_path)
    attach.assert_not_called()
    journal = read_journal(tmp_path)
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert posts[0]["status"] == "success"
    assert posts[0]["http_status"] == 201
    assert posts[0]["raw_s3_key"]
    assert posts[1]["status"] == "rejected"
    assert posts[1]["http_status"] == 409
    assert posts[1]["tool_call_time"]
    assert posts[1]["span_id"] == "01COMPETINGSPAN00000000000002"


def test_collector_timeout_and_malformed_success_are_uncertain(
    monkeypatch, tmp_path: Path
) -> None:
    harness = load_harness()
    authorize_harness(harness, monkeypatch)
    attach = MagicMock()
    monkeypatch.setattr(harness, "attach_deny_only", attach)
    monkeypatch.setattr(
        harness.simulate_agent,
        "post_collector_span",
        lambda *_args, **kwargs: harness.simulate_agent.CollectorPostResult(
            kind="uncertain",
            span_id=kwargs["span_id"],
            tool_call_time=kwargs["tool_call_time"],
            message="collector connection failure: TimeoutException",
        ),
    )
    with pytest.raises(SystemExit):
        harness.execute(evidence_dir=tmp_path)
    attach.assert_not_called()
    first = read_journal(tmp_path)
    post = next(item for item in first["operations"] if item["op"] == "collector_post")
    assert post["status"] == "uncertain"
    assert post["http_status"] is None
    assert post["span_id"] == "01COMPETINGSPAN00000000000001"

    second_dir = tmp_path / "malformed"
    monkeypatch.setattr(
        harness.simulate_agent,
        "generate_session_id",
        lambda: "vcompetingcalltest000000000000002",
    )
    span_ids = iter(["01COMPETINGSPAN00000000000001", "01COMPETINGSPAN00000000000002"])
    monkeypatch.setattr(harness.simulate_agent, "generate_span_id", lambda: next(span_ids))
    monkeypatch.setattr(
        harness.simulate_agent,
        "post_collector_span",
        lambda *_args, **kwargs: harness.simulate_agent.CollectorPostResult(
            kind="uncertain",
            span_id=kwargs["span_id"],
            tool_call_time=kwargs["tool_call_time"],
            status_code=201,
            message="collector returned success with an invalid JSON response",
        ),
    )
    with pytest.raises(SystemExit):
        harness.execute(evidence_dir=second_dir)
    malformed = read_journal(second_dir, "vcompetingcalltest000000000000002")
    posted = next(item for item in malformed["operations"] if item["op"] == "collector_post")
    assert posted["status"] == "uncertain"
    assert posted["http_status"] == 201
    assert posted["raw_s3_key"] is None


def test_second_attach_failure_preserves_first_attach(monkeypatch, tmp_path: Path) -> None:
    harness = load_harness()
    authorize_harness(harness, monkeypatch)
    monkeypatch.setattr(
        harness.simulate_agent,
        "post_collector_span",
        lambda *_args, **kwargs: collector_success(
            kwargs["span_id"], kwargs["tool_call_time"], harness
        ),
    )

    def attach(*_args, **kwargs):
        if kwargs["span_id"].endswith("1"):
            return harness.AttachAttemptResult(
                kind="success",
                span_id=kwargs["span_id"],
                request_started_at="2026-09-12T06:00:00.000000Z",
                response_received_at="2026-09-12T06:00:00.100000Z",
                request_id="req-1",
                http_status=200,
                retry_count=0,
            )
        return harness.AttachAttemptResult(
            kind="rejected",
            span_id=kwargs["span_id"],
            request_started_at="2026-09-12T06:00:01.000000Z",
            response_received_at="2026-09-12T06:00:01.100000Z",
            request_id="req-2",
            http_status=403,
            retry_count=0,
            message="denied",
        )

    monkeypatch.setattr(harness, "attach_deny_only", attach)
    with pytest.raises(SystemExit):
        harness.execute(evidence_dir=tmp_path)
    journal = read_journal(tmp_path)
    attaches = [item for item in journal["operations"] if item["op"] == "attach_role_policy"]
    assert attaches[0]["status"] == "success"
    assert attaches[0]["span_id"] == "01COMPETINGSPAN00000000000001"
    assert attaches[1]["status"] == "rejected"
    assert attaches[1]["span_id"] == "01COMPETINGSPAN00000000000002"
    assert attaches[1]["http_status"] == 403


def test_systemexit_and_keyboardinterrupt_preserve_partial_evidence(
    monkeypatch, tmp_path: Path
) -> None:
    harness = load_harness()
    authorize_harness(harness, monkeypatch)
    attach = MagicMock()
    monkeypatch.setattr(harness, "attach_deny_only", attach)
    calls = {"n": 0}

    def post(*_args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return collector_success(kwargs["span_id"], kwargs["tool_call_time"], harness)
        raise SystemExit("collector rejected telemetry")

    monkeypatch.setattr(harness.simulate_agent, "post_collector_span", post)
    with pytest.raises(SystemExit):
        harness.execute(evidence_dir=tmp_path)
    attach.assert_not_called()
    journal = read_journal(tmp_path)
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert posts[0]["status"] == "success"
    assert posts[1]["status"] == "uncertain"
    assert posts[1]["tool_call_time"]

    interrupt_dir = tmp_path / "interrupt"
    monkeypatch.setattr(
        harness.simulate_agent,
        "generate_session_id",
        lambda: "vcompetingcalltest000000000000003",
    )
    span_ids = iter(["01COMPETINGSPAN00000000000001", "01COMPETINGSPAN00000000000002"])
    monkeypatch.setattr(harness.simulate_agent, "generate_span_id", lambda: next(span_ids))
    calls["n"] = 0

    def interrupted(*_args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return collector_success(kwargs["span_id"], kwargs["tool_call_time"], harness)
        raise KeyboardInterrupt

    monkeypatch.setattr(harness.simulate_agent, "post_collector_span", interrupted)
    with pytest.raises(SystemExit):
        harness.execute(evidence_dir=interrupt_dir)
    interrupted_journal = read_journal(interrupt_dir, "vcompetingcalltest000000000000003")
    second = [
        item
        for item in interrupted_journal["operations"]
        if item["op"] == "collector_post"
    ][1]
    assert second["status"] == "uncertain"
    assert "not sent" not in json.dumps(interrupted_journal)


def test_evidence_collision_does_not_overwrite(monkeypatch, tmp_path: Path) -> None:
    harness = load_harness()
    authorize_harness(harness, monkeypatch)
    assume = MagicMock()
    monkeypatch.setattr(harness, "assume_agent_role", assume)
    existing = tmp_path / "competing-call-run-vcompetingcalltest000000000000001.json"
    existing.write_text('{"keep": true}\n', encoding="utf-8")
    with pytest.raises(SystemExit):
        harness.execute(evidence_dir=tmp_path)
    assume.assert_not_called()
    assert json.loads(existing.read_text()) == {"keep": True}


def test_journal_failure_prevents_the_next_operation(monkeypatch, tmp_path: Path) -> None:
    harness = load_harness()
    authorize_harness(harness, monkeypatch)
    posted: list[str] = []
    attach = MagicMock()
    monkeypatch.setattr(harness, "attach_deny_only", attach)

    def post(*_args, **kwargs):
        posted.append(kwargs["span_id"])
        return collector_success(kwargs["span_id"], kwargs["tool_call_time"], harness)

    monkeypatch.setattr(harness.simulate_agent, "post_collector_span", post)
    original = harness.RunJournal.begin
    seen = {"posts": 0}

    def begin(self, operation):
        if operation.get("op") == "collector_post":
            seen["posts"] += 1
            if seen["posts"] == 2:
                raise harness.JournalError("disk full")
        return original(self, operation)

    monkeypatch.setattr(harness.RunJournal, "begin", begin)
    with pytest.raises(SystemExit):
        harness.execute(evidence_dir=tmp_path)
    assert posted == ["01COMPETINGSPAN00000000000001"]
    attach.assert_not_called()
    journal = read_journal(tmp_path)
    collector_ops = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert len(collector_ops) == 1
    assert collector_ops[0]["status"] == "success"


def test_uncertain_outcome_does_not_retry_or_continue(monkeypatch, tmp_path: Path) -> None:
    harness = load_harness()
    authorize_harness(harness, monkeypatch)
    attach = MagicMock()
    monkeypatch.setattr(harness, "attach_deny_only", attach)
    posts = MagicMock()

    def post(*_args, **kwargs):
        posts(kwargs["span_id"])
        return harness.simulate_agent.CollectorPostResult(
            kind="uncertain",
            span_id=kwargs["span_id"],
            tool_call_time=kwargs["tool_call_time"],
            message="collector connection failure: TimeoutException",
        )

    monkeypatch.setattr(harness.simulate_agent, "post_collector_span", post)
    with pytest.raises(SystemExit):
        harness.execute(evidence_dir=tmp_path)
    assert posts.call_count == 1
    attach.assert_not_called()
    journal = read_journal(tmp_path)
    assert [item["status"] for item in journal["operations"] if item["op"] == "collector_post"] == [
        "uncertain"
    ]


def test_harness_rejects_administrator_access(monkeypatch) -> None:
    harness = load_harness()
    env = {
        "VAUTYN_TARGET_ROLE": "vautyn-spike-target-tf",
        "VAUTYN_AGENT_ROLE_ARN": "arn:aws:iam::623242866475:role/vautyn-agent-role-tf",
        "VAUTYN_COLLECTOR_URL": "https://collector.test",
        "VAUTYN_SIGV4_REGION": "us-east-1",
    }
    monkeypatch.setenv("VAUTYN_ATTRIBUTION_TARGET_ROLE", ROLE_NAME)
    monkeypatch.setenv("VAUTYN_ATTRIBUTION_POLICY_ARN", ADMIN)
    with pytest.raises(SystemExit):
        harness.require_attribution_target(env)


def test_harness_disables_retries_with_total_max_attempts() -> None:
    harness = load_harness()
    assert harness.NO_RETRY.retries["total_max_attempts"] == 1
    retries_after_initial = Config(
        retries={"max_attempts": 1, "mode": "standard"}
    ).retries["max_attempts"]
    assert retries_after_initial == 1


def test_harness_does_not_reuse_reserved_identities() -> None:
    harness = load_harness()
    assert FORBIDDEN_SESSIONS <= harness.RESERVED_SESSION_IDS
    assert DENIED_SESSION in harness.RESERVED_SESSION_IDS


def full_envelope_target() -> dict:
    return {
        "arn": EXPECTED_QUEUE_ARN,
        "rule": EVENT_RULE_NAME,
        "target_id": EXPECTED_TARGET_ID,
        "event_bus_name": "default",
        "force_destroy": False,
        "input": None,
        "input_path": None,
        "input_transformer": [],
        "role_arn": None,
        "sqs_target": [],
        "id": "computed-later",
    }


def test_pipeline_enable_and_disable_are_exactly_mapping_plus_target() -> None:
    enable = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[mapping_change(False, True), target_create()],
    )
    assert classify_correlation_pipeline_plan(enable) == ENABLE
    disable = pipeline_plan(
        mapping_enabled=False,
        include_target=False,
        changes=[mapping_change(True, False), target_delete()],
    )
    assert classify_correlation_pipeline_plan(disable) == DISABLE
    inactive = pipeline_plan(
        mapping_enabled=False,
        include_target=False,
        changes=[
            {
                "address": MAPPING_ADDRESS,
                "change": {
                    "actions": ["no-op"],
                    "before": mapping_values(False),
                    "after": mapping_values(False),
                },
            }
        ],
    )
    assert classify_correlation_pipeline_plan(inactive) == ALREADY_INACTIVE


def test_mapping_only_enable_is_rejected_as_pipeline_activation() -> None:
    mapping_only = pipeline_plan(
        mapping_enabled=True,
        include_target=False,
        changes=[mapping_change(False, True)],
    )
    with pytest.raises(PlanValidationError, match="together"):
        classify_correlation_pipeline_plan(mapping_only)
    assert classify_correlation_mapping_plan(mapping_only) == ENABLE


def test_pipeline_enable_is_rejected_by_mapping_only_validator() -> None:
    enable = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[mapping_change(False, True), target_create()],
    )
    with pytest.raises(PlanValidationError, match="EventBridge SQS target"):
        classify_correlation_mapping_plan(enable)


def test_pipeline_plan_rejects_unrelated_changes() -> None:
    extra = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[
            mapping_change(False, True),
            target_create(),
            {
                "address": "aws_lambda_function.collector",
                "change": {"actions": ["update"], "before": {}, "after": {}},
            },
        ],
    )
    with pytest.raises(PlanValidationError, match="only the mapping"):
        classify_correlation_pipeline_plan(extra)


def test_valid_full_envelope_target_is_enable() -> None:
    values = full_envelope_target()
    enable = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[mapping_change(False, True), target_create(values)],
    )
    enable["planned_values"]["root_module"]["resources"][1]["values"] = values
    assert classify_correlation_pipeline_plan(enable) == ENABLE


def test_input_empty_object_is_rejected() -> None:
    enable = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[mapping_change(False, True), target_create(input="{}")],
    )
    enable["planned_values"]["root_module"]["resources"][1]["values"] = target_values(
    )
    enable["planned_values"]["root_module"]["resources"][1]["values"]["input"] = "{}"
    with pytest.raises(PlanValidationError, match="input"):
        classify_correlation_pipeline_plan(enable)


def test_nonempty_input_path_is_rejected() -> None:
    enable = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[mapping_change(False, True), target_create(input_path="$.detail")],
    )
    with pytest.raises(PlanValidationError, match="input_path"):
        classify_correlation_pipeline_plan(enable)


def test_input_transformer_is_rejected() -> None:
    transformer = [{"input_template": "{}", "input_paths": {"id": "$.id"}}]
    enable = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[mapping_change(False, True), target_create(input_transformer=transformer)],
    )
    with pytest.raises(PlanValidationError, match="input_transformer"):
        classify_correlation_pipeline_plan(enable)


def test_unknown_payload_configuration_is_rejected() -> None:
    enable = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[mapping_change(False, True), target_create(unknown_payload="rewrite")],
    )
    with pytest.raises(PlanValidationError, match="unknown EventBridge target"):
        classify_correlation_pipeline_plan(enable)


def test_unexpected_configurable_block_is_rejected() -> None:
    enable = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[
            mapping_change(False, True),
            target_create(sqs_target=[{"message_group_id": "fifo"}]),
        ],
    )
    with pytest.raises(PlanValidationError, match="sqs_target"):
        classify_correlation_pipeline_plan(enable)


def test_change_versus_planned_state_mismatch_is_rejected() -> None:
    enable = pipeline_plan(
        mapping_enabled=True,
        include_target=True,
        changes=[mapping_change(False, True), target_create()],
    )
    enable["planned_values"]["root_module"]["resources"][1]["values"] = {
        **target_values(),
        "input": "{}",
    }
    with pytest.raises(PlanValidationError, match="differs between change and"):
        classify_correlation_pipeline_plan(enable)


def test_shutdown_removes_expected_target_with_payload_drift() -> None:
    drifted = {
        **target_values(),
        "input": "{}",
        "input_path": "$.detail",
        "input_transformer": [{"input_template": "{}"}],
    }
    disable = pipeline_plan(
        mapping_enabled=False,
        include_target=False,
        changes=[mapping_change(True, False), target_delete(drifted)],
    )
    assert classify_correlation_pipeline_plan(disable) == DISABLE


def test_procedure_keeps_denied_scenario_and_existing_attachment() -> None:
    docs = DOCS.read_text()
    assert "Competing-call / ambiguity acceptance" in docs
    assert DENIED_SESSION in docs
    assert "do not detach" in docs.lower() or "Do not detach" in docs
    assert "AdministratorAccess" in docs
    assert "20 minutes" in docs
    assert "total_max_attempts=1" in docs
    assert "scripts/validate_correlation_pipeline_plan.py" in docs
    assert "scripts/run_competing_call_acceptance.py" in docs
    assert "GetQueueAttributes" in docs
    assert "ReceiveMessage" in docs
    assert "demo_shared" in docs
    assert "investigator_hosting_enabled" in docs
    assert "Terminal ambiguous" in docs
    assert (
        "correlation_eventbridge_target_enabled = var.correlation_pipeline_enabled"
        in WORKER_TF
    )
    assert 'variable "correlation_pipeline_enabled"' in VARIABLES_TF
    assert "Terminal ambiguous" in TIMELINE
    assert "Local test data only" in APP
    assert "This is not the live competing-call session" in APP
    assert "live-ambiguity-note" in APP
    assert "local-ambiguity-note" in APP
    assert "live_ambiguous" in APP
    assert "outstanding live ambiguity" not in APP
    assert "competing-call-run-" in docs
    assert "attempting" in docs
    assert "KeyboardInterrupt" in docs
    assert "input=\"{}\"" in docs or "input={}" in docs or "full CloudTrail envelope" in docs
    assert "payload configuration has drifted" in docs
    assert "already_inactive" in docs
    assert "cannot shut down a later-enabled pipeline" in docs or (
        "no-op plan" in docs and "future" in docs
    )
