"""The client must distinguish an accepted retry from conflicting telemetry."""

import importlib.util
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest


@pytest.mark.parametrize("status", [200, 201, 401, 403, 409, 500])
def test_simulator_only_executes_action_after_accepted_telemetry(monkeypatch, status):
    script = Path(__file__).resolve().parents[1] / "scripts" / "simulate_agent.py"
    spec = importlib.util.spec_from_file_location("simulate_agent", script)
    simulator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(simulator)
    env = {name: "test-value" for name in simulator.REQUIRED_ENV}
    env["VAUTYN_COLLECTOR_URL"] = "https://collector.test"
    monkeypatch.delenv("VAUTYN_ATTRIBUTION_TARGET_ROLE", raising=False)
    monkeypatch.delenv("VAUTYN_ATTRIBUTION_POLICY_ARN", raising=False)
    monkeypatch.setattr(simulator, "load_required_env", lambda: env)
    monkeypatch.setattr(simulator, "generate_span_id", lambda: "span-id")
    credentials = {
        "AccessKeyId": "ASIATESTSESSION", "SecretAccessKey": "test-secret",
        "SessionToken": "test-session-token",
    }
    monkeypatch.setattr(simulator, "assume_agent_role", lambda *args: {"Credentials": credentials})
    action = MagicMock(return_value="AccessDenied")
    monkeypatch.setattr(simulator, "attach_administrator_access", action)
    response = MagicMock(status_code=status)
    response.json.return_value = {
        "span_id": "span-id", "raw_s3_key": "original-key",
        "raw_s3_version_id": "original-version",
    }
    monkeypatch.setattr(simulator.httpx, "post", MagicMock(return_value=response))
    if status not in (200, 201):
        with pytest.raises(SystemExit):
            simulator.main()
        action.assert_not_called()
    else:
        assert simulator.main() == 0
        action.assert_called_once()
        assert action.call_args.args[0] == credentials
    headers = {k.lower(): v for k, v in simulator.httpx.post.call_args.kwargs["headers"].items()}
    assert headers["x-amz-security-token"] == credentials["SessionToken"]
    assert "Credential=ASIATESTSESSION/" in headers["authorization"]
    assert "/execute-api/aws4_request" in headers["authorization"]
    assert "VAUTYN_SECRET_ACCESS_KEY" not in simulator.REQUIRED_ENV
    assert "VAUTYN_ATTRIBUTION_TARGET_ROLE" not in simulator.REQUIRED_ENV
    assert "VAUTYN_ATTRIBUTION_POLICY_ARN" not in simulator.REQUIRED_ENV
    body = json.loads(simulator.httpx.post.call_args.kwargs["content"].decode())
    assert body["arguments"]["RoleName"] == "test-value"
    assert body["arguments"]["PolicyArn"] == simulator.ADMIN_POLICY_ARN


def test_attribution_parameters_use_separate_role_and_policy(monkeypatch):
    script = Path(__file__).resolve().parents[1] / "scripts" / "simulate_agent.py"
    spec = importlib.util.spec_from_file_location("simulate_agent", script)
    simulator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(simulator)
    env = {name: "test-value" for name in simulator.REQUIRED_ENV}
    env["VAUTYN_TARGET_ROLE"] = "vautyn-spike-target-tf"
    env["VAUTYN_COLLECTOR_URL"] = "https://collector.test"
    monkeypatch.setenv("VAUTYN_ATTRIBUTION_TARGET_ROLE", "vautyn-attribution-target-tf")
    monkeypatch.setenv(
        "VAUTYN_ATTRIBUTION_POLICY_ARN",
        "arn:aws:iam::123456789012:policy/vautyn-attribution-deny-only",
    )
    monkeypatch.setattr(simulator, "load_required_env", lambda: env)
    monkeypatch.setattr(simulator, "generate_span_id", lambda: "span-id")
    credentials = {
        "AccessKeyId": "ASIATESTSESSION", "SecretAccessKey": "test-secret",
        "SessionToken": "test-session-token",
    }
    monkeypatch.setattr(simulator, "assume_agent_role", lambda *args: {"Credentials": credentials})
    denied = MagicMock(return_value="AccessDenied")
    attached = MagicMock(return_value="Success")
    monkeypatch.setattr(simulator, "attach_administrator_access", denied)
    monkeypatch.setattr(simulator, "attach_attribution_policy", attached)
    response = MagicMock(status_code=201)
    response.json.return_value = {
        "span_id": "span-id", "raw_s3_key": "original-key",
        "raw_s3_version_id": "original-version",
    }
    monkeypatch.setattr(simulator.httpx, "post", MagicMock(return_value=response))
    assert simulator.main() == 0
    denied.assert_not_called()
    attached.assert_called_once()
    assert attached.call_args.args[1] == "vautyn-attribution-target-tf"
    assert attached.call_args.args[2].endswith("vautyn-attribution-deny-only")
    body = json.loads(simulator.httpx.post.call_args.kwargs["content"].decode())
    assert body["arguments"]["RoleName"] == "vautyn-attribution-target-tf"
    assert body["arguments"]["PolicyArn"].endswith("vautyn-attribution-deny-only")


@pytest.mark.parametrize(
    ("role", "policy"),
    [
        ("vautyn-spike-target-tf", "arn:aws:iam::aws:policy/AdministratorAccess"),
        (
            "vautyn-attribution-target-tf",
            "arn:aws:iam::aws:policy/AdministratorAccess",
        ),
        (
            "vautyn-spike-target-tf",
            "arn:aws:iam::123456789012:policy/vautyn-attribution-deny-only",
        ),
    ],
)
def test_attribution_parameters_reject_administrator_access_and_shared_target(
    monkeypatch, role: str, policy: str
):
    script = Path(__file__).resolve().parents[1] / "scripts" / "simulate_agent.py"
    spec = importlib.util.spec_from_file_location("simulate_agent", script)
    simulator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(simulator)
    env = {
        "VAUTYN_TARGET_ROLE": "vautyn-spike-target-tf",
        "VAUTYN_AGENT_ROLE_ARN": "arn:aws:iam::123456789012:role/vautyn-agent-role-tf",
        "VAUTYN_COLLECTOR_URL": "https://collector.test",
        "VAUTYN_SIGV4_REGION": "us-east-1",
    }
    monkeypatch.setenv(simulator.ATTRIBUTION_TARGET_ROLE, role)
    monkeypatch.setenv(simulator.ATTRIBUTION_POLICY_ARN, policy)
    with pytest.raises(SystemExit):
        simulator.load_attach_target(env)


def test_post_collector_span_timeout_is_uncertain(monkeypatch):
    script = Path(__file__).resolve().parents[1] / "scripts" / "simulate_agent.py"
    spec = importlib.util.spec_from_file_location("simulate_agent", script)
    simulator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(simulator)
    env = {
        "VAUTYN_TARGET_ROLE": "vautyn-spike-target-tf",
        "VAUTYN_COLLECTOR_URL": "https://collector.test",
        "VAUTYN_SIGV4_REGION": "us-east-1",
    }
    monkeypatch.setattr(
        simulator.httpx,
        "post",
        MagicMock(side_effect=simulator.httpx.TimeoutException("timeout")),
    )
    result = simulator.post_collector_span(
        env,
        credentials={
            "AccessKeyId": "ASIATESTSESSION",
            "SecretAccessKey": "test-secret",
            "SessionToken": "test-session-token",
        },
        session_id="v-session",
        span_id="span-id",
        tool_call_time="2026-09-12T06:00:00.000000Z",
    )
    assert result.kind == "uncertain"
    assert result.status_code is None
    with pytest.raises(SystemExit):
        simulator.emit_telemetry(
            env,
            credentials={
                "AccessKeyId": "ASIATESTSESSION",
                "SecretAccessKey": "test-secret",
                "SessionToken": "test-session-token",
            },
            session_id="v-session",
            span_id="span-id",
            tool_call_time="2026-09-12T06:00:00.000000Z",
        )


def test_post_collector_span_malformed_success_is_uncertain(monkeypatch):
    script = Path(__file__).resolve().parents[1] / "scripts" / "simulate_agent.py"
    spec = importlib.util.spec_from_file_location("simulate_agent", script)
    simulator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(simulator)
    env = {
        "VAUTYN_TARGET_ROLE": "vautyn-spike-target-tf",
        "VAUTYN_COLLECTOR_URL": "https://collector.test",
        "VAUTYN_SIGV4_REGION": "us-east-1",
    }
    response = MagicMock(status_code=201)
    response.json.side_effect = ValueError("not json")
    monkeypatch.setattr(simulator.httpx, "post", MagicMock(return_value=response))
    result = simulator.post_collector_span(
        env,
        credentials={
            "AccessKeyId": "ASIATESTSESSION",
            "SecretAccessKey": "test-secret",
            "SessionToken": "test-session-token",
        },
        session_id="v-session",
        span_id="span-id",
        tool_call_time="2026-09-12T06:00:00.000000Z",
    )
    assert result.kind == "uncertain"
    assert result.status_code == 201
    assert result.raw_s3_key is None
    with pytest.raises(SystemExit):
        simulator.emit_telemetry(
            env,
            credentials={
                "AccessKeyId": "ASIATESTSESSION",
                "SecretAccessKey": "test-secret",
                "SessionToken": "test-session-token",
            },
            session_id="v-session",
            span_id="span-id",
            tool_call_time="2026-09-12T06:00:00.000000Z",
        )
