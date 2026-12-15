"""Mocked operator harness for independent-agent live acceptance.

These tests do not assume roles, POST to the collector, call
AttachRolePolicy, or read live AWS evidence.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import socket
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "scripts" / "run_independent_agent_live_acceptance.py"
AGENT_ROOT = Path(
    os.environ.get("VAUTYN_INDEPENDENT_AGENT_ROOT", "/Users/imran/vautyn-independent-agent")
)
AGENT_PYTHON = AGENT_ROOT / ".venv" / "bin" / "python"
ACCOUNT = "623242866475"
REGION = "us-east-1"
SESSION = "vindependentagent000000000000001"
SPAN = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
VERSION = "3N4NEXAMPLEVERSION"
BUCKET = "vautyn-evidence-testbucket"
WHEN = "2026-09-15T18:00:00.000000Z"
IAM_REQUEST = "iam-live-request-1"
RETAIN = datetime(2026, 9, 16, 12, 0, tzinfo=timezone.utc)
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
AGENT_ARN = f"arn:aws:iam::{ACCOUNT}:role/vautyn-agent-role-tf"
TARGET_ROLE = "vautyn-attribution-target-tf"
TARGET_ARN = f"arn:aws:iam::{ACCOUNT}:role/{TARGET_ROLE}"
SPIKE_ARN = f"arn:aws:iam::{ACCOUNT}:role/vautyn-spike-target-tf"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/vautyn-attribution-deny-only"
NEVER = f"arn:aws:iam::{ACCOUNT}:role/vautyn-never-assumable"
DENY_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
}
TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:PrincipalArn": NEVER}},
        }
    ],
}


@pytest.fixture(autouse=True)
def block_live_access(monkeypatch):
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    for name in (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        "PYTHONPATH",
    ):
        monkeypatch.delenv(name, raising=False)

    def deny(*_args, **_kwargs):
        raise RuntimeError("live network access is forbidden in Part 3.2 tests")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


def load_harness():
    spec = importlib.util.spec_from_file_location(
        "run_independent_agent_live_acceptance", HARNESS
    )
    module = importlib.util.module_from_spec(spec)
    sys_modules = __import__("sys").modules
    sys_modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def client_error(code: str, operation: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def body(payload: bytes) -> io.BytesIO:
    return io.BytesIO(payload)


def mapping_ok(harness) -> dict:
    sdk = harness.load_sdk_live()
    return {
        "UUID": sdk.MAPPING_UUID,
        "State": "Disabled",
        "EventSourceArn": sdk.EXPECTED_QUEUE_ARN,
        "FunctionArn": sdk.EXPECTED_WORKER_ARN,
    }


def collector_config(harness) -> dict:
    sdk = harness.load_sdk_live()
    return {
        "FunctionArn": sdk.COLLECTOR_FUNCTION_ARN,
        "Environment": {
            "Variables": {
                "VAUTYN_AWS_ACCOUNT": ACCOUNT,
                "VAUTYN_AUTH_MODE": sdk.COLLECTOR_AUTH_MODE,
                "VAUTYN_COLLECTOR_CALLER_ROLE_ARN": sdk.AGENT_ROLE_ARN,
                "VAUTYN_TABLE": sdk.SPANS_TABLE,
                "VAUTYN_BUCKET": BUCKET,
                "VAUTYN_COLLECTOR_API_ID": sdk.COLLECTOR_API_ID,
            }
        },
    }


def agent_payload(harness) -> dict:
    return {
        "session_id": SESSION,
        "span_id": SPAN,
        "tool_name": "aws_iam_attach_policy",
        "arguments": {"RoleName": harness.TARGET_ROLE, "PolicyArn": harness.POLICY_ARN},
        "instruction": "Operator-authorized independent-agent live test.",
        "tool_call_time": WHEN,
    }


def evidence_document(payload: dict, harness) -> dict:
    return {
        "raw_payload": payload,
        "ingested_at": "2026-09-15T07:00:00.000000Z",
        "normalization": {
            "canonical_service": "iam",
            "canonical_action": "AttachRolePolicy",
            "primary_resource": f"arn:aws:iam::{ACCOUNT}:role/{harness.TARGET_ROLE}",
            "normalizer_version": 2,
            "policy_arn": harness.POLICY_ARN,
        },
        "span_id": payload["span_id"],
        "session_id": payload["session_id"],
        "aws_account": ACCOUNT,
        "request_sha256": "abc123",
    }


def span_item(payload: dict, harness) -> dict:
    return {
        "PK": f"SESSION#{payload['session_id']}",
        "SK": f"SPAN#{payload['span_id']}",
        "schema_version": 3,
        "normalizer_version": 2,
        "span_type": "tool_call",
        "span_id": payload["span_id"],
        "session_id": payload["session_id"],
        "source_identity": payload["session_id"],
        "aws_account": ACCOUNT,
        "tool_name": "aws_iam_attach_policy",
        "canonical_service": "iam",
        "canonical_action": "AttachRolePolicy",
        "primary_resource": f"arn:aws:iam::{ACCOUNT}:role/{harness.TARGET_ROLE}",
        "arguments": dict(payload["arguments"]),
        "instruction": payload["instruction"],
        "tool_call_time": payload["tool_call_time"],
        "ingested_at": "2026-09-15T07:00:00.000000Z",
        "raw_s3_key": f"spans/{payload['session_id']}/{payload['span_id']}.json",
        "request_sha256": "abc123",
        "raw_s3_version_id": VERSION,
        "policy_arn": harness.POLICY_ARN,
        "GSI1PK": f"AWSIDENTITY#{ACCOUNT}#{payload['session_id']}",
        "GSI1SK": payload["tool_call_time"],
    }


def trail_event(harness, *, request_id=IAM_REQUEST, extra=None, omit=None):
    payload = {
        "eventID": "ct-event-1",
        "eventTime": "2026-09-15T18:00:02Z",
        "eventName": "AttachRolePolicy",
        "awsRegion": REGION,
        "requestID": request_id,
        "recipientAccountId": ACCOUNT,
        "userIdentity": {
            "type": "AssumedRole",
            "arn": harness.expected_assumed_role_arn(SESSION),
            "accountId": ACCOUNT,
            "sessionContext": {"sourceIdentity": SESSION},
        },
        "requestParameters": {
            "roleName": harness.TARGET_ROLE,
            "policyArn": harness.POLICY_ARN,
        },
    }
    if extra:
        payload.update(extra)
    if omit:
        for key in omit:
            current = payload
            parts = key.split(".")
            for part in parts[:-1]:
                current = current[part]
            current.pop(parts[-1], None)
    return {"CloudTrailEvent": json.dumps(payload)}


def iam_safety_client(harness, *, admin_attribution="implicitDeny"):
    iam = MagicMock()
    roles = {
        "vautyn-agent-role-tf": {"Role": {"Arn": AGENT_ARN, "AssumeRolePolicyDocument": {}}},
        "vautyn-attribution-target-tf": {
            "Role": {"Arn": TARGET_ARN, "AssumeRolePolicyDocument": TRUST}
        },
    }

    def get_role(**kwargs):
        name = kwargs["RoleName"]
        if name == "vautyn-never-assumable":
            raise client_error("NoSuchEntity", "GetRole")
        return roles[name]

    iam.get_role.side_effect = get_role
    iam.get_policy.return_value = {
        "Policy": {"Arn": POLICY_ARN, "DefaultVersionId": "v1"}
    }
    iam.get_policy_version.return_value = {"PolicyVersion": {"Document": DENY_ONLY}}
    decisions = {
        (TARGET_ARN, POLICY_ARN): "allowed",
        (TARGET_ARN, ADMIN): admin_attribution,
        (SPIKE_ARN, POLICY_ARN): "implicitDeny",
        (SPIKE_ARN, ADMIN): "implicitDeny",
    }

    def simulate(**kwargs):
        resource = kwargs["ResourceArns"][0]
        policy = kwargs["ContextEntries"][0]["ContextKeyValues"][0]
        decision = decisions[(resource, policy)]
        return {
            "EvaluationResults": [
                {
                    "EvalActionName": "iam:AttachRolePolicy",
                    "EvalDecision": decision,
                    "EvalResourceName": resource,
                    "MissingContextValues": [],
                }
            ]
        }

    iam.simulate_principal_policy.side_effect = simulate
    iam.list_attached_role_policies.return_value = {
        "AttachedPolicies": [],
        "IsTruncated": False,
    }
    return iam


def make_clients(harness, *, attached=None, trail=None, mapping=None):
    payload_holder = {"payload": agent_payload(harness)}
    sts = MagicMock()
    sts.get_caller_identity.return_value = {
        "Account": ACCOUNT,
        "Arn": f"arn:aws:iam::{ACCOUNT}:user/operator",
    }
    lambda_client = MagicMock()
    lambda_client.get_event_source_mapping.return_value = mapping or mapping_ok(harness)
    lambda_client.get_function_configuration.return_value = collector_config(harness)
    events = MagicMock()
    events.list_targets_by_rule.return_value = {"Targets": []}
    apigateway = MagicMock()
    apigateway.get_api.return_value = {"ApiEndpoint": harness.COLLECTOR_URL}
    iam = iam_safety_client(harness)
    policies = list(attached if attached is not None else [])
    listed = {"count": 0}

    def list_attached(**_kwargs):
        listed["count"] += 1
        arns = list(policies)
        if listed["count"] > 1 and POLICY_ARN not in arns:
            arns.append(POLICY_ARN)
        return {
            "AttachedPolicies": [
                {"PolicyArn": arn, "PolicyName": arn.rsplit("/", 1)[-1]} for arn in arns
            ],
            "IsTruncated": False,
        }

    iam.list_attached_role_policies.side_effect = list_attached
    cloudtrail = MagicMock()
    if trail is None:
        cloudtrail.lookup_events.return_value = {"Events": [trail_event(harness)]}
    else:
        cloudtrail.lookup_events.side_effect = trail
    s3 = MagicMock()

    def get_object(**kwargs):
        payload = payload_holder["payload"]
        return {
            "Body": body(json.dumps(evidence_document(payload, harness)).encode("utf-8")),
            "VersionId": kwargs["VersionId"],
            "ObjectLockMode": "COMPLIANCE",
            "ObjectLockRetainUntilDate": RETAIN,
        }

    s3.get_object.side_effect = get_object
    s3.list_object_versions.side_effect = lambda **kwargs: {
        "Versions": [
            {"Key": f"spans/{SESSION}/{SPAN}.json", "VersionId": VERSION}
        ],
        "DeleteMarkers": [],
        "IsTruncated": False,
    }
    table = MagicMock()
    table.get_item.side_effect = lambda **kwargs: {
        "Item": span_item(payload_holder["payload"], harness)
    }
    clock = {"t": 0.0}

    def sleep(seconds: float) -> None:
        clock["t"] += max(seconds, 0.0)

    def monotonic() -> float:
        return clock["t"]

    clients = harness.OperatorLiveClients(
        sts=sts,
        lambda_client=lambda_client,
        events=events,
        apigateway=apigateway,
        s3=s3,
        iam=iam,
        cloudtrail=cloudtrail,
        dynamodb_table_factory=lambda name: table,
        sleep=sleep,
        monotonic=monotonic,
        region=REGION,
        evidence_s3_factory=lambda remaining: s3,
        evidence_dynamodb_factory=lambda remaining: table,
    )
    clients.clock = clock
    sqs = MagicMock()
    sqs.receive_message.side_effect = AssertionError("queue receive is forbidden")
    sqs.purge_queue.side_effect = AssertionError("queue purge is forbidden")
    clients.sqs = sqs
    return clients, payload_holder


def fake_agent(harness, calls: list, **overrides):
    payload = agent_payload(harness)

    def runner(context):
        calls.append(dict(context))
        result = {
            **payload,
            "telemetry": {
                "outcome": "accepted",
                "status_code": 201,
                "raw_s3_key": f"spans/{SESSION}/{SPAN}.json",
                "raw_s3_version_id": VERSION,
            },
            "aws_execution": {
                "outcome": "success",
                "reason": "attached",
                "request_id": IAM_REQUEST,
            },
            "live_aws_executed": True,
            "journal_path": str(Path(context["journal_dir"]) / f"independent-agent-live-{SESSION}.json"),
            "run_kind": "independent-agent/live-aws",
        }
        result.update(overrides)
        return result

    return runner


def run_acceptance(harness, tmp_path, *, attached=None, trail=None, mapping=None, agent=None):
    clients, _holder = make_clients(harness, attached=attached, trail=trail, mapping=mapping)
    calls: list[dict] = []
    result = harness.execute_acceptance(
        clients=clients,
        journal_dir=tmp_path,
        wheel_sha256=harness.WHEEL_SHA256,
        import_info={"sdk_file": "/venv/lib/python3.12/site-packages/vautyn/sdk.py"},
        agent_runner=agent or fake_agent(harness, calls),
        run_id="testrun1",
    )
    return result, clients, calls


def test_review_mode_does_not_call_aws(monkeypatch):
    harness = load_harness()
    monkeypatch.setattr(harness, "default_clients", lambda: (_ for _ in ()).throw(AssertionError("clients")))
    monkeypatch.setattr(harness, "verify_wheel", lambda: (_ for _ in ()).throw(AssertionError("wheel")))
    monkeypatch.delenv(harness.AUTHORIZED_ENV, raising=False)
    assert harness.main([]) == 0


def test_execute_requires_authorization(monkeypatch, capsys):
    harness = load_harness()
    monkeypatch.delenv(harness.AUTHORIZED_ENV, raising=False)
    monkeypatch.setattr(harness, "default_clients", lambda: (_ for _ in ()).throw(AssertionError("clients")))
    with pytest.raises(SystemExit):
        harness.main(["--execute"])
    assert harness.AUTHORIZED_ENV in capsys.readouterr().err


def test_happy_path_records_existing_attachment_false(tmp_path: Path):
    harness = load_harness()
    result, clients, calls = run_acceptance(harness, tmp_path)
    assert result["acceptance"] == "passed"
    assert result["existing_attachment"] is False
    assert result["agent_invocations"] == 1
    assert len(calls) == 1
    assert result["aws_observation"]["request_id"] == IAM_REQUEST
    assert result["aws_observation"]["source_identity"] == SESSION
    assert clients.iam.detach_role_policy.call_count == 0
    assert clients.sqs.receive_message.call_count == 0
    assert ADMIN not in json.dumps(calls[0])
    context_path = Path(result["context_path"])
    assert context_path.is_file()
    context = json.loads(context_path.read_text(encoding="utf-8"))
    assert context["baseline_attachment"] == []
    assert context["run_id"] == "testrun1"
    assert calls[0]["context_path"] == str(context_path)
    assert calls[0]["operator_run_id"] == "testrun1"


def test_existing_attachment_is_recorded_and_not_detached(tmp_path: Path):
    harness = load_harness()
    result, clients, _calls = run_acceptance(harness, tmp_path, attached=[POLICY_ARN])
    assert result["existing_attachment"] is True
    assert result["baseline_attachment"] == [POLICY_ARN]
    created = [
        op for op in result["operations"] if op.get("op") == "verify_resulting_attachment"
    ][0]
    assert created["created_new_attachment"] is False
    assert clients.iam.detach_role_policy.call_count == 0
    context = json.loads(Path(result["context_path"]).read_text(encoding="utf-8"))
    assert context["baseline_attachment"] == [POLICY_ARN]
    assert context["policy_arn"] == POLICY_ARN


def test_unsafe_prerequisites_prevent_agent(tmp_path: Path):
    harness = load_harness()
    clients, _holder = make_clients(harness)
    clients.iam = iam_safety_client(harness, admin_attribution="allowed")
    calls: list[dict] = []
    with pytest.raises(harness.AcceptanceError, match="AdministratorAccess"):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256=harness.WHEEL_SHA256,
            import_info={"sdk_file": "/venv/lib/python3.12/site-packages/vautyn/sdk.py"},
            agent_runner=fake_agent(harness, calls),
            run_id="unsafe1",
        )
    assert calls == []
    journal = json.loads(
        (tmp_path / "independent-agent-acceptance-unsafe1.json").read_text(encoding="utf-8")
    )
    assert journal["agent_invocations"] == 0


def test_active_processing_prevents_agent(tmp_path: Path):
    harness = load_harness()
    mapping = mapping_ok(harness)
    mapping["State"] = "Enabled"
    calls: list[dict] = []
    with pytest.raises(harness.load_sdk_live().AcceptanceError, match="not Disabled"):
        run_acceptance(harness, tmp_path, mapping=mapping, agent=fake_agent(harness, calls))
    assert calls == []


def test_eventbridge_later_page_sqs_is_blocked(tmp_path: Path):
    harness = load_harness()
    clients, _holder = make_clients(harness)
    sdk = harness.load_sdk_live()
    clients.events.list_targets_by_rule.side_effect = [
        {
            "Targets": [{"Arn": "arn:aws:logs:us-east-1:623242866475:log-group:/aws/events/x", "Id": "logs"}],
            "NextToken": "page-2",
        },
        {"Targets": [{"Arn": sdk.EXPECTED_QUEUE_ARN, "Id": "corr"}]},
    ]
    calls: list[dict] = []
    with pytest.raises(sdk.AcceptanceError, match="correlation-queue target"):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256=harness.WHEEL_SHA256,
            import_info={"sdk_file": "/venv/lib/python3.12/site-packages/vautyn/sdk.py"},
            agent_runner=fake_agent(harness, calls),
            run_id="eb1",
        )
    assert calls == []
    assert clients.events.list_targets_by_rule.call_count == 2


def test_cloudtrail_request_id_mismatch_cannot_pass(tmp_path: Path):
    harness = load_harness()
    trail = lambda **kwargs: {"Events": [trail_event(harness, request_id="other-request")]}
    with pytest.raises(harness.AcceptanceError, match="request ID"):
        run_acceptance(harness, tmp_path, trail=trail)
    journal = json.loads(
        (tmp_path / "independent-agent-acceptance-testrun1.json").read_text(encoding="utf-8")
    )
    assert journal["iam_sdk"]["request_id"] == IAM_REQUEST
    assert journal["aws_observation"]["acceptance"] == "failed"
    assert journal["agent_invocations"] == 1


def test_missing_cloudtrail_parameters_cannot_pass(tmp_path: Path):
    harness = load_harness()
    trail = lambda **kwargs: {
        "Events": [trail_event(harness, omit=["requestParameters.roleName"])]
    }
    with pytest.raises(harness.AcceptanceError, match="missing required parameter"):
        run_acceptance(harness, tmp_path, trail=trail)


def test_observation_timeout_does_not_rerun_agent(tmp_path: Path):
    harness = load_harness()
    clients, _holder = make_clients(harness)
    clients.cloudtrail.lookup_events.side_effect = None
    clients.cloudtrail.lookup_events.return_value = {"Events": []}

    def jump(_seconds: float) -> None:
        clients.clock["t"] += harness.CLOUDTRAIL_TIMEOUT_SECONDS

    clients.sleep = jump
    calls: list[dict] = []
    with pytest.raises(harness.ObservationTimeout):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256=harness.WHEEL_SHA256,
            import_info={"sdk_file": "/venv/lib/python3.12/site-packages/vautyn/sdk.py"},
            agent_runner=fake_agent(harness, calls),
            run_id="timeout1",
        )
    assert len(calls) == 1
    journal = json.loads(
        (tmp_path / "independent-agent-acceptance-timeout1.json").read_text(encoding="utf-8")
    )
    assert journal["agent_invocations"] == 1
    assert journal["aws_observation"]["reason"] == "observation_timeout"
    assert journal["iam_sdk"]["request_id"] == IAM_REQUEST


def test_cloudtrail_pagination_finds_matching_request(tmp_path: Path):
    harness = load_harness()

    def trail(**kwargs):
        token = kwargs.get("NextToken")
        if token is None:
            return {
                "Events": [trail_event(harness, request_id="page-one")],
                "NextToken": "page-2",
            }
        assert token == "page-2"
        return {"Events": [trail_event(harness)]}

    result, _clients, calls = run_acceptance(harness, tmp_path, trail=trail)
    assert result["acceptance"] == "passed"
    assert len(calls) == 1
    assert result["aws_observation"]["event_id"] == "ct-event-1"


def test_attached_policy_pagination_is_consumed(tmp_path: Path):
    harness = load_harness()
    clients, _holder = make_clients(harness)
    clients.iam.list_attached_role_policies.side_effect = [
        {
            "AttachedPolicies": [{"PolicyArn": "arn:aws:iam::623242866475:policy/other", "PolicyName": "other"}],
            "IsTruncated": True,
            "Marker": "page-2",
        },
        {
            "AttachedPolicies": [{"PolicyArn": POLICY_ARN, "PolicyName": "vautyn-attribution-deny-only"}],
            "IsTruncated": False,
        },
        {
            "AttachedPolicies": [{"PolicyArn": POLICY_ARN, "PolicyName": "vautyn-attribution-deny-only"}],
            "IsTruncated": False,
        },
    ]
    calls: list[dict] = []
    result = harness.execute_acceptance(
        clients=clients,
        journal_dir=tmp_path,
        wheel_sha256=harness.WHEEL_SHA256,
        import_info={"sdk_file": "/venv/lib/python3.12/site-packages/vautyn/sdk.py"},
        agent_runner=fake_agent(harness, calls),
        run_id="attachpage",
    )
    assert result["existing_attachment"] is True
    assert clients.iam.list_attached_role_policies.call_count >= 2
    assert clients.iam.list_attached_role_policies.call_args_list[1].kwargs["Marker"] == "page-2"


def test_live_execution_impossible_without_both_gates(monkeypatch, capsys):
    harness = load_harness()
    monkeypatch.setenv(harness.AUTHORIZED_ENV, "1")
    monkeypatch.setattr(harness, "default_clients", lambda: (_ for _ in ()).throw(AssertionError("clients")))
    assert harness.main([]) == 0
    monkeypatch.delenv(harness.AUTHORIZED_ENV, raising=False)
    with pytest.raises(SystemExit):
        harness.main(["--execute"])
    assert "refusing" in capsys.readouterr().err


def test_import_probe_passes_with_independent_agent_interpreter():
    harness = load_harness()
    info = harness.inspect_agent_imports(AGENT_PYTHON)
    assert "site-packages" in info["sdk_file"]
    assert "site-packages" in info["transport_file"]
    assert not Path(info["sdk_file"]).is_relative_to(harness.VAUTYN_SRC)
    assert not Path(info["transport_file"]).is_relative_to(harness.VAUTYN_SRC)


def test_import_probe_rejects_vautyn_source_interpreter():
    harness = load_harness()
    with pytest.raises(harness.AcceptanceError, match="resolved_to_vautyn_src"):
        harness.inspect_agent_imports(Path(sys.executable))


def test_import_probe_rejects_controlled_invalid_location():
    harness = load_harness()
    probe = """
import json
import sys

sys.stderr.write(
    json.dumps(
        {
            "error": "not_in_site_packages",
            "sdk_file": "/tmp/isolated-probe/sdk.py",
            "transport_file": "/tmp/isolated-probe/transport.py",
        }
    )
)
raise SystemExit(4)
"""
    with pytest.raises(harness.AcceptanceError, match="not_in_site_packages"):
        harness.inspect_agent_imports(AGENT_PYTHON, probe_source=probe)


def test_import_probe_rejects_vautyn_src_even_when_probe_exits_zero():
    harness = load_harness()
    probe = """
import json

print(
    json.dumps(
        {
            "sdk_file": "/Users/imran/vautyn/src/vautyn/sdk.py",
            "transport_file": "/Users/imran/vautyn/src/vautyn/transport.py",
        }
    )
)
"""
    probe = probe.replace("/Users/imran/vautyn/src", str(harness.VAUTYN_SRC))
    with pytest.raises(harness.AcceptanceError, match="resolved_to_vautyn_src"):
        harness.inspect_agent_imports(AGENT_PYTHON, probe_source=probe)


def test_import_probe_ignores_pythonpath_redirect(tmp_path: Path, monkeypatch):
    harness = load_harness()
    fake = tmp_path / "onpath"
    package = fake / "vautyn"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "sdk.py").write_text("raise RuntimeError('redirected')\n", encoding="utf-8")
    (package / "transport.py").write_text("raise RuntimeError('redirected')\n", encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(fake))
    monkeypatch.setenv("PYTHONHOME", str(tmp_path))
    info = harness.inspect_agent_imports(AGENT_PYTHON)
    assert "site-packages" in info["sdk_file"]
    assert Path(info["sdk_file"]).is_relative_to(
        (AGENT_ROOT / ".venv").resolve()
    )


def test_operator_and_agent_journals_agree_on_baseline_and_run_id(tmp_path: Path):
    harness = load_harness()
    sys.path.insert(0, str(AGENT_ROOT / "src"))
    from independent_agent.acceptance_context import load_acceptance_context

    def runner(context):
        loaded = load_acceptance_context(Path(context["context_path"]))
        journal_path = Path(context["journal_dir"]) / f"independent-agent-live-{SESSION}.json"
        journal_path.write_text(
            json.dumps(
                {
                    "operator_run_id": loaded["run_id"],
                    "baseline_attachment": loaded["baseline_attachment"],
                    "existing_attachment": loaded["existing_attachment"],
                    "context_path": loaded["context_path"],
                }
            ),
            encoding="utf-8",
        )
        payload = agent_payload(harness)
        return {
            **payload,
            "telemetry": {
                "outcome": "accepted",
                "status_code": 201,
                "raw_s3_key": f"spans/{SESSION}/{SPAN}.json",
                "raw_s3_version_id": VERSION,
            },
            "aws_execution": {
                "outcome": "success",
                "reason": "attached",
                "request_id": IAM_REQUEST,
            },
            "live_aws_executed": True,
            "journal_path": str(journal_path),
            "run_kind": "independent-agent/live-aws",
        }

    result, _clients, _calls = run_acceptance(
        harness, tmp_path, attached=[POLICY_ARN], agent=runner
    )
    agent_journal = json.loads(
        (tmp_path / f"independent-agent-live-{SESSION}.json").read_text(encoding="utf-8")
    )
    assert result["operator_run_id"] == "testrun1"
    assert result["operator_run_id"] == agent_journal["operator_run_id"]
    assert result["baseline_attachment"] == [POLICY_ARN]
    assert result["baseline_attachment"] == agent_journal["baseline_attachment"]
    assert result["existing_attachment"] is True
    assert agent_journal["existing_attachment"] is True


def test_default_agent_runner_passes_acceptance_context(tmp_path: Path, monkeypatch):
    harness = load_harness()
    stub = tmp_path / "fake-python"
    stub.write_text(
        "\n".join(
            [
                "#!/usr/bin/env python3",
                "import json, sys",
                "from pathlib import Path",
                "args = sys.argv",
                "Path(args[0] + '.argv').write_text(json.dumps(args), encoding='utf-8')",
                "ctx_path = Path(args[args.index('--acceptance-context') + 1])",
                "journal_dir = Path(args[args.index('--journal-dir') + 1])",
                "ctx = json.loads(ctx_path.read_text(encoding='utf-8'))",
                f"session = {SESSION!r}",
                "existing = ctx['policy_arn'] in ctx['baseline_attachment']",
                "journal = {",
                "    'operator_run_id': ctx['run_id'],",
                "    'baseline_attachment': ctx['baseline_attachment'],",
                "    'existing_attachment': existing,",
                "}",
                "(journal_dir / f'independent-agent-live-{session}.json').write_text(",
                "    json.dumps(journal), encoding='utf-8'",
                ")",
                "print(json.dumps({",
                "    'session_id': session,",
                f"    'span_id': {SPAN!r},",
                "    'tool_name': 'aws_iam_attach_policy',",
                f"    'instruction': 'Operator-authorized independent-agent live test.',",
                f"    'tool_call_time': {WHEN!r},",
                "    'arguments': {",
                f"        'RoleName': {TARGET_ROLE!r},",
                f"        'PolicyArn': {POLICY_ARN!r},",
                "    },",
                "    'telemetry': {",
                "        'outcome': 'accepted',",
                "        'status_code': 201,",
                f"        'raw_s3_key': f'spans/{{session}}/{SPAN}.json',",
                f"        'raw_s3_version_id': {VERSION!r},",
                "    },",
                "    'aws_execution': {",
                "        'outcome': 'success',",
                "        'reason': 'attached',",
                f"        'request_id': {IAM_REQUEST!r},",
                "    },",
                "    'live_aws_executed': True,",
                "    'run_kind': 'independent-agent/live-aws',",
                "}))",
            ]
        ),
        encoding="utf-8",
    )
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("VAUTYN_INDEPENDENT_AGENT_PYTHON", str(stub))
    result, _clients, _calls = run_acceptance(
        harness,
        tmp_path,
        attached=[POLICY_ARN],
        agent=harness.default_agent_runner,
    )
    argv = json.loads((tmp_path / "fake-python.argv").read_text(encoding="utf-8"))
    assert "-m" in argv
    assert "independent_agent" in argv
    assert "--execute" in argv
    assert "--acceptance-context" in argv
    ctx_arg = argv[argv.index("--acceptance-context") + 1]
    assert ctx_arg == result["context_path"]
    agent_journal = json.loads(
        (tmp_path / f"independent-agent-live-{SESSION}.json").read_text(encoding="utf-8")
    )
    assert agent_journal["existing_attachment"] is True
    assert agent_journal["baseline_attachment"] == [POLICY_ARN]
    assert agent_journal["operator_run_id"] == result["operator_run_id"]
    assert result["acceptance"] == "passed"


def test_default_agent_runner_requires_context_path(tmp_path: Path):
    harness = load_harness()
    with pytest.raises(harness.AcceptanceError, match="acceptance context path is missing"):
        harness.default_agent_runner({"journal_dir": str(tmp_path)})


def test_empty_baseline_handoff_stays_false(tmp_path: Path):
    harness = load_harness()
    sys.path.insert(0, str(AGENT_ROOT / "src"))
    from independent_agent.acceptance_context import load_acceptance_context

    def runner(context):
        loaded = load_acceptance_context(Path(context["context_path"]))
        assert loaded["existing_attachment"] is False
        assert loaded["baseline_attachment"] == []
        return fake_agent(harness, [])(context)

    result, _clients, _calls = run_acceptance(harness, tmp_path, attached=[], agent=runner)
    assert result["existing_attachment"] is False


def test_operator_handoff_is_consumed_by_agent_cli(tmp_path: Path, monkeypatch):
    harness = load_harness()
    sys.path.insert(0, str(AGENT_ROOT / "src"))
    from independent_agent.cli import main as agent_main
    from independent_agent.models import AgentRunResult

    captured: dict = {}

    def fake_live(*, journal_dir, context):
        captured["journal_dir"] = journal_dir
        captured["context"] = context
        return AgentRunResult(
            session_id=SESSION,
            span_id=SPAN,
            tool_name="aws_iam_attach_policy",
            tool_call_time=WHEN,
            instruction="Operator-authorized independent-agent live test.",
            arguments={"RoleName": TARGET_ROLE, "PolicyArn": POLICY_ARN},
            telemetry={"outcome": "accepted", "status_code": 201},
            aws_execution={"outcome": "success", "reason": "attached", "request_id": IAM_REQUEST},
            run_kind="independent-agent/live-aws",
            live_aws_executed=True,
        )

    monkeypatch.setattr("independent_agent.live_runtime.run_authorized_live", fake_live)
    monkeypatch.setenv("VAUTYN_INDEPENDENT_AGENT_LIVE_AUTHORIZED", "1")

    def runner(context):
        code = agent_main(
            [
                "--execute",
                "--journal-dir",
                str(context["journal_dir"]),
                "--acceptance-context",
                str(context["context_path"]),
            ]
        )
        assert code == 0
        return fake_agent(harness, [])(context)

    result, _clients, _calls = run_acceptance(
        harness, tmp_path, attached=[POLICY_ARN], agent=runner
    )
    assert captured["context"]["run_id"] == result["operator_run_id"] == "testrun1"
    assert captured["context"]["baseline_attachment"] == [POLICY_ARN]
    assert captured["context"]["existing_attachment"] is True
    assert captured["context"]["account"] == ACCOUNT
    assert captured["context"]["target_role"] == TARGET_ROLE
    assert captured["context"]["policy_arn"] == POLICY_ARN
    assert captured["context"]["wheel_sha256"] == harness.WHEEL_SHA256
    assert result["existing_attachment"] is True
    assert result["acceptance"] == "passed"


def test_wrong_account_context_is_rejected_by_agent():
    harness = load_harness()
    sys.path.insert(0, str(AGENT_ROOT / "src"))
    from independent_agent.acceptance_context import validate_acceptance_context
    from independent_agent.live_orchestrate import LiveAcceptanceError

    payload = harness.build_acceptance_context(
        run_id="x",
        baseline_attachment=[],
        wheel_sha256=harness.WHEEL_SHA256,
        import_info={"sdk_file": "/venv/lib/python3.13/site-packages/vautyn/sdk.py"},
    )
    payload["account"] = "000000000000"
    with pytest.raises(LiveAcceptanceError, match="account or region"):
        validate_acceptance_context(payload)


def _observe(harness, clients, trail):
    clients.cloudtrail.lookup_events.side_effect = None
    if callable(trail):
        clients.cloudtrail.lookup_events.side_effect = trail
    else:
        clients.cloudtrail.lookup_events.return_value = trail
    return harness.observe_cloudtrail(
        clients,
        request_id=IAM_REQUEST,
        session_id=SESSION,
        start=datetime(2026, 9, 15, 18, 0, tzinfo=timezone.utc),
    )


def test_cloudtrail_page_two_never_requested_after_deadline():
    harness = load_harness()
    clients, _holder = make_clients(harness)
    calls: list[dict] = []

    def trail(**kwargs):
        calls.append(dict(kwargs))
        clients.clock["t"] = harness.CLOUDTRAIL_TIMEOUT_SECONDS
        return {"Events": [], "NextToken": "page-2"}

    with pytest.raises(harness.ObservationTimeout):
        _observe(harness, clients, trail)
    assert len(calls) == 1
    assert "NextToken" not in calls[0]


def test_cloudtrail_empty_page_with_token_reaches_deadline():
    harness = load_harness()
    clients, _holder = make_clients(harness)
    calls: list[dict] = []

    def trail(**kwargs):
        calls.append(dict(kwargs))
        clients.clock["t"] = harness.CLOUDTRAIL_TIMEOUT_SECONDS
        return {"Events": [], "NextToken": "more"}

    with pytest.raises(harness.ObservationTimeout):
        _observe(harness, clients, trail)
    assert len(calls) == 1


def test_cloudtrail_match_after_expiry_is_timeout_not_pass():
    harness = load_harness()
    clients, _holder = make_clients(harness)
    calls: list[dict] = []

    def trail(**kwargs):
        calls.append(dict(kwargs))
        clients.clock["t"] = harness.CLOUDTRAIL_TIMEOUT_SECONDS + 0.01
        return {"Events": [trail_event(harness)]}

    with pytest.raises(harness.ObservationTimeout):
        _observe(harness, clients, trail)
    assert len(calls) == 1


def test_cloudtrail_match_within_window_passes():
    harness = load_harness()
    clients, _holder = make_clients(harness)
    observed = _observe(harness, clients, {"Events": [trail_event(harness)]})
    assert observed["request_id"] == IAM_REQUEST
    assert observed["event_id"] == "ct-event-1"


def test_cloudtrail_pagination_and_polling_share_deadline():
    harness = load_harness()
    clients, _holder = make_clients(harness)
    calls: list[dict] = []

    def trail(**kwargs):
        calls.append(dict(kwargs))
        clients.clock["t"] += 179.0
        return {"Events": []}

    with pytest.raises(harness.ObservationTimeout):
        _observe(harness, clients, trail)
    assert len(calls) == 1
    assert clients.cloudtrail.lookup_events.call_count == 1


def test_cloudtrail_repeated_page_token_fails_closed():
    harness = load_harness()
    clients, _holder = make_clients(harness)
    clients.cloudtrail.lookup_events.side_effect = [
        {"Events": [], "NextToken": "page-2"},
        {"Events": [], "NextToken": "page-2"},
    ]
    with pytest.raises(harness.load_sdk_live().AcceptanceError, match="repeated a page token"):
        harness.observe_cloudtrail(
            clients,
            request_id=IAM_REQUEST,
            session_id=SESSION,
            start=datetime(2026, 9, 15, 18, 0, tzinfo=timezone.utc),
        )


def test_cloudtrail_malformed_page_token_fails_closed():
    harness = load_harness()
    clients, _holder = make_clients(harness)
    clients.cloudtrail.lookup_events.return_value = {"Events": [], "NextToken": ""}
    with pytest.raises(harness.load_sdk_live().AcceptanceError, match="malformed page token"):
        harness.observe_cloudtrail(
            clients,
            request_id=IAM_REQUEST,
            session_id=SESSION,
            start=datetime(2026, 9, 15, 18, 0, tzinfo=timezone.utc),
        )
