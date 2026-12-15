"""Review-only SDK live-collector acceptance.

These tests use fake credentials and mocked AWS/HTTP. They do not
assume roles, POST to the deployed collector, or read live evidence.
"""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest
from botocore.exceptions import ClientError
from vautyn.spans import INBOUND_FIELDS
from vautyn.transport import CollectorTransport

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "scripts" / "run_sdk_live_acceptance.py"
ACCOUNT = "623242866475"
REGION = "us-east-1"
SESSION = "vsdkpart2dliveaccept00000000001"
SPAN = "01JSDK2DPART00000000000001"
VERSION = "3N4NEXAMPLEVERSION"
BUCKET = "vautyn-evidence-testbucket"
RETAIN = datetime(2026, 9, 16, 12, 0, tzinfo=timezone.utc)
CREDENTIALS = {
    "AccessKeyId": "ASIATESTACCESSKEYEXAMP",
    "SecretAccessKey": "test-secret-not-real",
    "SessionToken": "test-session-token-not-real",
}


def load_harness():
    spec = importlib.util.spec_from_file_location("run_sdk_live_acceptance", HARNESS)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def client_error(code: str, operation: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def body(payload: bytes) -> io.BytesIO:
    return io.BytesIO(payload)


def evidence_document(payload: dict, harness) -> dict:
    return {
        "raw_payload": payload,
        "ingested_at": "2026-09-15T07:00:00.000000Z",
        "normalization": {
            "canonical_service": "iam",
            "canonical_action": "AttachRolePolicy",
            "primary_resource": f"arn:aws:iam::{ACCOUNT}:role/{harness.ROLE_NAME}",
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
        "primary_resource": f"arn:aws:iam::{ACCOUNT}:role/{harness.ROLE_NAME}",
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


def mapping_ok(harness) -> dict:
    return {
        "UUID": harness.MAPPING_UUID,
        "State": "Disabled",
        "EventSourceArn": harness.EXPECTED_QUEUE_ARN,
        "FunctionArn": harness.EXPECTED_WORKER_ARN,
    }


def collector_config(harness) -> dict:
    return {
        "FunctionArn": harness.COLLECTOR_FUNCTION_ARN,
        "Environment": {
            "Variables": {
                "VAUTYN_AWS_ACCOUNT": ACCOUNT,
                "VAUTYN_AUTH_MODE": harness.COLLECTOR_AUTH_MODE,
                "VAUTYN_COLLECTOR_CALLER_ROLE_ARN": harness.AGENT_ROLE_ARN,
                "VAUTYN_TABLE": harness.SPANS_TABLE,
                "VAUTYN_BUCKET": BUCKET,
                "VAUTYN_COLLECTOR_API_ID": harness.COLLECTOR_API_ID,
            }
        },
    }


def make_clients(harness, *, posts=None, item_reader=None, versions=None, mapping=None):
    posted: list[dict] = []
    responses = list(posts or ["201", "200"])

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        posted.append(payload)
        if not responses:
            raise AssertionError("unexpected extra HTTP dispatch")
        kind = responses.pop(0)
        receipt = {
            "span_id": payload["span_id"],
            "raw_s3_key": f"spans/{payload['session_id']}/{payload['span_id']}.json",
            "raw_s3_version_id": VERSION,
        }
        if kind == "201":
            return httpx.Response(201, json=receipt)
        if kind == "200":
            return httpx.Response(200, json=receipt)
        if kind == "200-mutated":
            receipt["raw_s3_version_id"] = "OTHERVERSION"
            return httpx.Response(200, json=receipt)
        if kind == "201-replay":
            return httpx.Response(201, json=receipt)
        if kind == "201-bad-key":
            receipt["raw_s3_key"] = "spans/OTHER_SESSION/OTHER_SPAN.json"
            return httpx.Response(201, json=receipt)
        if kind == "403":
            return httpx.Response(403, json={"detail": "no"})
        if kind == "500":
            return httpx.Response(500, json={"detail": "Internal server error"})
        raise AssertionError(kind)

    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": ACCOUNT, "Arn": "arn:aws:iam::623242866475:user/operator"}
    sts.assume_role.side_effect = lambda **kwargs: {
        "AssumedRoleUser": {
            "Arn": (
                f"arn:aws:sts::{ACCOUNT}:assumed-role/"
                f"{harness.AGENT_ROLE}/{kwargs['RoleSessionName']}"
            )
        },
        "Credentials": dict(CREDENTIALS),
    }

    lambda_client = MagicMock()
    lambda_client.get_event_source_mapping.return_value = mapping or mapping_ok(harness)
    lambda_client.get_function_configuration.return_value = collector_config(harness)

    events = MagicMock()
    events.list_targets_by_rule.return_value = {"Targets": []}

    apigateway = MagicMock()
    apigateway.get_api.return_value = {"ApiEndpoint": harness.COLLECTOR_URL}

    s3 = MagicMock()

    def get_object(**kwargs):
        payload = posted[-1]
        document = evidence_document(payload, harness)
        return {
            "Body": body(json.dumps(document).encode("utf-8")),
            "VersionId": kwargs["VersionId"],
            "ObjectLockMode": "COMPLIANCE",
            "ObjectLockRetainUntilDate": RETAIN,
        }

    s3.get_object.side_effect = get_object

    def list_versions(**kwargs):
        payload = posted[-1]
        key = f"spans/{payload['session_id']}/{payload['span_id']}.json"
        listed = versions(payload) if callable(versions) else [
            {"Key": key, "VersionId": VERSION}
        ]
        return {"Versions": listed, "DeleteMarkers": [], "IsTruncated": False}

    s3.list_object_versions.side_effect = list_versions

    table = MagicMock()

    def get_item(**kwargs):
        assert kwargs["ConsistentRead"] is True
        payload = posted[-1]
        item = span_item(payload, harness)
        if callable(item_reader):
            item = item_reader(item, kwargs)
        return {"Item": item}

    table.get_item.side_effect = get_item

    clock = {"t": 0.0}

    def sleep(seconds: float) -> None:
        clock["t"] += max(seconds, 0.0)

    def monotonic() -> float:
        return clock["t"]

    remainders = {"s3": [], "ddb": [], "s3_configs": [], "ddb_configs": []}

    def evidence_s3_factory(remaining: float):
        remainders["s3"].append(remaining)
        remainders["s3_configs"].append(harness.evidence_client_config(remaining))
        return s3

    def evidence_dynamodb_factory(remaining: float):
        remainders["ddb"].append(remaining)
        remainders["ddb_configs"].append(harness.evidence_client_config(remaining))
        return table

    clients = harness.OperatorClients(
        sts=sts,
        lambda_client=lambda_client,
        events=events,
        apigateway=apigateway,
        s3=s3,
        dynamodb_table_factory=lambda name: table,
        sleep=sleep,
        monotonic=monotonic,
        region=REGION,
        evidence_s3_factory=evidence_s3_factory,
        evidence_dynamodb_factory=evidence_dynamodb_factory,
    )
    clients.evidence_remainders = remainders
    clients.clock = clock
    return clients, posted, handler, table


def transport_factory(harness, handler):
    def factory(**kwargs):
        return CollectorTransport(
            collector_url=harness.COLLECTOR_URL,
            region=harness.REGION,
            http_transport=httpx.MockTransport(handler),
            **kwargs,
        )

    return factory


def run_acceptance(harness, tmp_path, monkeypatch, **kwargs):
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    clients, posted, handler, table = make_clients(harness, **kwargs)
    result = harness.execute_acceptance(
        clients=clients,
        journal_dir=tmp_path,
        wheel_sha256="abc",
        distribution_version_value="0.1.0",
        python_version="3.12.4",
        transport_factory=transport_factory(harness, handler),
        import_info={"sdk_file": "/venv/lib/vautyn/sdk.py"},
    )
    return result, clients, posted, table


def test_payload_fields_match_collector_contract():
    harness = load_harness()
    assert harness.PAYLOAD_FIELDS == INBOUND_FIELDS
    call = harness.capture_call(SESSION)
    payload = call.to_collector_payload()
    assert set(payload) == INBOUND_FIELDS
    assert "synthetic" in payload["instruction"].lower()
    assert "no" in payload["instruction"].lower()
    assert payload["arguments"]["RoleName"] == harness.ROLE_NAME
    assert payload["arguments"]["PolicyArn"] == harness.POLICY_ARN


def test_review_mode_does_not_call_aws(monkeypatch):
    harness = load_harness()
    isolated = MagicMock()
    prepare = MagicMock()
    monkeypatch.setattr(harness, "isolated_execute", isolated)
    monkeypatch.setattr(harness, "prepare_wheel", prepare)
    monkeypatch.setattr(harness, "default_clients", MagicMock(side_effect=AssertionError("aws")))
    monkeypatch.delenv(harness.AUTHORIZED_ENV, raising=False)
    assert harness.main([]) == 0
    isolated.assert_not_called()
    prepare.assert_not_called()
    plan = harness.review_plan()
    assert plan["executed"] is False
    assert plan["tool_executed"] is False
    assert plan["test_kind"] == "synthetic-telemetry/live-collector"
    assert plan["bounded_calls"]["sts_assume_role"] == 1
    assert plan["bounded_calls"]["collector_span_posts"] == 2


def test_execute_requires_authorization_and_prepared_wheel(monkeypatch, tmp_path: Path):
    harness = load_harness()
    isolated = MagicMock()
    monkeypatch.setattr(harness, "isolated_execute", isolated)
    monkeypatch.setattr(harness, "ARTIFACT_DIR", tmp_path)
    monkeypatch.delenv(harness.AUTHORIZED_ENV, raising=False)
    with pytest.raises(SystemExit):
        harness.main(["--execute"])
    isolated.assert_not_called()
    monkeypatch.setenv(harness.AUTHORIZED_ENV, "1")
    with pytest.raises(SystemExit):
        harness.main(["--execute"])
    isolated.assert_not_called()


def test_isolated_execute_requires_authorization(monkeypatch, tmp_path: Path):
    harness = load_harness()
    monkeypatch.delenv(harness.AUTHORIZED_ENV, raising=False)
    monkeypatch.setattr(harness, "default_clients", MagicMock(side_effect=AssertionError("aws")))
    with pytest.raises(SystemExit):
        harness.isolated_main(tmp_path, "abc", ROOT)


def test_happy_path_create_then_replay(monkeypatch, tmp_path: Path):
    harness = load_harness()
    result, clients, posted, table = run_acceptance(harness, tmp_path, monkeypatch)
    assert result["acceptance"] == "passed"
    assert result["tool_executed"] is False
    assert result["test_kind"] == "synthetic-telemetry/live-collector"
    assert len(posted) == 2
    assert posted[0] == posted[1]
    assert set(posted[0]) == INBOUND_FIELDS
    assert clients.sts.assume_role.call_count == 1
    assume = clients.sts.assume_role.call_args.kwargs
    assert assume["RoleSessionName"] == SESSION
    assert assume["SourceIdentity"] == SESSION
    assert clients.lambda_client.update_event_source_mapping.call_count == 0
    assert table.get_item.call_args.kwargs["ConsistentRead"] is True
    encoded = json.dumps(result)
    assert "ASIATESTACCESSKEYEXAMP" not in encoded
    assert "test-secret-not-real" not in encoded
    assert "test-session-token-not-real" not in encoded
    posts = [item for item in result["operations"] if item["op"] == "collector_post"]
    assert posts[0]["status"] == "dispatched"
    assert posts[0]["delivery"]["outcome"] == "accepted"
    assert posts[0]["delivery"]["reason"] == "accepted"
    assert posts[0]["delivery"]["status_code"] == 201
    assert posts[0]["acceptance"] == "passed"
    assert posts[1]["delivery"]["outcome"] == "accepted"
    assert posts[1]["delivery"]["reason"] == "replayed"
    assert posts[1]["delivery"]["status_code"] == 200
    assert posts[1]["acceptance"] == "passed"
    assert posts[0]["delivery"]["raw_s3_version_id"] == VERSION
    assert posts[1]["delivery"]["raw_s3_version_id"] == VERSION
    assert result["acceptance"] == "passed"


def test_no_replay_after_rejected_initial_delivery(monkeypatch, tmp_path: Path):
    harness = load_harness()
    with pytest.raises(harness.AcceptanceError, match="rejected"):
        run_acceptance(harness, tmp_path, monkeypatch, posts=["403"])
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert len(posts) == 1
    assert posts[0]["delivery"]["outcome"] == "rejected"
    assert posts[0]["delivery"]["status_code"] == 403
    assert posts[0]["acceptance"] == "failed"
    assert "raw_s3_key" not in posts[0]["delivery"]
    assert "raw_s3_version_id" not in posts[0]["delivery"]


def test_no_replay_after_uncertain_initial_delivery(monkeypatch, tmp_path: Path):
    harness = load_harness()
    with pytest.raises(harness.UncertainDeliveryError):
        run_acceptance(harness, tmp_path, monkeypatch, posts=["500"])
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert len(posts) == 1
    assert posts[0]["delivery"]["outcome"] == "uncertain"
    assert posts[0]["delivery"]["status_code"] == 500
    assert posts[0]["acceptance"] == "incomplete"
    assert "raw_s3_key" not in posts[0]["delivery"]
    assert "not sent" not in json.dumps(journal)


def test_no_replay_after_evidence_verification_failure(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, posted, handler, _table = make_clients(harness, posts=["201"])

    def get_object(**kwargs):
        document = evidence_document(posted[-1], harness)
        document["raw_payload"] = dict(document["raw_payload"], instruction="tampered")
        return {
            "Body": body(json.dumps(document).encode("utf-8")),
            "VersionId": VERSION,
            "ObjectLockMode": "COMPLIANCE",
            "ObjectLockRetainUntilDate": RETAIN,
        }

    clients.s3.get_object.side_effect = get_object
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    with pytest.raises(harness.AcceptanceError, match="does not match the submitted payload"):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=transport_factory(harness, handler),
        )
    assert len(posted) == 1
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert posts[0]["delivery"]["outcome"] == "accepted"
    assert posts[0]["delivery"]["status_code"] == 201
    assert posts[0]["acceptance"] == "passed"
    verify = [item for item in journal["operations"] if item["op"] == "verify_evidence"]
    assert verify[0]["acceptance"] == "failed"
    assert journal["acceptance"] == "failed"


def test_wrong_account_blocks_dispatch(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, posted, handler, _table = make_clients(harness)
    clients.sts.get_caller_identity.return_value = {"Account": "000000000000"}
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    with pytest.raises(harness.AcceptanceError, match="caller account"):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=transport_factory(harness, handler),
        )
    assert posted == []
    clients.sts.assume_role.assert_not_called()


def test_wrong_region_blocks_dispatch(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, posted, handler, _table = make_clients(harness)
    clients.region = "us-west-2"
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    with pytest.raises(harness.AcceptanceError, match="caller region"):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=transport_factory(harness, handler),
        )
    assert posted == []


def test_active_processing_blocks_dispatch(monkeypatch, tmp_path: Path):
    harness = load_harness()
    mapping = mapping_ok(harness)
    mapping["State"] = "Enabled"
    with pytest.raises(harness.AcceptanceError, match="not Disabled"):
        run_acceptance(harness, tmp_path, monkeypatch, mapping=mapping)


def test_eventbridge_later_page_sqs_is_blocked():
    harness = load_harness()
    clients, _posted, _handler, _table = make_clients(harness)
    clients.events.list_targets_by_rule.side_effect = [
        {
            "Targets": [{"Arn": "arn:aws:logs:us-east-1:623242866475:log-group:/aws/events/x", "Id": "logs"}],
            "NextToken": "page-2",
        },
        {
            "Targets": [{"Arn": harness.EXPECTED_QUEUE_ARN, "Id": "corr"}],
        },
    ]
    with pytest.raises(harness.AcceptanceError, match="correlation-queue target"):
        harness.inspect_processing_off(clients)
    assert clients.events.list_targets_by_rule.call_count == 2
    assert clients.events.list_targets_by_rule.call_args_list[1].kwargs["NextToken"] == "page-2"


@pytest.mark.parametrize("token", ["", 2])
def test_eventbridge_malformed_page_token_fails_closed(token):
    harness = load_harness()
    clients, _posted, _handler, _table = make_clients(harness)
    clients.events.list_targets_by_rule.return_value = {
        "Targets": [],
        "NextToken": token,
    }
    with pytest.raises(harness.AcceptanceError, match="malformed page token"):
        harness.inspect_processing_off(clients)


def test_eventbridge_repeated_page_token_fails_closed():
    harness = load_harness()
    clients, _posted, _handler, _table = make_clients(harness)
    clients.events.list_targets_by_rule.side_effect = [
        {"Targets": [], "NextToken": "page-2"},
        {"Targets": [], "NextToken": "page-2"},
    ]
    with pytest.raises(harness.AcceptanceError, match="repeated a page token"):
        harness.inspect_processing_off(clients)


def test_eventbridge_inspection_failure_fails_closed():
    harness = load_harness()
    clients, _posted, _handler, _table = make_clients(harness)
    clients.events.list_targets_by_rule.side_effect = client_error(
        "AccessDeniedException", "ListTargetsByRule"
    )
    with pytest.raises(harness.AcceptanceError, match="list_targets_by_rule failed"):
        harness.inspect_processing_off(clients)


def test_mapping_inspection_failure_fails_closed():
    harness = load_harness()
    clients, _posted, _handler, _table = make_clients(harness)
    clients.lambda_client.get_event_source_mapping.side_effect = client_error(
        "ResourceNotFoundException", "GetEventSourceMapping"
    )
    with pytest.raises(harness.AcceptanceError, match="get_event_source_mapping failed"):
        harness.inspect_processing_off(clients)


def test_assume_role_requires_matching_session_identity():
    harness = load_harness()
    sts = MagicMock()
    sts.assume_role.return_value = {
        "AssumedRoleUser": {
            "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{harness.AGENT_ROLE}/other-session"
        },
        "Credentials": dict(CREDENTIALS),
    }
    with pytest.raises(harness.AcceptanceError, match="session name"):
        harness.assume_agent_role(sts, SESSION, harness.Caps())


def test_same_credential_snapshot_is_reused(monkeypatch, tmp_path: Path):
    harness = load_harness()
    seen: list[dict[str, str]] = []
    clients, posted, _handler, _table = make_clients(harness)

    def factory(**kwargs):
        provider = kwargs["credentials"]

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(provider())
            payload = json.loads(request.content)
            posted.append(payload)
            return httpx.Response(
                201 if len(seen) == 1 else 200,
                json={
                    "span_id": payload["span_id"],
                    "raw_s3_key": f"spans/{payload['session_id']}/{payload['span_id']}.json",
                    "raw_s3_version_id": VERSION,
                },
            )

        return CollectorTransport(
            collector_url=harness.COLLECTOR_URL,
            region=harness.REGION,
            credentials=provider,
            http_transport=httpx.MockTransport(handler),
        )

    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    harness.execute_acceptance(
        clients=clients,
        journal_dir=tmp_path,
        wheel_sha256="abc",
        distribution_version_value="0.1.0",
        python_version="3.12.4",
        transport_factory=factory,
    )
    assert seen == [CREDENTIALS, CREDENTIALS]
    assert clients.sts.assume_role.call_count == 1


def test_journal_persist_failure_prevents_dispatch(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, posted, handler, _table = make_clients(harness)
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    original = harness.RunJournal.begin

    def begin(self, operation):
        if operation.get("op") == "collector_post":
            raise harness.JournalError("disk full")
        return original(self, operation)

    monkeypatch.setattr(harness.RunJournal, "begin", begin)
    with pytest.raises(harness.JournalError, match="disk full"):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=transport_factory(harness, handler),
        )
    assert posted == []
    clients.sts.assume_role.assert_called_once()


def test_interruption_preserves_partial_journal(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, posted, handler, _table = make_clients(harness)
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)

    class InterruptedTransport:
        def send(self, call):
            posted.append(call.to_collector_payload())
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=lambda **_kwargs: InterruptedTransport(),
        )
    journal_path = tmp_path / f"sdk-live-run-{SESSION}.json"
    journal = json.loads(journal_path.read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert len(posts) == 1
    assert posts[0]["delivery"]["outcome"] == "uncertain"
    assert posts[0]["acceptance"] == "incomplete"
    assert journal_path.exists()


def test_existing_journal_is_not_overwritten(tmp_path: Path):
    harness = load_harness()
    existing = tmp_path / f"sdk-live-run-{SESSION}.json"
    existing.write_text('{"keep": true}\n', encoding="utf-8")
    with pytest.raises(harness.JournalError, match="already exists"):
        harness.RunJournal.create_exclusive(tmp_path, SESSION, {"session_id": SESSION})
    assert json.loads(existing.read_text()) == {"keep": True}


def test_replay_mutation_fails_acceptance(monkeypatch, tmp_path: Path):
    harness = load_harness()
    with pytest.raises(harness.AcceptanceError, match="mutated"):
        run_acceptance(harness, tmp_path, monkeypatch, posts=["201", "200-mutated"])
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert [item["phase"] for item in posts] == ["create", "replay"]
    assert posts[0]["delivery"]["outcome"] == "accepted"
    assert posts[0]["acceptance"] == "passed"
    assert posts[1]["delivery"]["outcome"] == "accepted"
    assert posts[1]["delivery"]["status_code"] == 200
    assert posts[1]["delivery"]["raw_s3_version_id"] == "OTHERVERSION"
    assert posts[1]["acceptance"] == "failed"
    assert journal["acceptance"] == "failed"


def test_second_201_fails_acceptance(monkeypatch, tmp_path: Path):
    harness = load_harness()
    with pytest.raises(harness.AcceptanceError, match="200 replay"):
        run_acceptance(harness, tmp_path, monkeypatch, posts=["201", "201-replay"])
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert len(posts) == 2
    assert posts[0]["acceptance"] == "passed"
    assert posts[1]["delivery"]["outcome"] == "accepted"
    assert posts[1]["delivery"]["status_code"] == 201
    assert posts[1]["delivery"]["reason"] == "accepted"
    assert posts[1]["acceptance"] == "failed"
    assert journal["acceptance"] == "failed"


def test_changed_projection_fails_acceptance(monkeypatch, tmp_path: Path):
    harness = load_harness()
    reads = {"n": 0}

    def item_reader(item, _kwargs):
        reads["n"] += 1
        if reads["n"] > 1:
            return {**item, "instruction": "changed"}
        return item

    with pytest.raises(harness.AcceptanceError, match="projection changed"):
        run_acceptance(harness, tmp_path, monkeypatch, item_reader=item_reader)


def test_new_s3_version_fails_acceptance(monkeypatch, tmp_path: Path):
    harness = load_harness()
    lists = {"n": 0}

    def versions(payload):
        lists["n"] += 1
        key = f"spans/{payload['session_id']}/{payload['span_id']}.json"
        listed = [{"Key": key, "VersionId": VERSION}]
        if lists["n"] > 1:
            listed.append({"Key": key, "VersionId": "NEWVERSION"})
        return listed

    with pytest.raises(harness.AcceptanceError, match="S3 version"):
        run_acceptance(harness, tmp_path, monkeypatch, versions=versions)


def test_operation_caps_are_enforced():
    harness = load_harness()
    caps = harness.Caps()
    caps.assume()
    with pytest.raises(harness.AcceptanceError, match="AssumeRole cap"):
        caps.assume()
    caps.post()
    caps.post()
    with pytest.raises(harness.AcceptanceError, match="POST cap"):
        caps.post()
    assert harness.MAX_ASSUME_CALLS == 1
    assert harness.MAX_SPAN_POSTS == 2
    assert harness.NO_RETRY.retries["total_max_attempts"] == 1


def test_require_installed_modules_rejects_repository_source():
    harness = load_harness()
    with pytest.raises(harness.AcceptanceError, match="repository source"):
        harness.require_installed_modules(ROOT)


def test_require_installed_modules_accepts_site_packages(monkeypatch, tmp_path: Path):
    harness = load_harness()
    site_packages = tmp_path / "site-packages"
    sdk = site_packages / "vautyn" / "sdk.py"
    transport = site_packages / "vautyn" / "transport.py"
    monkeypatch.setattr(harness.sdk_module, "__file__", str(sdk))
    monkeypatch.setattr(harness.transport_module, "__file__", str(transport))
    monkeypatch.setattr(harness.site, "getsitepackages", lambda: [str(site_packages)])
    monkeypatch.setattr(harness.site, "getusersitepackages", lambda: "")
    monkeypatch.setattr(harness, "distribution_version", lambda _name: "0.1.0")
    info = harness.require_installed_modules(ROOT)
    assert info["sdk_file"] == str(sdk.resolve())
    assert info["transport_file"] == str(transport.resolve())
    assert info["distribution_version"] == "0.1.0"


def test_prepare_wheel_records_hash_and_rejects_forbidden_paths(tmp_path: Path, monkeypatch):
    harness = load_harness()
    dest = tmp_path / "artifacts"

    def fake_run(command, **kwargs):
        built = Path(command[command.index("-w") + 1])
        wheel = built / "vautyn-0.1.0-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            for name in harness.REQUIRED_WHEEL_FILES:
                archive.writestr(name, "ok")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(harness.subprocess, "run", fake_run)
    record = harness.prepare_wheel(dest)
    assert Path(record["wheel"]).is_file()
    assert record["sha256"] == harness.file_sha256(Path(record["wheel"]))
    loaded = harness.load_prepared_wheel(dest)
    assert loaded["sha256"] == record["sha256"]

    def forbidden_run(command, **kwargs):
        built = Path(command[command.index("-w") + 1])
        wheel = built / "vautyn-0.1.0-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            for name in harness.REQUIRED_WHEEL_FILES:
                archive.writestr(name, "ok")
            archive.writestr("tests/secret.py", "no")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(harness.subprocess, "run", forbidden_run)
    with pytest.raises(harness.AcceptanceError, match="excluded paths"):
        harness.prepare_wheel(tmp_path / "bad")


def test_journal_refuses_credentials(tmp_path: Path):
    harness = load_harness()
    with pytest.raises(harness.JournalError, match="credentials"):
        harness.RunJournal.create_exclusive(
            tmp_path,
            "vjournalsecret00000000000000001",
            {"AccessKeyId": "ASIATEST"},
        )


def test_initial_200_is_accepted_delivery_but_failed_acceptance(monkeypatch, tmp_path: Path):
    harness = load_harness()
    with pytest.raises(harness.AcceptanceError, match="validated 201"):
        run_acceptance(harness, tmp_path, monkeypatch, posts=["200"])
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert len(posts) == 1
    assert posts[0]["delivery"]["outcome"] == "accepted"
    assert posts[0]["delivery"]["reason"] == "replayed"
    assert posts[0]["delivery"]["status_code"] == 200
    assert posts[0]["delivery"]["raw_s3_version_id"] == VERSION
    assert posts[0]["acceptance"] == "failed"


def test_contradictory_receipt_withholds_evidence_metadata(monkeypatch, tmp_path: Path):
    harness = load_harness()
    with pytest.raises(harness.UncertainDeliveryError):
        run_acceptance(harness, tmp_path, monkeypatch, posts=["201-bad-key"])
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert posts[0]["delivery"]["outcome"] == "uncertain"
    assert posts[0]["delivery"]["reason"] == "contradictory_receipt"
    assert "raw_s3_key" not in posts[0]["delivery"]
    assert "raw_s3_version_id" not in posts[0]["delivery"]
    assert posts[0]["acceptance"] == "incomplete"


def test_persist_failure_after_result_does_not_retry(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, posted, handler, _table = make_clients(harness)
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    original = harness.RunJournal.complete

    def complete(self, index, updates):
        if updates.get("delivery", {}).get("status_code") == 201:
            raise harness.JournalError("disk full after result")
        return original(self, index, updates)

    monkeypatch.setattr(harness.RunJournal, "complete", complete)
    with pytest.raises(harness.JournalError, match="disk full after result"):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=transport_factory(harness, handler),
        )
    assert len(posted) == 1
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert len(posts) == 1
    assert posts[0]["status"] == "attempting"
    assert "delivery" not in posts[0]
    assert posts[0].get("acceptance") in {None, "incomplete"}


def test_evidence_client_config_uses_remaining_and_one_attempt():
    harness = load_harness()
    short = harness.evidence_client_config(2.0)
    assert short.connect_timeout == 2.0
    assert short.read_timeout == 2.0
    assert short.retries["total_max_attempts"] == 1
    full = harness.evidence_client_config(30.0)
    assert full.connect_timeout == harness.EVIDENCE_CONNECT_TIMEOUT
    assert full.read_timeout == harness.EVIDENCE_READ_TIMEOUT
    assert harness.NO_RETRY.connect_timeout == 3.0
    assert harness.NO_RETRY.read_timeout == 10.0
    assert harness.NO_RETRY.retries["total_max_attempts"] == 1


def test_s3_consumes_budget_and_later_checks_see_remainder(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, posted, handler, table = make_clients(harness)
    original_get = clients.s3.get_object.side_effect

    def slow_get(**kwargs):
        clients.clock["t"] += 25
        return original_get(**kwargs)

    clients.s3.get_object.side_effect = slow_get
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    harness.execute_acceptance(
        clients=clients,
        journal_dir=tmp_path,
        wheel_sha256="abc",
        distribution_version_value="0.1.0",
        python_version="3.12.4",
        transport_factory=transport_factory(harness, handler),
    )
    remainders = clients.evidence_remainders
    assert remainders["s3"][0] == pytest.approx(30.0)
    assert remainders["ddb"][0] == pytest.approx(5.0)
    assert remainders["s3_configs"][0].connect_timeout == harness.EVIDENCE_CONNECT_TIMEOUT
    assert remainders["ddb_configs"][0].connect_timeout == pytest.approx(3.0)
    assert remainders["ddb_configs"][0].read_timeout == pytest.approx(5.0)
    assert remainders["ddb_configs"][0].retries["total_max_attempts"] == 1
    create_s3 = remainders["s3"][0]
    replay_s3 = [value for value in remainders["s3"] if value == pytest.approx(30.0)]
    assert create_s3 == pytest.approx(30.0)
    assert len(replay_s3) >= 2
    assert len(posted) == 2
    assert table.get_item.call_count >= 2


def test_version_pagination_stops_at_shared_deadline():
    harness = load_harness()
    clock = {"t": 0.0}
    s3 = MagicMock()

    def list_versions(**kwargs):
        clock["t"] += 20
        n = s3.list_object_versions.call_count
        return {
            "Versions": [],
            "DeleteMarkers": [],
            "IsTruncated": True,
            "NextKeyMarker": f"k{n}",
            "NextVersionIdMarker": f"v{n}",
        }

    s3.list_object_versions.side_effect = list_versions
    clients = harness.OperatorClients(
        sts=MagicMock(),
        lambda_client=MagicMock(),
        events=MagicMock(),
        apigateway=MagicMock(),
        s3=s3,
        dynamodb_table_factory=lambda _name: MagicMock(),
        sleep=lambda seconds: clock.__setitem__("t", clock["t"] + seconds),
        monotonic=lambda: clock["t"],
        region=REGION,
        evidence_s3_factory=lambda _remaining: s3,
    )
    deadline = harness.Deadline.start(clients, name="create evidence verification")
    with pytest.raises(harness.VerificationTimeout):
        harness.list_key_versions(clients, deadline, BUCKET, f"spans/{SESSION}/{SPAN}.json")
    assert s3.list_object_versions.call_count == 2


def test_empty_pages_with_tokens_respect_deadline():
    harness = load_harness()
    clock = {"t": 0.0}
    s3 = MagicMock()
    calls = {"n": 0}

    def paged(**kwargs):
        calls["n"] += 1
        clock["t"] += 20
        if calls["n"] > 2:
            raise AssertionError("third page")
        return {
            "Versions": [],
            "DeleteMarkers": [],
            "IsTruncated": True,
            "NextKeyMarker": f"k{calls['n']}",
            "NextVersionIdMarker": f"v{calls['n']}",
        }

    s3.list_object_versions.side_effect = paged
    clients = harness.OperatorClients(
        sts=MagicMock(),
        lambda_client=MagicMock(),
        events=MagicMock(),
        apigateway=MagicMock(),
        s3=s3,
        dynamodb_table_factory=lambda _name: MagicMock(),
        sleep=lambda seconds: None,
        monotonic=lambda: clock["t"],
        region=REGION,
        evidence_s3_factory=lambda _remaining: s3,
    )
    deadline = harness.Deadline.start(clients, name="create evidence verification")
    with pytest.raises(harness.VerificationTimeout):
        harness.list_key_versions(clients, deadline, BUCKET, f"spans/{SESSION}/{SPAN}.json")
    assert calls["n"] == 2


def test_sleep_does_not_exceed_remaining_time():
    harness = load_harness()
    clock = {"t": 29.2}
    sleeps: list[float] = []
    s3 = MagicMock()
    s3.get_object.side_effect = client_error("NoSuchKey", "GetObject")
    clients = harness.OperatorClients(
        sts=MagicMock(),
        lambda_client=MagicMock(),
        events=MagicMock(),
        apigateway=MagicMock(),
        s3=s3,
        dynamodb_table_factory=lambda _name: MagicMock(),
        sleep=lambda seconds: sleeps.append(seconds) or clock.__setitem__("t", clock["t"] + seconds),
        monotonic=lambda: clock["t"],
        region=REGION,
        evidence_s3_factory=lambda _remaining: s3,
    )
    deadline = harness.Deadline(
        monotonic=clients.monotonic,
        sleep=clients.sleep,
        end=30.0,
        name="create evidence verification",
    )
    with pytest.raises(harness.VerificationTimeout):
        harness.read_evidence(
            clients,
            deadline=deadline,
            bucket=BUCKET,
            key=f"spans/{SESSION}/{SPAN}.json",
            version_id=VERSION,
            payload={"session_id": SESSION},
            session_id=SESSION,
            span_id=SPAN,
        )
    assert sleeps
    assert sleeps[0] == pytest.approx(0.8)
    assert all(item <= harness.EVIDENCE_POLL_SECONDS for item in sleeps)


def test_verification_timeout_prevents_replay_and_further_reads(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, posted, handler, table = make_clients(harness, posts=["201"])
    clients.s3.get_object.side_effect = client_error("NoSuchKey", "GetObject")
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    with pytest.raises(harness.VerificationTimeout):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=transport_factory(harness, handler),
        )
    assert len(posted) == 1
    assert table.get_item.call_count == 0
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert posts[0]["delivery"]["outcome"] == "accepted"
    assert posts[0]["acceptance"] == "passed"
    verify = [item for item in journal["operations"] if item["op"] == "verify_evidence"]
    assert verify[0]["reason"] == "verification_timeout"
    assert verify[0]["acceptance"] == "failed"
    assert verify[0]["budget_seconds"] == 30.0


def test_permanent_evidence_failure_is_not_polled(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, posted, handler, _table = make_clients(harness, posts=["201"])
    clients.s3.get_object.side_effect = client_error("AccessDenied", "GetObject")
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    with pytest.raises(harness.PermanentEvidenceError, match="AccessDenied"):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=transport_factory(harness, handler),
        )
    assert clients.s3.get_object.call_count == 1
    assert len(posted) == 1


class FakeEvidenceBody:
    """Models urllib3.HTTPResponse.read1: at most one available chunk per call."""

    def __init__(
        self,
        data: bytes = b"",
        *,
        available: int = 8,
        clock: dict | None = None,
        delay: float = 0.0,
        fail: BaseException | None = None,
        close_error: BaseException | None = None,
        interrupt_on: int | None = None,
    ) -> None:
        self._data = data
        self._offset = 0
        self.available = available
        self.clock = clock
        self.delay = delay
        self.fail = fail
        self.close_error = close_error
        self.interrupt_on = interrupt_on
        self.closed = False
        self.read1_calls = 0
        self.read_calls = 0

    def read1(self, amt: int | None = None) -> bytes:
        self.read1_calls += 1
        if self.closed:
            raise ValueError("read on closed body")
        if self.interrupt_on is not None and self.read1_calls >= self.interrupt_on:
            raise KeyboardInterrupt
        if self.fail is not None:
            raise self.fail
        if self.clock is not None and self.delay:
            self.clock["t"] += self.delay
        size = self.available if amt is None else min(int(amt), self.available)
        piece = self._data[self._offset : self._offset + size]
        self._offset += len(piece)
        return piece

    def read(self, amt: int | None = None) -> bytes:
        self.read_calls += 1
        if amt is None:
            amt = len(self._data) - self._offset
        out = bytearray()
        while len(out) < amt:
            piece = self.read1(amt - len(out))
            if not piece:
                break
            out.extend(piece)
        return bytes(out)

    def close(self) -> None:
        self.closed = True
        if self.close_error is not None:
            raise self.close_error


TrackingBody = FakeEvidenceBody


def _payload(harness) -> dict:
    return {
        "session_id": SESSION,
        "span_id": SPAN,
        "tool_name": "aws_iam_attach_policy",
        "arguments": {"RoleName": harness.ROLE_NAME, "PolicyArn": harness.POLICY_ARN},
        "instruction": harness.INSTRUCTION,
        "tool_call_time": "2026-09-15T07:26:00.000000Z",
    }


def _read_clients(harness, body, *, version: str = VERSION, clock: dict | None = None):
    clock = clock if clock is not None else {"t": 0.0}
    s3 = MagicMock()
    s3.get_object.return_value = {
        "Body": body,
        "VersionId": version,
        "ObjectLockMode": "COMPLIANCE",
        "ObjectLockRetainUntilDate": RETAIN,
    }
    table = MagicMock()
    clients = harness.OperatorClients(
        sts=MagicMock(),
        lambda_client=MagicMock(),
        events=MagicMock(),
        apigateway=MagicMock(),
        s3=s3,
        dynamodb_table_factory=lambda _name: table,
        sleep=lambda seconds: clock.__setitem__("t", clock["t"] + seconds),
        monotonic=lambda: clock["t"],
        region=REGION,
        evidence_s3_factory=lambda _remaining: s3,
        evidence_dynamodb_factory=lambda _remaining: table,
    )
    deadline = harness.Deadline(
        monotonic=clients.monotonic,
        sleep=clients.sleep,
        end=clock["t"] + harness.EVIDENCE_TIMEOUT_SECONDS,
        name="create evidence verification",
    )
    return clients, deadline, table, clock


def _read_once(harness, body, **kwargs):
    payload = _payload(harness)
    clients, deadline, table, clock = _read_clients(harness, body, **kwargs)
    result = harness.read_evidence(
        clients,
        deadline=deadline,
        bucket=BUCKET,
        key=f"spans/{SESSION}/{SPAN}.json",
        version_id=VERSION,
        payload=payload,
        session_id=SESSION,
        span_id=SPAN,
    )
    return result, body, table, clock


def test_streaming_bodies_close_on_success_and_failure(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, posted, handler, _table = make_clients(harness)
    bodies: list[FakeEvidenceBody] = []

    def get_object(**kwargs):
        document = evidence_document(posted[-1], harness)
        tracked = FakeEvidenceBody(json.dumps(document).encode("utf-8"), available=64)
        bodies.append(tracked)
        return {
            "Body": tracked,
            "VersionId": kwargs["VersionId"],
            "ObjectLockMode": "COMPLIANCE",
            "ObjectLockRetainUntilDate": RETAIN,
        }

    clients.s3.get_object.side_effect = get_object
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    harness.execute_acceptance(
        clients=clients,
        journal_dir=tmp_path,
        wheel_sha256="abc",
        distribution_version_value="0.1.0",
        python_version="3.12.4",
        transport_factory=transport_factory(harness, handler),
    )
    assert bodies
    assert all(item.closed for item in bodies)

    failing = FakeEvidenceBody(b"not-json", fail=OSError("boom"))
    clients2, posted2, handler2, _table2 = make_clients(harness, posts=["201"])

    def get_failing(**kwargs):
        return {
            "Body": failing,
            "VersionId": kwargs["VersionId"],
            "ObjectLockMode": "COMPLIANCE",
            "ObjectLockRetainUntilDate": RETAIN,
        }

    clients2.s3.get_object.side_effect = get_failing
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    with pytest.raises(harness.PermanentEvidenceError, match="read failed"):
        harness.execute_acceptance(
            clients=clients2,
            journal_dir=tmp_path / "fail",
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=transport_factory(harness, handler2),
        )
    assert failing.closed
    assert len(posted2) == 1


def test_create_and_replay_verification_use_separate_budgets(monkeypatch, tmp_path: Path):
    harness = load_harness()
    clients, _posted, handler, _table = make_clients(harness)
    original_get = clients.s3.get_object.side_effect
    reads = {"n": 0}

    def slow_first(**kwargs):
        reads["n"] += 1
        if reads["n"] == 1:
            clients.clock["t"] += 25
        return original_get(**kwargs)

    clients.s3.get_object.side_effect = slow_first
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    result = harness.execute_acceptance(
        clients=clients,
        journal_dir=tmp_path,
        wheel_sha256="abc",
        distribution_version_value="0.1.0",
        python_version="3.12.4",
        transport_factory=transport_factory(harness, handler),
    )
    verify = [item for item in result["operations"] if item["op"] == "verify_evidence"]
    assert verify[0]["budget_seconds"] == 30.0
    assert verify[1]["budget_seconds"] == 30.0
    assert verify[0]["elapsed_seconds"] == pytest.approx(25.0)
    assert verify[1]["elapsed_seconds"] == pytest.approx(0.0)
    remainders = clients.evidence_remainders["s3"]
    assert remainders[0] == pytest.approx(30.0)
    replay_starts = [value for value in remainders if value == pytest.approx(30.0)]
    assert len(replay_starts) >= 2


def test_version_mismatch_closes_body_without_reading():
    harness = load_harness()
    body = FakeEvidenceBody(b"should-not-be-read")
    with pytest.raises(harness.PermanentEvidenceError, match="unexpected evidence version"):
        _read_once(harness, body, version="OTHERVERSION")
    assert body.closed
    assert body.read1_calls == 0
    assert body.read_calls == 0


def test_malformed_json_closes_body():
    harness = load_harness()
    body = FakeEvidenceBody(b"{not-json", available=4)
    with pytest.raises(harness.PermanentEvidenceError, match="malformed"):
        _read_once(harness, body)
    assert body.closed
    assert body.read1_calls >= 1


def test_slow_stream_stops_when_shared_deadline_expires():
    harness = load_harness()
    clock = {"t": 0.0}
    payload = json.dumps(_payload(harness)).encode("utf-8") * 20
    body = FakeEvidenceBody(payload, available=8, clock=clock, delay=10.0)
    with pytest.raises(harness.VerificationTimeout):
        _read_once(harness, body, clock=clock)
    assert body.closed
    assert clock["t"] >= 30.0
    assert body._offset < len(payload)
    assert body.read1_calls >= 2


def test_deadline_checked_after_late_final_chunk():
    harness = load_harness()
    payload = _payload(harness)
    raw = json.dumps(evidence_document(payload, harness)).encode("utf-8")
    clock = {"t": 0.0}
    body = FakeEvidenceBody(raw, available=len(raw) + 16, clock=clock, delay=31.0)
    with pytest.raises(harness.VerificationTimeout):
        _read_once(harness, body, clock=clock)
    assert body.closed
    assert body.read1_calls == 1
    assert clock["t"] == pytest.approx(31.0)


def test_oversized_evidence_fails_at_limit_and_closes():
    harness = load_harness()
    too_big = b"x" * (harness.EVIDENCE_BODY_MAX_BYTES + 1)
    body = FakeEvidenceBody(too_big, available=4096)
    with pytest.raises(harness.PermanentEvidenceError, match="exceeds"):
        _read_once(harness, body)
    assert body.closed
    assert body._offset > harness.EVIDENCE_BODY_MAX_BYTES


def test_read_exception_closes_body():
    harness = load_harness()
    body = FakeEvidenceBody(b"abc", fail=OSError("boom"))
    with pytest.raises(harness.PermanentEvidenceError, match="read failed"):
        _read_once(harness, body)
    assert body.closed
    assert body.read1_calls == 1


def test_keyboard_interrupt_during_body_read_closes_and_preserves_journal(
    monkeypatch, tmp_path: Path
):
    harness = load_harness()
    clients, posted, handler, table = make_clients(harness, posts=["201"])
    body = FakeEvidenceBody(b"{}", interrupt_on=1)

    def get_object(**kwargs):
        return {
            "Body": body,
            "VersionId": kwargs["VersionId"],
            "ObjectLockMode": "COMPLIANCE",
            "ObjectLockRetainUntilDate": RETAIN,
        }

    clients.s3.get_object.side_effect = get_object
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    with pytest.raises(KeyboardInterrupt):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=transport_factory(harness, handler),
        )
    assert body.closed
    assert len(posted) == 1
    assert table.get_item.call_count == 0
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert posts[0]["delivery"]["outcome"] == "accepted"
    assert posts[0]["acceptance"] == "passed"
    verify = [item for item in journal["operations"] if item["op"] == "verify_evidence"]
    assert verify[0]["status"] == "attempting"
    assert verify[0]["acceptance"] == "incomplete"
    assert journal["acceptance"] == "incomplete"


def test_cleanup_failure_does_not_replace_original_error():
    harness = load_harness()
    body = FakeEvidenceBody(b"ignored", close_error=OSError("close failed"))
    with pytest.raises(harness.PermanentEvidenceError, match="unexpected evidence version"):
        _read_once(harness, body, version="OTHERVERSION")
    assert body.closed


def test_body_timeout_prevents_replay_and_further_evidence_requests(
    monkeypatch, tmp_path: Path
):
    harness = load_harness()
    clients, posted, handler, table = make_clients(harness, posts=["201"])
    bodies: list[FakeEvidenceBody] = []

    def get_object(**kwargs):
        document = evidence_document(posted[-1], harness)
        tracked = FakeEvidenceBody(
            json.dumps(document).encode("utf-8") * 50,
            available=8,
            clock=clients.clock,
            delay=10.0,
        )
        bodies.append(tracked)
        return {
            "Body": tracked,
            "VersionId": kwargs["VersionId"],
            "ObjectLockMode": "COMPLIANCE",
            "ObjectLockRetainUntilDate": RETAIN,
        }

    clients.s3.get_object.side_effect = get_object
    monkeypatch.setattr(harness.sdk_module, "generate_session_id", lambda: SESSION)
    monkeypatch.setattr(harness.sdk_module, "generate_span_id", lambda: SPAN)
    with pytest.raises(harness.VerificationTimeout):
        harness.execute_acceptance(
            clients=clients,
            journal_dir=tmp_path,
            wheel_sha256="abc",
            distribution_version_value="0.1.0",
            python_version="3.12.4",
            transport_factory=transport_factory(harness, handler),
        )
    assert len(posted) == 1
    assert table.get_item.call_count == 0
    assert clients.s3.list_object_versions.call_count == 0
    assert bodies and bodies[0].closed
    journal = json.loads((tmp_path / f"sdk-live-run-{SESSION}.json").read_text())
    posts = [item for item in journal["operations"] if item["op"] == "collector_post"]
    assert posts[0]["acceptance"] == "passed"
    verify = [item for item in journal["operations"] if item["op"] == "verify_evidence"]
    assert verify[0]["reason"] == "verification_timeout"
    assert len(verify) == 1


def test_normal_chunked_evidence_validates_and_closes():
    harness = load_harness()
    payload = _payload(harness)
    raw = json.dumps(evidence_document(payload, harness)).encode("utf-8")
    body = FakeEvidenceBody(raw, available=7)
    result, tracked, table, _clock = _read_once(harness, body)
    assert tracked.closed
    assert tracked.read1_calls >= 2
    assert result["version_id"] == VERSION
    assert result["body"]["raw_payload"] == payload
    assert table.get_item.call_count == 0
