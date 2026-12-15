"""Offline release harness checks. Every AWS/HTTP boundary is injected or mocked."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from scripts import release_harness as harness
from vautyn.bucket_policy import bucket_policy_sha256, canonicalize_bucket_policy
from vautyn.sdk import Session

ACCOUNT = "123456789012"
BUCKET = "vautyn-s3-acceptance-01234567"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/vautyn-agent-role-tf"
SESSION = "v" + "a" * 32
SPAN = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
EVENT = "00000000-0000-4000-8000-000000000001"
OUTPUTS = {"s3_acceptance_bucket_name": BUCKET, "agent_role_arn": ROLE,
           "collector_url": "https://collector.example.test", "investigator_api_url": "https://api.example.test"}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(harness, "_require_committed_live_inputs", lambda: None)
    # No un-injected SDK client, transport or investigator may run in these tests.
    monkeypatch.setattr("boto3.client", Mock(side_effect=AssertionError("unexpected AWS call")))
    monkeypatch.setattr("boto3.Session", Mock(side_effect=AssertionError("unexpected AWS session")))


def config(case="success"):
    return harness.S3RunConfig("us-east-1", BUCKET, ROLE, OUTPUTS["collector_url"], case)


def journal(tmp_path):
    return harness.Journal(tmp_path, "synthetic-test", "a" * 40)


def captured_session():
    return Session(SESSION, span_id_factory=lambda: SPAN,
                   clock=lambda: datetime(2026, 10, 1, 12, tzinfo=timezone.utc))


def test_session_policy_denies_only_the_disposable_bucket_action():
    policy = json.loads(harness.s3_session_policy(BUCKET, denied=True))
    denied = [s for s in policy["Statement"] if s["Effect"] == "Deny"]
    assert denied == [{"Effect": "Deny", "Action": "s3:PutBucketPolicy", "Resource": f"arn:aws:s3:::{BUCKET}"}]
    assert any(s["Effect"] == "Allow" and s["Action"] == "execute-api:Invoke" for s in policy["Statement"])
    assert all(s["Resource"] == f"arn:aws:s3:::{BUCKET}" for s in policy["Statement"] if s["Action"] == "s3:PutBucketPolicy")
    assert not any(s["Effect"] == "Deny" for s in json.loads(harness.s3_session_policy(BUCKET, denied=False))["Statement"])


@pytest.mark.parametrize("case", ["success", "denied"])
def test_one_s3_attempt_sends_sdk_canonical_json_after_fresh_receipt(tmp_path, case):
    aws = Mock()
    if case == "denied":
        aws.client.return_value.put_bucket_policy.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "not recorded"},
             "ResponseMetadata": {"RequestId": "synthetic-request"}}, "PutBucketPolicy")
    else:
        aws.client.return_value.put_bucket_policy.return_value = {"ResponseMetadata": {"RequestId": "synthetic-request"}}
    transport = Mock()
    transport.send.return_value = SimpleNamespace(outcome="accepted", reason="accepted", status_code=201)
    j = journal(tmp_path)
    harness._run_s3_action(config(case), j, assume_session=lambda sid, cfg: aws,
                          transport_factory=lambda **kw: transport, session_factory=captured_session,
                          monotonic=lambda: 100.0)
    call = transport.send.call_args.args[0]
    assert isinstance(call.arguments["Policy"], str)
    assert call.arguments["Policy"] == canonicalize_bucket_policy(harness.s3_test_policy(BUCKET))
    aws.client.return_value.put_bucket_policy.assert_called_once_with(Bucket=BUCKET, Policy=call.arguments["Policy"])
    assert j.data["bucket_policy_sha256"] == bucket_policy_sha256(call.arguments["Policy"])
    assert j.data["s3_error_code"] == ("AccessDenied" if case == "denied" else None)
    assert j.action_monotonic == 100.0
    assert "not recorded" not in j.path.read_text()


@pytest.mark.parametrize("outcome,status", [("accepted", 200), ("rejected", 403), ("uncertain", None)])
def test_unfresh_or_uncertain_receipt_never_calls_s3(tmp_path, outcome, status):
    aws = Mock()
    transport = Mock()
    transport.send.return_value = SimpleNamespace(outcome=outcome, reason="synthetic", status_code=status)
    with pytest.raises(harness.HarnessError, match="No fresh collector receipt"):
        harness._run_s3_action(config(), journal(tmp_path), assume_session=lambda *a: aws,
                              transport_factory=lambda **kw: transport, session_factory=captured_session)
    aws.client.assert_not_called()


@pytest.mark.parametrize("bucket", ["investigator-bucket", "cloudtrail-bucket", "state-bucket"])
def test_arbitrary_existing_bucket_rejected_before_preflight(tmp_path, bucket):
    preflight = Mock(side_effect=AssertionError("must stop before AWS"))
    status, path = harness.run_live_s3(confirm=True, case="success", bucket=bucket, environment={},
                                      journal_dir=tmp_path, output=OUTPUTS.__getitem__, preflight=preflight)
    assert status == "blocked_precondition"
    preflight.assert_not_called()
    assert json.loads(path.read_text())["live_action"] == "not_started"


def test_no_confirm_blocks_even_output_and_aws_reads(tmp_path):
    forbidden = Mock(side_effect=AssertionError("must not run"))
    status, _ = harness.run_live_s3(confirm=False, case="success", journal_dir=tmp_path,
                                   output=forbidden, preflight=forbidden)
    assert status == "blocked_precondition"
    forbidden.assert_not_called()


def test_non_aws_partition_role_is_rejected():
    outputs = {**OUTPUTS, "agent_role_arn": ROLE.replace("arn:aws:", "arn:aws-us-gov:")}
    with pytest.raises(harness.PreconditionError, match="aws partition only"):
        harness._s3_config(case="success", region="us-east-1", bucket=None,
                           output=outputs.__getitem__, environment={})


def responses(case):
    digest = bucket_policy_sha256(harness.s3_test_policy(BUCKET))
    corr = {"kind": "correlation", "event_id": EVENT, "session_id": SESSION,
            "aws_observation": {"event_id": EVENT, "event_source": "s3.amazonaws.com", "event_name": "PutBucketPolicy",
                                "bucket_name": BUCKET, "bucket_policy_sha256": digest,
                                "error_code": "AccessDenied" if case == "denied" else None},
            "attribution": {"terminal": True, "status": "match", "matched_span_id": SPAN}}
    session = {"aws_account": ACCOUNT, "session_id": SESSION, "items": [
        {"kind": "span", "span_id": SPAN, "session_id": SESSION}, corr]}
    event = {"aws_account": ACCOUNT, "event_id": EVENT,
             "session_link": {"status": "linked", "session_id": SESSION},
             "policy_findings": {"status": "stored", "findings": [
                 {"outcome": "cannot_evaluate", "reason": "unsupported_action",
                  "aws_observation": {"account": ACCOUNT, "event_id": EVENT, "source_identity": SESSION}}]}}
    return session, event


def fake_execute(cfg, j):
    j.data["ids"].update(session_id=SESSION, span_id=SPAN, s3_request_id="synthetic-request")
    j.update(collector={"outcome": "accepted", "reason": "accepted", "status_code": 201},
             bucket_policy_sha256=bucket_policy_sha256(harness.s3_test_policy(cfg.bucket)), live_action="executed")
    j.action_monotonic = 100.0


@pytest.mark.parametrize("case", ["success", "denied"])
def test_end_to_end_orchestration_uses_existing_checks_and_journal(tmp_path, case):
    session, event = responses(case)
    investigator = Mock()
    investigator.get.side_effect = [(200, session), (200, event)]
    status, path = harness.run_live_s3(confirm=True, case=case, journal_dir=tmp_path,
        output=OUTPUTS.__getitem__, environment={}, preflight=lambda _: ACCOUNT,
        investigator_factory=lambda *args: investigator, execute=fake_execute, monotonic=lambda: 100.0)
    assert status == "passed"
    data = json.loads(path.read_text())
    assert (data["label"], data["mode"], data["case"]) == ("live", "live-s3", case)
    assert data["attribution"] == {"status": "match", "matched_span_id": SPAN}
    assert data["policy"] == {"outcomes": ["cannot_evaluate"], "reasons": ["unsupported_action"]}
    assert data["aws_error_code"] == ("AccessDenied" if case == "denied" else None)
    investigator.close.assert_called_once()


@pytest.mark.parametrize("fault", ["error", "span", "bucket", "digest", "policy"])
def test_denied_mode_cannot_pass_wrong_independent_result(tmp_path, fault):
    session, event = responses("denied")
    corr = session["items"][1]
    if fault == "error": corr["aws_observation"]["error_code"] = None
    if fault == "span": corr["attribution"]["matched_span_id"] = "different-span"
    if fault == "bucket": corr["aws_observation"]["bucket_name"] = "different-bucket"
    if fault == "digest": corr["aws_observation"]["bucket_policy_sha256"] = None
    if fault == "policy": event["policy_findings"]["findings"][0]["reason"] = "required_aws_resource_missing"
    investigator = Mock()
    investigator.get.side_effect = [(200, session), (200, event)]
    status, _ = harness.run_live_s3(confirm=True, case="denied", journal_dir=tmp_path,
        output=OUTPUTS.__getitem__, environment={}, preflight=lambda _: ACCOUNT,
        investigator_factory=lambda *args: investigator, execute=fake_execute, monotonic=lambda: 100.0)
    assert status == "failed"


def test_infra_scope_and_example_cover_every_variable():
    root = Path(__file__).resolve().parents[1]
    infra = (root / "infra/s3_acceptance.tf").read_text()
    assert 'force_destroy = true' in infra
    for field in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]:
        assert re.search(rf"{field}\s*=\s*true", infra)
    assert 'actions   = ["s3:PutBucketPolicy"]' in infra
    assert 'resources = [aws_s3_bucket.s3_acceptance[0].arn]' in infra
    assert "investigator_ui" not in infra and "cloudtrail" not in infra
    variables = set(re.findall(r'variable "([^"]+)"', (root / "infra/variables.tf").read_text()))
    supplied = set(re.findall(r'^([a-z0-9_]+)\s*=', (root / "infra/terraform.tfvars.example").read_text(), re.M))
    assert supplied == variables


def test_assumed_session_has_source_identity_and_explicit_deny(monkeypatch):
    from unittest.mock import sentinel
    sts = Mock()
    sts.assume_role.return_value = {"Credentials": {
        "AccessKeyId": sentinel.access, "SecretAccessKey": sentinel.secret, "SessionToken": sentinel.session}}
    factory = Mock(return_value=sentinel.aws)
    monkeypatch.setattr("boto3.client", lambda service, **kw: sts if service == "sts" else pytest.fail("unexpected service"))
    monkeypatch.setattr("boto3.Session", factory)
    assert harness._assume_s3_session(SESSION, config("denied")) is sentinel.aws
    arguments = sts.assume_role.call_args.kwargs
    assert arguments["SourceIdentity"] == arguments["RoleSessionName"] == SESSION
    assert arguments["RoleArn"] == ROLE
    assert arguments["Policy"] == harness.s3_session_policy(BUCKET, denied=True)


def test_failed_denied_response_is_not_treated_as_a_successful_case(tmp_path):
    aws = Mock()
    aws.client.return_value.put_bucket_policy.return_value = {"ResponseMetadata": {"RequestId": "synthetic-request"}}
    transport = Mock()
    transport.send.return_value = SimpleNamespace(outcome="accepted", reason="accepted", status_code=201)
    with pytest.raises(harness.HarnessError, match="differs from the selected"):
        harness._run_s3_action(config("denied"), journal(tmp_path), assume_session=lambda *a: aws,
                              transport_factory=lambda **kw: transport, session_factory=captured_session)
    aws.client.return_value.put_bucket_policy.assert_called_once()


def test_timeout_after_action_preserves_unresolved_journal_without_repeating(tmp_path):
    execute = Mock(side_effect=fake_execute)
    investigator = Mock()
    investigator.get.return_value = (404, None)
    now = [100.0]
    status, path = harness.run_live_s3(confirm=True, case="success", journal_dir=tmp_path,
        output=OUTPUTS.__getitem__, environment={}, preflight=lambda _: ACCOUNT,
        investigator_factory=lambda *args: investigator, execute=execute,
        monotonic=lambda: now[0], sleep=lambda seconds: now.__setitem__(0, now[0] + seconds))
    assert status == "unresolved"
    assert json.loads(path.read_text())["live_action"] == "executed"
    execute.assert_called_once()
    investigator.close.assert_called_once()
