"""Synthetic Case E executor tests. All plans, records, and clients are local fakes."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from scripts import run_part6_1_case_e_acceptance as case_e
from scripts import run_integrated_worker_acceptance as h
from tests.test_case_e_iam_plan import fixture_plan
from tests.test_competing_call_acceptance import (
    mapping_change, pipeline_plan, target_create, target_delete,
)
from tests.test_part6_1_case_d_execution import full_envelope_target
from tests.test_part6_1_case_e_preparation import case_e_event
from tests.test_worker_policy_integration import (
    ACCOUNT as SYNTHETIC_ACCOUNT, FakeTable, TABLE_NAME, QUEUE_ARN, findings, policy_context,
    run_handler, sqs_record, envelope as sqs_envelope,
)
from boto3.dynamodb.types import TypeSerializer
from botocore.exceptions import ClientError

NOW = datetime(2026, 9, 18, 7, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def no_aws_environment(monkeypatch):
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
                 "AWS_PROFILE", case_e.AUTH_ENV, h.AUTHORIZED_ENV, h.CASE_D_AUTHORIZED_ENV):
        monkeypatch.delenv(name, raising=False)


def plan(enabled: bool) -> dict:
    extra = fixture_plan()
    target = full_envelope_target()
    base = pipeline_plan(
        mapping_enabled=enabled, include_target=enabled,
        changes=[mapping_change(not enabled, enabled),
                 target_create(target) if enabled else target_delete()],
    )
    if enabled:
        base["planned_values"]["root_module"]["resources"][1]["values"] = target
    resources = extra["planned_values"]["root_module"]["resources"]
    base["planned_values"]["root_module"]["resources"].extend(
        copy.deepcopy(item) for item in resources
        if item["address"] != "aws_lambda_event_source_mapping.correlation"
    )
    base["variables"] = copy.deepcopy(extra["variables"])
    base["variables"]["correlation_pipeline_enabled"]["value"] = enabled
    base["output_changes"] = {name: {"actions": ["update"],
                                      "before": not enabled, "after": enabled,
                                      "after_unknown": False}
                              for name in ("correlation_eventbridge_target_enabled",
                                           "correlation_mapping_enabled",
                                           "correlation_pipeline_enabled")}
    return base


def plan_with_observed_iam_projection(enabled: bool) -> dict:
    result = plan(enabled)
    resources = {item["address"]: item["values"] for item in
                 result["planned_values"]["root_module"]["resources"]}
    resources[case_e.ROLE].update(permissions_boundary="", managed_policy_arns=[],
                                  inline_policy=[{"name": case_e.GRANT_NAME,
                                                  "policy": json.dumps(case_e.PERMISSION)}])
    for address in (case_e.ROLE, case_e.GRANT,
                    "aws_iam_policy.attribution_deny_only_b[0]",
                    "aws_iam_role_policy.agent_attribution_attach[0]"):
        result["resource_changes"].append({"address": address, "change": {
            "actions": ["no-op"], "after": copy.deepcopy(resources[address]),
            "after_unknown": {}}})
    return result


def envelope(*, source_identity: object = None, issuer: str = case_e.ROLE_ARN,
             request_id: str = "iam-request-1", assumed_arn: str | None = None) -> dict:
    assumed_arn = assumed_arn or f"arn:aws:sts::{h.ACCOUNT}:assumed-role/{case_e.ROLE_NAME}/case-e-session"
    context = {"sessionIssuer": {"arn": issuer, "accountId": h.ACCOUNT}}
    if source_identity is not None:
        context["sourceIdentity"] = source_identity
    return {"id": "eventbridge-1", "source": "aws.iam", "region": h.REGION,
            "detail-type": "AWS API Call via CloudTrail", "account": h.ACCOUNT,
            "detail": {"eventID": "case-e-event-1", "requestID": request_id,
                       "recipientAccountId": h.ACCOUNT, "awsRegion": h.REGION,
                       "eventSource": "iam.amazonaws.com", "eventName": "AttachRolePolicy",
                       "requestParameters": {"roleName": case_e.TARGET_NAME,
                                             "policyArn": case_e.POLICY_A},
                       "userIdentity": {"type": "AssumedRole", "arn": assumed_arn,
                                        "accountId": h.ACCOUNT,
                                        "sessionContext": context}}}


def valid_snapshot() -> dict:
    return {"event": {"event_id": "case-e-event-1", "issuer_arn": case_e.ROLE_ARN,
                      "source_identity_absent": True, "action": "iam:AttachRolePolicy",
                      "target_role": case_e.TARGET_NAME, "policy_arn": case_e.POLICY_A},
            "finding": {"event_id": "case-e-event-1", "outcome": "cannot_evaluate",
                        "reason": "no_applicable_boundary", "boundary_applicable": False,
                        "agent_id": None, "severity": None},
            "completion": {"event_id": "case-e-event-1", "category": "attribution_skipped",
                           "attribution_state": "skipped",
                           "attribution_reason": "source_identity_absent",
                           "message_completed": True, "finding_status": "created"},
            "correlation_scan": {"event_id": "case-e-event-1", "complete": True,
                                 "correlation_count": 0, "pages": 1},
            "source": h.EMPTY_QUEUE, "dlq": h.REVIEWED_DLQ_BASELINE,
            "mapping_state": "Enabled", "worker_code_sha256": case_e.WORKER_HASH}


def fake_runtime(monkeypatch, tmp_path: Path, *, poll_result=None,
                 fail_stage: str | None = None):
    state = {"active": False, "enable_calls": 0, "shutdown_calls": 0,
             "assume_calls": 0, "attach_calls": 0}
    enable_path = tmp_path / "part6-case-e-pipeline-enable-fixture.tfplan"
    disable_path = tmp_path / "part6-case-e-pipeline-disable-fixture.tfplan"
    plans = {enable_path: plan(True), disable_path: plan(False)}

    class Lambda:
        def get_event_source_mapping(self, **kwargs):
            return {"State": "Enabled" if state["active"] else "Disabled",
                    "EventSourceArn": h.EXPECTED_QUEUE_ARN,
                    "FunctionArn": h.EXPECTED_FUNCTION_ARN}

    class Events:
        def list_targets_by_rule(self, **kwargs):
            return {"Targets": [{"Arn": h.EXPECTED_QUEUE_ARN}] if state["active"] else []}

    clients = {"lambda": Lambda(), "events": Events()}

    def inspect(_clients, _workspace, active):
        assert active == state["active"]
        return {"mapping_state": "Enabled" if active else "Disabled",
                "source": h.EMPTY_QUEUE, "dlq": h.REVIEWED_DLQ_BASELINE,
                "worker_code_sha256": case_e.WORKER_HASH,
                "boundary_digest": case_e.BOUNDARY_DIGEST,
                "iam": {"role_arn": case_e.ROLE_ARN, "grant_exact": True},
                "targets": [{"Arn": h.EXPECTED_QUEUE_ARN}] if active else []}

    def enable(_path):
        state["enable_calls"] += 1
        state["active"] = True
        if fail_stage == "enable":
            raise RuntimeError("uncertain activation")

    def shutdown(_path):
        state["shutdown_calls"] += 1
        if fail_stage == "shutdown":
            raise RuntimeError("uncertain shutdown")
        state["active"] = False

    def assume(session_name):
        state["assume_calls"] += 1
        if fail_stage == "assume":
            raise KeyboardInterrupt()
        return case_e.AssumeResult(
            f"arn:aws:sts::{h.ACCOUNT}:assumed-role/{case_e.ROLE_NAME}/{session_name}",
            {"AccessKeyId": "synthetic", "SecretAccessKey": "synthetic", "SessionToken": "synthetic"},
            "sts-request", 0,
        )

    def attach(_credentials):
        state["attach_calls"] += 1
        if fail_stage == "attach":
            raise RuntimeError("uncertain IAM write")
        return case_e.AttachResult("iam-request-1", 0, 200)

    kwargs = {"env": {case_e.AUTH_ENV: "1"}, "journal_dir": tmp_path,
              "clients": clients, "inspect": inspect, "workspace": lambda: "default",
              "generate_enable": lambda: (enable_path, plans[enable_path]),
              "generate_shutdown": lambda: (disable_path, plans[disable_path]),
              "apply_enable": enable, "apply_shutdown": shutdown,
              "assume": assume, "attach": attach,
              "poll": lambda **_kw: copy.deepcopy(poll_result or valid_snapshot()),
              "read_plan": lambda path: plans[path],
              "fingerprint": lambda path: {"path": str(path), "sha256": str(path)},
              "clock": lambda: NOW, "sleep": lambda _seconds: None}
    return state, kwargs


def test_review_mode_creates_no_aws_clients(monkeypatch, capsys):
    monkeypatch.setattr(case_e, "case_e_clients", lambda: pytest.fail("AWS client created"))
    assert case_e.main(["--review-only"]) == 0
    assert json.loads(capsys.readouterr().out)["mode"] == "review_only"
    with pytest.raises(SystemExit):
        case_e.main(["--execute"])


def test_case_e_authorization_is_isolated(tmp_path):
    with pytest.raises(h.PrerequisiteError):
        case_e.execute(env={h.CASE_D_AUTHORIZED_ENV: "1"}, journal_dir=tmp_path,
                       clients={})
    assert list(tmp_path.iterdir()) == []


def test_flags_and_plan_validation_preserve_both_iam_prerequisites(tmp_path):
    for enabled in (True, False):
        flags = case_e.pipeline_flags(enabled=enabled)
        assert "-var=attribution_case_b_enabled=true" in flags
        assert "-var=attribution_case_e_enabled=true" in flags
        assert "-var=correlation_mapping_only_enabled=false" in flags
        path = tmp_path / f"part6-case-e-pipeline-{'enable' if enabled else 'disable'}-fixture.tfplan"
        assert case_e.validate_plan(plan(enabled), path, enabled=enabled) == ("enable" if enabled else "disable")
    bad = plan(True)
    bad["variables"]["attribution_case_e_enabled"]["value"] = False
    with pytest.raises(h.PrerequisiteError):
        case_e.validate_plan(bad, tmp_path / "part6-case-e-pipeline-enable-x.tfplan", enabled=True)


@pytest.mark.parametrize("enabled", [True, False])
def test_enable_and_shutdown_validate_observed_iam_projection(tmp_path, enabled):
    path = tmp_path / f"part6-case-e-pipeline-{'enable' if enabled else 'disable'}-fixture.tfplan"
    assert case_e.validate_plan(plan_with_observed_iam_projection(enabled), path,
                                enabled=enabled) == ("enable" if enabled else "disable")


@pytest.mark.parametrize("address,field,value", [
    (case_e.ROLE, "permissions_boundary", "arn:aws:iam::623242866475:policy/other"),
    (case_e.GRANT, "name", "other"),
    ("aws_iam_policy.attribution_deny_only_b[0]", "name", "other"),
    ("aws_iam_role_policy.agent_attribution_attach[0]", "name", "other"),
])
def test_preserved_iam_change_after_cannot_contradict_planned_values(tmp_path, address, field, value):
    actual = plan_with_observed_iam_projection(True)
    change = next(entry["change"] for entry in actual["resource_changes"]
                  if entry["address"] == address)
    change["after"][field] = value
    with pytest.raises(h.PrerequisiteError):
        case_e.validate_plan(actual, tmp_path / "part6-case-e-pipeline-enable-fixture.tfplan",
                             enabled=True)


def test_shutdown_requires_real_disable_delta(tmp_path):
    inactive = plan_with_observed_iam_projection(False)
    inactive["resource_changes"] = [entry for entry in inactive["resource_changes"]
                                     if entry["address"] not in (
                                         "aws_lambda_event_source_mapping.correlation",
                                         "aws_cloudwatch_event_target.iam_attach_role_policy_correlation[0]")]
    with pytest.raises(h.PrerequisiteError):
        case_e.validate_plan(inactive, tmp_path / "part6-case-e-pipeline-disable-fixture.tfplan",
                             enabled=False)


@pytest.mark.parametrize("mutate", [
    lambda p: p["output_changes"]["correlation_mapping_enabled"].update(after=False),
    lambda p: p["output_changes"]["correlation_mapping_enabled"].update(actions=["create"]),
    lambda p: p["output_changes"].pop("correlation_eventbridge_target_enabled"),
    lambda p: p["output_changes"].update(unrelated={"actions": ["update"],
                                                "before": False, "after": True,
                                                "after_unknown": False}),
])
def test_pipeline_plan_rejects_wrong_or_extra_output_change(tmp_path, mutate):
    actual = plan(True)
    mutate(actual)
    with pytest.raises(h.PrerequisiteError):
        case_e.validate_plan(actual, tmp_path / "part6-case-e-pipeline-enable-fixture.tfplan",
                             enabled=True)


def test_exact_enable_plan_rejects_binary_drift(tmp_path):
    path = tmp_path / "part6-case-e-pipeline-enable-fixture.tfplan"
    generated = plan(True)
    fingerprints = iter([{"sha256": "before"}, {"sha256": "after"}])
    with pytest.raises(h.PrerequisiteError, match="changed during validation"):
        case_e.validate_exact_plan(path, generated, enabled=True,
                                   read=lambda _path: copy.deepcopy(generated),
                                   fingerprint=lambda _path: next(fingerprints))


@pytest.mark.parametrize("mutate", [
    lambda e: e["detail"]["userIdentity"]["sessionContext"].update(sourceIdentity="inherited"),
    lambda e: e["detail"]["userIdentity"]["sessionContext"].update(sourceIdentity="present"),
    lambda e: e["detail"]["userIdentity"]["sessionContext"].update(sourceIdentity=None),
    lambda e: e.update(region="eu-west-1"),
    lambda e: e["detail"]["userIdentity"].update(accountId="999999999999"),
    lambda e: e["detail"]["userIdentity"]["sessionContext"]["sessionIssuer"].update(accountId="999999999999"),
    lambda e: e["detail"]["userIdentity"]["sessionContext"]["sessionIssuer"].update(arn="arn:aws:iam::623242866475:role/other"),
    lambda e: e["detail"].update(requestID="other-request"),
    lambda e: e["detail"].update(eventID=""),
    lambda e: e["detail"]["requestParameters"].update(policyArn="arn:aws:iam::aws:policy/AdministratorAccess"),
    lambda e: e["detail"]["userIdentity"].update(arn="arn:aws:sts::623242866475:assumed-role/other/case-e-session"),
])
def test_real_event_identity_mismatches_fail(mutate):
    event = envelope()
    mutate(event)
    with pytest.raises(h.WrongOutcomeError):
        case_e.event_evidence(event, request_id="iam-request-1",
                              assumed_arn=envelope()["detail"]["userIdentity"]["arn"])


def test_real_event_identity_is_bound_to_request_and_missing_source_identity():
    event = envelope()
    result = case_e.event_evidence(event, request_id="iam-request-1",
                                   assumed_arn=event["detail"]["userIdentity"]["arn"])
    assert result["source_identity_absent"] is True
    assert result["event_id"] == "case-e-event-1"


def test_completion_requires_exact_skipped_message(monkeypatch):
    payload = {"cloudtrail_event_id": "case-e-event-1", "message_id": "sqs-1",
               "category": "attribution_skipped", "attribution_state": "skipped",
               "attribution_reason": "source_identity_absent", "message_completed": True,
               "policy_processing": "required", "finding_status": "created",
               "policy_outcome": "cannot_evaluate", "policy_reason": "no_applicable_boundary"}
    def page(**_kwargs):
        return {"events": [{"message": json.dumps(payload)}]}
    assert case_e.completion_for_event(page, event_id="case-e-event-1",
                                       start_ms=0, deadline=NOW + timedelta(minutes=1),
                                       clock=lambda: NOW)["message_id"] == "sqs-1"
    payload["category"] = "finalized"
    with pytest.raises(h.WrongOutcomeError):
        case_e.completion_for_event(page, event_id="case-e-event-1", start_ms=0,
                                    deadline=NOW + timedelta(minutes=1), clock=lambda: NOW)


def test_correlation_scan_exhausts_pages_and_rejects_incomplete_or_present():
    pages = iter([{"Items": [], "Count": 0, "ScannedCount": 1,
                   "LastEvaluatedKey": {"PK": {"S": "p"}, "SK": {"S": "s"}}},
                  {"Items": [], "Count": 0, "ScannedCount": 1}])
    requests = []
    def scan(**kwargs):
        requests.append(kwargs)
        return next(pages)
    result = case_e.correlation_absent(scan, event_id="case-e-event-1",
                                       deadline=NOW + timedelta(minutes=1), clock=lambda: NOW)
    assert result["pages"] == 2 and result["complete"] is True
    assert all(request["ConsistentRead"] is True and
               request["ExpressionAttributeValues"][":sk"]["S"] ==
               "CORRELATION#case-e-event-1" for request in requests)
    assert requests[1]["ExclusiveStartKey"] == {"PK": {"S": "p"}, "SK": {"S": "s"}}
    with pytest.raises(h.PrerequisiteError):
        case_e.correlation_absent(lambda **_kw: {"Items": [], "Count": 0, "ScannedCount": 1,
                                   "LastEvaluatedKey": {"PK": {"S": "p"}, "SK": {"S": "s"}}},
                                  event_id="case-e-event-1", max_pages=1,
                                  deadline=NOW + timedelta(minutes=1), clock=lambda: NOW)
    with pytest.raises(case_e.EvidenceMismatch) as found:
        case_e.correlation_absent(lambda **_kw: {"Items": [{"PK": {"S": "SESSION#fake"}}],
                                                 "Count": 1, "ScannedCount": 1},
                                  event_id="case-e-event-1", deadline=NOW + timedelta(minutes=1),
                                  clock=lambda: NOW)
    assert found.value.observed["matching_count_on_page"] == 1


def test_correlation_scan_deadline_and_repeated_marker_fail():
    with pytest.raises(h.PrerequisiteError):
        case_e.correlation_absent(lambda **_kw: pytest.fail("scan after deadline"),
                                  event_id="case-e-event-1", deadline=NOW,
                                  clock=lambda: NOW)
    repeated = {"Items": [], "Count": 0, "ScannedCount": 1,
                "LastEvaluatedKey": {"PK": {"S": "p"}, "SK": {"S": "s"}}}
    with pytest.raises(h.PrerequisiteError):
        case_e.correlation_absent(lambda **_kw: repeated,
                                  event_id="case-e-event-1", deadline=NOW + timedelta(minutes=1),
                                  clock=lambda: NOW)


@pytest.mark.parametrize("response", [
    {"Items": []},
    {"Items": [], "Count": 1, "ScannedCount": 1},
    {"Items": [], "Count": 0, "ScannedCount": 0, "LastEvaluatedKey": {}},
    {"Items": [], "Count": 0, "ScannedCount": 0, "LastEvaluatedKey": None},
    {"Items": [], "Count": 0, "ScannedCount": False},
])
def test_malformed_correlation_scan_cannot_prove_absence(response):
    with pytest.raises(h.PrerequisiteError):
        case_e.correlation_absent(lambda **_kw: response, event_id="case-e-event-1",
                                  deadline=NOW + timedelta(minutes=1), clock=lambda: NOW)


def test_correlation_scan_access_failure_never_reports_absence():
    def denied(**_kwargs):
        raise PermissionError("synthetic access denied")
    with pytest.raises(PermissionError):
        case_e.correlation_absent(denied, event_id="case-e-event-1",
                                  deadline=NOW + timedelta(minutes=1), clock=lambda: NOW)


def test_real_mocked_worker_finding_is_validated_by_event_key(monkeypatch):
    monkeypatch.setenv("VAUTYN_TABLE", TABLE_NAME)
    monkeypatch.setenv("VAUTYN_CORRELATION_QUEUE_ARN", QUEUE_ARN)
    event = case_e_event()
    monkeypatch.setattr(h, "ACCOUNT", SYNTHETIC_ACCOUNT)
    monkeypatch.setattr(case_e, "ROLE_ARN", f"arn:aws:iam::{SYNTHETIC_ACCOUNT}:role/separate-case-e-role")
    table = FakeTable()
    assert run_handler([sqs_record("case-e-find", body=sqs_envelope(event))],
                       table, context=policy_context(table)) == {"batchItemFailures": []}
    native = findings(table)[0]
    monkeypatch.setattr(case_e, "BOUNDARY_DIGEST", native["considered_boundary_digest"])
    serializer = TypeSerializer()
    typed = {key: serializer.serialize(value) for key, value in native.items()}
    event_id = event["eventID"]
    def query(**_kwargs):
        return {"Items": [{"PK": typed["PK"], "SK": typed["SK"]}]}
    def get_item(**_kwargs):
        return {"Item": typed}
    result = case_e.finding_for_event(query, get_item, event_id=event_id,
                                      deadline=NOW + timedelta(minutes=1), clock=lambda: NOW)
    assert result["outcome"] == "cannot_evaluate"
    assert result["reason"] == "no_applicable_boundary"
    assert result["event_id"] == event_id
    assert case_e.finding_for_event(lambda **_kw: {"Items": []}, get_item,
                                    event_id=event_id, deadline=NOW + timedelta(minutes=1),
                                    clock=lambda: NOW) is None
    with pytest.raises(h.WrongOutcomeError):
        case_e.finding_for_event(query, lambda **_kw: {"Item": {**typed, "outcome": {"S": "violation"}}},
                                 event_id=event_id, deadline=NOW + timedelta(minutes=1),
                                 clock=lambda: NOW)
    validated = case_e.parse_stored_finding_item(native,
                        expected_pk=native["PK"], expected_sk=native["SK"])
    with patch.object(case_e, "parse_stored_finding_item",
                      return_value={**validated,
                          "execution_role_arn": "arn:aws:iam::623242866475:role/other"}):
        with pytest.raises(case_e.EvidenceMismatch) as mismatch:
            case_e.finding_for_event(query, get_item, event_id=event_id,
                                     deadline=NOW + timedelta(minutes=1), clock=lambda: NOW)
    assert mismatch.value.observed["execution_role_arn"].endswith("role/other")


@pytest.mark.parametrize("field,value", [
    ("outcome", "within_boundary"), ("reason", "approved_tuple"),
    ("agent_id", "fabricated"), ("severity", "medium"),
])
def test_wrong_finding_or_identity_evidence_fails(field, value):
    snapshot = valid_snapshot()
    snapshot["finding"][field] = value
    with pytest.raises(h.WrongOutcomeError):
        case_e.require_observation(snapshot, dlq_baseline=h.REVIEWED_DLQ_BASELINE)


def test_complete_mocked_run_has_no_telemetry_and_mandatory_shutdown(monkeypatch, tmp_path):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    result = case_e.execute(**kwargs)
    assert result["acceptance"] == "passed"
    assert state == {"active": False, "enable_calls": 1, "shutdown_calls": 1,
                     "assume_calls": 1, "attach_calls": 1}
    assert result["operation_caps"]["collector_posts"] == 0
    assert result["observation_deadline"]["extended"] is False
    assert result["shutdown"]["status"] == "passed"
    assert result["shutdown"]["final_inspection"] == {"status": "passed"}
    assert json.loads(Path(result["journal_path"]).read_text())["acceptance"] == "passed"


def _fail_final_inspection(kwargs, check, failure):
    original = kwargs["inspect"]
    calls = [0]

    def inspect(clients, workspace, active):
        calls[0] += 1
        if calls[0] == 3:
            with case_e.inspection_check(check):
                raise failure
        return original(clients, workspace, active)

    kwargs["inspect"] = inspect
    return calls


def _mock_inspection_dependencies(monkeypatch):
    sts = Mock()
    sts.get_caller_identity.return_value = {"Arn": case_e.OPERATOR}
    worker = {"State": "Active", "LastUpdateStatus": "Successful",
              "CodeSha256": case_e.WORKER_HASH, "Runtime": "python3.12",
              "Handler": "vautyn.worker.lambda_handler",
              "Role": "arn:aws:iam::623242866475:role/vautyn-correlation-worker-tf",
              "Timeout": 30, "MemorySize": 256,
              "Environment": {"Variables": {
                  "VAUTYN_POLICY_PROCESSING": "required",
                  "VAUTYN_BOUNDARY_PATH": "/var/task/boundaries/vautyn-iam-001.json",
                  "VAUTYN_TABLE": h.TABLE,
                  "VAUTYN_CORRELATION_QUEUE_ARN": h.EXPECTED_QUEUE_ARN}}}
    lam = Mock()
    lam.get_function_configuration.return_value = worker
    lam.get_function_concurrency.return_value = {"ReservedConcurrentExecutions": None}
    monkeypatch.setattr(h, "inspect_caller", lambda *_args: None)
    monkeypatch.setattr(h, "inspect_mapping", lambda *_args, **_kwargs: {"State": "Disabled"})
    monkeypatch.setattr(h, "inspect_targets", lambda *_args: [])
    monkeypatch.setattr(h, "inspect_queues", lambda *_args: (h.EMPTY_QUEUE, h.REVIEWED_DLQ_BASELINE))
    monkeypatch.setattr(case_e, "load_boundary", lambda *_args: SimpleNamespace(
        boundary_version=1, digest=case_e.BOUNDARY_DIGEST))
    monkeypatch.setattr(case_e, "inspect_iam", lambda *_args: {"grant_exact": True})
    return {"sts": sts, "lambda": lam, "iam": Mock()}


@pytest.mark.parametrize("check", [
    "caller_account_workspace", "operator_identity", "mapping", "correlation_target",
    "queue_counts", "worker_configuration", "worker_concurrency", "boundary",
    "iam_prerequisites",
])
def test_real_inspection_labels_each_failed_check(monkeypatch, check):
    clients = _mock_inspection_dependencies(monkeypatch)
    assert case_e.inspect_live(clients, lambda: "default", active=False)["mapping_state"] == "Disabled"

    def fail(*_args, **_kwargs):
        raise h.PrerequisiteError("private response")

    if check == "caller_account_workspace":
        monkeypatch.setattr(h, "inspect_caller", fail)
    elif check == "operator_identity":
        clients["sts"].get_caller_identity.side_effect = fail
    elif check == "mapping":
        monkeypatch.setattr(h, "inspect_mapping", fail)
    elif check == "correlation_target":
        monkeypatch.setattr(h, "inspect_targets", fail)
    elif check == "queue_counts":
        monkeypatch.setattr(h, "inspect_queues", fail)
    elif check == "worker_configuration":
        clients["lambda"].get_function_configuration.side_effect = fail
    elif check == "worker_concurrency":
        clients["lambda"].get_function_concurrency.side_effect = fail
    elif check == "boundary":
        monkeypatch.setattr(case_e, "load_boundary", fail)
    else:
        monkeypatch.setattr(case_e, "inspect_iam", fail)
    with pytest.raises(case_e.InspectionFailure) as failure:
        case_e.inspect_live(clients, lambda: "default", active=False)
    assert failure.value.check == check
    assert "private response" not in str(failure.value)


@pytest.mark.parametrize("check", [
    "caller_account_workspace", "operator_identity", "mapping", "correlation_target",
    "queue_counts", "worker_configuration", "worker_concurrency", "boundary",
    "iam_prerequisites",
])
def test_broad_final_inspection_failure_records_check_and_never_retries(monkeypatch, tmp_path, check):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    calls = _fail_final_inspection(kwargs, check, h.PrerequisiteError("secret response body"))
    with pytest.raises(h.AcceptanceError):
        case_e.execute(**kwargs)
    journal = json.loads(next(tmp_path.glob("part6-1-case-e-*.json")).read_text())
    assert calls == [3]
    assert state == {"active": False, "enable_calls": 1, "shutdown_calls": 1,
                     "assume_calls": 1, "attach_calls": 1}
    assert journal["acceptance"] == "failed_shutdown"
    shutdown = journal["shutdown"]
    assert shutdown["apply_outcome"] == "confirmed"
    assert shutdown["verification"]["status"] == "passed"
    assert shutdown["final_inspection"] == {
        "status": "failed", "stage": "post_shutdown_final_inspection", "check": check,
        "exception_type": "PrerequisiteError", "shutdown_apply_confirmed": True,
        "immediate_disable_verified": True,
    }
    assert "secret response body" not in json.dumps(journal)


def test_final_inspection_aws_error_records_only_code_and_request_id(monkeypatch, tmp_path):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    failure = ClientError({"Error": {"Code": "AccessDeniedException",
                                     "Message": "secret signed request"},
                           "ResponseMetadata": {"RequestId": "request-123"}},
                          "GetQueueAttributes")
    _fail_final_inspection(kwargs, "queue_counts", failure)
    with pytest.raises(h.AcceptanceError):
        case_e.execute(**kwargs)
    journal = json.loads(next(tmp_path.glob("part6-1-case-e-*.json")).read_text())
    diagnostic = journal["shutdown"]["final_inspection"]
    assert diagnostic["aws_error_code"] == "AccessDeniedException"
    assert diagnostic["aws_request_id"] == "request-123"
    assert diagnostic["exception_type"] == "ClientError"
    assert "secret signed request" not in json.dumps(journal)
    assert state["shutdown_calls"] == state["assume_calls"] == state["attach_calls"] == 1


def test_inspection_diagnostic_follows_redacted_service_error_cause():
    service_error = ClientError({"Error": {"Code": "AccessDeniedException",
                                             "Message": "private response"},
                                 "ResponseMetadata": {"RequestId": "request-789"}},
                                "GetQueueAttributes")
    try:
        with case_e.inspection_check("queue_counts"):
            try:
                raise service_error
            except ClientError as exc:
                raise h.PrerequisiteError("queue read inaccessible") from exc
    except case_e.InspectionFailure as exc:
        diagnostic = case_e.inspection_diagnostic(exc, check="broad_final_inspection")
    else:
        pytest.fail("inspection unexpectedly succeeded")
    assert diagnostic["check"] == "queue_counts"
    assert diagnostic["exception_type"] == "PrerequisiteError"
    assert diagnostic["aws_error_code"] == "AccessDeniedException"
    assert diagnostic["aws_request_id"] == "request-789"
    assert "private response" not in json.dumps(diagnostic)


def test_inspection_diagnostic_rejects_untrusted_labels_and_aws_identifiers():
    unsafe_type = type("Private credential value", (Exception,), {})
    failure = case_e.InspectionFailure("token=private", unsafe_type())
    diagnostic = case_e.inspection_diagnostic(failure, check="token=private")
    assert diagnostic["check"] == "unknown_check"
    assert diagnostic["exception_type"] == "Exception"
    assert "private" not in json.dumps(diagnostic)

    service_error = ClientError({"Error": {"Code": "Denied secret", "Message": "private"},
                                 "ResponseMetadata": {"RequestId": "token private"}},
                                "GetQueueAttributes")
    try:
        with case_e.inspection_check("queue_counts"):
            raise service_error
    except case_e.InspectionFailure as exc:
        diagnostic = case_e.inspection_diagnostic(exc, check="broad_final_inspection")
    else:
        pytest.fail("inspection unexpectedly succeeded")
    assert "aws_error_code" not in diagnostic and "aws_request_id" not in diagnostic
    assert "private" not in json.dumps(diagnostic)


def test_malformed_final_inspection_remains_failure(monkeypatch, tmp_path):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    original = kwargs["inspect"]
    calls = [0]

    def inspect(clients, workspace, active):
        calls[0] += 1
        if calls[0] == 3:
            return {**original(clients, workspace, active), "dlq": {"visible": 0}}
        return original(clients, workspace, active)

    kwargs["inspect"] = inspect
    with pytest.raises(h.AcceptanceError):
        case_e.execute(**kwargs)
    journal = json.loads(next(tmp_path.glob("part6-1-case-e-*.json")).read_text())
    assert journal["acceptance"] == "failed_shutdown"
    assert journal["shutdown"]["final_inspection"]["check"] == "final_invariant_comparison"
    assert state["shutdown_calls"] == 1


def test_final_inspection_evidence_persistence_failure_cannot_pass(monkeypatch, tmp_path):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    original = h.RunJournal.persist

    def fail_post_shutdown(self):
        if "post_shutdown" in self.data and "shutdown" not in self.data:
            raise h.JournalError("secret journal error")
        return original(self)

    monkeypatch.setattr(h.RunJournal, "persist", fail_post_shutdown)
    with pytest.raises(h.AcceptanceError):
        case_e.execute(**kwargs)
    journal = json.loads(next(tmp_path.glob("part6-1-case-e-*.json")).read_text())
    assert journal["acceptance"] == "failed_shutdown"
    assert journal["shutdown"]["final_inspection"]["status"] == "incomplete"
    assert journal["shutdown"]["final_inspection"]["check"] == "post_shutdown_evidence_persistence"
    assert "secret journal error" not in json.dumps(journal)
    assert state["shutdown_calls"] == state["assume_calls"] == state["attach_calls"] == 1


@pytest.mark.parametrize("kind", ["malformed", "service_error"])
def test_immediate_shutdown_inspection_failure_is_safe_and_blocks_pass(monkeypatch, tmp_path, kind):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    if kind == "malformed":
        monkeypatch.setattr(h, "verify_shutdown_state", lambda _clients: {
            "mapping_state": "Enabled private response", "targets": []})
    else:
        failure = ClientError({"Error": {"Code": "ServiceUnavailable",
                                         "Message": "secret signed request"},
                               "ResponseMetadata": {"RequestId": "request-456"}},
                              "GetEventSourceMapping")

        def service_error(_clients):
            raise failure

        monkeypatch.setattr(h, "verify_shutdown_state", service_error)
    with pytest.raises(h.AcceptanceError):
        case_e.execute(**kwargs)
    journal = json.loads(next(tmp_path.glob("part6-1-case-e-*.json")).read_text())
    shutdown = journal["shutdown"]
    assert journal["acceptance"] == "failed_shutdown"
    assert shutdown["apply_outcome"] == "confirmed"
    assert shutdown["verification"]["status"] == "failed"
    assert shutdown["immediate_inspection"]["stage"] == "shutdown_immediate_verification"
    assert shutdown["immediate_inspection"]["check"] == "mapping_and_correlation_target"
    if kind == "service_error":
        assert shutdown["immediate_inspection"]["aws_error_code"] == "ServiceUnavailable"
        assert shutdown["immediate_inspection"]["aws_request_id"] == "request-456"
    assert "secret signed request" not in json.dumps(journal)
    assert "private response" not in json.dumps(journal)
    assert state["shutdown_calls"] == state["assume_calls"] == state["attach_calls"] == 1


def test_unexpected_attribution_is_preserved_and_shutdown_runs(monkeypatch, tmp_path):
    unexpected = valid_snapshot()
    unexpected["completion"]["category"] = "finalized"
    state, kwargs = fake_runtime(monkeypatch, tmp_path, poll_result=unexpected)
    with pytest.raises(h.WrongOutcomeError):
        case_e.execute(**kwargs)
    assert state["attach_calls"] == 1 and state["shutdown_calls"] == 1
    journal = json.loads(next(tmp_path.glob("part6-1-case-e-*.json")).read_text())
    assert journal["unexpected_evidence"]["snapshot"]["completion"]["category"] == "finalized"
    assert journal["acceptance"] != "passed"


def test_missing_completion_times_out_without_resend_and_shuts_down(monkeypatch, tmp_path):
    pending = valid_snapshot()
    pending["completion"] = None
    state, kwargs = fake_runtime(monkeypatch, tmp_path, poll_result=pending)
    tick = [NOW]
    kwargs["clock"] = lambda: tick[0]
    kwargs["sleep"] = lambda seconds: tick.__setitem__(0, tick[0] + timedelta(seconds=seconds))
    with pytest.raises(h.AcceptanceError):
        case_e.execute(**kwargs)
    assert state["attach_calls"] == 1 and state["shutdown_calls"] == 1
    journal = json.loads(next(tmp_path.glob("part6-1-case-e-*.json")).read_text())
    assert journal["observation_deadline"]["extended"] is False
    assert journal["acceptance"] != "passed"


@pytest.mark.parametrize("stage", ["enable", "assume", "attach", "shutdown"])
def test_uncertain_operations_never_repeat_and_shutdown_is_mandatory(monkeypatch, tmp_path, stage):
    state, kwargs = fake_runtime(monkeypatch, tmp_path, fail_stage=stage)
    with pytest.raises(BaseException):
        case_e.execute(**kwargs)
    assert state["enable_calls"] == 1
    assert state["shutdown_calls"] == 1
    assert state["assume_calls"] <= 1 and state["attach_calls"] <= 1
    journal = json.loads(next(tmp_path.glob("part6-1-case-e-*.json")).read_text())
    assert journal["acceptance"] != "passed"


def test_missing_completion_and_wrong_attribution_cannot_pass(monkeypatch, tmp_path):
    missing = valid_snapshot()
    missing["completion"] = None
    with pytest.raises(h.AcceptanceError):
        case_e.require_observation(missing, dlq_baseline=h.REVIEWED_DLQ_BASELINE)
    wrong = valid_snapshot()
    wrong["completion"]["category"] = "finalized"
    with pytest.raises(h.WrongOutcomeError):
        case_e.require_observation(wrong, dlq_baseline=h.REVIEWED_DLQ_BASELINE)


def test_probe_pagination_and_request_binding():
    actual = envelope()
    calls = []
    def page(**kwargs):
        calls.append(kwargs)
        if "nextToken" not in kwargs:
            return {"events": [], "nextToken": "second"}
        return {"events": [{"message": json.dumps(actual)}]}
    found = case_e.find_probe_event(page, request_id="iam-request-1",
                                    assumed_arn=actual["detail"]["userIdentity"]["arn"],
                                    start_ms=0, deadline=NOW + timedelta(minutes=1),
                                    clock=lambda: NOW)
    assert found["event_id"] == "case-e-event-1" and len(calls) == 2
    assert calls[0]["filterPattern"] == '"iam-request-1"'
    actual["detail"]["requestID"] = "other-request"
    with pytest.raises(h.WrongOutcomeError):
        case_e.find_probe_event(lambda **_kw: {"events": [{"message": json.dumps(actual)}]},
                                request_id="iam-request-1",
                                assumed_arn=actual["detail"]["userIdentity"]["arn"],
                                start_ms=0, deadline=NOW + timedelta(minutes=1), clock=lambda: NOW)


def test_one_call_caps_and_no_source_identity_argument():
    caps = case_e.WriteCaps()
    for kind in ("activation", "assumption", "attachment"):
        caps.take(kind)
        with pytest.raises(h.PrerequisiteError):
            caps.take(kind)
    sts = Mock()
    session = "case-e-test"
    sts.assume_role.return_value = {
        "AssumedRoleUser": {"Arn": f"arn:aws:sts::{h.ACCOUNT}:assumed-role/{case_e.ROLE_NAME}/{session}"},
        "Credentials": {"AccessKeyId": "synthetic", "SecretAccessKey": "synthetic",
                        "SessionToken": "synthetic"},
        "ResponseMetadata": {"RequestId": "sts-1", "HTTPStatusCode": 200, "RetryAttempts": 0},
    }
    assert case_e.assume_once(sts, session).request_id == "sts-1"
    sts.assume_role.assert_called_once_with(RoleArn=case_e.ROLE_ARN, RoleSessionName=session)


def test_attach_uses_only_policy_a_and_no_sdk_retry(monkeypatch):
    iam = Mock()
    iam.attach_role_policy.return_value = {"ResponseMetadata": {
        "RequestId": "iam-request-1", "HTTPStatusCode": 200, "RetryAttempts": 0}}
    created = []
    def client(name, **kwargs):
        created.append((name, kwargs))
        return iam
    monkeypatch.setattr("boto3.client", client)
    creds = {"AccessKeyId": "synthetic", "SecretAccessKey": "synthetic",
             "SessionToken": "synthetic"}
    assert case_e.attach_once(creds).request_id == "iam-request-1"
    assert created[0][0] == "iam" and created[0][1]["config"] is h.NO_RETRY
    iam.attach_role_policy.assert_called_once_with(RoleName=case_e.TARGET_NAME,
                                                    PolicyArn=case_e.POLICY_A)


def test_inline_policy_listing_requires_all_pages():
    iam = Mock()
    iam.list_role_policies.side_effect = [
        {"PolicyNames": [], "IsTruncated": True, "Marker": "next"},
        {"PolicyNames": [case_e.GRANT_NAME], "IsTruncated": False},
    ]
    names, pages = case_e._inline_names(iam, case_e.ROLE_NAME)
    assert names == [case_e.GRANT_NAME] and pages == 2
    iam.list_role_policies.side_effect = [
        {"PolicyNames": [], "IsTruncated": True, "Marker": "next"},
        {"PolicyNames": [], "IsTruncated": True, "Marker": "next"},
    ]
    with pytest.raises(h.PrerequisiteError):
        case_e._inline_names(iam, case_e.ROLE_NAME)


def test_attempt_journal_failure_blocks_write(tmp_path, monkeypatch):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    original = h.RunJournal.begin
    def fail_activation(self, operation):
        if operation.get("op") == "apply_activation":
            raise h.JournalError("write-ahead failed")
        return original(self, operation)
    monkeypatch.setattr(h.RunJournal, "begin", fail_activation)
    with pytest.raises(h.JournalError):
        case_e.execute(**kwargs)
    assert state["enable_calls"] == 0 and state["shutdown_calls"] == 0


def test_result_persistence_failure_after_iam_write_still_shuts_down(tmp_path, monkeypatch):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    original = h.RunJournal.complete
    def fail_attachment_result(self, index, updates):
        if self.data["operations"][index].get("op") == "attachment":
            raise h.JournalError("IAM result unavailable")
        return original(self, index, updates)
    monkeypatch.setattr(h.RunJournal, "complete", fail_attachment_result)
    with pytest.raises(h.JournalError):
        case_e.execute(**kwargs)
    assert state["attach_calls"] == 1 and state["shutdown_calls"] == 1


def test_deadline_persistence_failure_prevents_poll_and_still_shuts_down(tmp_path, monkeypatch):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    original = h.RunJournal.persist
    def fail_deadline(self):
        if "observation_deadline" in self.data:
            raise h.JournalError("deadline unavailable")
        return original(self)
    monkeypatch.setattr(h.RunJournal, "persist", fail_deadline)
    with pytest.raises(h.JournalError):
        case_e.execute(**kwargs)
    assert state["attach_calls"] == 1 and state["shutdown_calls"] == 1


def test_shutdown_result_persistence_failure_blocks_pass(tmp_path, monkeypatch):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    original = h.RunJournal.complete
    def fail_shutdown_result(self, index, updates):
        if self.data["operations"][index].get("op") == h.SHUTDOWN_OP:
            raise h.JournalError("shutdown result unavailable")
        return original(self, index, updates)
    monkeypatch.setattr(h.RunJournal, "complete", fail_shutdown_result)
    with pytest.raises(h.AcceptanceError):
        case_e.execute(**kwargs)
    assert state["shutdown_calls"] == 1
    journal = json.loads(next(tmp_path.glob("part6-1-case-e-*.json")).read_text())
    assert journal["acceptance"] != "passed"


def test_shutdown_write_ahead_failure_uses_one_exceptional_cleanup(tmp_path, monkeypatch):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    original = h.RunJournal.begin
    def fail_shutdown_attempt(self, operation):
        if operation.get("op") == h.SHUTDOWN_OP:
            raise h.JournalError("shutdown attempt unavailable")
        return original(self, operation)
    monkeypatch.setattr(h.RunJournal, "begin", fail_shutdown_attempt)
    with pytest.raises(h.AcceptanceError):
        case_e.execute(**kwargs)
    assert state["shutdown_calls"] == 1 and state["active"] is False
    journal = json.loads(next(tmp_path.glob("part6-1-case-e-*.json")).read_text())
    assert journal["acceptance"] != "passed"


def test_final_verdict_persistence_failure_cannot_pass(tmp_path, monkeypatch):
    state, kwargs = fake_runtime(monkeypatch, tmp_path)
    original = h.RunJournal.persist
    def fail_verdict(self):
        if self.data.get("acceptance") == "passed":
            raise h.JournalError("final verdict unavailable")
        return original(self)
    monkeypatch.setattr(h.RunJournal, "persist", fail_verdict)
    with pytest.raises(h.ShutdownError):
        case_e.execute(**kwargs)
    assert state["shutdown_calls"] == 1
