"""Mocked Part 6.1 Case B operator agent-phase tests. No live AWS."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock
from urllib.parse import quote

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from scripts.run_part6_1_case_b_agent_acceptance import (
    ACCOUNT,
    AGENT_ROLE,
    AGENT_ROLE_ARN,
    APPROVED_POLICY_ARN,
    AUTHORIZED_ENV,
    CASE_B_RUN_KIND,
    COLLECTOR_URL,
    CONTEXT_KIND,
    CONTEXT_SCHEMA_VERSION,
    EXPECTED_CODE_SHA256,
    EXPECTED_BOUNDARY_PATH,
    POLICY_ARN,
    REGION,
    TARGET_ROLE,
    TOOL_NAME,
    WHEEL_SHA256,
    CaseBInspectionError,
    default_case_b_agent_runner,
    execute_agent_phase,
    live_inspect_case_b,
    main,
    review_plan,
    validate_inspection_snapshot,
)
from scripts.validate_case_b_iam_plan import ATTACH_NAME
from tests.test_validate_case_b_iam_plan import ATTACH, DENY_ONLY

SESSION_ID = "vcasebagent0000000000000001"
SPAN_ID = "01CASEBAGENTSPAN00000000001"
TOOL_CALL_TIME = "2026-09-15T18:00:00.000000Z"
IAM_BLOCKER = "Case B policy or scoped agent grant is missing at runtime"
IMPORTS = {
    "sdk_file": "/venv/lib/python3.12/site-packages/vautyn/sdk.py",
    "transport_file": "/venv/lib/python3.12/site-packages/vautyn/transport.py",
}


@pytest.fixture(autouse=True)
def block_live_access(monkeypatch):
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    for name in (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        AUTHORIZED_ENV,
        "VAUTYN_INDEPENDENT_AGENT_LIVE_AUTHORIZED",
        "VAUTYN_PART61_CASE_B_REPLAY_AUTHORIZED",
    ):
        monkeypatch.delenv(name, raising=False)


def complete_inspection(**overrides: object) -> dict:
    snapshot = {
        "account": ACCOUNT,
        "region": REGION,
        "workspace": "default",
        "mapping_state": "Disabled",
        "processing_targets": [],
        "source_queue": {"visible": 0, "in_flight": 0, "delayed": 0},
        "dlq": {"visible": 2, "in_flight": 0, "delayed": 0},
        "dlq_baseline": {"visible": 2, "in_flight": 0, "delayed": 0},
        "worker": {
            "State": "Active",
            "LastUpdateStatus": "Successful",
            "CodeSha256": EXPECTED_CODE_SHA256,
            "VAUTYN_POLICY_PROCESSING": "required",
            "VAUTYN_BOUNDARY_PATH": EXPECTED_BOUNDARY_PATH,
        },
        "policy_arn": POLICY_ARN,
        "policy_name": "vautyn-attribution-deny-only-b",
        "policy_exists": True,
        "policy_deny_only": True,
        "policy_document": json.loads(DENY_ONLY),
        "agent_attach_allowed": True,
        "agent_attach_document": json.loads(ATTACH),
        "agent_role": AGENT_ROLE,
        "target_role": TARGET_ROLE,
        "baseline_attachment": [APPROVED_POLICY_ARN],
        "wheel_sha256": WHEEL_SHA256,
        "imports": dict(IMPORTS),
    }
    snapshot.update(overrides)
    return snapshot


def write_complete_agent_journal(
    directory: Path,
    *,
    operator_run_id: str,
    session_id: str = SESSION_ID,
    span_id: str = SPAN_ID,
    baseline_attachment: list[str] | None = None,
    **overrides: object,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"independent-agent-case-b-{session_id}.json"
    expected_key = f"spans/{session_id}/{span_id}.json"
    payload: dict = {
        "run_kind": CASE_B_RUN_KIND,
        "operator_run_id": operator_run_id,
        "account": ACCOUNT,
        "region": REGION,
        "agent_role_arn": AGENT_ROLE_ARN,
        "target_role": TARGET_ROLE,
        "policy_arn": POLICY_ARN,
        "session_id": session_id,
        "span_id": span_id,
        "tool_name": TOOL_NAME,
        "tool_call_time": TOOL_CALL_TIME,
        "baseline_attachment": list(baseline_attachment or [APPROVED_POLICY_ARN]),
        "wheel_sha256": WHEEL_SHA256,
        "arguments": {"RoleName": TARGET_ROLE, "PolicyArn": POLICY_ARN},
        "journal_path": str(path),
        "operations": [
            {"op": "assume_role", "status": "dispatched", "acceptance": "passed"},
            {
                "op": "collector_post",
                "status": "dispatched",
                "acceptance": "passed",
                "span_id": span_id,
                "delivery": {
                    "outcome": "accepted",
                    "status_code": 201,
                    "raw_s3_key": expected_key,
                    "raw_s3_version_id": "v-evidence-1",
                },
            },
            {
                "op": "iam_attach_role_policy",
                "status": "dispatched",
                "acceptance": "passed",
                "execution": {
                    "outcome": "success",
                    "reason": "attached",
                    "request_id": "req-1",
                },
            },
        ],
    }
    payload.update(overrides)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def matching_stdout(journal: Path, *, returncode: int = 0, **overrides: object) -> dict:
    result: dict = {
        "returncode": returncode,
        "run_kind": CASE_B_RUN_KIND,
        "session_id": SESSION_ID,
        "span_id": SPAN_ID,
        "tool_name": TOOL_NAME,
        "tool_call_time": TOOL_CALL_TIME,
        "telemetry": {
            "outcome": "accepted",
            "status_code": 201,
            "raw_s3_key": f"spans/{SESSION_ID}/{SPAN_ID}.json",
            "raw_s3_version_id": "v-evidence-1",
        },
        "aws_execution": {
            "outcome": "success",
            "reason": "attached",
            "request_id": "req-1",
        },
        "live_aws_executed": True,
        "journal_path": str(journal),
    }
    result.update(overrides)
    return result


def matching_agent_runner(**journal_overrides: object):
    def runner(context):
        extras = dict(journal_overrides)
        operator_run_id = extras.pop("operator_run_id", context["operator_run_id"])
        journal = write_complete_agent_journal(
            Path(context["journal_dir"]),
            operator_run_id=str(operator_run_id),
            baseline_attachment=context.get("baseline_attachment"),
            **extras,
        )
        return matching_stdout(journal)

    return runner


def _client_error(code: str, operation: str = "GetPolicy") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def inspection_clients(*, document=None, attach=None, policy_error=None, version_error=None):
    if document is None:
        document = json.loads(DENY_ONLY)
    if attach is None:
        attach = json.loads(ATTACH)
    sts = Mock()
    sts.get_caller_identity.return_value = {"Account": ACCOUNT}
    lambda_client = Mock()
    lambda_client.get_event_source_mapping.return_value = {"State": "Disabled"}
    lambda_client.get_function_configuration.return_value = {
        "State": "Active",
        "LastUpdateStatus": "Successful",
        "CodeSha256": EXPECTED_CODE_SHA256,
        "Environment": {
            "Variables": {
                "VAUTYN_POLICY_PROCESSING": "required",
                "VAUTYN_BOUNDARY_PATH": EXPECTED_BOUNDARY_PATH,
            }
        },
    }
    events = Mock()
    events.list_targets_by_rule.return_value = {"Targets": []}
    sqs = Mock()

    def queue_attributes(QueueUrl, AttributeNames):
        visible = "2" if "dlq" in QueueUrl else "0"
        return {
            "Attributes": {
                "ApproximateNumberOfMessages": visible,
                "ApproximateNumberOfMessagesNotVisible": "0",
                "ApproximateNumberOfMessagesDelayed": "0",
            }
        }

    sqs.get_queue_attributes.side_effect = queue_attributes
    iam = Mock()
    if policy_error is not None:
        iam.get_policy.side_effect = policy_error
    else:
        iam.get_policy.return_value = {"Policy": {"DefaultVersionId": "v1"}}
    if version_error is not None:
        iam.get_policy_version.side_effect = version_error
    else:
        iam.get_policy_version.return_value = {"PolicyVersion": {"Document": document}}
    iam.get_role_policy.return_value = {"PolicyDocument": attach, "PolicyName": ATTACH_NAME}
    iam.list_attached_role_policies.return_value = {
        "AttachedPolicies": [{"PolicyArn": APPROVED_POLICY_ARN}],
        "IsTruncated": False,
    }
    return {
        "sts": sts,
        "lambda": lambda_client,
        "events": events,
        "sqs": sqs,
        "iam": iam,
        "region": REGION,
        "workspace": "default",
    }


def execute_kwargs(tmp_path: Path, **overrides):
    payload = {
        "env": {AUTHORIZED_ENV: "1"},
        "verify_wheel_fn": lambda: WHEEL_SHA256,
        "inspect_imports_fn": lambda: dict(IMPORTS),
        "worker_replay": Mock(side_effect=AssertionError("worker replay must not run")),
        "journal_dir": tmp_path,
    }
    payload.update(overrides)
    return payload


def test_review_only_constructs_no_aws_clients(monkeypatch, capsys) -> None:
    def boom(*_args, **_kwargs):
        raise AssertionError("review-only must not construct AWS clients")

    monkeypatch.setattr(
        "scripts.run_part6_1_case_b_agent_acceptance.default_clients", boom
    )
    monkeypatch.setattr(
        "scripts.run_part6_1_case_b_agent_acceptance.live_inspect_case_b", boom
    )
    assert main([]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["status"] == "review_only"
    assert plan["executed"] is False
    assert plan["live_execute_blocked"] is True
    assert plan["handoff"]["do_not_fabricate_context"] is True


def test_failed_inspections_prevent_context_and_invocation(tmp_path: Path) -> None:
    runner = Mock(side_effect=AssertionError("agent must not run"))
    replay = Mock(side_effect=AssertionError("worker replay must not run"))
    with pytest.raises(SystemExit):
        execute_agent_phase(
            env={AUTHORIZED_ENV: "1"},
            inspect_live=lambda: complete_inspection(policy_exists=False),
            agent_runner=runner,
            worker_replay=replay,
            journal_dir=tmp_path,
        )
    runner.assert_not_called()
    replay.assert_not_called()
    assert not list(tmp_path.glob("*.context.json"))


def test_valid_inspections_produce_context_and_one_invocation(tmp_path: Path) -> None:
    runner = Mock(side_effect=matching_agent_runner())
    replay = Mock()
    snapshot = complete_inspection()
    result = execute_agent_phase(
        env={AUTHORIZED_ENV: "1"},
        inspect_live=lambda: snapshot,
        agent_runner=runner,
        worker_replay=replay,
        journal_dir=tmp_path,
    )
    assert runner.call_count == 1
    replay.assert_not_called()
    context = runner.call_args.args[0]
    payload = json.loads(Path(context["context_path"]).read_text(encoding="utf-8"))
    assert payload["kind"] == CONTEXT_KIND
    assert payload["schema_version"] == CONTEXT_SCHEMA_VERSION
    assert payload["policy_arn"] == POLICY_ARN
    assert payload["agent_role_arn"] == AGENT_ROLE_ARN
    assert payload["collector_url"] == COLLECTOR_URL
    assert payload["baseline_attachment"] == [APPROVED_POLICY_ARN]
    assert payload["wheel_sha256"] == WHEEL_SHA256
    assert result["agent_invocations"] == 1
    assert result["acceptance"] == "passed"
    assert result["worker_replay"] is False


def test_wrong_wheel_imports_identity_policy_or_baseline_stop(tmp_path: Path) -> None:
    source_root = Path(__file__).resolve().parents[1] / "src" / "vautyn"
    runner = Mock(side_effect=AssertionError("agent must not run"))
    replay = Mock()
    cases = [
        complete_inspection(wheel_sha256="0" * 64),
        complete_inspection(
            imports={
                "sdk_file": str(source_root / "sdk.py"),
                "transport_file": str(source_root / "transport.py"),
            }
        ),
        complete_inspection(account="000000000000"),
        complete_inspection(policy_document={"Statement": [{"Effect": "Allow"}]}),
        complete_inspection(mapping_state="Enabled"),
        complete_inspection(source_queue={"visible": 1, "in_flight": 0, "delayed": 0}),
        complete_inspection(dlq={"visible": 3, "in_flight": 0, "delayed": 0}),
        complete_inspection(
            worker={
                "State": "Active",
                "LastUpdateStatus": "Successful",
                "CodeSha256": "other",
                "VAUTYN_POLICY_PROCESSING": "required",
                "VAUTYN_BOUNDARY_PATH": EXPECTED_BOUNDARY_PATH,
            }
        ),
        complete_inspection(agent_role="vautyn-spike-target-tf"),
        complete_inspection(baseline_attachment="not-a-list"),
    ]
    for snapshot in cases:
        runner.reset_mock()
        with pytest.raises(SystemExit):
            execute_agent_phase(
                env={AUTHORIZED_ENV: "1"},
                inspect_live=lambda snapshot=snapshot: snapshot,
                agent_runner=runner,
                worker_replay=replay,
                journal_dir=tmp_path,
            )
        runner.assert_not_called()
        replay.assert_not_called()


def test_wrong_import_probe_stops_before_invocation(tmp_path: Path, capsys) -> None:
    from scripts.run_part6_1_case_b_agent_acceptance import CaseBAgentError

    runner = Mock(side_effect=AssertionError("agent must not run"))
    replay = Mock()
    snapshot = complete_inspection()
    snapshot.pop("imports")
    with pytest.raises(SystemExit) as excinfo:
        execute_agent_phase(
            env={AUTHORIZED_ENV: "1"},
            inspect_live=lambda: snapshot,
            inspect_imports_fn=lambda: (_ for _ in ()).throw(
                CaseBAgentError("independent agent SDK import locations do not match")
            ),
            agent_runner=runner,
            worker_replay=replay,
            journal_dir=tmp_path,
        )
    assert excinfo.value.code == 1
    assert "import" in capsys.readouterr().err
    runner.assert_not_called()
    replay.assert_not_called()


def test_subprocess_failure_interruption_uncertain_iam_and_journal_never_replay(
    tmp_path: Path, capsys
) -> None:
    replay = Mock()
    snapshot = complete_inspection()

    runner = Mock(return_value={"returncode": 1, "aws_execution": {"outcome": "failed"}})
    with pytest.raises(SystemExit) as excinfo:
        execute_agent_phase(
            env={AUTHORIZED_ENV: "1"},
            inspect_live=lambda: snapshot,
            agent_runner=runner,
            worker_replay=replay,
            journal_dir=tmp_path / "fail",
        )
    assert excinfo.value.code == 1
    assert "not invoking worker replay" in capsys.readouterr().err
    assert runner.call_count == 1
    replay.assert_not_called()

    runner = Mock(side_effect=KeyboardInterrupt("interrupted"))
    with pytest.raises(SystemExit) as excinfo:
        execute_agent_phase(
            env={AUTHORIZED_ENV: "1"},
            inspect_live=lambda: snapshot,
            agent_runner=runner,
            worker_replay=replay,
            journal_dir=tmp_path / "interrupt",
        )
    assert excinfo.value.code == 1
    err = capsys.readouterr().err
    assert "interrupted" in err or "failed" in err
    assert runner.call_count == 1
    replay.assert_not_called()

    runner = Mock(
        return_value={
            "returncode": 0,
            "aws_execution": {"outcome": "uncertain", "reason": "timeout"},
            "session_id": SESSION_ID,
        }
    )
    with pytest.raises(SystemExit) as excinfo:
        execute_agent_phase(
            env={AUTHORIZED_ENV: "1"},
            inspect_live=lambda: snapshot,
            agent_runner=runner,
            worker_replay=replay,
            journal_dir=tmp_path / "uncertain",
        )
    assert excinfo.value.code == 1
    err = capsys.readouterr().err
    assert "journal" in err
    assert runner.call_count == 1
    replay.assert_not_called()

    runner = Mock(
        return_value={
            "returncode": 0,
            "session_id": SESSION_ID,
            "aws_execution": {"outcome": "success", "request_id": "req-1"},
            "journal_path": str(tmp_path / "missing-agent-journal.json"),
        }
    )
    with pytest.raises(SystemExit) as excinfo:
        execute_agent_phase(
            env={AUTHORIZED_ENV: "1"},
            inspect_live=lambda: snapshot,
            agent_runner=runner,
            worker_replay=replay,
            journal_dir=tmp_path / "journal",
        )
    assert excinfo.value.code == 1
    assert "journal" in capsys.readouterr().err
    assert runner.call_count == 1
    replay.assert_not_called()


def test_cross_process_runner_invokes_configured_interpreter_once(
    tmp_path: Path, monkeypatch
) -> None:
    fake = tmp_path / "fake-python"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "log = Path(__file__).resolve().parent / 'invocations.json'\n"
        "existing = json.loads(log.read_text()) if log.exists() else []\n"
        "existing.append(sys.argv[1:])\n"
        "log.write_text(json.dumps(existing))\n"
        "args = sys.argv\n"
        "journal_dir = Path(args[args.index('--journal-dir') + 1])\n"
        "session = 'vcasebagent0000000000000001'\n"
        "journal = journal_dir / f'independent-agent-case-b-{session}.json'\n"
        "journal.write_text(json.dumps({'session_id': session, 'aws_execution': {'outcome': 'success'}}))\n"
        "print(json.dumps({\n"
        "  'session_id': session,\n"
        "  'span_id': '01CASEBAGENTSPAN00000000001',\n"
        "  'telemetry': {'outcome': 'accepted'},\n"
        "  'aws_execution': {'outcome': 'success', 'request_id': 'req-1'},\n"
        "  'live_aws_executed': True,\n"
        "}))\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    monkeypatch.setenv("VAUTYN_INDEPENDENT_AGENT_PYTHON", str(fake))
    monkeypatch.delenv("PYTHONPATH", raising=False)
    context_path = tmp_path / "ctx.json"
    context_path.write_text("{}", encoding="utf-8")
    result = default_case_b_agent_runner(
        {"journal_dir": str(tmp_path), "context_path": str(context_path)}
    )
    invocations = json.loads((tmp_path / "invocations.json").read_text(encoding="utf-8"))
    assert len(invocations) == 1
    assert invocations[0][:4] == ["-m", "independent_agent", "--case-b", "--execute"]
    assert result["aws_execution"]["outcome"] == "success"
    assert result["returncode"] == 0


def test_review_plan_documents_operator_entry_and_retired_saved_plan() -> None:
    plan = review_plan()
    assert "case_b_reviewed_grant_ready" in plan["proposed_infrastructure"]["classifier"]
    assert plan["retired_saved_plan"]["overwrite"] is False
    assert plan["retired_saved_plan"]["apply"] is False
    assert plan["reviewed_saved_plan"]["apply"] is False
    assert plan["reviewed_saved_plan"]["classifier"] == "case_b_reviewed_grant_ready"
    assert "20260917T1637Z" in plan["reviewed_saved_plan"]["path"]
    assert "20260917.tfplan" in plan["retired_saved_plan"]["path"]
    assert plan["future_caps"]["sts_assume_role"] == 1
    assert plan["future_caps"]["collector_post"] == 1
    assert plan["future_caps"]["iam_attach_role_policy"] == 1
    assert any("decoded mappings" in item for item in plan["implemented_preparation"])
    assert any("journal schema" in item for item in plan["implemented_preparation"])


def _operator_journal(directory: Path) -> dict:
    paths = list(directory.glob("part6-1-case-b-agent-*.json"))
    assert paths
    return json.loads(paths[0].read_text(encoding="utf-8"))


def test_live_inspect_accepts_decoded_mapping_and_string_documents() -> None:
    decoded = json.loads(DENY_ONLY)
    snapshot = live_inspect_case_b(inspection_clients(document=decoded))
    assert snapshot["policy_exists"] is True
    assert snapshot["policy_deny_only"] is True
    assert snapshot["policy_document"]["Statement"][0]["Effect"] == "Deny"
    validate_inspection_snapshot(snapshot)

    raw = live_inspect_case_b(inspection_clients(document=DENY_ONLY))
    assert raw["policy_exists"] is True
    validate_inspection_snapshot(raw)

    encoded = live_inspect_case_b(
        inspection_clients(document=quote(DENY_ONLY, safe=""))
    )
    assert encoded["policy_exists"] is True
    validate_inspection_snapshot(encoded)


def test_live_inspect_missing_policy_is_absent_not_an_inspection_failure() -> None:
    snapshot = live_inspect_case_b(
        inspection_clients(policy_error=_client_error("NoSuchEntity"))
    )
    assert snapshot["policy_exists"] is False
    assert snapshot["policy_document"] is None


def test_live_inspect_malformed_unsafe_permission_and_service_errors_fail_closed() -> None:
    with pytest.raises(CaseBInspectionError, match="not valid JSON"):
        live_inspect_case_b(inspection_clients(document="{not-json"))
    with pytest.raises(CaseBInspectionError, match="unsupported type"):
        live_inspect_case_b(inspection_clients(document=123))
    with pytest.raises(CaseBInspectionError, match="empty"):
        live_inspect_case_b(inspection_clients(document="   "))
    unsafe = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    with pytest.raises(CaseBInspectionError, match="unsafe"):
        live_inspect_case_b(inspection_clients(document=unsafe))
    with pytest.raises(CaseBInspectionError, match="denied"):
        live_inspect_case_b(
            inspection_clients(policy_error=_client_error("AccessDenied"))
        )
    with pytest.raises(CaseBInspectionError, match="service failure"):
        live_inspect_case_b(
            inspection_clients(
                policy_error=EndpointConnectionError(endpoint_url="https://iam")
            )
        )
    with pytest.raises(CaseBInspectionError, match="version"):
        live_inspect_case_b(
            inspection_clients(
                version_error=_client_error("NoSuchEntity", "GetPolicyVersion")
            )
        )


def test_failed_live_inspect_prevents_context_and_agent_invocation(
    tmp_path: Path, capsys
) -> None:
    runner = Mock(side_effect=AssertionError("agent must not run"))
    with pytest.raises(SystemExit):
        execute_agent_phase(
            **execute_kwargs(
                tmp_path,
                clients_factory=lambda: inspection_clients(
                    policy_error=_client_error("AccessDenied")
                ),
                agent_runner=runner,
            )
        )
    err = capsys.readouterr().err
    assert "denied" in err
    assert IAM_BLOCKER not in err
    assert "policy does not exist" not in err
    runner.assert_not_called()
    assert not list(tmp_path.glob("*.context.json"))
    assert not list(tmp_path.glob("part6-1-case-b-agent-*.json"))


def test_absent_policy_from_mocked_clients_uses_missing_blocker(
    tmp_path: Path, capsys
) -> None:
    runner = Mock(side_effect=AssertionError("agent must not run"))
    with pytest.raises(SystemExit):
        execute_agent_phase(
            **execute_kwargs(
                tmp_path,
                clients_factory=lambda: inspection_clients(
                    policy_error=_client_error("NoSuchEntity")
                ),
                agent_runner=runner,
            )
        )
    assert IAM_BLOCKER in capsys.readouterr().err
    runner.assert_not_called()
    assert not list(tmp_path.glob("*.context.json"))


def test_empty_journal_with_success_stdout_is_not_evidence(
    tmp_path: Path, capsys
) -> None:
    def runner(context):
        path = Path(context["journal_dir"]) / f"independent-agent-case-b-{SESSION_ID}.json"
        path.write_text("{}", encoding="utf-8")
        return matching_stdout(path)

    replay = Mock()
    with pytest.raises(SystemExit):
        execute_agent_phase(
            env={AUTHORIZED_ENV: "1"},
            inspect_live=lambda: complete_inspection(),
            agent_runner=runner,
            worker_replay=replay,
            journal_dir=tmp_path,
        )
    err = capsys.readouterr().err
    assert "not evidence" in err or "empty" in err
    replay.assert_not_called()
    payload = _operator_journal(tmp_path)
    assert payload["acceptance"] == "failed"
    assert payload["iam_sdk"]["outcome"] != "success" if "iam_sdk" in payload else True


def test_wrong_operator_session_or_span_fails_reconciliation(
    tmp_path: Path, capsys
) -> None:
    replay = Mock()
    cases = [
        matching_agent_runner(operator_run_id="other-run"),
        matching_agent_runner(session_id="vother0000000000000000000001"),
        matching_agent_runner(span_id="01WRONGSPAN000000000000000000"),
    ]
    for index, runner in enumerate(cases):
        with pytest.raises(SystemExit):
            execute_agent_phase(
                env={AUTHORIZED_ENV: "1"},
                inspect_live=lambda: complete_inspection(),
                agent_runner=runner,
                worker_replay=replay,
                journal_dir=tmp_path / str(index),
            )
        err = capsys.readouterr().err
        assert "journal" in err or "does not match" in err
        replay.assert_not_called()


def test_contradictory_collector_or_iam_outcomes_fail(tmp_path: Path, capsys) -> None:
    replay = Mock()

    def collector_runner(context):
        journal = write_complete_agent_journal(
            Path(context["journal_dir"]),
            operator_run_id=context["operator_run_id"],
            baseline_attachment=context["baseline_attachment"],
        )
        return matching_stdout(
            journal,
            telemetry={
                "outcome": "accepted",
                "status_code": 200,
                "raw_s3_key": f"spans/{SESSION_ID}/{SPAN_ID}.json",
                "raw_s3_version_id": "v-evidence-1",
            },
        )

    def iam_runner(context):
        journal = write_complete_agent_journal(
            Path(context["journal_dir"]),
            operator_run_id=context["operator_run_id"],
            baseline_attachment=context["baseline_attachment"],
        )
        return matching_stdout(
            journal,
            aws_execution={"outcome": "denied", "request_id": "req-1"},
        )

    for name, runner in (("collector", collector_runner), ("iam", iam_runner)):
        with pytest.raises(SystemExit):
            execute_agent_phase(
                env={AUTHORIZED_ENV: "1"},
                inspect_live=lambda: complete_inspection(),
                agent_runner=runner,
                worker_replay=replay,
                journal_dir=tmp_path / name,
            )
        assert "contradict" in capsys.readouterr().err
        replay.assert_not_called()


def test_missing_receipt_version_or_request_id_fails(tmp_path: Path, capsys) -> None:
    replay = Mock()
    expected_key = f"spans/{SESSION_ID}/{SPAN_ID}.json"

    def missing_version(context):
        return matching_agent_runner(
            operations=[
                {"op": "assume_role", "status": "dispatched", "acceptance": "passed"},
                {
                    "op": "collector_post",
                    "status": "dispatched",
                    "acceptance": "passed",
                    "span_id": SPAN_ID,
                    "delivery": {
                        "outcome": "accepted",
                        "status_code": 201,
                        "raw_s3_key": expected_key,
                    },
                },
                {
                    "op": "iam_attach_role_policy",
                    "status": "dispatched",
                    "acceptance": "passed",
                    "execution": {"outcome": "success", "request_id": "req-1"},
                },
            ]
        )(context)

    def missing_request_id(context):
        return matching_agent_runner(
            operations=[
                {"op": "assume_role", "status": "dispatched", "acceptance": "passed"},
                {
                    "op": "collector_post",
                    "status": "dispatched",
                    "acceptance": "passed",
                    "span_id": SPAN_ID,
                    "delivery": {
                        "outcome": "accepted",
                        "status_code": 201,
                        "raw_s3_key": expected_key,
                        "raw_s3_version_id": "v-evidence-1",
                    },
                },
                {
                    "op": "iam_attach_role_policy",
                    "status": "dispatched",
                    "acceptance": "passed",
                    "execution": {"outcome": "success"},
                },
            ]
        )(context)

    for name, runner in (
        ("version", missing_version),
        ("request", missing_request_id),
    ):
        with pytest.raises(SystemExit):
            execute_agent_phase(
                env={AUTHORIZED_ENV: "1"},
                inspect_live=lambda: complete_inspection(),
                agent_runner=runner,
                worker_replay=replay,
                journal_dir=tmp_path / name,
            )
        err = capsys.readouterr().err
        assert "version" in err or "request ID" in err
        replay.assert_not_called()


def test_incomplete_attempting_operations_fail(tmp_path: Path, capsys) -> None:
    replay = Mock()
    runner = matching_agent_runner(
        operations=[
            {"op": "assume_role", "status": "dispatched", "acceptance": "passed"},
            {"op": "collector_post", "status": "attempting"},
            {"op": "iam_attach_role_policy", "status": "attempting"},
        ]
    )
    with pytest.raises(SystemExit):
        execute_agent_phase(
            env={AUTHORIZED_ENV: "1"},
            inspect_live=lambda: complete_inspection(),
            agent_runner=runner,
            worker_replay=replay,
            journal_dir=tmp_path,
        )
    assert "attempting" in capsys.readouterr().err
    replay.assert_not_called()


def test_nonzero_exit_after_journaled_iam_preserves_outcome(
    tmp_path: Path, capsys
) -> None:
    def runner(context):
        journal = write_complete_agent_journal(
            Path(context["journal_dir"]),
            operator_run_id=context["operator_run_id"],
            baseline_attachment=context["baseline_attachment"],
        )
        result = matching_stdout(journal, returncode=1)
        result.pop("aws_execution")
        return result

    replay = Mock()
    with pytest.raises(SystemExit):
        execute_agent_phase(
            env={AUTHORIZED_ENV: "1"},
            inspect_live=lambda: complete_inspection(),
            agent_runner=runner,
            worker_replay=replay,
            journal_dir=tmp_path,
        )
    err = capsys.readouterr().err
    assert "not invoking worker replay" in err
    replay.assert_not_called()
    payload = _operator_journal(tmp_path)
    assert payload["iam_sdk"]["outcome"] == "success"
    assert payload["iam_sdk"]["request_id"] == "req-1"
    assert payload["iam_sdk"]["outcome"] != "not_attempted"
    assert payload["acceptance"] == "failed"


def test_valid_complete_journal_and_matching_stdout_pass(tmp_path: Path) -> None:
    replay = Mock()
    result = execute_agent_phase(
        **execute_kwargs(
            tmp_path,
            clients_factory=lambda: inspection_clients(),
            agent_runner=matching_agent_runner(),
            worker_replay=replay,
        )
    )
    replay.assert_not_called()
    assert result["acceptance"] == "passed"
    assert result["iam_sdk"]["outcome"] == "success"
    assert result["iam_sdk"]["request_id"] == "req-1"
    assert result["agent_invocations"] == 1
    assert result["worker_replay"] is False
    assert result["session_id"] == SESSION_ID
    assert result["span_id"] == SPAN_ID
