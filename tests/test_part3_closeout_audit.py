"""Offline audit regressions; fabricated journal shapes, no live artifacts."""
import importlib.util
import json
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("part3_audit", Path(__file__).resolve().parents[1] / "scripts/audit_part3_closeout.py")
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


@pytest.fixture
def chain():
    def operation(name, **extra):
        return {"op": name, "status": "dispatched", "acceptance": "passed", **extra}
    imports = {m + "_file": f"/fixture/.venv/site-packages/vautyn/{m}.py" for m in ("sdk", "transport")}
    common = {"account": a.ACCOUNT, "region": "us-east-1", "wheel_sha256": a.WHEEL_HASH, "baseline_attachment": [a.POLICY], "imports": imports}
    live = {**common, "acceptance": "passed", "run_kind": "independent-agent/live-aws", "session_id": a.SESSION, "span_id": a.SPAN, "operator_run_id": a.RUN, "existing_attachment": True, "tool_call_time": "2026-01-01T00:00:01Z"}
    receipt = {"raw_s3_key": f"spans/{a.SESSION}/{a.SPAN}.json", "raw_s3_version_id": "fixture-version"}
    execution = {"outcome": "success", "reason": "attached", "request_id": a.REQUEST}
    observed = {"acceptance": "passed", "request_id": a.REQUEST, "event_id": a.EVENT, "account_id": a.ACCOUNT, "source_identity": a.SESSION, "role_name": a.TARGET, "policy_arn": a.POLICY, "assumed_role_arn": f"arn:aws:sts::{a.ACCOUNT}:assumed-role/vautyn-agent-role-tf/{a.SESSION}", "error_code": None, "error_message": None}
    agent = {**live, "source_identity": a.SESSION, "role_session_name": a.SESSION, "target_role": a.TARGET, "policy_arn": a.POLICY, "arguments": {"RoleName": a.TARGET, "PolicyArn": a.POLICY}, "live_aws_executed": True,
             "operations": [operation("assume_role", at="2026-01-01T00:00:00Z"), operation("collector_post", at="2026-01-01T00:00:02Z", span_id=a.SPAN, delivery={"outcome": "accepted", "status_code": 201, **receipt}), operation("iam_attach_role_policy", at="2026-01-01T00:00:03Z", execution=execution)]}
    op = {**live, "agent_invocations": 1, "iam_sdk": execution, "aws_observation": observed,
          "operations": [operation("independent_agent_execute", session_id=a.SESSION, span_id=a.SPAN, live_aws_executed=True), operation("verify_collector_evidence", object_lock_mode="COMPLIANCE", **receipt), operation("observe_cloudtrail", **observed), operation("verify_resulting_attachment", created_new_attachment=False, resulting_attachment=[a.POLICY]), operation("inspect_iam_safety", report={"status": "safe", "trust_unusable": True, "policy_deny_only": True})] + [operation(n, mapping_state="Disabled", sqs_target_count=0) for n in ("inspect_processing_off", "recheck_processing_off")]}
    context = {**common, "run_id": a.RUN, "schema_version": 1, "kind": "independent-agent/live-acceptance-context", "target_role": a.TARGET, "policy_arn": a.POLICY, "agent_role_arn": f"arn:aws:iam::{a.ACCOUNT}:role/vautyn-agent-role-tf"}
    return {"operator": op, "agent": agent, "context": context}


def test_consistent_chain_passes(chain):
    a.validate_agent_chain(chain)


@pytest.mark.parametrize("mutation", [
    lambda d: d["agent"].update(session_id="wrong"),
    lambda d: d["operator"]["aws_observation"].update(request_id="wrong"),
    lambda d: d["agent"]["operations"][1]["delivery"].update(raw_s3_version_id="changed"),
    lambda d: d["agent"]["operations"].append(d["agent"]["operations"][-1]),
    lambda d: d["agent"]["operations"][1]["delivery"].update(status_code=200),
    lambda d: d["agent"]["operations"][2].update(at="2026-01-01T00:00:00Z"),
    lambda d: d["agent"].update(tool_call_time=None),
    lambda d: d["context"].update(policy_arn="wrong"),
    lambda d: d["operator"].update(agent_invocations=True),
    lambda d: d["agent"]["operations"][2].update(status="attempting"),
])
def test_contradictions_never_supported(chain, mutation):
    mutation(chain)
    with pytest.raises((ValueError, KeyError, TypeError)):
        a.validate_agent_chain(chain)


def test_missing_artifacts_are_not_documentation_passes(tmp_path):
    report = a.audit(tmp_path, tmp_path / "sibling")
    assert report["closeout"] == "open"
    assert next(c for c in report["checks"] if c["id"] == "artifact_operator")["status"] == "missing_evidence"
    assert not any(c["status"] == "supported" for c in report["checks"])
    assert any(r["id"] == "separate_setup_measurement" and r["status"] == "missing_evidence" for r in report["requirements"])


def test_malformed_json_fails_closed(tmp_path):
    folder = tmp_path / "build/acceptance"
    folder.mkdir(parents=True)
    (folder / a.FILES["operator"]).write_text("[]")
    report = a.audit(tmp_path, tmp_path / "sibling")
    assert next(c for c in report["checks"] if c["id"] == "artifact_operator")["status"] == "invalid_evidence"


def test_internal_import_fails_static_check(tmp_path):
    source = tmp_path / "src/independent_agent"
    source.mkdir(parents=True)
    (source / "bad.py").write_text("from vautyn.score import score\n")
    report = a.audit(tmp_path, tmp_path)
    assert next(c for c in report["checks"] if c["id"] == "independent_project_public_imports")["status"] == "invalid_evidence"


def test_default_audit_does_not_launch_subprocess(tmp_path, monkeypatch):
    monkeypatch.setattr(a.subprocess, "run", lambda *args, **kwargs: pytest.fail("unexpected process"))
    a.audit(tmp_path, tmp_path)
