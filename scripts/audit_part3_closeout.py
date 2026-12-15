"""Offline Part 3 evidence audit. Never invokes a live harness or changes verdicts.

Default: inspect local files only. --verify-local additionally runs the sibling
agent's mocked tests/CLI in subprocesses with networking and ambient AWS access
disabled. A successful audit is not automatic approval of scope amendments.
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SESSION = "v48450e2cfdb14a3386b267b8dc78deed"
SPAN = "01M2KN025T8006YPJJD1QT1FA9"
EVENT = "72aabfac-dee0-4411-8787-17dadd91b03e"
REQUEST = "dd226cb2-a401-4a29-8ca2-341c54536fed"
RUN = "6423c5b5eff84b01b21899f319275ed4"
ACCOUNT = "623242866475"
TARGET = "vautyn-attribution-target-tf"
POLICY = f"arn:aws:iam::{ACCOUNT}:policy/vautyn-attribution-deny-only"
WHEEL_HASH = "bca1b84a7ea86e4c4490b2dade9c3ee5f61caab9b55304d5877841554ff3ddfd"
FILES = {
    "operator": f"independent-agent-acceptance-{RUN}.json",
    "agent": f"independent-agent-live-{SESSION}.json",
    "context": f"independent-agent-acceptance-{RUN}.context.json",
    "replay": "part4-4-integrated-worker-20260916T063818Z.json",
    "duplicate": "part6-1-duplicate-delivery-20260916T221305Z.json",
    "envelope": "part4-4-preserved-live-event-72aabfac-eventbridge-envelope.json",
}


def require(condition, code):
    if not condition:
        raise ValueError(code)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instant(value):
    require(isinstance(value, str), "timestamp_type")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result.tzinfo is not None, "naive_timestamp")
    return result


def operation(journal, name):
    matches = [v for v in journal["operations"] if v["op"] == name]
    require(len(matches) == 1, "operation_count")
    require(matches[0]["status"] == "dispatched" and matches[0]["acceptance"] == "passed", "operation_not_passed")
    return matches[0]


def validate_agent_chain(d):
    op, agent, context = (d[k] for k in ("operator", "agent", "context"))
    for j in (op, agent):
        require(j["acceptance"] == "passed" and j["run_kind"] == "independent-agent/live-aws", "live_verdict")
        require(j["session_id"] == SESSION and j["span_id"] == SPAN and j["operator_run_id"] == RUN, "run_identity")
    for j in (op, agent, context):
        require(j["account"] == ACCOUNT and j["region"] == "us-east-1" and j["wheel_sha256"] == WHEEL_HASH, "environment_identity")
        require(j["baseline_attachment"] == [POLICY], "baseline_attachment")
        for module in ("sdk", "transport"):
            path = Path(j["imports"][module + "_file"])
            require("site-packages" in path.parts and path.name == module + ".py", "historical_import_location")
    require(context["run_id"] == RUN and context["schema_version"] == 1 and context["kind"] == "independent-agent/live-acceptance-context", "context_identity")
    require(context["target_role"] == TARGET and context["policy_arn"] == POLICY, "context_scope")
    require(context["agent_role_arn"] == f"arn:aws:iam::{ACCOUNT}:role/vautyn-agent-role-tf", "context_issuer")
    require(agent["source_identity"] == agent["role_session_name"] == SESSION, "session_identity")
    require(agent["arguments"] == {"RoleName": TARGET, "PolicyArn": POLICY} and agent["target_role"] == TARGET and agent["policy_arn"] == POLICY, "bounded_task")
    require(agent["live_aws_executed"] is True and type(op["agent_invocations"]) is int and op["agent_invocations"] == 1, "execution_count")
    invocation = operation(op, "independent_agent_execute")
    require(invocation["session_id"] == SESSION and invocation["span_id"] == SPAN and invocation["live_aws_executed"] is True, "invocation_identity")
    require([v["op"] for v in agent["operations"]] == ["assume_role", "collector_post", "iam_attach_role_policy"], "operation_sequence")
    assume, post, attach = [operation(agent, n) for n in ("assume_role", "collector_post", "iam_attach_role_policy")]
    require(instant(assume["at"]) <= instant(agent["tool_call_time"]) <= instant(post["at"]) < instant(attach["at"]), "operation_timing")
    require(op["tool_call_time"] == agent["tool_call_time"], "capture_time_mismatch")
    delivery = post["delivery"]
    require(delivery["outcome"] == "accepted" and type(delivery["status_code"]) is int and delivery["status_code"] == 201, "collector_delivery")
    require(post["span_id"] == SPAN and delivery["raw_s3_key"] == f"spans/{SESSION}/{SPAN}.json", "collector_identity")
    require(isinstance(delivery["raw_s3_version_id"], str) and bool(delivery["raw_s3_version_id"]), "missing_version")
    evidence = operation(op, "verify_collector_evidence")
    require(evidence["object_lock_mode"] == "COMPLIANCE", "object_lock")
    require(all(evidence[k] == delivery[k] for k in ("raw_s3_key", "raw_s3_version_id")), "receipt_mismatch")
    expected_execution = {"outcome": "success", "reason": "attached", "request_id": REQUEST}
    require(attach["execution"] == op["iam_sdk"] == expected_execution, "iam_outcome")
    obs = op["aws_observation"]
    expected = {"request_id": REQUEST, "event_id": EVENT, "account_id": ACCOUNT,
                "source_identity": SESSION, "role_name": TARGET, "policy_arn": POLICY,
                "assumed_role_arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/vautyn-agent-role-tf/{SESSION}",
                "error_code": None, "error_message": None}
    require(obs["acceptance"] == "passed" and all(obs[k] == v for k, v in expected.items()), "cloudtrail_identity")
    recorded = operation(op, "observe_cloudtrail")
    require(all(recorded[k] == v for k, v in expected.items()), "observation_contradiction")
    require(agent["existing_attachment"] is True and op["existing_attachment"] is True, "attachment_claim")
    result = operation(op, "verify_resulting_attachment")
    require(result["created_new_attachment"] is False and result["resulting_attachment"] == [POLICY], "attachment_result")
    for name in ("inspect_processing_off", "recheck_processing_off"):
        check = operation(op, name)
        require(check["mapping_state"] == "Disabled" and check["sqs_target_count"] == 0, "processing_state")
    safety = operation(op, "inspect_iam_safety")["report"]
    require(safety["status"] == "safe" and safety["trust_unusable"] is True and safety["policy_deny_only"] is True, "target_safety")


def validate_replay(d):
    """Historical recorded outcomes only, not a fresh DynamoDB inspection."""
    replay, duplicate, envelope = (d[k] for k in ("replay", "duplicate", "envelope"))
    require(replay["run_kind"] == "preserved-live-event / worker-replay", "replay_provenance")
    for j in (replay, duplicate):
        require(j["acceptance"] == "passed" and j["observation"]["status"] == "passed", "replay_verdict")
        require(j["shutdown"]["status"] == "passed" and j["shutdown"]["mapping_state"] == "Disabled", "replay_shutdown")
        require(j["account"] == ACCOUNT and j["region"] == "us-east-1", "replay_environment")
    detail = envelope["detail"]
    require(detail["eventID"] == EVENT and detail["requestID"] == REQUEST, "envelope_identity")
    require(detail["requestParameters"] == {"roleName": TARGET, "policyArn": POLICY}, "envelope_scope")
    baseline = duplicate["duplicate_baseline"]
    correlation, finding = baseline["correlation"], baseline["finding"]
    for name, value in {"session_id": SESSION, "event_id": EVENT, "matched_span_id": SPAN, "status": "match", "aws_account": ACCOUNT}.items():
        require(correlation[name] == {"S": value}, "captured_correlation_identity")
    require(correlation["terminal"] == {"BOOL": True}, "captured_nonterminal")
    for name, value in {"event_id": EVENT, "source_identity": SESSION, "outcome": "within_boundary", "reason": "approved_tuple", "aws_account": ACCOUNT}.items():
        require(finding[name] == {"S": value}, "captured_finding_identity")


def audit(repo, agent_root):
    report = {"schema_version": 1, "part": 3, "audited_at": datetime.now(timezone.utc).isoformat(),
              "scope": "local evidence; no AWS state verification", "checks": [], "artifacts": {}}
    data = {}
    def check(name, action):
        try:
            detail = action()
            report["checks"].append({"id": name, "status": "supported", "detail": detail})
        except FileNotFoundError:
            report["checks"].append({"id": name, "status": "missing_evidence", "reason": "file_missing"})
        except (ValueError, KeyError, TypeError, AttributeError, OSError, SyntaxError) as exc:
            report["checks"].append({"id": name, "status": "invalid_evidence", "reason": type(exc).__name__})
    def record(path):
        report["artifacts"][str(path)] = sha(path)
        return path
    def load(name):
        path = record(repo / "build/acceptance" / FILES[name])
        value = json.loads(path.read_text())
        require(isinstance(value, dict), "not_object")
        data[name] = value
        return "Local artifact present; SHA-256 recorded."
    for name in FILES:
        check("artifact_" + name, lambda name=name: load(name))
    def chain():
        validate_agent_chain(data)
        return "One bounded idempotent deny-only attach, independent agent/collector/IAM journals agree; recorded processing-off. Not role cleanup."
    check("bounded_live_task_and_journal_chain", chain)
    def replay():
        validate_replay(data)
        digest = report["artifacts"][str(repo / "build/acceptance" / FILES["envelope"])]
        require(data["replay"]["envelope_sha256"] == data["duplicate"]["envelope_sha256"] == digest, "envelope_hash")
        return "Replay verdict plus later Case F captured fields bind the same event to match/within_boundary. Captured fields checked, not a full record-schema revalidation or fresh read."
    check("later_recorded_worker_integration", replay)
    def imports():
        sources = list((agent_root / "src/independent_agent").glob("*.py"))
        require(bool(sources), "no_agent_sources")
        seen = set()
        for path in sources:
            tree = ast.parse(record(path).read_text())
            for node in ast.walk(tree):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else ([node.module or ""] if isinstance(node, ast.ImportFrom) else [])
                for name in names:
                    if name == "vautyn" or name.startswith("vautyn."):
                        require(name in {"vautyn.sdk", "vautyn.transport"}, "internal_import")
                        seen.add(name)
        require(seen == {"vautyn.sdk", "vautyn.transport"}, "public_imports_missing")
        record(agent_root / "pyproject.toml"); record(agent_root / "README.md")
        return "Static imports limited to public SDK/transport; own package, orchestration and adapters. AST inspection does not exclude arbitrary dynamic imports."
    check("independent_project_public_imports", imports)
    def wheel():
        path = record(repo / "build/sdk-acceptance/vautyn-0.1.0-py3-none-any.whl")
        require(report["artifacts"][str(path)] == WHEEL_HASH, "wheel_hash")
        return "Preserved reviewed wheel bytes match; not rebuilt."
    check("preserved_wheel", wheel)
    report["requirements"] = [
        {"id": "bounded_task_scope", "status": "scope_decision_needed", "detail": "Existing scoped test-target attachment is evidenced; the plan leaves its disposable-role bounded-task checkbox unresolved. No new role cleanup or autonomous-agent requirement is inferred."},
        {"id": "separate_setup_measurement", "status": "missing_evidence", "detail": "Installation guide exists, but no historical SDK-versus-infrastructure setup measurement was located in the reviewed Part 3 docs, agent README or named acceptance journals. Fresh tests are not setup timings."},
        {"id": "fresh_automatic_unique_match", "status": "scope_decision_needed", "detail": "Not proven by the replay; not explicitly part of the local Part 3 finish condition. Decide whether this is an additional gate, without silently adding or waiving it."},
    ]
    report["closeout"] = "open"
    return report


NETWORK_GUARD = """
import os, socket, sys
def deny(*a, **k): raise RuntimeError('offline audit: network disabled')
socket.socket.connect = socket.socket.connect_ex = deny
socket.create_connection = socket.getaddrinfo = deny
"""


def verify_local(agent_root, output_dir):
    """Run only explicit mocked commands; never imports any live harness."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "VAUTYN_", "PYTHON"))}
    env.update(AWS_EC2_METADATA_DISABLED="true", AWS_SHARED_CREDENTIALS_FILE=os.devnull,
               AWS_CONFIG_FILE=os.devnull, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
    python = agent_root / ".venv/bin/python"
    results = []
    commands = {
        "mock-success": "import runpy; sys.argv=['independent_agent','mock-success']; runpy.run_module('independent_agent',run_name='__main__')",
        "mock-denied": "import runpy; sys.argv=['independent_agent','mock-denied']; runpy.run_module('independent_agent',run_name='__main__')",
        "tests": "import pytest; sys.exit(pytest.main(['-q','-p','no:cacheprovider','tests/test_install.py','tests/test_orchestrate.py','tests/test_validation.py','tests/test_iam_response.py','--junitxml=' + sys.argv[1]]))",
    }
    for name, program in commands.items():
        try:
            args = [str(python), "-I", "-B", "-c", NETWORK_GUARD + program]
            if name == "tests": args.append(str(output_dir / "agent-tests.xml"))
            result = subprocess.run(args, cwd=agent_root, env=env, capture_output=True, text=True, timeout=60)
            (output_dir / (name + ".txt")).write_text(result.stdout + result.stderr)
            require(result.returncode == 0, "command_failed")
            if name == "tests":
                suites = list(ET.parse(output_dir / "agent-tests.xml").getroot().iter("testsuite"))
                count = sum(int(s.get("tests", "0")) for s in suites)
                require(count > 0 and all(int(s.get(k, "0")) == 0 for s in suites for k in ("failures", "errors", "skipped")), "tests_not_clean")
                detail = {"tests": count, "skips": 0}
            else:
                payload = json.loads(result.stdout)
                require(payload["live_aws_executed"] is False and payload["telemetry"]["outcome"] == "accepted" and payload["telemetry"]["status_code"] == 201, "mock_delivery")
                expected = "success" if name == "mock-success" else "denied"
                require(payload["aws_execution"]["outcome"] == expected, "mock_iam")
                detail = {"telemetry": "accepted/201", "iam": expected, "live_aws_executed": False}
            results.append({"id": name, "status": "supported", "detail": detail})
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired, ET.ParseError) as exc:
            results.append({"id": name, "status": "verification_failed", "reason": type(exc).__name__})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--agent-root", type=Path, default=ROOT.parent / "vautyn-independent-agent")
    parser.add_argument("--verify-local", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    directory = (args.output_dir or args.repo / "build/acceptance" / ("part3-closeout-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    report = audit(args.repo.resolve(), args.agent_root.resolve())
    report["local_verification"] = verify_local(args.agent_root.resolve(), directory) if args.verify_local else [{"status": "not_run"}]
    report["audit_script_sha256"] = sha(Path(__file__))
    with (directory / "report.json").open("x") as handle:
        json.dump(report, handle, indent=2); handle.write("\n")
    print(json.dumps({"report": str(directory / "report.json"), "closeout": report["closeout"], "checks": [{"id": c["id"], "status": c["status"]} for c in report["checks"]], "local_verification": report["local_verification"]}, indent=2))
    # 0 audit complete; 1 invalid/missing machine evidence; 2 scoped closeout gaps.
    if any(c["status"] != "supported" for c in report["checks"]): return 1
    if args.verify_local and any(c["status"] != "supported" for c in report["local_verification"]): return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
