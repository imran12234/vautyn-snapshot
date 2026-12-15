"""Repeatable offline Part 4 requirement/evidence audit; no live harness calls."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
MODULES = ["test_boundary", "test_evaluate", "test_policy_finding", "test_worker_policy_integration", "test_part6_1_case_e_preparation", "test_session_read"]
REQUIREMENTS = {
    "operator_owned_boundary": [
        ("test_worker_policy_integration", "test_required_mode_loads_boundary_file_through_lambda_handler"),
        ("test_worker_policy_integration", "test_event_and_telemetry_cannot_supply_boundary"),
        ("test_worker_policy_integration", "test_invalid_operator_boundary_fails_closed"),
        ("test_worker_policy_integration", "test_required_mode_without_path_fails_before_records"),
        ("test_evaluate", "test_exact_issuer_role_binds"),
        ("test_evaluate", "test_different_account_is_not_applicable"),
    ],
    "configuration_revision_not_historical_policy": [
        ("test_worker_policy_integration", "test_different_boundary_revision_preserves_prior_finding"),
        ("test_policy_finding", "test_event_time_is_preserved_without_canonicalization"),
        ("test_policy_finding", "test_supplied_finding_must_match_evaluation"),
    ],
    "aws_evaluation_independent_of_telemetry": [
        ("test_worker_policy_integration", "test_existing_finding_plus_delayed_telemetry_then_match"),
        ("test_worker_policy_integration", "test_identifiable_event_without_source_identity_completes_after_finding"),
        ("test_part6_1_case_e_preparation", "test_skip_does_not_read_or_overwrite_an_existing_correlation"),
    ],
    "separate_inspectable_records_and_account_scope": [
        ("test_worker_policy_integration", "test_within_boundary_finding_plus_terminal_match"),
        ("test_worker_policy_integration", "test_violation_finding_is_independent_of_attribution_match"),
        ("test_policy_finding", "test_cross_account_identity_isolation"),
        ("test_session_read", "test_foreign_account_session_is_not_found"),
    ],
    "duplicates_and_versioned_reevaluation": [
        ("test_worker_policy_integration", "test_both_records_already_present_leave_originals_unchanged"),
        ("test_policy_finding", "test_identical_duplicate_preserves_original_timestamp"),
        ("test_policy_finding", "test_different_boundary_digest_is_a_separate_finding"),
        ("test_policy_finding", "test_different_rule_version_is_a_separate_finding"),
    ],
    "partial_failures_and_retries": [
        ("test_worker_policy_integration", "test_existing_terminal_attribution_plus_missing_finding"),
        ("test_worker_policy_integration", "test_finding_commit_then_timeout_retry_is_already_present"),
        ("test_worker_policy_integration", "test_finding_conflict_fails_record_and_preserves_existing"),
        ("test_worker_policy_integration", "test_malformed_collision_read_is_recovery_failure_without_repair"),
        ("test_worker_policy_integration", "test_confirmed_write_rejection_fails_only_that_record"),
        ("test_worker_policy_integration", "test_default_finding_store_effective_retries_ignore_ambient_env"),
        ("test_part6_1_case_e_preparation", "test_finding_write_failure_never_acknowledges_or_correlates"),
    ],
}
JOURNALS = {
    "replay": "part4-4-integrated-worker-20260916T063818Z.json",
    "duplicate": "part6-1-duplicate-delivery-20260916T221305Z.json",
    "automatic_ambiguity": "part6-1-case-d-20260918T045113Z.json",
    "automatic_unrelated_identity": "part6-1-case-e-20260918T065927Z-76e825f3.json",
}


def require(condition, code):
    if not condition:
        raise ValueError(code)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def map_tests(xml, returncode):
    root = ET.fromstring(xml)
    cases = list(root.iter("testcase"))
    require(bool(cases), "no_testcases")
    clean = returncode == 0 and all(not any(c.find(t) is not None for t in ("failure", "error", "skipped")) for c in cases)
    require(not any(int(s.get(k, "0")) for s in root.iter("testsuite") for k in ("failures", "errors", "skipped")), "suite_not_clean")
    results = []
    for requirement, selectors in REQUIREMENTS.items():
        evidence = []
        for module, name in selectors:
            found = [c for c in cases if c.get("classname", "").split(".")[-1] == module and c.get("name", "").split("[")[0] == name]
            passed = bool(found) and all(not any(c.find(t) is not None for t in ("failure", "error", "skipped")) for c in found)
            evidence.append({"test": module + "::" + name, "cases": len(found), "passed": passed})
        results.append({"id": requirement, "status": "supported_locally" if clean and all(e["passed"] for e in evidence) else "not_verified", "tests": evidence})
    return {"testcases": len(cases), "clean_exit_no_skips": clean, "requirements": results}


def validate_history(kind, journal):
    require(journal["acceptance"] == "passed", "historical_verdict_not_passed")
    shutdown = journal["shutdown"]
    require(shutdown["status"] == "passed" and shutdown["mapping_state"] == "Disabled", "historical_shutdown")
    observation = journal["observation"]
    if kind != "automatic_unrelated_identity":
        require(observation["status"] == "passed", "historical_observation")
    if kind in {"replay", "duplicate"}:
        expected = "preserved-live-event / " + ("worker-replay" if kind == "replay" else "duplicate-delivery")
        require(journal["run_kind"] == expected, "wrong_provenance")
        return {"provenance": expected, "limit": "Journal records a passed observation; it is not a fresh automatic-delivery result or current AWS inspection."}
    require(shutdown["verification"]["status"] == "passed" and shutdown["verification"]["correlation_target_present"] is False, "target_shutdown")
    if kind == "automatic_ambiguity":
        names = [o["op"] for o in journal["operations"]]
        require(names == ["apply_activation", "assume_role", "collector_post", "collector_post", "attach_role_policy", "attach_role_policy", "apply_shutdown"], "case_d_operations")
        require(len(set(journal["span_ids"])) == 2, "case_d_spans")
        return {"provenance": "fresh pipeline; journal observation summary", "limit": "Full event/finding/correlation bodies are not retained in this journal; ambiguous outcomes are documented separately, not independently reconstructed here."}
    event = observation["event"]
    finding, completion, scan = (observation[k] for k in ("finding", "completion", "correlation_scan"))
    require(observation["observation"] == "passed" and event["source_identity_absent"] is True, "case_e_observation")
    require(event["event_id"] == "9380cb2a-d7e0-4acf-9288-4933cb7677a7", "case_e_identity")
    require(all(v["event_id"] == event["event_id"] for v in (finding, completion, scan)), "case_e_join")
    attach = [o for o in journal["operations"] if o["op"] == "attachment"]
    require(len(attach) == 1 and attach[0]["delivery"]["request_id"] == event["request_id"], "case_e_request")
    require(finding["outcome"] == "cannot_evaluate" and finding["reason"] == "no_applicable_boundary" and finding["agent_id"] is None and finding["severity"] is None, "case_e_finding")
    require(completion["category"] == "attribution_skipped" and completion["attribution_reason"] == "source_identity_absent" and completion["message_completed"] is True, "case_e_completion")
    require(scan["complete"] is True and scan["consistent_read"] is True and type(scan["pages"]) is int and 0 < scan["pages"] <= 40 and scan["correlation_count"] == 0, "case_e_scan")
    require(shutdown["final_inspection"]["status"] == "passed", "case_e_final_inspection")
    return {"provenance": "fresh pipeline; retained joined observation summaries", "limit": "No telemetry/unique match in this case; original raw service responses are not all present in the journal."}


def validate_captured_records(journal):
    # Production pure validators, never client construction or a live harness.
    from boto3.dynamodb.types import TypeDeserializer
    from vautyn.policy_finding import parse_stored_finding_item
    from vautyn.record import _validate_existing_final
    b = journal["duplicate_baseline"]
    decoder = TypeDeserializer()
    def item(typed):
        require(isinstance(typed, dict), "typed_item")
        for value in typed.values():
            require(isinstance(value, dict) and len(value) == 1, "attribute_shape")
        return {k: decoder.deserialize(v) for k, v in typed.items()}
    account = "623242866475"
    event = "72aabfac-dee0-4411-8787-17dadd91b03e"
    session = "v48450e2cfdb14a3386b267b8dc78deed"
    boundary = "82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7"
    pk, sk = "ACCOUNT#" + account, f"FINDING#{event}#us-east-1#VAUTYN-IAM-001#1#1#{boundary}"
    finding = parse_stored_finding_item(item(b["finding"]), expected_pk=pk, expected_sk=sk)
    correlation = _validate_existing_final(item(b["correlation"]), expected_pk="SESSION#" + session, expected_sk="CORRELATION#" + event, expected_account=account)
    require(finding["outcome"] == "within_boundary" and finding["reason"] == "approved_tuple", "captured_finding")
    require(correlation["status"] == "match" and correlation["matched_span_id"] == "01M2KN025T8006YPJJD1QT1FA9", "captured_match")
    require(b["finding_keys"] == [{"PK": {"S": pk}, "SK": {"S": sk}}], "captured_key_set")
    return {"finding": "validated schema/semantic digest", "correlation": "validated production recovery contract", "limit": "These are Case F pre-replay captures. No separate full post-replay snapshot is retained here; equality after replay is the harness's recorded verdict, not independently re-compared by this audit."}


def history(repo):
    output, hashes = [], {}
    for kind, filename in JOURNALS.items():
        path = repo / "build/acceptance" / filename
        try:
            hashes[str(path)] = sha(path)
            journal = json.loads(path.read_text())
            detail = validate_history(kind, journal)
            if kind == "duplicate": detail["captured_records"] = validate_captured_records(journal)
            output.append({"id": kind, "status": "supported_as_recorded", **detail})
        except FileNotFoundError:
            output.append({"id": kind, "status": "missing_evidence"})
        except Exception as exc:
            # Reporting boundary: malformed evidence is never promoted to a pass.
            output.append({"id": kind, "status": "invalid_evidence", "error_type": type(exc).__name__})
    return output, hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-local", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    directory = (args.output_dir or ROOT / "build/acceptance" / ("part4-closeout-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    sources = list((ROOT / "src/vautyn").glob("*.py")) + [ROOT / "tests" / (m + ".py") for m in MODULES] + [Path(__file__)]
    hashes = {str(p): sha(p) for p in sources}
    sys.path.insert(0, str(ROOT / "src"))
    historical, evidence_hashes = history(ROOT)
    hashes.update(evidence_hashes)
    report = {"schema_version": 1, "audited_at": datetime.now(timezone.utc).isoformat(), "part": 4, "historical_evidence": historical, "input_hashes": hashes,
              "local_finish_condition": "not_verified", "formal_closeout": "open",
              "qualifications": ["Part 3 dependency remains formally open.", "Fresh unique-match automatic delivery of original A/B events is not established by replay; no new live requirement is inferred.", "Current AWS state and IAM enforcement were not re-inspected."]}
    if args.verify_local:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "VAUTYN_", "PYTHON"))}
        env.update(AWS_EC2_METADATA_DISABLED="true", AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_CONFIG_FILE=os.devnull, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
        program = """import os,socket,sys
sys.path.insert(0,os.getcwd())
def deny(*a,**k): raise RuntimeError('offline audit: network disabled')
socket.socket.connect=socket.socket.connect_ex=deny
socket.create_connection=socket.getaddrinfo=deny
import pytest
sys.exit(pytest.main(sys.argv[1:]))
"""
        command = [sys.executable, "-I", "-B", "-c", program, "-q", "-p", "no:cacheprovider", *["tests/" + m + ".py" for m in MODULES], "--junitxml=" + str(directory / "tests.xml")]
        try:
            run = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
            (directory / "tests.txt").write_text(run.stdout + run.stderr)
            report["verification"] = map_tests((directory / "tests.xml").read_text(), run.returncode)
            if all(r["status"] == "supported_locally" for r in report["verification"]["requirements"]):
                report["local_finish_condition"] = "verified"
        except (OSError, ValueError, subprocess.TimeoutExpired, ET.ParseError) as exc:
            report["verification"] = {"status": "failed", "error_type": type(exc).__name__}
    report["inputs_unchanged"] = all(Path(p).is_file() and sha(Path(p)) == value for p, value in hashes.items())
    if not report["inputs_unchanged"]: report["local_finish_condition"] = "not_verified"
    (directory / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"report": str(directory / "report.json"), "local_finish_condition": report["local_finish_condition"], "formal_closeout": report["formal_closeout"], "historical_evidence": historical, "tests": report.get("verification", {}).get("testcases")}, indent=2))
    if not report["inputs_unchanged"] or any(h["status"] != "supported_as_recorded" for h in historical): return 1
    if args.verify_local and report["local_finish_condition"] != "verified": return 1
    return 2  # Scope/dependency closeout remains separate, even when local tests pass.


if __name__ == "__main__":
    raise SystemExit(main())
