"""One local harness for the versioned release scenarios; no AWS calls.

The JSON contains proposed independent answers, not generated scorer output.
Candidate visibility and storage are injected; this is not a DynamoDB or
EventBridge integration test. Owner approval is recorded separately.
"""
from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from vautyn.bucket_policy import canonicalize_bucket_policy, bucket_policy_sha256
from vautyn.boundary import parse_boundary
from vautyn.correlate import CandidatesNotFound, parse_event
from vautyn.evaluate import evaluate_boundary
from vautyn.process import process_correlation
from vautyn.record import CorrelationWriteResult, RetryContext, build_correlation_item
from vautyn.score import select_match

SCENARIOS = Path(__file__).parent / "scenarios" / "release-v1.json"
DATA = json.loads(SCENARIOS.read_text())
V2 = json.loads(SCENARIOS.with_name("release-v2.json").read_text())
CASES = [(DATA, case) for case in DATA["cases"] if case["id"] != "S6"] + [(V2, case) for case in V2["cases"]]


@pytest.mark.parametrize("version", ["release-v1", "release-v2", "field-v1", "field-v2"])
def test_release_scenario_digest(version):
    scenarios = SCENARIOS.with_name(f"{version}.json")
    expected = scenarios.with_suffix(".sha256").read_text().split()[0]
    assert hashlib.sha256(scenarios.read_bytes()).hexdigest() == expected


@pytest.mark.parametrize("data,case", CASES, ids=[f"{data['version']}-{case['id']}" for data, case in CASES])
def test_release_scenario(data, case):
    event = {"detail": copy.deepcopy(case["event"])}
    boundary = parse_boundary(json.dumps(data["boundary"]))
    finding = evaluate_boundary(boundary, event["detail"])
    assert finding.outcome == case["expected_policy"]["outcome"]
    assert finding.reason == case["expected_policy"]["reason"]
    if case["expected_candidate_rejection"]:
        selection = select_match(parse_event(event), case["spans"])
        assert selection.candidates
        assert all(not c.eligible for c in selection.candidates)
        assert {c.eligibility_reason for c in selection.candidates} == {
            case["expected_candidate_rejection"]
        }

    first = datetime.fromisoformat(data["first_received_at"].replace("Z", "+00:00"))
    retry = RetryContext(first)
    stored = None

    def write(event, result, table_name, *, receive_count, finalization):
        nonlocal stored
        assert stored is None, "A terminal record must never be replaced"
        stored = build_correlation_item(event, result, receive_count=receive_count,
                                        finalization=finalization)
        return CorrelationWriteResult(item=stored, already_final=False)

    for count, attempt in enumerate(case["attempts"], start=1):
        visible = [copy.deepcopy(s) for s in case["spans"]
                   if s["span_id"] in attempt["visible_span_ids"]]
        with (
            patch("vautyn.process.read_final_correlation", return_value=copy.deepcopy(stored)),
            patch("vautyn.process.find_candidates", return_value=visible,
                  side_effect=None if visible else CandidatesNotFound("not visible")),
            patch("vautyn.process.write_correlation", side_effect=write),
        ):
            outcome = process_correlation(event, "synthetic-table", retry=retry,
                                          receive_count=count,
                                          now=first + timedelta(seconds=attempt["seconds_after_first_receive"]))
        assert outcome.state.value == attempt["expected_state"]
        assert outcome.reason == attempt["expected_reason"]
        if attempt["expected_status"] is None:
            assert outcome.record is None
            assert stored is None
        else:
            if attempt["expected_reason"] == "unsupported_action":
                assert stored["finalization_reason"] == "unsupported_action"
                assert outcome.record["finalization_reason"] == "unsupported_action"
            assert outcome.record["status"] == attempt["expected_status"]
            assert outcome.record.get("matched_span_id") == attempt["expected_matched_span_id"]


def test_v2_canonicalization_vectors():
    vector = V2["canonicalization"]["non_ascii_test_vector"]
    assert canonicalize_bucket_policy(vector["input_object"]) == vector["expected_canonical_json"]
    assert bucket_policy_sha256(vector["input_object"]) == vector["expected_sha256"]
    case = next(case for case in V2["cases"] if case["id"] == "B8")
    assert bucket_policy_sha256(case["submitted_policy_json"]) == case["expected_canonical_policy_sha256"]
