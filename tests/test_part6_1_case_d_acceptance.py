"""Mocked Part 6.1 Case D competing-eligible-spans preparation.

Case D is prepared, not executed. These tests lock the review-only
default, the distinct authorization gate, and the expected acceptance
criteria (a within_boundary / approved_tuple finding plus a terminal
ambiguous correlation with no matched_span_id). They do not apply
Terraform, assume a role, POST to the collector, call AttachRolePolicy,
send SQS, or read live AWS.
"""

from __future__ import annotations

import json

import pytest

from tests.test_integrated_worker_acceptance import load_harness


@pytest.fixture(autouse=True)
def block_live_access(monkeypatch):
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    for name in (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        "VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED",
        "VAUTYN_PART61_DUPLICATE_DELIVERY_AUTHORIZED",
        "VAUTYN_PART61_MISSING_FINDING_AUTHORIZED",
        "VAUTYN_PART61_SYNTHETIC_MISSING_PARAMS_AUTHORIZED",
        "VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED",
        "VAUTYN_PART61_CASE_B_REPLAY_AUTHORIZED",
        "VAUTYN_PART61_CASE_D_AUTHORIZED",
        "VAUTYN_COMPETING_CALL_AUTHORIZED",
    ):
        monkeypatch.delenv(name, raising=False)


def test_case_d_review_only_default_writes_nothing(capsys) -> None:
    harness = load_harness()
    assert harness.main(["--case-d"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["status"] == "review_only"
    assert printed["prepared"] is True
    assert printed["executed"] is False
    assert printed["live_execute_blocked"] is True
    assert printed["case"] == "D"


def test_case_d_review_plan_locks_scenario_and_acceptance() -> None:
    harness = load_harness()
    plan = harness.case_d_review_plan()

    assert plan["run_kind"] == harness.CASE_D_KIND
    assert plan["authorized_env"] == harness.CASE_D_AUTHORIZED_ENV
    assert plan["classification"] == "competing-call / worker-attribution"

    # Policy follows the AWS tuple and operator boundary independently.
    assert plan["expected_policy"] == {"outcome": "within_boundary", "reason": "approved_tuple"}
    assert plan["expected_attribution"] == "ambiguous"
    assert plan["target_role"] == harness.CASE_D_TARGET_ROLE
    assert plan["policy_arn"] == harness.CASE_D_POLICY_ARN

    # Write caps: one assume, two posts, two attaches, retries disabled.
    assert plan["bounded_calls"]["sts_assume_role"] == 1
    assert plan["bounded_calls"]["collector_span_posts"] == 2
    assert plan["bounded_calls"]["iam_attach_role_policy"] == 2
    assert plan["order"] == [
        "assume once",
        "POST span 1",
        "POST span 2",
        "AttachRolePolicy 1",
        "AttachRolePolicy 2",
    ]

    # Do not manufacture ambiguity or broaden permissions.
    assert harness.ADMIN_POLICY_ARN in plan["never"]
    assert "tool_call_time rewriting" in plan["never"]

    # Expected evidence: two within_boundary findings plus two terminal
    # ambiguous correlations with no matched_span_id.
    evidence = plan["expected_evidence"]
    assert evidence["per_event_finding"]["outcome"] == "within_boundary"
    assert evidence["per_event_finding"]["reason"] == "approved_tuple"
    assert evidence["per_event_correlation"]["status"] == "ambiguous"
    assert evidence["per_event_correlation"]["terminal"] is True
    assert evidence["per_event_correlation"]["matched_span_id"] == "absent"
    assert evidence["per_event_correlation"]["candidate_count_recorded"] == 2

    # A wrong outcome must be preserved, not relabeled.
    assert "wrong_outcome_is_not_relabeled" in plan["acceptance_criteria"]

    # Mandatory shutdown restores Disabled with no correlation-queue target.
    assert plan["shutdown"]["mandatory"] is True
    assert plan["shutdown"]["mapping_after"] == harness.DISABLED_MAPPING_STATE
    assert plan["shutdown"]["correlation_queue_target_absent"] is True


def test_case_d_requires_pipeline_activation_not_mapping_only() -> None:
    harness = load_harness()
    plan = harness.case_d_review_plan()
    assert "full correlation pipeline" in plan["activation"]["pipeline_required"]
    assert "not" in plan["activation"]["pipeline_required"]
    assert "validate_correlation_pipeline_plan.py" in plan["activation"]["pipeline_required"]
    assert plan["activation"]["policy_processing"] == harness.EXPECTED_POLICY_MODE


def test_case_d_execute_requires_authorization() -> None:
    harness = load_harness()
    with pytest.raises(SystemExit):
        harness.main(["--case-d", "--execute"])


def test_case_d_authorization_env_is_distinct() -> None:
    harness = load_harness()
    others = {
        harness.AUTHORIZED_ENV,
        harness.DUPLICATE_AUTHORIZED_ENV,
        harness.MISSING_FINDING_AUTHORIZED_ENV,
        harness.SYNTHETIC_AUTHORIZED_ENV,
        harness.CASE_B_AUTHORIZED_ENV,
        "VAUTYN_COMPETING_CALL_AUTHORIZED",
    }
    assert harness.CASE_D_AUTHORIZED_ENV not in others
    plan = harness.case_d_review_plan()
    for env in plan["must_not_reuse_env"]:
        assert env != harness.CASE_D_AUTHORIZED_ENV


def test_case_d_does_not_change_ambiguity_constants() -> None:
    harness = load_harness()
    from vautyn.score import AMBIGUITY_MARGIN, MATCH_THRESHOLD, TEMPORAL_WINDOW
    from datetime import timedelta

    assert MATCH_THRESHOLD == 60.0
    assert AMBIGUITY_MARGIN == 10.0
    assert TEMPORAL_WINDOW == timedelta(minutes=15)
