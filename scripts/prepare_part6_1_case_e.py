"""Print the local, review-only Case E procedure without AWS clients."""

from __future__ import annotations

import argparse
import json


def review_plan() -> dict[str, object]:
    return {
        "case": "Part 6.1 Case E",
        "state": "prepared_not_executed",
        "mode": "review_only",
        "provenance": "mocked fixtures are synthetic test data",
        "identity": "separate assumed role outside the configured agent execution role",
        "action": "iam:AttachRolePolicy",
        "target": "existing attribution target role",
        "policy": "existing deny-only policy A",
        "expected_policy": {
            "outcome": "cannot_evaluate",
            "reason": "no_applicable_boundary",
            "agent_id": None,
            "severity": None,
        },
        "expected_attribution_without_source_identity": {
            "correlation": "absent",
            "disposition": "skipped (source_identity_absent)",
            "message": "completed only after created or already_present finding",
            "finding": "persisted or validated before attribution skip",
        },
        "proposed_maximum_operations": {
            "pipeline_activation_apply": 1,
            "pipeline_shutdown_apply": 1,
            "identity_assumption": 1,
            "attach_role_policy": 1,
            "collector_posts": 0,
            "manual_queue_sends": 0,
            "repeat_attach_after_uncertainty": 0,
        },
        "required_future_controls": [
            "dedicated Case E authorization, separate from Cases B and D",
            "durable attempting journal entry before each write",
            "stop on uncertain identity assumption, IAM call, or persistence",
            "separate delivery observations from finding acceptance",
            "fresh validated full-pipeline activation and shutdown plans preserving attribution_case_b_enabled=true and attribution_case_e_enabled=true",
            "verified Disabled mapping and absent correlation queue target after any attempted activation",
            "durable final verdict with actual finding and shutdown evidence before pass",
        ],
        "blockers": [
            "the scoped unrelated role and corrected worker are deployed but their Case E live behavior remains unverified",
            "a future run needs separate Case E execution authorization and a fresh operator/credential preflight",
            "the executor is locally prepared and must not be run under this preparation request",
        ],
        "executor": "scripts/run_part6_1_case_e_acceptance.py --execute; separately gated by VAUTYN_PART61_CASE_E_AUTHORIZED=1",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-only", action="store_true", required=True)
    args = parser.parse_args(argv)
    if args.review_only:
        print(json.dumps(review_plan(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
