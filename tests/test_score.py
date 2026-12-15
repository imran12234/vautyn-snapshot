from __future__ import annotations

import sys
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from vautyn.score import (
    ACTION_MATCH_POINTS,
    MATCH_THRESHOLD,
    RESOURCE_MATCH_POINTS,
    TEMPORAL_MAX_POINTS,
    TEMPORAL_WINDOW,
    linear_decay,
    score_candidate,
    select_match,
)

EVENT_TIME = "2026-08-27T18:03:57.000000Z"
ACCOUNT = "123456789012"
ROLE = "example-role"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{ROLE}"
OTHER_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/other-role"
PATH_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/application/prod/{ROLE}"
POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


@dataclass(frozen=True)
class FakeEvent:
    event_source: str
    event_name: str
    event_time: str
    request_parameters: Mapping[str, Any]


def attach_event(
    *,
    event_time: str = EVENT_TIME,
    role_name: str = ROLE,
    policy_arn: Any = POLICY_ARN,
) -> FakeEvent:
    return FakeEvent(
        event_source="iam.amazonaws.com",
        event_name="AttachRolePolicy",
        event_time=event_time,
        request_parameters={"roleName": role_name, "policyArn": policy_arn},
    )


def span(
    *,
    canonical_service: str = "iam",
    canonical_action: str = "AttachRolePolicy",
    primary_resource: str = ROLE_ARN,
    tool_call_time: str = EVENT_TIME,
    policy_arn: Any = POLICY_ARN,
) -> dict[str, Any]:
    return {
        "canonical_service": canonical_service,
        "canonical_action": canonical_action,
        "primary_resource": primary_resource,
        "tool_call_time": tool_call_time,
        "policy_arn": policy_arn,
        "normalizer_version": 2,
    }


class LinearDecayTests(unittest.TestCase):
    def test_zero_seconds_is_max(self) -> None:
        self.assertEqual(linear_decay(0, TEMPORAL_WINDOW), 20.0)

    def test_window_boundary_is_zero(self) -> None:
        self.assertEqual(linear_decay(900, TEMPORAL_WINDOW), 0.0)

    def test_beyond_window_is_zero(self) -> None:
        self.assertEqual(linear_decay(901, TEMPORAL_WINDOW), 0.0)

    def test_one_second_approximately_19_9778(self) -> None:
        points = linear_decay(1, TEMPORAL_WINDOW)
        self.assertAlmostEqual(points, 19.9778, places=4)


class SelectMatchTests(unittest.TestCase):
    def test_clean_single_match(self) -> None:
        event = attach_event()
        candidates = [
            span(),
            span(
                canonical_service="s3",
                canonical_action="DeleteObject",
                primary_resource="arn:aws:s3:::bucket/key",
                tool_call_time="2026-08-27T17:50:00.000000Z",
            ),
            span(
                canonical_service="ec2",
                canonical_action="TerminateInstances",
                primary_resource="arn:aws:ec2:us-east-1:123456789012:instance/i-abc",
                tool_call_time="2026-08-27T17:55:00.000000Z",
            ),
        ]
        result = select_match(event, candidates)
        self.assertEqual(result.status, "match")
        assert result.match is not None
        self.assertEqual(result.match.span["primary_resource"], ROLE_ARN)
        self.assertEqual(result.match.score.total, 100.0)
        runner_up = result.candidates[1].score.total
        spread = result.match.score.total - runner_up
        self.assertGreater(
            spread,
            RESOURCE_MATCH_POINTS,
            f"expected clean match spread > {RESOURCE_MATCH_POINTS}, got {spread}",
        )

    def test_same_action_different_resources_isolates_resource_signal(self) -> None:
        event = attach_event()
        candidates = [
            span(primary_resource=ROLE_ARN, tool_call_time=EVENT_TIME),
            span(primary_resource=OTHER_ROLE_ARN, tool_call_time=EVENT_TIME),
            span(
                primary_resource=f"arn:aws:iam::{ACCOUNT}:role/third-role",
                tool_call_time=EVENT_TIME,
            ),
        ]
        result = select_match(event, candidates)
        self.assertEqual(result.status, "match")
        assert result.match is not None
        self.assertEqual(result.match.score.total, 100.0)
        self.assertEqual(result.match.score.action_points, ACTION_MATCH_POINTS)
        self.assertEqual(result.match.score.resource_points, RESOURCE_MATCH_POINTS)
        self.assertEqual(result.match.score.temporal_points, TEMPORAL_MAX_POINTS)

        wrong_totals = [
            candidate.score.total
            for candidate in result.candidates
            if candidate.span["primary_resource"] != ROLE_ARN
        ]
        self.assertTrue(wrong_totals)
        for total in wrong_totals:
            self.assertEqual(total, 60.0)
            spread = result.match.score.total - total
            self.assertEqual(
                spread,
                RESOURCE_MATCH_POINTS,
                f"expected resource-only spread of {RESOURCE_MATCH_POINTS}, got {spread}",
            )

    def test_true_ambiguity_retains_both_retries(self) -> None:
        event = attach_event()
        candidates = [
            span(tool_call_time=EVENT_TIME),
            span(tool_call_time="2026-08-27T18:03:59.000000Z"),
        ]
        result = select_match(event, candidates)
        self.assertEqual(result.status, "ambiguous")
        self.assertIsNone(result.match)
        self.assertEqual(len(result.candidates), 2)
        self.assertTrue(
            all(candidate.score.total >= MATCH_THRESHOLD for candidate in result.candidates)
        )

    def test_no_match_when_nothing_corresponds(self) -> None:
        event = attach_event()
        candidates = [
            span(
                canonical_service="s3",
                canonical_action="PutObject",
                primary_resource="arn:aws:s3:::bucket/key",
                tool_call_time="2026-08-27T17:00:00.000000Z",
            ),
            span(
                canonical_service="ec2",
                canonical_action="RunInstances",
                primary_resource="arn:aws:ec2:us-east-1:123456789012:instance/i-xyz",
                tool_call_time="2026-08-27T17:10:00.000000Z",
            ),
        ]
        result = select_match(event, candidates)
        self.assertEqual(result.status, "no_match")
        self.assertIsNone(result.match)
        self.assertEqual(len(result.candidates), 2)
        self.assertTrue(
            all(candidate.score.total < MATCH_THRESHOLD for candidate in result.candidates)
        )

    def test_temporal_only_below_threshold(self) -> None:
        event = attach_event()
        candidates = [
            span(
                canonical_service="s3",
                canonical_action="DeleteObject",
                primary_resource="arn:aws:s3:::bucket/key",
                tool_call_time=EVENT_TIME,
            )
        ]
        result = select_match(event, candidates)
        self.assertEqual(result.status, "no_match")
        breakdown = score_candidate(event, candidates[0])
        self.assertEqual(breakdown.action_points, 0.0)
        self.assertEqual(breakdown.resource_points, 0.0)
        self.assertEqual(breakdown.temporal_points, TEMPORAL_MAX_POINTS)
        self.assertEqual(breakdown.total, TEMPORAL_MAX_POINTS)
        self.assertLess(breakdown.total, MATCH_THRESHOLD)

    def test_action_match_only_exact_time_is_resource_gated(self) -> None:
        """A truthful score of 60 cannot override a known resource contradiction.

        This is the regression test for the resource gate. Before the gate,
        action + exact time reached the inclusive threshold and produced a
        confident false attribution despite targeting the wrong role.

        The numeric score remains 60 for explainability, but the candidate is
        ineligible and the result is no_match.
        """
        event = attach_event()
        candidate = span(
            primary_resource=OTHER_ROLE_ARN,
            tool_call_time=EVENT_TIME,
        )

        breakdown = score_candidate(event, candidate)

        self.assertEqual(breakdown.action_points, 40.0)
        self.assertEqual(breakdown.resource_points, 0.0)
        self.assertEqual(breakdown.temporal_points, 20.0)
        self.assertEqual(breakdown.total, 60.0)

        result = select_match(event, [candidate])

        self.assertEqual(result.status, "no_match")
        self.assertIsNone(result.match)
        self.assertEqual(len(result.candidates), 1)

        scored = result.candidates[0]
        self.assertEqual(scored.score.total, 60.0)
        self.assertIs(scored.eligible, False)
        self.assertEqual(
            scored.eligibility_reason,
            "resource_identity",
        )

    def test_action_match_only_one_second_delta_is_no_match(self) -> None:
        """Companion to the zero-delta action-only boundary.

        At 1s, temporal points drop below 20 and the total falls under 60, so
        status is no_match. Together with the exact-time case this documents a
        discontinuity: action-only attribution clears the threshold at exactly
        zero delta and nowhere else.
        """
        event = attach_event()
        candidate = span(
            primary_resource=OTHER_ROLE_ARN,
            tool_call_time="2026-08-27T18:03:56.000000Z",
        )
        breakdown = score_candidate(event, candidate)
        self.assertAlmostEqual(breakdown.temporal_points, 19.9778, places=4)
        self.assertAlmostEqual(breakdown.total, 59.9778, places=4)
        result = select_match(event, [candidate])
        self.assertEqual(result.status, "no_match")

    def test_resource_match_only_exact_time_is_rejected_by_action_gate(self) -> None:
        """A resource-only score of 60 cannot bypass action identity."""
        event = attach_event()
        candidate = span(
            canonical_service="s3",
            canonical_action="PutObject",
            primary_resource=ROLE_ARN,
            tool_call_time=EVENT_TIME,
        )
        breakdown = score_candidate(event, candidate)
        self.assertEqual(breakdown.action_points, 0.0)
        self.assertEqual(breakdown.resource_points, 40.0)
        self.assertEqual(breakdown.temporal_points, 20.0)
        self.assertEqual(breakdown.total, 60.0)
        result = select_match(event, [candidate])
        self.assertEqual(result.status, "no_match")
        self.assertEqual(result.candidates[0].eligibility_reason, "action_identity")

    def test_resource_match_only_one_second_delta_is_no_match(self) -> None:
        """Companion to the zero-delta resource-only boundary."""
        event = attach_event()
        candidate = span(
            canonical_service="s3",
            canonical_action="PutObject",
            primary_resource=ROLE_ARN,
            tool_call_time="2026-08-27T18:03:56.000000Z",
        )
        breakdown = score_candidate(event, candidate)
        self.assertAlmostEqual(breakdown.total, 59.9778, places=4)
        result = select_match(event, [candidate])
        self.assertEqual(result.status, "no_match")

    def test_iam_role_arn_with_path_compares_final_component(self) -> None:
        event = attach_event()
        candidate = span(primary_resource=PATH_ROLE_ARN, tool_call_time=EVENT_TIME)
        breakdown = score_candidate(event, candidate)
        self.assertEqual(breakdown.resource_points, RESOURCE_MATCH_POINTS)

    def test_endswith_style_role_suffix_does_not_match(self) -> None:
        event = attach_event(role_name=ROLE)
        candidate = span(
            primary_resource=f"arn:aws:iam::{ACCOUNT}:role/foo-{ROLE}",
            tool_call_time=EVENT_TIME,
        )
        breakdown = score_candidate(event, candidate)
        self.assertEqual(breakdown.resource_points, 0.0)


if __name__ == "__main__":
    unittest.main()
