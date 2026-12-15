"""Mocked classifier tests for the Part 6 Case B IAM plan. No terraform apply."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.validate_case_b_iam_plan import (
    AGENT_ROLE_NAME,
    APPROVED_POLICY_ARN,
    ATTACH_ADDRESS,
    ATTACH_NAME,
    POLICY_ADDRESS,
    POLICY_ARN,
    READY,
    RETIRED_READY,
    TARGET_ARN,
    CaseBPlanError,
    classify_case_b_iam_plan,
    require_case_b_iam_preserved,
)

APPROVED = APPROVED_POLICY_ARN
DENY_ONLY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "ExplicitDenyAll", "Effect": "Deny", "Action": "*", "Resource": "*"}
        ],
    }
)
ATTACH_BEFORE = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AttachExactDenyOnlyPolicy",
                "Effect": "Allow",
                "Action": "iam:AttachRolePolicy",
                "Resource": TARGET_ARN,
                "Condition": {
                    "ArnEquals": {
                        "iam:PolicyARN": APPROVED,
                    }
                },
            }
        ],
    }
)
ATTACH = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AttachExactDenyOnlyPolicy",
                "Effect": "Allow",
                "Action": "iam:AttachRolePolicy",
                "Resource": TARGET_ARN,
                "Condition": {
                    "ArnEquals": {
                        "iam:PolicyARN": [APPROVED, POLICY_ARN],
                    }
                },
            }
        ],
    }
)


def plan(*changes: dict, planned: list[dict] | None = None) -> dict:
    resources = planned
    if resources is None:
        resources = []
        for item in changes:
            after = item.get("change", {}).get("after") or {}
            resources.append({"address": item["address"], "values": dict(after)})
    return {
        "format_version": "1.2",
        "resource_changes": list(changes),
        "planned_values": {"root_module": {"resources": resources}},
    }


def create_policy(**overrides: object) -> dict:
    after = {
        "name": "vautyn-attribution-deny-only-b",
        "path": "/",
        "arn": POLICY_ARN,
        "policy": DENY_ONLY,
    }
    after.update(overrides)
    return {
        "address": POLICY_ADDRESS,
        "change": {
            "actions": ["create"],
            "after": after,
        },
    }


def update_attach(
    document: str | None = ATTACH,
    *,
    unknown_policy: bool = False,
    role: str = AGENT_ROLE_NAME,
    **after_overrides: object,
) -> dict:
    after: dict[str, object] = {
        "name": ATTACH_NAME,
        "role": role,
    }
    if document is not None:
        after["policy"] = document
    after.update(after_overrides)
    change: dict[str, object] = {
        "address": ATTACH_ADDRESS,
        "change": {
            "actions": ["update"],
            "before": {
                "name": ATTACH_NAME,
                "role": AGENT_ROLE_NAME,
                "policy": ATTACH_BEFORE,
            },
            "after": after,
        },
    }
    if unknown_policy:
        typed = change["change"]
        assert isinstance(typed, dict)
        typed["after_unknown"] = {"policy": True}
        typed["after"] = {"name": ATTACH_NAME, "role": role}
    return change


def test_ready_plan_creates_deny_only_and_updates_attach() -> None:
    assert classify_case_b_iam_plan(plan(create_policy(), update_attach())) == READY
    assert READY != RETIRED_READY
    assert READY != "case_b_iam_ready"


def test_unknown_future_policy_fails_closed_even_when_before_is_safe() -> None:
    with pytest.raises(CaseBPlanError, match="unknown|before.policy"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(unknown_policy=True)))


def test_mapping_enable_is_rejected() -> None:
    extra = {
        "address": "aws_lambda_event_source_mapping.correlation",
        "change": {"actions": ["update"], "after": {"enabled": True}},
    }
    with pytest.raises(CaseBPlanError, match="must not enable"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(), extra))


def test_eventbridge_sqs_target_is_rejected() -> None:
    extra = {
        "address": "aws_cloudwatch_event_target.iam_attach_role_policy_correlation[0]",
        "change": {
            "actions": ["create"],
            "after": {"arn": "arn:aws:sqs:us-east-1:623242866475:vautyn-correlation"},
        },
    }
    with pytest.raises(CaseBPlanError, match="EventBridge SQS target"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(), extra))


def test_allow_in_case_b_policy_is_rejected() -> None:
    document = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        }
    )
    with pytest.raises(CaseBPlanError, match="deny-only|Allow|Sid"):
        classify_case_b_iam_plan(plan(create_policy(policy=document), update_attach()))


def test_admin_or_wildcard_attach_grant_is_rejected() -> None:
    admin = ATTACH.replace(POLICY_ARN, "arn:aws:iam::aws:policy/AdministratorAccess")
    with pytest.raises(CaseBPlanError, match="AdministratorAccess|both deny-only"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(admin)))
    wildcard = ATTACH.replace(TARGET_ARN, "*")
    with pytest.raises(CaseBPlanError, match="attribution target|wildcard"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(wildcard)))


def test_extra_put_role_policy_grant_is_rejected() -> None:
    extra = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AttachExactDenyOnlyPolicy",
                    "Effect": "Allow",
                    "Action": ["iam:AttachRolePolicy", "iam:PutRolePolicy"],
                    "Resource": TARGET_ARN,
                    "Condition": {
                        "ArnEquals": {"iam:PolicyARN": [APPROVED, POLICY_ARN]}
                    },
                }
            ],
        }
    )
    with pytest.raises(CaseBPlanError, match="iam:AttachRolePolicy"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(extra)))


def test_additional_unrelated_action_role_or_policy_arn_is_rejected() -> None:
    extra_action = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AttachExactDenyOnlyPolicy",
                    "Effect": "Allow",
                    "Action": ["iam:AttachRolePolicy", "iam:ListRoles"],
                    "Resource": TARGET_ARN,
                    "Condition": {
                        "ArnEquals": {"iam:PolicyARN": [APPROVED, POLICY_ARN]}
                    },
                }
            ],
        }
    )
    extra_role = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AttachExactDenyOnlyPolicy",
                    "Effect": "Allow",
                    "Action": "iam:AttachRolePolicy",
                    "Resource": [TARGET_ARN, "arn:aws:iam::623242866475:role/other"],
                    "Condition": {
                        "ArnEquals": {"iam:PolicyARN": [APPROVED, POLICY_ARN]}
                    },
                }
            ],
        }
    )
    extra_arn = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AttachExactDenyOnlyPolicy",
                    "Effect": "Allow",
                    "Action": "iam:AttachRolePolicy",
                    "Resource": TARGET_ARN,
                    "Condition": {
                        "ArnEquals": {
                            "iam:PolicyARN": [
                                APPROVED,
                                POLICY_ARN,
                                "arn:aws:iam::623242866475:policy/other",
                            ]
                        }
                    },
                }
            ],
        }
    )
    with pytest.raises(CaseBPlanError, match="iam:AttachRolePolicy"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(extra_action)))
    with pytest.raises(CaseBPlanError, match="attribution target"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(extra_role)))
    with pytest.raises(CaseBPlanError, match="both deny-only"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(extra_arn)))


def test_missing_or_weakened_condition_is_rejected() -> None:
    missing = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AttachExactDenyOnlyPolicy",
                    "Effect": "Allow",
                    "Action": "iam:AttachRolePolicy",
                    "Resource": TARGET_ARN,
                }
            ],
        }
    )
    weakened = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AttachExactDenyOnlyPolicy",
                    "Effect": "Allow",
                    "Action": "iam:AttachRolePolicy",
                    "Resource": TARGET_ARN,
                    "Condition": {
                        "ArnLike": {"iam:PolicyARN": [APPROVED, POLICY_ARN]}
                    },
                }
            ],
        }
    )
    with pytest.raises(CaseBPlanError, match="Condition"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(missing)))
    with pytest.raises(CaseBPlanError, match="ArnEquals"):
        classify_case_b_iam_plan(plan(create_policy(), update_attach(weakened)))


def test_wrong_inline_policy_owner_is_rejected() -> None:
    with pytest.raises(CaseBPlanError, match="agent role"):
        classify_case_b_iam_plan(
            plan(create_policy(), update_attach(role="vautyn-spike-target-tf"))
        )


def test_contradictory_planned_values_are_rejected() -> None:
    extra = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AttachExactDenyOnlyPolicy",
                    "Effect": "Allow",
                    "Action": ["iam:AttachRolePolicy", "iam:PutRolePolicy"],
                    "Resource": TARGET_ARN,
                    "Condition": {
                        "ArnEquals": {"iam:PolicyARN": [APPROVED, POLICY_ARN]}
                    },
                }
            ],
        }
    )
    attach = update_attach()
    policy = create_policy()
    planned = [
        {"address": POLICY_ADDRESS, "values": dict(policy["change"]["after"])},
        {
            "address": ATTACH_ADDRESS,
            "values": {**dict(attach["change"]["after"]), "policy": extra},
        },
    ]
    with pytest.raises(CaseBPlanError, match="disagree"):
        classify_case_b_iam_plan(plan(policy, attach, planned=planned))


def test_missing_create_or_attach_is_rejected() -> None:
    with pytest.raises(CaseBPlanError, match="must create"):
        classify_case_b_iam_plan(plan(create_policy()))
    with pytest.raises(CaseBPlanError, match="must create"):
        classify_case_b_iam_plan(plan(update_attach()))


def test_cli_prints_ready(tmp_path: Path) -> None:
    from scripts.validate_case_b_iam_plan import main

    path = tmp_path / "case-b.tfplan.json"
    path.write_text(json.dumps(plan(create_policy(), update_attach())), encoding="utf-8")
    assert main([str(path)]) == 0


def test_preserved_post_prerequisite_iam_is_no_op() -> None:
    policy = {
        "address": POLICY_ADDRESS,
        "change": {
            "actions": ["no-op"],
            "before": create_policy()["change"]["after"],
            "after": create_policy()["change"]["after"],
        },
    }
    attach = {
        "address": ATTACH_ADDRESS,
        "change": {
            "actions": ["no-op"],
            "before": update_attach()["change"]["after"],
            "after": update_attach()["change"]["after"],
        },
    }
    require_case_b_iam_preserved(plan(policy, attach))


def test_preserving_checker_rejects_policy_b_delete_or_grant_removal() -> None:
    deleted = {
        "address": POLICY_ADDRESS,
        "change": {
            "actions": ["delete"],
            "before": create_policy()["change"]["after"],
            "after": None,
        },
    }
    attach = {
        "address": ATTACH_ADDRESS,
        "change": {
            "actions": ["no-op"],
            "before": update_attach()["change"]["after"],
            "after": update_attach()["change"]["after"],
        },
    }
    with pytest.raises(CaseBPlanError, match="delete policy B"):
        require_case_b_iam_preserved(
            plan(
                deleted,
                attach,
                planned=[
                    {
                        "address": ATTACH_ADDRESS,
                        "values": dict(update_attach()["change"]["after"]),
                    }
                ],
            )
        )
    removed = {
        "address": ATTACH_ADDRESS,
        "change": {
            "actions": ["delete"],
            "before": update_attach()["change"]["after"],
            "after": None,
        },
    }
    policy = {
        "address": POLICY_ADDRESS,
        "change": {
            "actions": ["no-op"],
            "before": create_policy()["change"]["after"],
            "after": create_policy()["change"]["after"],
        },
    }
    with pytest.raises(CaseBPlanError, match="remove the scoped agent grant"):
        require_case_b_iam_preserved(
            plan(
                policy,
                removed,
                planned=[
                    {
                        "address": POLICY_ADDRESS,
                        "values": dict(create_policy()["change"]["after"]),
                    }
                ],
            )
        )
