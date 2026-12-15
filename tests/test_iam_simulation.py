from __future__ import annotations

from typing import Any

import pytest

from scripts.verify_attribution_iam_safety import (
    _simulation_decision as attribution_decision,
)
from scripts.verify_scenario1_iam_safety import (
    _simulation_decision as scenario1_decision,
)
from vautyn.iam_simulation import (
    SafetyInspectionError,
    simulation_decision,
)

TARGET = "arn:aws:iam::123456789012:role/target-role"
OTHER = "arn:aws:iam::123456789012:role/other-role"
ROLE_PATH_TEMPLATE = "arn:aws:iam::123456789012:role/${RoleNameWithPath}"
ROLE_WILDCARD = "arn:aws:iam::123456789012:role/*"
UNSET = object()


def legacy(decision: str = "implicitDeny", **overrides: object) -> dict:
    result: dict[str, Any] = {
        "EvalActionName": "iam:AttachRolePolicy",
        "EvalResourceName": TARGET,
        "EvalDecision": decision,
        "MissingContextValues": [],
    }
    result.update(overrides)
    return {"EvaluationResults": [result]}


def resource_specific(
    decision: str = "implicitDeny",
    *,
    top_level_resource: object | None = None,
    include_top_level: bool = False,
    specific_resource: object = TARGET,
    specific_decision: object = UNSET,
    specific_missing: object = UNSET,
) -> dict:
    result: dict[str, Any] = {
        "EvalActionName": "iam:AttachRolePolicy",
        "EvalDecision": decision,
        "MissingContextValues": [],
        "ResourceSpecificResults": [
            {
                "EvalResourceName": specific_resource,
                "EvalResourceDecision": (
                    decision if specific_decision is UNSET else specific_decision
                ),
                "MissingContextValues": (
                    [] if specific_missing is UNSET else specific_missing
                ),
            }
        ],
    }
    if include_top_level:
        result["EvalResourceName"] = top_level_resource
    return {"EvaluationResults": [result]}


def test_both_checkers_share_validated_simulation_parsing() -> None:
    assert scenario1_decision is simulation_decision
    assert attribution_decision is simulation_decision


def test_legacy_exact_resource_response_is_accepted() -> None:
    assert simulation_decision(legacy("allowed"), TARGET) == "allowed"


def test_current_resource_specific_response_is_accepted() -> None:
    assert simulation_decision(resource_specific(), TARGET) == "implicitDeny"


@pytest.mark.parametrize(
    "top_level",
    ["*", ROLE_PATH_TEMPLATE, ROLE_WILDCARD, TARGET],
)
def test_top_level_template_metadata_is_accepted_beside_exact_nested_target(
    top_level: str,
) -> None:
    """Identity comes from the nested result; the template is only metadata."""
    response = resource_specific(
        "explicitDeny", include_top_level=True, top_level_resource=top_level
    )
    assert simulation_decision(response, TARGET) == "explicitDeny"


@pytest.mark.parametrize("top_level", [OTHER, "arn:aws:iam::999999999999:role/target-role"])
def test_contradictory_concrete_top_level_arn_is_still_rejected(top_level: str) -> None:
    with pytest.raises(SafetyInspectionError, match="incomplete_evaluation"):
        simulation_decision(
            resource_specific(include_top_level=True, top_level_resource=top_level),
            TARGET,
        )


@pytest.mark.parametrize("top_level", ["", 7, [TARGET], {"arn": TARGET}, True])
def test_malformed_top_level_resource_is_rejected_with_nested_results(
    top_level: object,
) -> None:
    with pytest.raises(SafetyInspectionError, match="incomplete_evaluation"):
        simulation_decision(
            resource_specific(include_top_level=True, top_level_resource=top_level),
            TARGET,
        )


@pytest.mark.parametrize(
    "resource",
    [OTHER, "*", ROLE_PATH_TEMPLATE, ROLE_WILDCARD, None, 7, [TARGET]],
)
def test_legacy_response_requires_the_exact_top_level_target(resource: object) -> None:
    with pytest.raises(SafetyInspectionError, match="incomplete_evaluation"):
        simulation_decision(legacy(EvalResourceName=resource), TARGET)


@pytest.mark.parametrize("decision", [[], {}, ["allowed"], {"EvalDecision": "allowed"}])
def test_unhashable_top_level_decision_raises_safety_error_not_type_error(
    decision: object,
) -> None:
    try:
        simulation_decision(legacy(EvalDecision=decision), TARGET)
    except SafetyInspectionError as exc:
        assert exc.category == "incomplete_evaluation"
    except TypeError as exc:  # pragma: no cover - regression guard
        pytest.fail(f"unhashable decision leaked a TypeError: {exc}")
    else:  # pragma: no cover - regression guard
        pytest.fail("malformed decision was accepted")


@pytest.mark.parametrize("decision", [[], {}, ["implicitDeny"], 7, None, "unknown", ""])
def test_malformed_nested_decision_raises_safety_error_not_type_error(
    decision: object,
) -> None:
    response = resource_specific(specific_decision=decision)
    try:
        simulation_decision(response, TARGET)
    except SafetyInspectionError as exc:
        assert exc.category == "incomplete_evaluation"
    except TypeError as exc:  # pragma: no cover - regression guard
        pytest.fail(f"unhashable nested decision leaked a TypeError: {exc}")
    else:  # pragma: no cover - regression guard
        pytest.fail("malformed nested decision was accepted")


@pytest.mark.parametrize(
    "response",
    [
        legacy(EvalActionName="iam:PutRolePolicy"),
        legacy(EvalDecision="unknown"),
        legacy(EvalDecision=""),
        legacy(EvalDecision=None),
        legacy(MissingContextValues=["iam:PolicyARN"]),
        legacy(MissingContextValues=None),
        {"IsTruncated": True, "EvaluationResults": legacy()["EvaluationResults"]},
        {"EvaluationResults": []},
        {"EvaluationResults": [{}, {}]},
        {"EvaluationResults": [{"EvalDecision": "implicitDeny"}]},
        {"EvaluationResults": "nope"},
        resource_specific(specific_resource=OTHER),
        resource_specific(specific_resource=None),
        resource_specific(specific_resource="*"),
        resource_specific(specific_resource=ROLE_PATH_TEMPLATE),
        resource_specific(specific_decision="allowed"),
        resource_specific(specific_missing=["aws:SourceIp"]),
        resource_specific(specific_missing=None),
        {"EvaluationResults": [
            {**resource_specific()["EvaluationResults"][0], "ResourceSpecificResults": []}
        ]},
        {"EvaluationResults": [
            {**resource_specific()["EvaluationResults"][0], "ResourceSpecificResults": "nope"}
        ]},
        {"EvaluationResults": [
            {
                **resource_specific()["EvaluationResults"][0],
                "ResourceSpecificResults": ["not-a-mapping"],
            }
        ]},
        {"EvaluationResults": [
            {
                **resource_specific()["EvaluationResults"][0],
                "ResourceSpecificResults": [
                    {
                        "EvalResourceName": TARGET,
                        "EvalResourceDecision": "implicitDeny",
                        "MissingContextValues": [],
                    },
                    {
                        "EvalResourceName": OTHER,
                        "EvalResourceDecision": "implicitDeny",
                        "MissingContextValues": [],
                    },
                ],
            }
        ]},
    ],
)
def test_malformed_or_incomplete_simulation_is_rejected(response: dict) -> None:
    with pytest.raises(SafetyInspectionError, match="incomplete_evaluation"):
        simulation_decision(response, TARGET)
