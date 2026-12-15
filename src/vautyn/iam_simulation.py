"""Shared IAM SimulatePrincipalPolicy result parsing for operator safety checks."""

from __future__ import annotations

from typing import Any, Mapping

ATTACH_ACTION = "iam:AttachRolePolicy"
RECOGNIZED_DECISIONS = frozenset({"allowed", "implicitDeny", "explicitDeny"})

# IAM reports the simulated resource as an ARN template when the evaluated
# statement covers a pattern rather than one entity, for example "*" or
# "arn:aws:iam::123456789012:role/${RoleNameWithPath}". Such a value is
# metadata about the statement, not proof of which resource was evaluated.
_ARN_TEMPLATE_MARKERS = ("*", "${")


class SafetyInspectionError(RuntimeError):
    """IAM data was unavailable or unsafe to interpret."""

    def __init__(self, operation: str, category: str) -> None:
        super().__init__(f"{operation} failed ({category})")
        self.operation = operation
        self.category = category


def _is_arn_template(value: str) -> bool:
    return any(marker in value for marker in _ARN_TEMPLATE_MARKERS)


def simulation_decision(
    response: Mapping[str, Any],
    target_arn: str,
    *,
    expected_action: str = ATTACH_ACTION,
) -> str:
    """Accept only a complete evaluation of one action and target resource.

    Resource identity comes from ResourceSpecificResults when present; the
    target, decision, and missing context are all validated there. A
    top-level EvalResourceName is then accepted only as the exact target or
    as ARN template metadata. A contradictory concrete ARN is rejected.

    Legacy replies carry no ResourceSpecificResults, so the top-level
    EvalResourceName must be the exact target ARN.
    """

    def invalid() -> None:
        raise SafetyInspectionError(
            "SimulatePrincipalPolicy", "incomplete_evaluation"
        )

    def check_context(result: Mapping[str, Any]) -> None:
        missing = result.get("MissingContextValues", [])
        if not isinstance(missing, list) or missing:
            invalid()

    def recognized(value: Any) -> str:
        # isinstance precedes membership: an unhashable list or dict would
        # raise TypeError instead of a SafetyInspectionError.
        if not isinstance(value, str) or value not in RECOGNIZED_DECISIONS:
            invalid()
        return value

    if response.get("IsTruncated", False) is not False:
        invalid()
    results = response.get("EvaluationResults")
    if not isinstance(results, list) or len(results) != 1:
        invalid()
    result = results[0]
    if not isinstance(result, Mapping) or result.get("EvalActionName") != expected_action:
        invalid()
    check_context(result)
    decision = recognized(result.get("EvalDecision"))
    resource = result.get("EvalResourceName")
    specific = result.get("ResourceSpecificResults")

    if specific is None:
        if not isinstance(resource, str) or resource != target_arn:
            invalid()
        return decision

    if resource is not None:
        if not isinstance(resource, str) or not resource:
            invalid()
        if resource != target_arn and not _is_arn_template(resource):
            invalid()
    if not isinstance(specific, list) or len(specific) != 1:
        invalid()
    item = specific[0]
    if not isinstance(item, Mapping):
        invalid()
    if item.get("EvalResourceName") != target_arn:
        invalid()
    check_context(item)
    if recognized(item.get("EvalResourceDecision")) != decision:
        invalid()
    return decision
