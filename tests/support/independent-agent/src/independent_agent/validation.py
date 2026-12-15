"""Narrow local input checks for the independent agent.

This does not evaluate policy, import SDK private helpers, or replace
SDK payload validation at capture time. It only rejects wrong types and
unexpected argument fields without coercing or dumping values.
"""

from __future__ import annotations

from collections.abc import Mapping

from independent_agent.models import AttachPolicyTask

ARGUMENT_FIELDS = ("RoleName", "PolicyArn")
_ARGUMENT_FIELD_SET = frozenset(ARGUMENT_FIELDS)


class AgentValidationError(ValueError):
    """Invalid local task input. Messages name fields, not values."""


def _require_str(value: object, field: str) -> str:
    if not isinstance(value, str) or isinstance(value, bool):
        raise AgentValidationError(f"{field}: must be a string")
    return value


def snapshot_tool_inputs(
    *,
    instruction: object,
    arguments: object,
) -> tuple[str, dict[str, str]]:
    """Return exact instruction and argument strings, or raise."""

    captured_instruction = _require_str(instruction, "instruction")
    if not isinstance(arguments, Mapping) or isinstance(arguments, (str, bytes)):
        raise AgentValidationError("arguments: must be an object")
    for key in arguments:
        if not isinstance(key, str) or isinstance(key, bool):
            raise AgentValidationError("arguments: field names must be strings")
    extra = [name for name in arguments if name not in _ARGUMENT_FIELD_SET]
    if extra:
        names = ", ".join(f"arguments.{name}" for name in extra)
        raise AgentValidationError(f"{names}: unsupported field")
    missing = [f"arguments.{name}" for name in ARGUMENT_FIELDS if name not in arguments]
    if missing:
        raise AgentValidationError(f"{', '.join(missing)}: missing")
    role_name = _require_str(arguments["RoleName"], "arguments.RoleName")
    policy_arn = _require_str(arguments["PolicyArn"], "arguments.PolicyArn")
    return captured_instruction, {"RoleName": role_name, "PolicyArn": policy_arn}


def snapshot_task(task: AttachPolicyTask) -> tuple[str, dict[str, str]]:
    return snapshot_tool_inputs(
        instruction=task.instruction,
        arguments={"RoleName": task.role_name, "PolicyArn": task.policy_arn},
    )
