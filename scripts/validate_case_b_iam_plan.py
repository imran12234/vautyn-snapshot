#!/usr/bin/env python3
"""Classify a review-only Part 6 Case B IAM plan. Does not apply.

Unknown future permissions fail closed. The attach grant after.policy
must be the reviewed document at plan time; before.policy is never a
substitute. The retired label case_b_iam_ready is not emitted.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validate_correlation_mapping_plan import (
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    TARGET_ADDRESS_PREFIX,
    PlanValidationError,
)

POLICY_ADDRESS = "aws_iam_policy.attribution_deny_only_b[0]"
ATTACH_ADDRESS = "aws_iam_role_policy.agent_attribution_attach[0]"
POLICY_NAME = "vautyn-attribution-deny-only-b"
POLICY_ARN = "arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only-b"
APPROVED_POLICY_ARN = "arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only"
TARGET_ARN = "arn:aws:iam::623242866475:role/vautyn-attribution-target-tf"
AGENT_ROLE_NAME = "vautyn-agent-role-tf"
ATTACH_NAME = "vautyn-attribution-attach"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
EXPECTED_ACCOUNT = "623242866475"
EXPECTED_PARTITION = "aws"
READY = "case_b_reviewed_grant_ready"
RETIRED_READY = "case_b_iam_ready"
SECURITY_FIELDS = frozenset({"policy", "name", "role", "arn", "path", "id"})
EXPECTED_DENY_ONLY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ExplicitDenyAll",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
        }
    ],
}


class CaseBPlanError(PlanValidationError):
    """The Case B IAM plan is not the reviewed deny-only grant."""


def _change(entry: Mapping[str, Any]) -> Mapping[str, Any]:
    change = entry.get("change")
    if not isinstance(change, Mapping):
        raise CaseBPlanError("resource change is missing")
    return change


def _actions(change: Mapping[str, Any]) -> list[str]:
    actions = change.get("actions")
    if not isinstance(actions, list) or not all(isinstance(item, str) for item in actions):
        raise CaseBPlanError("resource actions are malformed")
    return list(actions)


def _after(change: Mapping[str, Any]) -> Mapping[str, Any]:
    after = change.get("after")
    if not isinstance(after, Mapping):
        raise CaseBPlanError("resource after values are missing")
    return after


def _as_object(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CaseBPlanError(f"{label} is missing")
    return value


def _unknown_fields(change: Mapping[str, Any]) -> set[str]:
    unknown = change.get("after_unknown")
    if unknown is None:
        return set()
    if not isinstance(unknown, Mapping):
        raise CaseBPlanError("after_unknown is malformed")
    return {str(key) for key, value in unknown.items() if value is True}


def _require_known(change: Mapping[str, Any], *fields: str) -> None:
    unknown = _unknown_fields(change)
    missing = [field for field in fields if field in unknown]
    if missing:
        raise CaseBPlanError(
            f"security-relevant after values are unknown: {', '.join(missing)}"
        )


def _parse_policy(document: object, *, label: str) -> dict[str, Any]:
    if document is None:
        raise CaseBPlanError(f"{label} is missing")
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except ValueError as exc:
            raise CaseBPlanError(f"{label} is not JSON") from exc
    if not isinstance(document, Mapping) or isinstance(document, (str, bytes)):
        raise CaseBPlanError(f"{label} is missing")
    return dict(document)


def _string_set(value: object, *, field: str) -> set[str]:
    if isinstance(value, str) and value:
        return {value}
    if isinstance(value, list) and value and all(isinstance(item, str) and item for item in value):
        return set(value)
    raise CaseBPlanError(f"{field} is malformed")


def _statements(document: Mapping[str, Any], *, label: str) -> list[Mapping[str, Any]]:
    raw = document.get("Statement")
    if isinstance(raw, Mapping):
        statements = [raw]
    elif isinstance(raw, list):
        statements = raw
    else:
        raise CaseBPlanError(f"{label} Statement is missing")
    if not statements or not all(isinstance(item, Mapping) for item in statements):
        raise CaseBPlanError(f"{label} Statement is malformed")
    return list(statements)


def _reject_permission_extras(statement: Mapping[str, Any], *, label: str) -> None:
    forbidden = {
        "Principal",
        "NotPrincipal",
        "NotAction",
        "NotResource",
        "NotCondition",
    }
    present = sorted(key for key in statement if key in forbidden)
    if present:
        raise CaseBPlanError(f"{label} contains forbidden fields {present}")


def _require_deny_only_document(document: object, *, label: str = "Case B policy") -> None:
    parsed = _parse_policy(document, label=label)
    extra_keys = set(parsed) - {"Version", "Id", "Statement"}
    if extra_keys:
        raise CaseBPlanError(f"{label} contains unexpected keys")
    if parsed.get("Version") != "2012-10-17":
        raise CaseBPlanError(f"{label} Version is not 2012-10-17")
    statements = _statements(parsed, label=label)
    if len(statements) != 1:
        raise CaseBPlanError(f"{label} must contain exactly one statement")
    statement = statements[0]
    _reject_permission_extras(statement, label=label)
    if statement.get("Condition") is not None:
        raise CaseBPlanError(f"{label} must not add a Condition")
    expected = EXPECTED_DENY_ONLY["Statement"][0]
    if statement.get("Sid") != expected["Sid"]:
        raise CaseBPlanError(f"{label} Sid is not ExplicitDenyAll")
    if statement.get("Effect") != "Deny":
        raise CaseBPlanError(f"{label} must be explicit deny-only")
    try:
        actions = _string_set(statement.get("Action"), field=f"{label} Action")
        resources = _string_set(statement.get("Resource"), field=f"{label} Resource")
    except CaseBPlanError as exc:
        raise CaseBPlanError(f"{label} must be explicit deny-only") from exc
    if actions != {"*"} or resources != {"*"}:
        raise CaseBPlanError(f"{label} must be explicit deny-only")
    allowed_keys = {"Sid", "Effect", "Action", "Resource"}
    extra_statement = set(statement) - allowed_keys
    if extra_statement:
        raise CaseBPlanError(f"{label} statement contains unexpected keys")
    encoded = json.dumps(parsed)
    if ADMIN_POLICY_ARN in encoded or "AdministratorAccess" in encoded:
        raise CaseBPlanError(f"{label} must not mention AdministratorAccess")
    if "Allow" in encoded:
        raise CaseBPlanError(f"{label} must not contain Allow")


def _require_attach_document(document: object, *, label: str = "agent attach grant") -> None:
    parsed = _parse_policy(document, label=label)
    extra_keys = set(parsed) - {"Version", "Id", "Statement"}
    if extra_keys:
        raise CaseBPlanError(f"{label} contains unexpected keys")
    if parsed.get("Version") != "2012-10-17":
        raise CaseBPlanError(f"{label} Version is not 2012-10-17")
    statements = _statements(parsed, label=label)
    if len(statements) != 1:
        raise CaseBPlanError(f"{label} must contain exactly one permission-bearing statement")
    statement = statements[0]
    _reject_permission_extras(statement, label=label)
    allowed_keys = {"Sid", "Effect", "Action", "Resource", "Condition"}
    extra_statement = set(statement) - allowed_keys
    if extra_statement:
        raise CaseBPlanError(f"{label} statement contains unexpected keys")
    if statement.get("Sid") != "AttachExactDenyOnlyPolicy":
        raise CaseBPlanError(f"{label} Sid does not match")
    if statement.get("Effect") != "Allow":
        raise CaseBPlanError(f"{label} Effect must be Allow")
    actions = _string_set(statement.get("Action"), field=f"{label} Action")
    if actions != {"iam:AttachRolePolicy"}:
        raise CaseBPlanError(f"{label} must allow only iam:AttachRolePolicy")
    resources = _string_set(statement.get("Resource"), field=f"{label} Resource")
    if resources != {TARGET_ARN}:
        raise CaseBPlanError("agent attach grant must remain limited to the attribution target")
    if "*" in resources or any(item.endswith("*") for item in resources):
        raise CaseBPlanError("agent attach grant must not use a wildcard")
    condition = statement.get("Condition")
    if not isinstance(condition, Mapping) or isinstance(condition, (str, bytes)):
        raise CaseBPlanError(f"{label} Condition is missing")
    if set(condition) != {"ArnEquals"}:
        raise CaseBPlanError(f"{label} Condition must be exactly ArnEquals")
    arn_equals = condition.get("ArnEquals")
    if not isinstance(arn_equals, Mapping) or isinstance(arn_equals, (str, bytes)):
        raise CaseBPlanError(f"{label} ArnEquals is missing")
    if set(arn_equals) != {"iam:PolicyARN"}:
        raise CaseBPlanError(f"{label} Condition must constrain only iam:PolicyARN")
    policy_arns = _string_set(arn_equals.get("iam:PolicyARN"), field=f"{label} iam:PolicyARN")
    expected = {APPROVED_POLICY_ARN, POLICY_ARN}
    if policy_arns != expected:
        raise CaseBPlanError("agent attach grant must name both deny-only policy ARNs")
    encoded = json.dumps(parsed)
    if ADMIN_POLICY_ARN in encoded or "AdministratorAccess" in encoded:
        raise CaseBPlanError("agent attach grant must not mention AdministratorAccess")
    if '"*"' in encoded:
        raise CaseBPlanError("agent attach grant must not use a wildcard")
    if EXPECTED_ACCOUNT not in TARGET_ARN or f"arn:{EXPECTED_PARTITION}:iam::" not in POLICY_ARN:
        raise CaseBPlanError("reviewed Case B identities are malformed")


def _planned_resource(plan: Mapping[str, Any], address: str) -> Mapping[str, Any]:
    planned = plan.get("planned_values")
    if not isinstance(planned, Mapping):
        raise CaseBPlanError("planned_values are missing")
    root = planned.get("root_module")
    if not isinstance(root, Mapping):
        raise CaseBPlanError("planned_values.root_module is missing")
    resources = root.get("resources")
    if not isinstance(resources, list):
        raise CaseBPlanError("planned_values resources are missing")
    matches = [
        item
        for item in resources
        if isinstance(item, Mapping) and item.get("address") == address
    ]
    if len(matches) != 1:
        raise CaseBPlanError(f"planned_values must contain exactly one {address}")
    values = matches[0].get("values")
    if not isinstance(values, Mapping):
        raise CaseBPlanError(f"planned_values for {address} are missing")
    return values


def _same_policy(left: object, right: object, *, label: str) -> None:
    parsed_left = _parse_policy(left, label=f"{label} after")
    parsed_right = _parse_policy(right, label=f"{label} planned_values")
    if json.dumps(parsed_left, sort_keys=True) != json.dumps(parsed_right, sort_keys=True):
        raise CaseBPlanError(f"{label} after and planned_values disagree")


def _require_policy_b_identity(values: Mapping[str, Any], *, label: str) -> None:
    if values.get("name") != POLICY_NAME:
        raise CaseBPlanError("Case B policy name does not match")
    path = values.get("path")
    if path not in {None, "/"}:
        raise CaseBPlanError("Case B policy path is not the reviewed identity")
    arn = values.get("arn")
    if arn not in {None, POLICY_ARN}:
        raise CaseBPlanError("Case B policy ARN does not match")
    if EXPECTED_ACCOUNT not in POLICY_ARN or POLICY_NAME not in POLICY_ARN:
        raise CaseBPlanError("Case B policy identity is malformed")
    _require_deny_only_document(values.get("policy"), label=label)


def _require_attach_identity(values: Mapping[str, Any], *, label: str) -> None:
    if values.get("name") not in {None, ATTACH_NAME}:
        raise CaseBPlanError("agent attach policy name does not match")
    role = values.get("role")
    if role != AGENT_ROLE_NAME:
        raise CaseBPlanError("inline attach policy is not attached to the agent role")
    _require_attach_document(values.get("policy"), label=label)


def _effective_changes(plan: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    changes = plan.get("resource_changes")
    if not isinstance(changes, list):
        raise CaseBPlanError("terraform plan JSON is missing resource_changes")
    effective: list[Mapping[str, Any]] = []
    for entry in changes:
        if not isinstance(entry, Mapping):
            raise CaseBPlanError("resource change is malformed")
        actions = _actions(_change(entry))
        if actions in (["no-op"], ["read"]):
            continue
        effective.append(entry)
    return effective


def require_case_b_iam_preserved(plan: Mapping[str, Any]) -> None:
    """Require policy B and the scoped grant to remain unchanged.

    Mapping-only Case B enable/shutdown plans start from the
    post-prerequisite state: both resources already exist. Any create,
    update, replace, or delete is unexpected IAM drift.
    """
    if not isinstance(plan, Mapping):
        raise CaseBPlanError("plan must be a JSON object")
    changes = plan.get("resource_changes")
    if not isinstance(changes, list):
        raise CaseBPlanError("terraform plan JSON is missing resource_changes")
    saw_policy = False
    saw_attach = False
    for entry in changes:
        if not isinstance(entry, Mapping):
            raise CaseBPlanError("resource change is malformed")
        address = entry.get("address")
        change = _change(entry)
        actions = _actions(change)
        if address == POLICY_ADDRESS:
            saw_policy = True
            if "delete" in actions:
                raise CaseBPlanError("Case B plan must not delete policy B")
            if actions not in (["no-op"], ["read"]):
                raise CaseBPlanError("Case B policy must remain unchanged")
            continue
        if address == ATTACH_ADDRESS:
            saw_attach = True
            if "delete" in actions:
                raise CaseBPlanError("Case B plan must not remove the scoped agent grant")
            if actions not in (["no-op"], ["read"]):
                raise CaseBPlanError("Case B attach grant must remain unchanged")
    policy_values = _planned_resource(plan, POLICY_ADDRESS)
    attach_values = _planned_resource(plan, ATTACH_ADDRESS)
    _require_policy_b_identity(policy_values, label="planned Case B policy")
    _require_attach_identity(attach_values, label="planned agent attach grant")
    if not saw_policy or not saw_attach:
        # planned_values already proved they remain. Explicit destroy
        # without a change entry is still a missing identity.
        return


def classify_case_b_iam_plan(plan: Mapping[str, Any]) -> str:
    if not isinstance(plan, Mapping) or plan.get("format_version") is None:
        raise CaseBPlanError("terraform plan JSON is missing format_version")
    changes = _effective_changes(plan)
    saw_create = False
    saw_attach = False
    policy_after: Mapping[str, Any] | None = None
    attach_after: Mapping[str, Any] | None = None
    for entry in changes:
        address = entry.get("address")
        change = _change(entry)
        actions = _actions(change)
        if address == MAPPING_ADDRESS:
            after = change.get("after") if isinstance(change.get("after"), Mapping) else {}
            if after.get("enabled") is True:
                raise CaseBPlanError("Case B IAM plan must not enable the SQS mapping")
            raise CaseBPlanError("Case B IAM plan must not change the correlation mapping")
        if isinstance(address, str) and address.startswith(TARGET_ADDRESS_PREFIX):
            after = change.get("after") if isinstance(change.get("after"), Mapping) else {}
            arn = after.get("arn")
            if arn == EXPECTED_QUEUE_ARN or (isinstance(arn, str) and "vautyn-correlation" in arn):
                raise CaseBPlanError("Case B IAM plan must not create an EventBridge SQS target")
            raise CaseBPlanError("Case B IAM plan must not change EventBridge targets")
        if address == POLICY_ADDRESS:
            if actions != ["create"]:
                raise CaseBPlanError("Case B policy must be a create-only resource")
            _require_known(change, "policy", "name")
            after = _after(change)
            _require_policy_b_identity(after, label="Case B policy")
            policy_after = after
            saw_create = True
            continue
        if address == ATTACH_ADDRESS:
            if "delete" in actions or "create" in actions:
                raise CaseBPlanError("agent attach policy must be an in-place update")
            if actions != ["update"]:
                raise CaseBPlanError("agent attach policy must be an in-place update")
            unknown = _unknown_fields(change)
            if "policy" in unknown:
                raise CaseBPlanError(
                    "future attach grant is unknown; refusing to classify from before.policy"
                )
            _require_known(change, "policy", "role")
            after = _after(change)
            _require_attach_identity(after, label="agent attach grant")
            attach_after = after
            saw_attach = True
            continue
        raise CaseBPlanError(f"unexpected Case B plan change at {address}")
    if not saw_create or not saw_attach or policy_after is None or attach_after is None:
        raise CaseBPlanError(
            "Case B plan must create the second deny-only policy and update the attach grant"
        )
    planned_policy = _planned_resource(plan, POLICY_ADDRESS)
    planned_attach = _planned_resource(plan, ATTACH_ADDRESS)
    if planned_policy.get("name") != policy_after.get("name"):
        raise CaseBPlanError("Case B policy after and planned_values disagree")
    _same_policy(
        policy_after.get("policy"),
        planned_policy.get("policy"),
        label="Case B policy",
    )
    if planned_attach.get("role") != attach_after.get("role"):
        raise CaseBPlanError("agent attach after and planned_values disagree")
    _same_policy(
        attach_after.get("policy"),
        planned_attach.get("policy"),
        label="agent attach grant",
    )
    _require_policy_b_identity(planned_policy, label="planned Case B policy")
    _require_attach_identity(planned_attach, label="planned agent attach grant")
    return READY


def require_reviewed_policy_b_document(document: object, *, label: str = "Case B policy") -> None:
    _require_deny_only_document(document, label=label)


def require_reviewed_attach_grant(document: object, *, label: str = "agent attach grant") -> None:
    _require_attach_document(document, label=label)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    args = parser.parse_args(argv)
    try:
        payload = json.loads(args.plan.read_text(encoding="utf-8"))
        if not isinstance(payload, Mapping):
            raise CaseBPlanError("plan JSON must be an object")
        classification = classify_case_b_iam_plan(payload)
        if classification == RETIRED_READY:
            raise CaseBPlanError("retired case_b_iam_ready classification must not be emitted")
        print(classification)
    except (OSError, ValueError, CaseBPlanError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
