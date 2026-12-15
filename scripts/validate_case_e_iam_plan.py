#!/usr/bin/env python3
"""Fail-closed review of the opt-in, unapplied Case E IAM prerequisite plan."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validate_case_b_iam_plan import require_case_b_iam_preserved

ROLE = "aws_iam_role.attribution_case_e[0]"
GRANT = "aws_iam_role_policy.attribution_case_e_attach[0]"
ROLE_NAME = "vautyn-case-e-unrelated-role-tf"
GRANT_NAME = "vautyn-case-e-attach-policy-a"
OPERATOR = "arn:aws:iam::623242866475:user/vautyn-operator"
TARGET = "arn:aws:iam::623242866475:role/vautyn-attribution-target-tf"
POLICY_A = "arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only"
WORKER_HASH = "yaGD0PdoWMdu6qjyM6A/fifr/LccOxchxwjEhE8/9Ho="
READY = "case_e_exact_iam_prerequisites_ready"
TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "TrustCaseEOperator", "Effect": "Allow",
                   "Principal": {"AWS": OPERATOR}, "Action": "sts:AssumeRole"}],
}
PERMISSION = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "AttachOnlyDenyPolicyAForCaseE", "Effect": "Allow",
                   "Action": "iam:AttachRolePolicy", "Resource": TARGET,
                   "Condition": {"ArnEquals": {"iam:PolicyARN": POLICY_A}}}],
}


class CaseEPlanError(ValueError):
    """The proposed plan exceeds the reviewed Case E prerequisites."""


def _mapping(value: object, label: str) -> Mapping:
    if not isinstance(value, Mapping):
        raise CaseEPlanError(f"{label} missing or malformed")
    return value


def _document(value: object, expected: dict, label: str) -> None:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError as exc:
            raise CaseEPlanError(f"{label} is not JSON") from exc
    if value != expected:
        raise CaseEPlanError(f"{label} differs from the exact reviewed document")


def _resource(plan: Mapping, address: str) -> Mapping:
    root = _mapping(_mapping(plan.get("planned_values"), "planned_values").get("root_module"), "planned root_module")
    resources = root.get("resources")
    if not isinstance(resources, list):
        raise CaseEPlanError("planned resources missing")
    matches = [x for x in resources if isinstance(x, Mapping) and x.get("address") == address]
    if len(matches) != 1:
        raise CaseEPlanError(f"expected exactly one planned {address}")
    return _mapping(matches[0].get("values"), f"planned {address} values")


def _flag(plan: Mapping, name: str, expected: object) -> None:
    variables = _mapping(plan.get("variables"), "variables")
    actual = _mapping(variables.get(name), f"variable {name}").get("value")
    if actual != expected and actual != str(expected).lower():
        raise CaseEPlanError(f"variable {name} must equal {expected!r}")


def _identity(address: str, values: Mapping) -> None:
    if address == ROLE:
        if values.get("name") != ROLE_NAME or values.get("path") not in (None, "/"):
            raise CaseEPlanError("Case E role identity differs")
        if values.get("permissions_boundary") not in (None, "") or values.get("managed_policy_arns") not in (None, []):
            raise CaseEPlanError("Case E role has an unreviewed policy or boundary")
        inline = values.get("inline_policy")
        if inline not in (None, []):
            if (not isinstance(inline, list) or len(inline) != 1 or
                    not isinstance(inline[0], Mapping) or
                    set(inline[0]) != {"name", "policy"} or
                    inline[0].get("name") != GRANT_NAME):
                raise CaseEPlanError("Case E role has an unreviewed inline policy")
            _document(inline[0].get("policy"), PERMISSION, "Case E role inline grant")
        _document(values.get("assume_role_policy"), TRUST, "Case E trust")
    else:
        if values.get("name") != GRANT_NAME or values.get("role") != ROLE_NAME:
            raise CaseEPlanError("Case E grant identity differs")
        _document(values.get("policy"), PERMISSION, "Case E permission")


def classify_case_e_iam_plan(plan: Mapping) -> str:
    if not isinstance(plan, Mapping) or not plan.get("format_version"):
        raise CaseEPlanError("Terraform plan format_version missing")
    for key, expected in {
        "attribution_acceptance_enabled": True,
        "attribution_case_b_enabled": True,
        "attribution_case_e_enabled": True,
        "correlation_pipeline_enabled": False,
        "correlation_mapping_only_enabled": False,
        "correlation_policy_processing": "required",
        "correlation_boundary_path": "/var/task/boundaries/vautyn-iam-001.json",
        "correlation_concurrency_mode": "demo_shared",
        "collector_ingress_enabled": True,
        "investigator_hosting_enabled": True,
    }.items():
        _flag(plan, key, expected)
    outputs = plan.get("output_changes", {})
    if not isinstance(outputs, Mapping) or any(
        _mapping(x, "output change").get("actions") != ["no-op"]
        for x in outputs.values()
    ):
        raise CaseEPlanError("Case E IAM plan changes outputs")
    changes = plan.get("resource_changes")
    if not isinstance(changes, list):
        raise CaseEPlanError("resource_changes missing")
    seen = set()
    for entry in changes:
        entry = _mapping(entry, "resource change")
        address = entry.get("address")
        change = _mapping(entry.get("change"), "change")
        actions = change.get("actions")
        if actions in (["no-op"], ["read"]):
            continue
        if address not in (ROLE, GRANT) or address in seen or actions != ["create"]:
            raise CaseEPlanError(f"unexpected effective change: {address} {actions}")
        seen.add(address)
        unknown = _mapping(change.get("after_unknown", {}), "after_unknown")
        protected = {"name", "path", "assume_role_policy", "permissions_boundary"} if address == ROLE else {"name", "role", "policy"}
        if any(unknown.get(field) for field in protected):
            raise CaseEPlanError(f"security-relevant value unknown at {address}")
        after = _mapping(change.get("after"), f"after {address}")
        planned = _resource(plan, address)
        for field in protected:
            if after.get(field) != planned.get(field):
                raise CaseEPlanError(f"after and planned_values disagree at {address}.{field}")
        _identity(address, after)
        _identity(address, planned)
    if seen != {ROLE, GRANT}:
        raise CaseEPlanError("Case E plan must create exactly the role and inline grant")
    require_case_b_iam_preserved(plan)
    resources = _mapping(_mapping(plan.get("planned_values"), "planned_values").get("root_module"), "planned root_module").get("resources")
    if not isinstance(resources, list) or any(
        isinstance(item, Mapping) and str(item.get("address", "")).startswith(
            "aws_cloudwatch_event_target.iam_attach_role_policy_correlation"
        ) for item in resources
    ):
        raise CaseEPlanError("correlation queue target must remain absent")
    if _resource(plan, "aws_lambda_event_source_mapping.correlation").get("enabled") is not False:
        raise CaseEPlanError("SQS mapping must remain disabled")
    worker = _resource(plan, "aws_lambda_function.correlation_worker")
    env = worker.get("environment")
    if worker.get("source_code_hash") != WORKER_HASH or not isinstance(env, list) or len(env) != 1:
        raise CaseEPlanError("deployed worker package/configuration differs")
    variables = _mapping(env[0], "worker environment").get("variables")
    if not isinstance(variables, Mapping) or variables.get("VAUTYN_POLICY_PROCESSING") != "required" or variables.get("VAUTYN_BOUNDARY_PATH") != "/var/task/boundaries/vautyn-iam-001.json":
        raise CaseEPlanError("required policy worker configuration differs")
    return READY


def require_case_e_iam_preserved(plan: Mapping) -> None:
    """Require both deployed Case E resources unchanged in later plans."""
    changes = plan.get("resource_changes")
    if not isinstance(changes, list):
        raise CaseEPlanError("resource_changes missing")
    seen: set[str] = set()
    for entry in changes:
        entry = _mapping(entry, "resource change")
        address = entry.get("address")
        if address not in (ROLE, GRANT):
            continue
        if address in seen:
            raise CaseEPlanError("Case E IAM resource change is duplicated")
        seen.add(address)
        change = _mapping(entry.get("change"), "change")
        if change.get("actions") not in (["no-op"], ["read"]):
            raise CaseEPlanError("Case E IAM prerequisite must remain unchanged")
        unknown = _mapping(change.get("after_unknown", {}), "after_unknown")
        protected = ("name", "path", "assume_role_policy", "permissions_boundary",
                     "managed_policy_arns", "inline_policy") if address == ROLE else ("name", "role", "policy")
        if any(unknown.get(field) for field in protected):
            raise CaseEPlanError("Case E IAM security value is unknown")
        after = change.get("after")
        if after is not None:
            after = _mapping(after, "change.after")
            _identity(address, after)
            if after != _resource(plan, address):
                raise CaseEPlanError("Case E IAM change.after and planned_values disagree")
    _identity(ROLE, _resource(plan, ROLE))
    _identity(GRANT, _resource(plan, GRANT))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    args = parser.parse_args(argv)
    try:
        print(classify_case_e_iam_plan(json.loads(args.plan.read_text())))
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
