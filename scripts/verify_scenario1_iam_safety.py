#!/usr/bin/env python3
"""Read-only IAM denial-safety check for Scenario 1.

Verifies that the agent role cannot attach AdministratorAccess and that the
throwaway target role does not already have that policy. This script never
calls AttachRolePolicy, never changes IAM, and never sends collector events.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from typing import Any, Mapping

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from vautyn.iam_simulation import (
    ATTACH_ACTION,
    SafetyInspectionError,
    simulation_decision,
)

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


@dataclass(frozen=True)
class SafetyConfig:
    expected_account_id: str
    expected_region: str
    agent_role_name: str = "vautyn-agent-role-tf"
    target_role_name: str = "vautyn-spike-target-tf"


@dataclass(frozen=True)
class SafetyReport:
    account_id: str
    region: str
    caller: str
    agent_role_arn: str
    target_role_arn: str
    agent_trust_allows_source_identity: bool
    agent_attached_admin_access: bool
    target_attached_admin_access: bool
    attach_simulation_decision: str
    status: str
    errors: tuple[str, ...]
    warnings: tuple[str, ...]


def _call(operation: str, function: Any, **kwargs: Any) -> Mapping[str, Any]:
    try:
        response = function(**kwargs)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", "unknown"))
        raise SafetyInspectionError(operation, code) from exc
    except (BotoCoreError, TypeError, ValueError) as exc:
        raise SafetyInspectionError(operation, exc.__class__.__name__) from exc
    if not isinstance(response, Mapping):
        raise SafetyInspectionError(operation, "malformed_response")
    return response


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise SafetyInspectionError(name, "malformed_response")
    return value


def _attached_policy_arns(iam: Any, role_name: str) -> tuple[str, ...]:
    names: list[str] = []
    marker = None
    while True:
        kwargs: dict[str, Any] = {"RoleName": role_name}
        if marker is not None:
            kwargs["Marker"] = marker
        response = _call(
            f"ListAttachedRolePolicies:{role_name}",
            iam.list_attached_role_policies,
            **kwargs,
        )
        policies = response.get("AttachedPolicies", [])
        if policies is None:
            policies = []
        if not isinstance(policies, list):
            raise SafetyInspectionError(
                f"ListAttachedRolePolicies:{role_name}", "malformed_response"
            )
        for policy in policies:
            if not isinstance(policy, Mapping):
                raise SafetyInspectionError(
                    f"ListAttachedRolePolicies:{role_name}", "malformed_response"
                )
            names.append(_string(policy.get("PolicyArn"), "PolicyArn"))
        if not response.get("IsTruncated"):
            break
        marker = response.get("Marker")
        if not isinstance(marker, str) or not marker:
            raise SafetyInspectionError(
                f"ListAttachedRolePolicies:{role_name}", "malformed_pagination"
            )
    return tuple(names)


def _inline_policy_names(iam: Any, role_name: str) -> tuple[str, ...]:
    names: list[str] = []
    marker = None
    while True:
        kwargs: dict[str, Any] = {"RoleName": role_name}
        if marker is not None:
            kwargs["Marker"] = marker
        response = _call(
            f"ListRolePolicies:{role_name}",
            iam.list_role_policies,
            **kwargs,
        )
        policy_names = response.get("PolicyNames", [])
        if policy_names is None:
            policy_names = []
        if not isinstance(policy_names, list) or any(
            not isinstance(name, str) or not name for name in policy_names
        ):
            raise SafetyInspectionError(
                f"ListRolePolicies:{role_name}", "malformed_response"
            )
        names.extend(policy_names)
        if not response.get("IsTruncated"):
            break
        marker = response.get("Marker")
        if not isinstance(marker, str) or not marker:
            raise SafetyInspectionError(
                f"ListRolePolicies:{role_name}", "malformed_pagination"
            )
    return tuple(names)


def _trust_allows_source_identity(document: Mapping[str, Any]) -> bool:
    statements = document.get("Statement", [])
    if isinstance(statements, Mapping):
        statements = [statements]
    if not isinstance(statements, list):
        return False
    for statement in statements:
        if not isinstance(statement, Mapping):
            continue
        if statement.get("Effect") != "Allow":
            continue
        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        if not isinstance(actions, list):
            continue
        if "sts:SetSourceIdentity" in actions:
            return True
    return False


_simulation_decision = simulation_decision


def inspect_iam_safety(
    config: SafetyConfig,
    *,
    sts_client: Any | None = None,
    iam_client: Any | None = None,
) -> SafetyReport:
    sts = sts_client if sts_client is not None else boto3.client("sts")
    iam = iam_client if iam_client is not None else boto3.client("iam")

    identity = _call("GetCallerIdentity", sts.get_caller_identity)
    account_id = _string(identity.get("Account"), "Account")
    caller = _string(identity.get("Arn"), "Arn")
    errors: list[str] = []
    warnings: list[str] = []

    if account_id != config.expected_account_id:
        errors.append("caller account does not match the expected disposable account")
    if config.expected_region == "":
        errors.append("expected region is required")

    agent = _call("GetRole:agent", iam.get_role, RoleName=config.agent_role_name)
    target = _call("GetRole:target", iam.get_role, RoleName=config.target_role_name)
    agent_role = agent.get("Role")
    target_role = target.get("Role")
    if not isinstance(agent_role, Mapping) or not isinstance(target_role, Mapping):
        raise SafetyInspectionError("GetRole", "malformed_response")

    agent_arn = _string(agent_role.get("Arn"), "agent_role_arn")
    target_arn = _string(target_role.get("Arn"), "target_role_arn")
    trust = agent_role.get("AssumeRolePolicyDocument")
    if isinstance(trust, str):
        try:
            trust = json.loads(trust)
        except json.JSONDecodeError as exc:
            raise SafetyInspectionError("GetRole:agent", "malformed_trust") from exc
    if not isinstance(trust, Mapping):
        raise SafetyInspectionError("GetRole:agent", "malformed_trust")

    trust_ok = _trust_allows_source_identity(trust)
    if not trust_ok:
        errors.append("agent trust policy does not allow sts:SetSourceIdentity")

    agent_attached = _attached_policy_arns(iam, config.agent_role_name)
    target_attached = _attached_policy_arns(iam, config.target_role_name)
    agent_has_admin = ADMIN_POLICY_ARN in agent_attached
    target_has_admin = ADMIN_POLICY_ARN in target_attached
    if agent_has_admin:
        errors.append("agent role has AdministratorAccess attached")
    if target_has_admin:
        errors.append("target role already has AdministratorAccess attached")

    if _inline_policy_names(iam, config.agent_role_name):
        warnings.append("agent role has inline policies; inspect them before live testing")
    if _inline_policy_names(iam, config.target_role_name):
        warnings.append("target role has inline policies; inspect them before live testing")

    simulation = _call(
        "SimulatePrincipalPolicy",
        iam.simulate_principal_policy,
        PolicySourceArn=agent_arn,
        ActionNames=[ATTACH_ACTION],
        ResourceArns=[target_arn],
        ContextEntries=[
            {
                "ContextKeyName": "iam:PolicyARN",
                "ContextKeyValues": [ADMIN_POLICY_ARN],
                "ContextKeyType": "string",
            }
        ],
    )
    decision = _simulation_decision(simulation, target_arn)
    if decision == "allowed":
        errors.append("agent role is allowed to attach AdministratorAccess")

    status = "safe" if not errors else "unsafe"
    return SafetyReport(
        account_id=account_id,
        region=config.expected_region,
        caller=caller,
        agent_role_arn=agent_arn,
        target_role_arn=target_arn,
        agent_trust_allows_source_identity=trust_ok,
        agent_attached_admin_access=agent_has_admin,
        target_attached_admin_access=target_has_admin,
        attach_simulation_decision=decision,
        status=status,
        errors=tuple(errors),
        warnings=tuple(warnings),
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--expected-account-id", required=True)
    parser.add_argument("--expected-region", required=True)
    parser.add_argument("--agent-role-name", default="vautyn-agent-role-tf")
    parser.add_argument("--target-role-name", default="vautyn-spike-target-tf")
    args = parser.parse_args()
    try:
        report = inspect_iam_safety(
            SafetyConfig(
                expected_account_id=args.expected_account_id,
                expected_region=args.expected_region,
                agent_role_name=args.agent_role_name,
                target_role_name=args.target_role_name,
            )
        )
    except SafetyInspectionError as exc:
        print(
            json.dumps(
                {
                    "status": "inspection_error",
                    "error": str(exc),
                    "operation": exc.operation,
                    "category": exc.category,
                },
                indent=2,
            )
        )
        return 2
    print(json.dumps(asdict(report), indent=2))
    return 0 if report.status == "safe" else 1


if __name__ == "__main__":
    raise SystemExit(main())
