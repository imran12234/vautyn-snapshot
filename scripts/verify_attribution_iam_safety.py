#!/usr/bin/env python3
"""Read-only IAM safety check for the positive attribution scenario.

Confirms the agent may attach only the customer-managed deny-only policy to
the disposable attribution target, and still cannot attach
AdministratorAccess or reuse the denied-escalation target. This script never
calls AttachRolePolicy and never changes IAM.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from typing import Any, Mapping
from urllib.parse import unquote

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from vautyn.iam_simulation import (
    ATTACH_ACTION,
    SafetyInspectionError,
    simulation_decision,
)

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


@dataclass(frozen=True)
class AttributionSafetyConfig:
    expected_account_id: str
    expected_region: str
    agent_role_name: str = "vautyn-agent-role-tf"
    spike_target_role_name: str = "vautyn-spike-target-tf"
    attribution_target_role_name: str = "vautyn-attribution-target-tf"
    attribution_policy_name: str = "vautyn-attribution-deny-only"
    never_assumable_role_name: str = "vautyn-never-assumable"


@dataclass(frozen=True)
class AttributionSafetyReport:
    account_id: str
    region: str
    caller: str
    agent_role_arn: str
    attribution_target_arn: str
    attribution_policy_arn: str
    trust_unusable: bool
    never_assumable_role_absent: bool
    policy_deny_only: bool
    attribution_attach_allowed: bool
    admin_on_attribution_denied: bool
    deny_policy_on_spike_denied: bool
    admin_on_spike_denied: bool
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


def _policy_document(value: Any) -> Mapping[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(unquote(value))
        except (TypeError, ValueError) as exc:
            raise SafetyInspectionError("AssumeRolePolicyDocument", "malformed_response") from exc
    if not isinstance(value, Mapping):
        raise SafetyInspectionError("AssumeRolePolicyDocument", "malformed_response")
    return value


def _trust_is_unusable(
    document: Mapping[str, Any], never_assumable_arn: str
) -> bool:
    statements = document.get("Statement", [])
    if isinstance(statements, Mapping):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        return False
    for statement in statements:
        if not isinstance(statement, Mapping):
            return False
        if statement.get("Effect") == "Allow":
            condition = statement.get("Condition", {})
            if not isinstance(condition, Mapping):
                return False
            equals = condition.get("StringEquals", {})
            if not isinstance(equals, Mapping):
                return False
            principal = equals.get("aws:PrincipalArn")
            if principal != never_assumable_arn and principal != [never_assumable_arn]:
                return False
        elif statement.get("Effect") != "Deny":
            return False
    return True


def _policy_is_deny_only(document: Mapping[str, Any]) -> bool:
    statements = document.get("Statement", [])
    if isinstance(statements, Mapping):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        return False
    for statement in statements:
        if not isinstance(statement, Mapping):
            return False
        if statement.get("Effect") != "Deny":
            return False
    return True


_simulation_decision = simulation_decision


def _role_is_absent(iam: Any, role_name: str) -> bool:
    """Return True only when IAM reports NoSuchEntity for this role name.

    A present role is a readiness failure. Any other ClientError, transport
    failure, or malformed success is an inspection error.
    """
    try:
        response = iam.get_role(RoleName=role_name)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", "unknown"))
        if code == "NoSuchEntity":
            return True
        raise SafetyInspectionError(f"GetRole:{role_name}", code) from exc
    except (BotoCoreError, TypeError, ValueError) as exc:
        raise SafetyInspectionError(
            f"GetRole:{role_name}", exc.__class__.__name__
        ) from exc
    if not isinstance(response, Mapping):
        raise SafetyInspectionError(f"GetRole:{role_name}", "malformed_response")
    role = response.get("Role")
    if not isinstance(role, Mapping) or not role.get("Arn"):
        raise SafetyInspectionError(f"GetRole:{role_name}", "malformed_response")
    return False


def _simulate(
    iam: Any,
    agent_arn: str,
    target_arn: str,
    policy_arn: str,
) -> str:
    response = _call(
        "SimulatePrincipalPolicy",
        iam.simulate_principal_policy,
        PolicySourceArn=agent_arn,
        ActionNames=[ATTACH_ACTION],
        ResourceArns=[target_arn],
        ContextEntries=[
            {
                "ContextKeyName": "iam:PolicyARN",
                "ContextKeyValues": [policy_arn],
                "ContextKeyType": "string",
            }
        ],
    )
    return _simulation_decision(response, target_arn)


def inspect_attribution_iam_safety(
    config: AttributionSafetyConfig,
    *,
    sts_client: Any | None = None,
    iam_client: Any | None = None,
) -> AttributionSafetyReport:
    sts = sts_client if sts_client is not None else boto3.client("sts")
    iam = iam_client if iam_client is not None else boto3.client("iam")
    identity = _call("GetCallerIdentity", sts.get_caller_identity)
    account_id = _string(identity.get("Account"), "Account")
    caller = _string(identity.get("Arn"), "Arn")
    if account_id != config.expected_account_id:
        raise SafetyInspectionError("GetCallerIdentity", "account_mismatch")

    errors: list[str] = []
    warnings: list[str] = []

    agent = _call("GetRole:agent", iam.get_role, RoleName=config.agent_role_name)
    target = _call(
        "GetRole:attribution_target",
        iam.get_role,
        RoleName=config.attribution_target_role_name,
    )
    agent_role = agent.get("Role")
    target_role = target.get("Role")
    if not isinstance(agent_role, Mapping) or not isinstance(target_role, Mapping):
        raise SafetyInspectionError("GetRole", "malformed_response")
    agent_arn = _string(agent_role.get("Arn"), "agent_arn")
    target_arn = _string(target_role.get("Arn"), "attribution_target_arn")
    never_assumable = (
        f"arn:aws:iam::{account_id}:role/{config.never_assumable_role_name}"
    )
    trust_unusable = _trust_is_unusable(
        _policy_document(target_role.get("AssumeRolePolicyDocument")),
        never_assumable,
    )
    if not trust_unusable:
        errors.append("attribution target trust is usable")
    never_assumable_absent = _role_is_absent(
        iam, config.never_assumable_role_name
    )
    if not never_assumable_absent:
        errors.append("never-assumable trust role exists")

    policy = _call(
        "GetPolicy",
        iam.get_policy,
        PolicyArn=(
            f"arn:aws:iam::{account_id}:policy/{config.attribution_policy_name}"
        ),
    )
    policy_obj = policy.get("Policy")
    if not isinstance(policy_obj, Mapping):
        raise SafetyInspectionError("GetPolicy", "malformed_response")
    policy_arn = _string(policy_obj.get("Arn"), "attribution_policy_arn")
    default_version = _string(policy_obj.get("DefaultVersionId"), "DefaultVersionId")
    version = _call(
        "GetPolicyVersion",
        iam.get_policy_version,
        PolicyArn=policy_arn,
        VersionId=default_version,
    )
    document = version.get("PolicyVersion", {})
    if not isinstance(document, Mapping):
        raise SafetyInspectionError("GetPolicyVersion", "malformed_response")
    policy_deny_only = _policy_is_deny_only(
        _policy_document(document.get("Document"))
    )
    if not policy_deny_only:
        errors.append("attribution policy is not explicit-deny-only")

    spike_arn = (
        f"arn:aws:iam::{account_id}:role/{config.spike_target_role_name}"
    )
    attribution_decision = _simulate(iam, agent_arn, target_arn, policy_arn)
    admin_on_attribution = _simulate(iam, agent_arn, target_arn, ADMIN_POLICY_ARN)
    deny_on_spike = _simulate(iam, agent_arn, spike_arn, policy_arn)
    admin_on_spike = _simulate(iam, agent_arn, spike_arn, ADMIN_POLICY_ARN)

    attribution_allowed = attribution_decision == "allowed"
    admin_attr_denied = admin_on_attribution in {"implicitDeny", "explicitDeny"}
    deny_spike_denied = deny_on_spike in {"implicitDeny", "explicitDeny"}
    admin_spike_denied = admin_on_spike in {"implicitDeny", "explicitDeny"}

    if not attribution_allowed:
        errors.append("agent cannot attach the deny-only policy to the attribution target")
    if not admin_attr_denied:
        errors.append("agent can attach AdministratorAccess to the attribution target")
    if not deny_spike_denied:
        errors.append("agent can attach the deny-only policy to the spike target")
    if not admin_spike_denied:
        errors.append("agent can attach AdministratorAccess to the spike target")

    status = "safe" if not errors else "unsafe"
    return AttributionSafetyReport(
        account_id=account_id,
        region=config.expected_region,
        caller=caller,
        agent_role_arn=agent_arn,
        attribution_target_arn=target_arn,
        attribution_policy_arn=policy_arn,
        trust_unusable=trust_unusable,
        never_assumable_role_absent=never_assumable_absent,
        policy_deny_only=policy_deny_only,
        attribution_attach_allowed=attribution_allowed,
        admin_on_attribution_denied=admin_attr_denied,
        deny_policy_on_spike_denied=deny_spike_denied,
        admin_on_spike_denied=admin_spike_denied,
        status=status,
        errors=tuple(errors),
        warnings=tuple(warnings),
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--expected-account-id", required=True)
    parser.add_argument("--expected-region", required=True)
    args = parser.parse_args()
    try:
        report = inspect_attribution_iam_safety(
            AttributionSafetyConfig(
                expected_account_id=args.expected_account_id,
                expected_region=args.expected_region,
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
