from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from botocore.exceptions import BotoCoreError, ClientError

from scripts.verify_attribution_iam_safety import (
    ADMIN_POLICY_ARN,
    AttributionSafetyConfig,
    SafetyInspectionError,
    _policy_is_deny_only,
    _trust_is_unusable,
    inspect_attribution_iam_safety,
)

ACCOUNT = "123456789012"
AGENT_ARN = f"arn:aws:iam::{ACCOUNT}:role/vautyn-agent-role-tf"
TARGET_ARN = f"arn:aws:iam::{ACCOUNT}:role/vautyn-attribution-target-tf"
SPIKE_ARN = f"arn:aws:iam::{ACCOUNT}:role/vautyn-spike-target-tf"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/vautyn-attribution-deny-only"
NEVER = f"arn:aws:iam::{ACCOUNT}:role/vautyn-never-assumable"
DENY_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
}
TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:PrincipalArn": NEVER}},
        }
    ],
}


def config() -> AttributionSafetyConfig:
    return AttributionSafetyConfig(
        expected_account_id=ACCOUNT, expected_region="us-east-1"
    )


def sts_client(account: str = ACCOUNT) -> MagicMock:
    sts = MagicMock()
    sts.get_caller_identity.return_value = {
        "Account": account,
        "Arn": f"arn:aws:iam::{account}:user/demo",
    }
    return sts


def client_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "redacted"}}, "GetRole")


def iam_client(
    *,
    attribution_decision: str = "allowed",
    admin_attribution_decision: str = "implicitDeny",
    deny_spike_decision: str = "implicitDeny",
    admin_spike_decision: str = "implicitDeny",
    trust: dict | None = None,
    policy_document: dict | None = None,
    never_assumable: object = "absent",
    simulation_shape: str = "legacy",
) -> MagicMock:
    iam = MagicMock()
    roles = {
        "vautyn-agent-role-tf": {
            "Role": {"Arn": AGENT_ARN, "AssumeRolePolicyDocument": {}}
        },
        "vautyn-attribution-target-tf": {
            "Role": {
                "Arn": TARGET_ARN,
                "AssumeRolePolicyDocument": trust or TRUST,
            }
        },
    }

    def get_role(**kwargs):
        name = kwargs["RoleName"]
        if name == "vautyn-never-assumable":
            if never_assumable == "absent":
                raise client_error("NoSuchEntity")
            if never_assumable == "exists":
                return {"Role": {"Arn": NEVER}}
            if never_assumable == "malformed":
                return {"Role": "not-a-mapping"}
            if isinstance(never_assumable, Exception):
                raise never_assumable
            raise AssertionError(never_assumable)
        if name not in roles:
            raise client_error("NoSuchEntity")
        return roles[name]

    iam.get_role.side_effect = get_role
    iam.get_policy.return_value = {
        "Policy": {"Arn": POLICY_ARN, "DefaultVersionId": "v1"}
    }
    iam.get_policy_version.return_value = {
        "PolicyVersion": {"Document": policy_document or DENY_ONLY}
    }
    decisions = {
        (TARGET_ARN, POLICY_ARN): attribution_decision,
        (TARGET_ARN, ADMIN_POLICY_ARN): admin_attribution_decision,
        (SPIKE_ARN, POLICY_ARN): deny_spike_decision,
        (SPIKE_ARN, ADMIN_POLICY_ARN): admin_spike_decision,
    }

    def simulate(**kwargs):
        resource = kwargs["ResourceArns"][0]
        policy = kwargs["ContextEntries"][0]["ContextKeyValues"][0]
        decision = decisions[(resource, policy)]
        result = {
            "EvalActionName": "iam:AttachRolePolicy",
            "EvalDecision": decision,
            "MissingContextValues": [],
        }
        if simulation_shape == "resource_specific":
            result["ResourceSpecificResults"] = [{
                "EvalResourceName": resource,
                "EvalResourceDecision": decision,
                "MissingContextValues": [],
            }]
        else:
            result["EvalResourceName"] = resource
        return {"EvaluationResults": [result]}

    iam.simulate_principal_policy.side_effect = simulate
    return iam


def test_unusable_trust_and_deny_only_policy_helpers() -> None:
    assert _trust_is_unusable(TRUST, NEVER) is True
    assert _trust_is_unusable(
        {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole"}]},
        NEVER,
    ) is False
    assert _policy_is_deny_only(DENY_ONLY) is True
    assert _policy_is_deny_only(
        {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    ) is False


def test_safe_attribution_permissions_pass() -> None:
    report = inspect_attribution_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(),
    )
    assert report.status == "safe"
    assert report.errors == ()
    assert report.trust_unusable is True
    assert report.never_assumable_role_absent is True
    assert report.policy_deny_only is True
    assert report.attribution_attach_allowed is True
    assert report.admin_on_attribution_denied is True
    assert report.deny_policy_on_spike_denied is True
    assert report.admin_on_spike_denied is True


def test_current_resource_specific_simulation_is_accepted() -> None:
    report = inspect_attribution_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(simulation_shape="resource_specific"),
    )
    assert report.status == "safe"
    assert report.attribution_attach_allowed is True


def test_admin_on_attribution_target_is_unsafe() -> None:
    report = inspect_attribution_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(admin_attribution_decision="allowed"),
    )
    assert report.status == "unsafe"
    assert any("AdministratorAccess" in error for error in report.errors)


def test_usable_trust_is_unsafe() -> None:
    report = inspect_attribution_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(
            trust={"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole"}]}
        ),
    )
    assert report.status == "unsafe"
    assert any("trust is usable" in error for error in report.errors)


def test_existing_never_assumable_role_blocks_readiness() -> None:
    report = inspect_attribution_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(never_assumable="exists"),
    )
    assert report.status == "unsafe"
    assert report.never_assumable_role_absent is False
    assert any("never-assumable" in error for error in report.errors)


@pytest.mark.parametrize(
    "failure",
    [
        client_error("AccessDenied"),
        client_error("Throttling"),
        client_error("NoSuchEntityException"),
        BotoCoreError(),
    ],
)
def test_never_assumable_lookup_failure_is_inspection_error(failure: Exception) -> None:
    iam = iam_client(never_assumable=failure)
    with pytest.raises(SafetyInspectionError) as raised:
        inspect_attribution_iam_safety(
            config(), sts_client=sts_client(), iam_client=iam
        )
    assert raised.value.operation == "GetRole:vautyn-never-assumable"
    assert raised.value.category in {
        "AccessDenied",
        "Throttling",
        "NoSuchEntityException",
        "BotoCoreError",
    }


def test_malformed_never_assumable_success_is_inspection_error() -> None:
    iam = iam_client(never_assumable="malformed")
    with pytest.raises(SafetyInspectionError) as raised:
        inspect_attribution_iam_safety(
            config(), sts_client=sts_client(), iam_client=iam
        )
    assert raised.value.category == "malformed_response"


@pytest.mark.parametrize("field,value", [
    ("EvalActionName", "iam:PutRolePolicy"),
    ("EvalResourceName", ADMIN_POLICY_ARN),
    ("EvalDecision", "unknown"),
    ("MissingContextValues", ["iam:PolicyARN"]),
    ("MissingContextValues", None),
    ("ResourceSpecificResults", []),
    ("ResourceSpecificResults", [{
        "EvalResourceName": TARGET_ARN, "EvalResourceDecision": "implicitDeny",
    }]),
    ("ResourceSpecificResults", [{
        "EvalResourceName": TARGET_ARN, "EvalResourceDecision": "implicitDeny",
        "MissingContextValues": [],
    }]),
])
def test_incomplete_or_mismatched_evaluation_is_not_safe(field, value) -> None:
    iam = iam_client()

    def simulate(**kwargs):
        resource = kwargs["ResourceArns"][0]
        result = {
            "EvalActionName": "iam:AttachRolePolicy",
            "EvalResourceName": resource,
            "EvalDecision": "allowed" if resource == TARGET_ARN else "implicitDeny",
            "MissingContextValues": [],
        }
        result[field] = value
        return {"EvaluationResults": [result]}

    iam.simulate_principal_policy.side_effect = simulate
    with pytest.raises(SafetyInspectionError, match="incomplete_evaluation"):
        inspect_attribution_iam_safety(
            config(), sts_client=sts_client(), iam_client=iam
        )


@pytest.mark.parametrize("response", [
    {"EvaluationResults": []},
    {"EvaluationResults": [{}, {}]},
    {"EvaluationResults": [{"EvalDecision": "allowed"}]},
    {"IsTruncated": True, "EvaluationResults": []},
])
def test_incomplete_simulation_response_is_not_safe(response) -> None:
    iam = iam_client()
    iam.simulate_principal_policy.side_effect = None
    iam.simulate_principal_policy.return_value = response
    with pytest.raises(SafetyInspectionError):
        inspect_attribution_iam_safety(
            config(), sts_client=sts_client(), iam_client=iam
        )
