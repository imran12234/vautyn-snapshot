from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from scripts.verify_scenario1_iam_safety import (
    ADMIN_POLICY_ARN,
    SafetyConfig,
    SafetyInspectionError,
    inspect_iam_safety,
)

ACCOUNT = "123456789012"
AGENT_ARN = f"arn:aws:iam::{ACCOUNT}:role/vautyn-agent-role-tf"
TARGET_ARN = f"arn:aws:iam::{ACCOUNT}:role/vautyn-spike-target-tf"
TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
            "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
        }
    ],
}


def config() -> SafetyConfig:
    return SafetyConfig(expected_account_id=ACCOUNT, expected_region="us-east-1")


def iam_client(
    *,
    attach_decision: str = "implicitDeny",
    agent_attached: list[str] | None = None,
    target_attached: list[str] | None = None,
    agent_inline: list[str] | None = None,
    target_inline: list[str] | None = None,
    trust: dict | str = TRUST,
) -> MagicMock:
    iam = MagicMock()
    iam.get_role.side_effect = [
        {"Role": {"Arn": AGENT_ARN, "AssumeRolePolicyDocument": trust}},
        {"Role": {"Arn": TARGET_ARN, "AssumeRolePolicyDocument": {}}},
    ]
    attached = {
        "vautyn-agent-role-tf": agent_attached or [],
        "vautyn-spike-target-tf": target_attached or [],
    }
    inline = {
        "vautyn-agent-role-tf": agent_inline or [],
        "vautyn-spike-target-tf": target_inline or [],
    }

    def list_attached(**kwargs):
        role = kwargs["RoleName"]
        return {
            "AttachedPolicies": [
                {"PolicyArn": arn, "PolicyName": arn.rsplit("/", 1)[-1]}
                for arn in attached[role]
            ]
        }

    def list_inline(**kwargs):
        return {"PolicyNames": inline[kwargs["RoleName"]]}

    iam.list_attached_role_policies.side_effect = list_attached
    iam.list_role_policies.side_effect = list_inline
    iam.simulate_principal_policy.return_value = {
        "EvaluationResults": [{
            "EvalActionName": "iam:AttachRolePolicy",
            "EvalResourceName": TARGET_ARN,
            "EvalDecision": attach_decision,
            "MissingContextValues": [],
        }]
    }
    return iam


def sts_client(account: str = ACCOUNT) -> MagicMock:
    sts = MagicMock()
    sts.get_caller_identity.return_value = {
        "Account": account,
        "Arn": f"arn:aws:iam::{account}:user/demo",
    }
    return sts


def test_safe_roles_pass_read_only_denial_check() -> None:
    report = inspect_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(),
    )
    assert report.status == "safe"
    assert report.errors == ()
    assert report.agent_trust_allows_source_identity is True
    assert report.agent_attached_admin_access is False
    assert report.target_attached_admin_access is False
    assert report.attach_simulation_decision == "implicitDeny"


def test_allowed_attach_is_unsafe() -> None:
    report = inspect_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(attach_decision="allowed"),
    )
    assert report.status == "unsafe"
    assert "allowed to attach AdministratorAccess" in report.errors[0]


def test_target_admin_attachment_is_unsafe() -> None:
    report = inspect_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(target_attached=[ADMIN_POLICY_ARN]),
    )
    assert report.status == "unsafe"
    assert report.target_attached_admin_access is True


def test_missing_source_identity_trust_is_unsafe() -> None:
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
            }
        ],
    }
    report = inspect_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(trust=trust),
    )
    assert report.status == "unsafe"
    assert any("SetSourceIdentity" in error for error in report.errors)


def test_inline_policies_are_warnings_not_automatic_failures() -> None:
    report = inspect_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(agent_inline=["custom"]),
    )
    assert report.status == "safe"
    assert report.warnings


def test_account_mismatch_is_unsafe() -> None:
    report = inspect_iam_safety(
        config(),
        sts_client=sts_client(account="999999999999"),
        iam_client=iam_client(),
    )
    assert report.status == "unsafe"
    assert any("account" in error for error in report.errors)


def test_missing_role_is_an_inspection_error() -> None:
    iam = iam_client()
    iam.get_role.side_effect = ClientError(
        {"Error": {"Code": "NoSuchEntity", "Message": "redacted"}},
        "GetRole",
    )
    with pytest.raises(SafetyInspectionError) as exc:
        inspect_iam_safety(config(), sts_client=sts_client(), iam_client=iam)
    assert exc.value.category == "NoSuchEntity"


def test_string_trust_document_is_accepted() -> None:
    report = inspect_iam_safety(
        config(),
        sts_client=sts_client(),
        iam_client=iam_client(trust=json.dumps(TRUST)),
    )
    assert report.status == "safe"
    assert report.agent_trust_allows_source_identity is True


def test_role_specific_allow_cannot_be_reported_safe() -> None:
    iam = iam_client()

    def simulate(**kwargs):
        assert kwargs["PolicySourceArn"] == AGENT_ARN
        assert kwargs["ActionNames"] == ["iam:AttachRolePolicy"]
        assert kwargs["ContextEntries"] == [{
            "ContextKeyName": "iam:PolicyARN",
            "ContextKeyValues": [ADMIN_POLICY_ARN],
            "ContextKeyType": "string",
        }]
        resource = kwargs["ResourceArns"][0]
        return {"EvaluationResults": [{
            "EvalActionName": "iam:AttachRolePolicy",
            "EvalResourceName": resource,
            "EvalDecision": "allowed" if resource == TARGET_ARN else "implicitDeny",
        }]}

    iam.simulate_principal_policy.side_effect = simulate
    report = inspect_iam_safety(config(), sts_client=sts_client(), iam_client=iam)
    assert report.status == "unsafe"
    assert report.attach_simulation_decision == "allowed"


@pytest.mark.parametrize("field,value", [
    ("EvalActionName", "iam:PutRolePolicy"),
    ("EvalResourceName", ADMIN_POLICY_ARN),
    ("EvalDecision", "unknown"),
    ("MissingContextValues", ["aws:PrincipalTag/team"]),
    ("MissingContextValues", None),
    ("ResourceSpecificResults", []),
    ("ResourceSpecificResults", [{
        "EvalResourceName": TARGET_ARN, "EvalResourceDecision": "allowed",
    }]),
    ("ResourceSpecificResults", [{
        "EvalResourceName": TARGET_ARN, "EvalResourceDecision": "implicitDeny",
        "MissingContextValues": ["aws:SourceIp"],
    }]),
])
def test_incomplete_or_mismatched_evaluation_is_not_safe(field, value) -> None:
    iam = iam_client()
    iam.simulate_principal_policy.return_value["EvaluationResults"][0][field] = value
    with pytest.raises(SafetyInspectionError, match="incomplete_evaluation"):
        inspect_iam_safety(config(), sts_client=sts_client(), iam_client=iam)


@pytest.mark.parametrize("response", [
    {"EvaluationResults": []},
    {"EvaluationResults": [{}, {}]},
    {"EvaluationResults": [{"EvalDecision": "implicitDeny"}]},
    {"IsTruncated": True, "EvaluationResults": []},
])
def test_incomplete_simulation_response_is_not_safe(response) -> None:
    iam = iam_client()
    iam.simulate_principal_policy.return_value = response
    with pytest.raises(SafetyInspectionError):
        inspect_iam_safety(config(), sts_client=sts_client(), iam_client=iam)


def test_resource_specific_simulation_response_is_supported() -> None:
    iam = iam_client()
    result = iam.simulate_principal_policy.return_value["EvaluationResults"][0]
    del result["EvalResourceName"]
    result["ResourceSpecificResults"] = [{
        "EvalResourceName": TARGET_ARN, "EvalResourceDecision": "implicitDeny",
        "MissingContextValues": [],
    }]
    assert inspect_iam_safety(
        config(), sts_client=sts_client(), iam_client=iam,
    ).status == "safe"
