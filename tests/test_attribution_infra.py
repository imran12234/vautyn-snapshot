from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
ATTRIBUTION_TF = (ROOT / "infra" / "attribution_acceptance.tf").read_text()
IAM_TF = (ROOT / "infra" / "iam.tf").read_text()
VARIABLES_TF = (ROOT / "infra" / "variables.tf").read_text()
COLLECTOR_TF = (ROOT / "infra" / "collector.tf").read_text()
WORKER_TF = (ROOT / "infra" / "correlation_worker.tf").read_text()


def test_attribution_resources_are_disabled_by_default() -> None:
    variable = VARIABLES_TF.split(
        'variable "attribution_acceptance_enabled"', 1
    )[1]
    assert "default     = false" in variable
    assert "count = var.attribution_acceptance_enabled ? 1 : 0" in ATTRIBUTION_TF
    assert ATTRIBUTION_TF.count(
        "count = var.attribution_acceptance_enabled ? 1 : 0"
    ) >= 3


def test_attribution_does_not_enable_processing() -> None:
    assert "correlation_pipeline_enabled" not in ATTRIBUTION_TF
    assert "correlation_mapping_only_enabled" not in ATTRIBUTION_TF
    assert (
        "count = local.correlation_eventbridge_target_enabled ? 1 : 0" in WORKER_TF
    )
    assert "enabled          = local.correlation_mapping_enabled" in WORKER_TF
    assert (
        "correlation_eventbridge_target_enabled = var.correlation_pipeline_enabled"
        in WORKER_TF
    )


def test_attribution_target_trust_is_unusable() -> None:
    assert "vautyn-never-assumable" in ATTRIBUTION_TF or (
        "${var.project}-never-assumable" in ATTRIBUTION_TF
    )
    assert "aws:PrincipalArn" in ATTRIBUTION_TF
    assert "sts:AssumeRole" in ATTRIBUTION_TF
    assert "sts:SetSourceIdentity" not in ATTRIBUTION_TF


def test_attribution_policy_is_explicit_deny_only() -> None:
    policy = ATTRIBUTION_TF.split(
        'resource "aws_iam_policy" "attribution_deny_only"', 1
    )[1].split('data "aws_iam_policy_document" "agent_attribution_attach"', 1)[0]
    assert 'Effect' in policy and '"Deny"' in policy
    assert "Allow" not in policy
    assert "AdministratorAccess" not in policy


def test_agent_attach_permission_is_exact_role_and_policy() -> None:
    document = ATTRIBUTION_TF.split(
        'data "aws_iam_policy_document" "agent_attribution_attach"', 1
    )[1].split('resource "aws_iam_role_policy" "agent_attribution_attach"', 1)[0]
    assert 'actions = ["iam:AttachRolePolicy"]' in document
    assert "local.attribution_target_arn" in document
    assert "local.attribution_deny_policy_arn" in document
    assert "local.attribution_deny_policy_b_arn" in document
    assert "aws_iam_policy.attribution_deny_only_b[0].arn" not in document
    assert "depends_on =" not in document
    assert "iam:PolicyARN" in document
    assert "ArnEquals" in document
    assert '"*"' not in document
    assert "AdministratorAccess" not in document
    assert "aws_iam_role.spike_target" not in document
    role_policy = ATTRIBUTION_TF.split(
        'resource "aws_iam_role_policy" "agent_attribution_attach"', 1
    )[1].split("output ", 1)[0]
    assert "depends_on =" in role_policy
    assert "aws_iam_policy.attribution_deny_only_b" in role_policy
    assert "aws_iam_policy.attribution_deny_only," in role_policy
    assert "aws_iam_role.attribution_target" in role_policy
    assert "data.aws_iam_policy_document.agent_attribution_attach[0].json" in role_policy


def test_case_b_grant_depends_on_policy_b_without_deferring_the_document() -> None:
    document = ATTRIBUTION_TF.split(
        'data "aws_iam_policy_document" "agent_attribution_attach"', 1
    )[1].split('resource "aws_iam_role_policy" "agent_attribution_attach"', 1)[0]
    role_policy = ATTRIBUTION_TF.split(
        'resource "aws_iam_role_policy" "agent_attribution_attach"', 1
    )[1].split("output ", 1)[0]
    assert "depends_on =" not in document
    assert "aws_iam_policy.attribution_deny_only_b[0].arn" not in document
    assert "aws_iam_role.attribution_target[0].arn" not in document
    assert "local.attribution_target_arn" in document
    assert "local.attribution_deny_policy_arn" in document
    assert "local.attribution_deny_policy_b_arn" in document
    assert 'actions = ["iam:AttachRolePolicy"]' in document
    depends_on = role_policy.split("depends_on = [", 1)[1].split("]", 1)[0]
    assert "aws_iam_role.attribution_target" in depends_on
    assert "aws_iam_policy.attribution_deny_only," in depends_on or (
        "aws_iam_policy.attribution_deny_only\n" in depends_on
    )
    assert "aws_iam_policy.attribution_deny_only_b" in depends_on
    locals_block = ATTRIBUTION_TF.split("locals {", 1)[1].split("resource ", 1)[0]
    assert "attribution_target_arn" in locals_block
    assert "attribution_deny_policy_arn" in locals_block
    assert "attribution_deny_policy_b_arn" in locals_block
    assert "iam_arn_prefix" in locals_block
    assert "aws_iam_policy.attribution_deny_only_b[0].arn" not in document



def test_case_b_second_deny_only_policy_is_opt_in_and_safe() -> None:
    variable = VARIABLES_TF.split('variable "attribution_case_b_enabled"', 1)[1]
    assert "default     = false" in variable
    assert (
        "count = var.attribution_acceptance_enabled && var.attribution_case_b_enabled ? 1 : 0"
        in ATTRIBUTION_TF
    )
    policy = ATTRIBUTION_TF.split(
        'resource "aws_iam_policy" "attribution_deny_only_b"', 1
    )[1].split('data "aws_iam_policy_document" "agent_attribution_attach"', 1)[0]
    assert '"Deny"' in policy
    assert "Allow" not in policy
    assert "AdministratorAccess" not in policy
    document = ATTRIBUTION_TF.split(
        'data "aws_iam_policy_document" "agent_attribution_attach"', 1
    )[1].split('resource "aws_iam_role_policy" "agent_attribution_attach"', 1)[0]
    assert "local.attribution_deny_policy_b_arn" in document
    assert "aws_iam_policy.attribution_deny_only_b[0].arn" not in document
    assert "correlation_pipeline_enabled" not in ATTRIBUTION_TF
    assert "correlation_mapping_only_enabled" not in ATTRIBUTION_TF


def test_existing_denied_escalation_roles_remain_unrelated() -> None:
    assert 'resource "aws_iam_role" "spike_target"' in IAM_TF
    assert "iam:AttachRolePolicy" not in IAM_TF
    assert "iam:AttachRolePolicy" not in COLLECTOR_TF
    assert "AdministratorAccess" not in ATTRIBUTION_TF + IAM_TF
