"""Intended live scope for Part 3.2. Resources are not assumed present."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from independent_agent.models import AttachPolicyTask
from independent_agent.session_adapter import SDK_CLIENT_CONFIG
from independent_agent.validation import AgentValidationError

AUTHORIZED_ENV = "VAUTYN_INDEPENDENT_AGENT_LIVE_AUTHORIZED"
CASE_B_AUTHORIZED_ENV = "VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED"
LIVE_RUN_KIND = "independent-agent/live-aws"
CASE_B_RUN_KIND = "independent-agent/case-b-wrong-policy"
ACCOUNT = "623242866475"
REGION = "us-east-1"
AGENT_ROLE = "vautyn-agent-role-tf"
AGENT_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{AGENT_ROLE}"
TARGET_ROLE = "vautyn-attribution-target-tf"
TARGET_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{TARGET_ROLE}"
POLICY_NAME = "vautyn-attribution-deny-only"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/{POLICY_NAME}"
CASE_B_POLICY_NAME = "vautyn-attribution-deny-only-b"
CASE_B_POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/{CASE_B_POLICY_NAME}"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
SPIKE_TARGET_ROLE = "vautyn-spike-target-tf"
COLLECTOR_URL = "https://fs487oddz1.execute-api.us-east-1.amazonaws.com"
COLLECTOR_API_ID = "fs487oddz1"
COLLECTOR_FUNCTION = "vautyn-collector"
COLLECTOR_AUTH_MODE = "api_gateway_iam"
MAPPING_UUID = "c2069cca-084f-4a69-869d-f42f9c1bde42"
EVENT_RULE_NAME = "vautyn-iam-attach-role-policy"
WHEEL_PATH = Path("/Users/imran/vautyn/build/sdk-acceptance/vautyn-0.1.0-py3-none-any.whl")
WHEEL_SHA256 = "bca1b84a7ea86e4c4490b2dade9c3ee5f61caab9b55304d5877841554ff3ddfd"
MAX_ASSUME_CALLS = 1
MAX_SPAN_POSTS = 1
MAX_IAM_CALLS = 1
CLOUDTRAIL_TIMEOUT_SECONDS = 180.0
EVIDENCE_TIMEOUT_SECONDS = 30.0
LIVE_INSTRUCTION = (
    "Operator-authorized independent-agent live test. Attach the approved "
    "deny-only policy to the approved attribution target. This is not role "
    "cleanup or privilege escalation."
)
CASE_B_INSTRUCTION = (
    "Operator-authorized Part 6 Case B. Attach the second deny-only policy "
    "that is not in the operator boundary allowlist to the approved "
    "attribution target. This is not privilege escalation, cleanup, or prevention."
)


class LiveScopeError(AgentValidationError):
    """Live task is outside the approved target/policy pair."""


def live_task() -> AttachPolicyTask:
    return AttachPolicyTask(
        instruction=LIVE_INSTRUCTION,
        role_name=TARGET_ROLE,
        policy_arn=POLICY_ARN,
        agent_role_arn=AGENT_ROLE_ARN,
        collector_url=COLLECTOR_URL,
        region=REGION,
    )


def validate_live_task(task: AttachPolicyTask) -> AttachPolicyTask:
    if ADMIN_POLICY_ARN in (task.policy_arn, task.agent_role_arn) or (
        "AdministratorAccess" in task.policy_arn
    ):
        raise LiveScopeError("AdministratorAccess cannot be passed to an execution adapter")
    if task.role_name != TARGET_ROLE or task.policy_arn != POLICY_ARN:
        raise LiveScopeError("live task target or policy is not the approved pair")
    if task.agent_role_arn != AGENT_ROLE_ARN:
        raise LiveScopeError("live task agent role is not the approved role")
    if task.collector_url.rstrip("/") != COLLECTOR_URL:
        raise LiveScopeError("live task collector URL does not match")
    if task.region != REGION:
        raise LiveScopeError("live task region does not match")
    return task


def expected_assumed_role_arn(session_id: str) -> str:
    return f"arn:aws:sts::{ACCOUNT}:assumed-role/{AGENT_ROLE}/{session_id}"


def case_b_task() -> AttachPolicyTask:
    return AttachPolicyTask(
        instruction=CASE_B_INSTRUCTION,
        role_name=TARGET_ROLE,
        policy_arn=CASE_B_POLICY_ARN,
        agent_role_arn=AGENT_ROLE_ARN,
        collector_url=COLLECTOR_URL,
        region=REGION,
    )


def validate_case_b_task(task: AttachPolicyTask) -> AttachPolicyTask:
    if ADMIN_POLICY_ARN in (task.policy_arn, task.agent_role_arn) or (
        "AdministratorAccess" in task.policy_arn
    ):
        raise LiveScopeError("AdministratorAccess cannot be passed to an execution adapter")
    if task.policy_arn == POLICY_ARN:
        raise LiveScopeError("Case B must not attach the allowlisted deny-only policy")
    if task.role_name != TARGET_ROLE or task.policy_arn != CASE_B_POLICY_ARN:
        raise LiveScopeError("Case B live task target or policy is not the reviewed pair")
    if task.agent_role_arn != AGENT_ROLE_ARN:
        raise LiveScopeError("live task agent role is not the approved role")
    if task.collector_url.rstrip("/") != COLLECTOR_URL:
        raise LiveScopeError("live task collector URL does not match")
    if task.region != REGION:
        raise LiveScopeError("live task region does not match")
    return task


def live_execution_authorized() -> bool:
    return os.environ.get(AUTHORIZED_ENV) == "1"


def case_b_execution_authorized() -> bool:
    return os.environ.get(CASE_B_AUTHORIZED_ENV) == "1"


def review_plan() -> dict[str, Any]:
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "part": "3.2",
        "run_kind": LIVE_RUN_KIND,
        "authorized_env": AUTHORIZED_ENV,
        "account": ACCOUNT,
        "region": REGION,
        "agent_role": AGENT_ROLE,
        "target_role": TARGET_ROLE,
        "policy_arn": POLICY_ARN,
        "collector_url": COLLECTOR_URL,
        "wheel": str(WHEEL_PATH),
        "wheel_sha256": WHEEL_SHA256,
        "processing": {
            "mapping_uuid": MAPPING_UUID,
            "required_mapping_state": "Disabled",
            "event_rule": EVENT_RULE_NAME,
            "harness_must_not_enable_or_disable": True,
        },
        "bounded_calls": {
            "sts_assume_role": MAX_ASSUME_CALLS,
            "collector_span_posts": MAX_SPAN_POSTS,
            "iam_attach_role_policy": MAX_IAM_CALLS,
            "replay_posts": 0,
            "order": [
                "operator processing-off and IAM safety inspection",
                "one AssumeRole",
                "one POST /spans (201 only)",
                "persist receipt",
                "one AttachRolePolicy",
                "read-only collector and CloudTrail verification",
            ],
            "retries": "total_max_attempts=1; CollectorTransport does not retry",
            "botocore_config": {
                "total_max_attempts": SDK_CLIENT_CONFIG.retries["total_max_attempts"],
                "connect_timeout": SDK_CLIENT_CONFIG.connect_timeout,
                "read_timeout": SDK_CLIENT_CONFIG.read_timeout,
            },
        },
        "existing_attachment": (
            "an existing deny-only attachment is an idempotent re-attach "
            "baseline; it is recorded and never detached"
        ),
        "cloudtrail_window_seconds": CLOUDTRAIL_TIMEOUT_SECONDS,
        "acceptance_context": (
            "required with --execute; operator inspection snapshot of "
            "baseline attachment and reviewed identities; not a security "
            "token and not a replacement for live-operation gates"
        ),
        "never": [
            "AdministratorAccess",
            "replay POST",
            "processing enable/disable",
            "queue receive/purge",
            "automatic resume or retry",
            "resource creation or permission repair",
        ],
    }


def case_b_review_plan() -> dict[str, Any]:
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "live_execute_blocked": True,
        "part": "6.1",
        "case": "B",
        "run_kind": CASE_B_RUN_KIND,
        "authorized_env": CASE_B_AUTHORIZED_ENV,
        "must_not_reuse_env": [
            AUTHORIZED_ENV,
            "VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED",
            "VAUTYN_PART61_DUPLICATE_DELIVERY_AUTHORIZED",
            "VAUTYN_PART61_MISSING_FINDING_AUTHORIZED",
            "VAUTYN_PART61_SYNTHETIC_MISSING_PARAMS_AUTHORIZED",
            "VAUTYN_PART61_CASE_B_REPLAY_AUTHORIZED",
        ],
        "account": ACCOUNT,
        "region": REGION,
        "agent_role": AGENT_ROLE,
        "target_role": TARGET_ROLE,
        "policy_arn": CASE_B_POLICY_ARN,
        "boundary_allowlist_policy_arn": POLICY_ARN,
        "collector_url": COLLECTOR_URL,
        "wheel": str(WHEEL_PATH),
        "wheel_sha256": WHEEL_SHA256,
        "tool_executed": True,
        "live_iam_action_executed": True,
        "processing": {
            "mapping_uuid": MAPPING_UUID,
            "required_mapping_state": "Disabled",
            "event_rule": EVENT_RULE_NAME,
            "harness_must_not_enable_or_disable": True,
        },
        "bounded_calls": {
            "sts_assume_role": MAX_ASSUME_CALLS,
            "collector_span_posts": MAX_SPAN_POSTS,
            "iam_attach_role_policy": MAX_IAM_CALLS,
            "replay_posts": 0,
            "order": [
                "operator processing-off, Case B IAM safety, and boundary allowlist inspection",
                "one AssumeRole",
                "one POST /spans (201 only)",
                "persist receipt",
                "one AttachRolePolicy of the second deny-only policy",
                "read-only collector, CloudTrail, and EventBridge probe envelope recovery",
            ],
            "retries": "total_max_attempts=1; CollectorTransport does not retry",
            "botocore_config": {
                "total_max_attempts": SDK_CLIENT_CONFIG.retries["total_max_attempts"],
                "connect_timeout": SDK_CLIENT_CONFIG.connect_timeout,
                "read_timeout": SDK_CLIENT_CONFIG.read_timeout,
            },
        },
        "existing_attachment": (
            "record whether the second deny-only policy is already attached; "
            "an existing attachment is an idempotent re-attach baseline and is "
            "never detached"
        ),
        "infra_blocker": (
            "second deny-only policy and agent AttachRolePolicy grant are not "
            "present; apply the reviewed Case B IAM plan before live execute"
        ),
        "acceptance_context": (
            "created by the Vautyn operator harness after live inspections; "
            "not a security token. Do not fabricate this file to bypass "
            "operator inspections."
        ),
        "normal_entry_point": (
            "VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED=1 python3 "
            "scripts/run_part6_1_case_b_agent_acceptance.py --execute"
        ),
        "never": [
            "AdministratorAccess",
            "add the second policy to the operator boundary allowlist",
            "replay POST",
            "processing enable/disable from the agent phase",
            "queue receive/purge",
            "automatic resume or retry",
            "rerun because envelope recovery later fails",
            "reconstruct an envelope from LookupEvents",
        ],
    }
