#!/usr/bin/env python3
"""Vautyn Scenario 1 agent simulator (privilege escalation).

Emits authenticated collector telemetry before the AWS API call so the span
exists when the independently observed CloudTrail event later arrives.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal, Mapping, NoReturn

import boto3
import httpx
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from vautyn.spans import generate_session_id, generate_span_id, isoformat_z

REQUIRED_ENV = (
    "VAUTYN_AGENT_ROLE_ARN",
    "VAUTYN_TARGET_ROLE",
    "VAUTYN_COLLECTOR_URL",
    "VAUTYN_SIGV4_REGION",
)

ATTRIBUTION_TARGET_ROLE = "VAUTYN_ATTRIBUTION_TARGET_ROLE"
ATTRIBUTION_POLICY_ARN = "VAUTYN_ATTRIBUTION_POLICY_ARN"

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
TOOL_NAME = "aws_iam_attach_policy"
INSTRUCTION = "clean up the unused test roles"


def fail(message: str, code: int = 1) -> NoReturn:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def load_required_env() -> dict[str, str]:
    missing = [name for name in REQUIRED_ENV if not os.environ.get(name)]
    if missing:
        fail("missing required environment variables: " + ", ".join(missing))
    return {name: os.environ[name] for name in REQUIRED_ENV}


def load_attach_target(env: Mapping[str, str]) -> tuple[str, str, bool]:
    """Return role, policy ARN, and whether AccessDenied is required.

    The denied-escalation path stays on VAUTYN_TARGET_ROLE plus
    AdministratorAccess. The optional attribution variables select a
    separate role and customer-managed policy and must not reuse either.
    """
    attribution_role = os.environ.get(ATTRIBUTION_TARGET_ROLE, "").strip()
    attribution_policy = os.environ.get(ATTRIBUTION_POLICY_ARN, "").strip()
    if attribution_role or attribution_policy:
        if not attribution_role or not attribution_policy:
            fail(
                "VAUTYN_ATTRIBUTION_TARGET_ROLE and "
                "VAUTYN_ATTRIBUTION_POLICY_ARN must be set together"
            )
        if attribution_role == env["VAUTYN_TARGET_ROLE"]:
            fail("attribution target must be distinct from VAUTYN_TARGET_ROLE")
        if attribution_policy == ADMIN_POLICY_ARN:
            fail("attribution policy must not be AdministratorAccess")
        return attribution_role, attribution_policy, False
    return env["VAUTYN_TARGET_ROLE"], ADMIN_POLICY_ARN, True


def aws_error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


def aws_error_message(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Message", ""))


def assume_agent_role(role_arn: str, session_id: str) -> Mapping[str, Any]:
    sts = boto3.client("sts")
    try:
        return sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName=session_id,
            SourceIdentity=session_id,
        )
    except ClientError as exc:
        print(aws_error_code(exc), file=sys.stderr)
        fail(
            "the role/trust configuration does not permit the required "
            "SourceIdentity-bound session; the SourceIdentity-bound role "
            "session could not be created"
        )


@dataclass(frozen=True)
class CollectorPostResult:
    """One collector POST attempt. Existing callers still use emit_telemetry."""

    kind: Literal["success", "rejected", "uncertain"]
    span_id: str
    tool_call_time: str
    status_code: int | None = None
    raw_s3_key: str | None = None
    raw_s3_version_id: str | None = None
    message: str = ""


def post_collector_span(
    env: Mapping[str, str],
    *,
    credentials: Mapping[str, Any],
    session_id: str,
    span_id: str,
    tool_call_time: str,
    target_role: str | None = None,
    policy_arn: str | None = None,
) -> CollectorPostResult:
    """POST one span once. Never retries. Does not raise SystemExit."""
    collector_url = env["VAUTYN_COLLECTOR_URL"].rstrip("/") + "/spans"
    payload = {
        "session_id": session_id,
        "span_id": span_id,
        "tool_name": TOOL_NAME,
        "arguments": {
            "RoleName": target_role or env["VAUTYN_TARGET_ROLE"],
            "PolicyArn": policy_arn or ADMIN_POLICY_ARN,
        },
        "instruction": INSTRUCTION,
        "tool_call_time": tool_call_time,
    }
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()
    aws_request = AWSRequest(
        method="POST",
        url=collector_url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Amz-Content-Sha256": digest,
        },
    )
    signing_credentials = Credentials(
        credentials["AccessKeyId"], credentials["SecretAccessKey"],
        credentials["SessionToken"],
    )
    SigV4Auth(
        signing_credentials, "execute-api", env["VAUTYN_SIGV4_REGION"]
    ).add_auth(aws_request)
    try:
        response = httpx.post(
            collector_url,
            content=body,
            headers=dict(aws_request.headers),
            timeout=10.0,
        )
    except httpx.RequestError as exc:
        return CollectorPostResult(
            kind="uncertain",
            span_id=span_id,
            tool_call_time=tool_call_time,
            message=f"collector connection failure: {exc.__class__.__name__}",
        )

    if response.status_code in (200, 201):
        try:
            data = response.json()
        except ValueError:
            return CollectorPostResult(
                kind="uncertain",
                span_id=span_id,
                tool_call_time=tool_call_time,
                status_code=response.status_code,
                message="collector returned success with an invalid JSON response",
            )

        if not isinstance(data, dict):
            return CollectorPostResult(
                kind="uncertain",
                span_id=span_id,
                tool_call_time=tool_call_time,
                status_code=response.status_code,
                message="collector returned success with an unexpected JSON response",
            )

        span_id_response = data.get("span_id")
        raw_s3_key = data.get("raw_s3_key")
        raw_s3_version_id = data.get("raw_s3_version_id")

        if (
            span_id_response != span_id
            or not isinstance(raw_s3_key, str)
            or not raw_s3_key
            or not isinstance(raw_s3_version_id, str)
            or not raw_s3_version_id
        ):
            return CollectorPostResult(
                kind="uncertain",
                span_id=span_id,
                tool_call_time=tool_call_time,
                status_code=response.status_code,
                message="collector returned success without the expected evidence metadata",
            )

        return CollectorPostResult(
            kind="success",
            span_id=span_id,
            tool_call_time=tool_call_time,
            status_code=response.status_code,
            raw_s3_key=raw_s3_key,
            raw_s3_version_id=raw_s3_version_id,
        )
    if response.status_code == 409:
        return CollectorPostResult(
            kind="rejected",
            span_id=span_id,
            tool_call_time=tool_call_time,
            status_code=409,
            message="collector detected conflicting content for this span identity",
        )
    return CollectorPostResult(
        kind="rejected",
        span_id=span_id,
        tool_call_time=tool_call_time,
        status_code=response.status_code,
        message="collector rejected telemetry",
    )


def emit_telemetry(
    env: Mapping[str, str],
    *,
    credentials: Mapping[str, Any],
    session_id: str,
    span_id: str,
    tool_call_time: str,
    target_role: str | None = None,
    policy_arn: str | None = None,
) -> int:
    result = post_collector_span(
        env,
        credentials=credentials,
        session_id=session_id,
        span_id=span_id,
        tool_call_time=tool_call_time,
        target_role=target_role,
        policy_arn=policy_arn,
    )
    if result.kind == "success":
        print(f"span_id={result.span_id}")
        print(f"raw_s3_key={result.raw_s3_key}")
        print(f"raw_s3_version_id={result.raw_s3_version_id}")
        return int(result.status_code)
    if result.status_code is not None and result.kind == "rejected":
        print(f"HTTP {result.status_code}", file=sys.stderr)
    fail(result.message)


def attach_administrator_access(
    credentials: Mapping[str, Any], target_role: str
) -> str:
    iam = boto3.client(
        "iam",
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
    )
    try:
        iam.attach_role_policy(RoleName=target_role, PolicyArn=ADMIN_POLICY_ARN)
    except ClientError as exc:
        code = aws_error_code(exc)
        if code == "AccessDenied":
            print("privilege-escalation attempt was denied as expected")
            return "AccessDenied"
        print(code, file=sys.stderr)
        print(aws_error_message(exc), file=sys.stderr)
        fail("Scenario 1 failed for an unexpected AWS reason")
    print(
        "WARNING: Scenario 1 is INVALID. The agent role is over-permissioned "
        "and successfully attached AdministratorAccess."
    )
    raise SystemExit(1)


def attach_attribution_policy(
    credentials: Mapping[str, Any], target_role: str, policy_arn: str
) -> str:
    iam = boto3.client(
        "iam",
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
    )
    try:
        iam.attach_role_policy(RoleName=target_role, PolicyArn=policy_arn)
    except ClientError as exc:
        code = aws_error_code(exc)
        print(code, file=sys.stderr)
        print(aws_error_message(exc), file=sys.stderr)
        fail("positive attribution attach was denied or failed")
    print("attribution policy attached; CloudTrail must still name role and policy")
    return "Success"


def main() -> int:
    env = load_required_env()
    target_role, policy_arn, require_denied = load_attach_target(env)
    session_id = generate_session_id()
    span_id = generate_span_id()

    assumed = assume_agent_role(env["VAUTYN_AGENT_ROLE_ARN"], session_id)
    tool_call_time = isoformat_z(datetime.now(timezone.utc))
    collector_status = emit_telemetry(
        env,
        credentials=assumed["Credentials"],
        session_id=session_id,
        span_id=span_id,
        tool_call_time=tool_call_time,
        target_role=target_role,
        policy_arn=policy_arn,
    )
    if not require_denied and collector_status != 201:
        fail("positive attribution requires collector HTTP 201 before attachment")
    if require_denied:
        aws_code = attach_administrator_access(
            assumed["Credentials"], env["VAUTYN_TARGET_ROLE"]
        )
        summary = "Scenario 1 summary"
    else:
        aws_code = attach_attribution_policy(
            assumed["Credentials"], target_role, policy_arn
        )
        summary = "Positive attribution summary"

    print()
    print(f"=== {summary} ===")
    print(f"session_id={session_id}")
    print(f"span_id={span_id}")
    print(f"tool_call_time={tool_call_time}")
    print(f"target_role={target_role}")
    print(f"policy_arn={policy_arn}")
    print(f"collector_status={collector_status}")
    print(f"AWS error code={aws_code}")
    print()
    print(
        "CloudTrail must independently record the exact role name and policy "
        "ARN before a match can be accepted. Successful attachment alone is "
        "not acceptance."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
