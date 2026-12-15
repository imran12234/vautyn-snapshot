"""Explicit STS identity binding for an SDK telemetry session."""

from __future__ import annotations

import re
from typing import Any

import boto3

from vautyn.sdk import SdkError
from vautyn.spans import validate_session_id

_ROLE_ARN = re.compile(r"^arn:([a-z0-9-]+):iam::([0-9]{12}):role/(.+)$")


class IdentityError(SdkError):
    """Local identity input or STS response was unusable."""


def assume_role_session(
    session_id: str,
    role_arn: str,
    *,
    region_name: str | None = None,
    sts_client: Any | None = None,
) -> boto3.Session:
    """Invoke STS and return a boto3 session bound to the Vautyn ID.

    The caller's AWS credential chain or supplied STS client must be allowed
    both sts:AssumeRole and sts:SetSourceIdentity for the target role.
    Temporary credentials are kept in memory and never included in errors.
    The returned session holds these credentials until they expire; it does
    not refresh them automatically.
    """
    if not isinstance(session_id, str):
        raise IdentityError("session_id: must be a string")
    try:
        validate_session_id(session_id)
    except ValueError as exc:
        raise IdentityError(f"session_id: {exc}") from exc
    if not isinstance(role_arn, str) or any(ch.isspace() for ch in role_arn):
        raise IdentityError("role_arn: must be an IAM role ARN")
    role = _ROLE_ARN.fullmatch(role_arn)
    if role is None or not role.group(3).split("/")[-1]:
        raise IdentityError("role_arn: must be an IAM role ARN")
    if region_name is not None and (not isinstance(region_name, str) or not region_name):
        raise IdentityError("region_name: must be a nonempty string")

    client = sts_client if sts_client is not None else boto3.client("sts", region_name=region_name)
    response = client.assume_role(
        RoleArn=role_arn,
        RoleSessionName=session_id,
        SourceIdentity=session_id,
    )
    if not isinstance(response, dict):
        raise IdentityError("STS response is malformed")
    if response.get("SourceIdentity") != session_id:
        raise IdentityError("STS returned a different source identity")
    expected_arn = (
        f"arn:{role.group(1)}:sts::{role.group(2)}:assumed-role/"
        f"{role.group(3).split('/')[-1]}/{session_id}"
    )
    user = response.get("AssumedRoleUser")
    if not isinstance(user, dict) or user.get("Arn") != expected_arn:
        raise IdentityError("STS returned a different assumed role")
    credentials = response.get("Credentials")
    if not isinstance(credentials, dict):
        raise IdentityError("STS response is missing temporary credentials")
    keys = ("AccessKeyId", "SecretAccessKey", "SessionToken")
    if any(not isinstance(credentials.get(key), str) or not credentials[key] for key in keys):
        raise IdentityError("STS response has incomplete temporary credentials")
    return boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
        region_name=region_name,
    )
