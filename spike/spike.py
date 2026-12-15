#!/usr/bin/env python3
"""Assume a role with SourceIdentity, then make a denied IAM call.

Records T1 (call time) and the session ID so fetch_event.py can find the
matching CloudTrail event.
"""

from __future__ import annotations

import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

# STS SourceIdentity: 2-64 chars, alphanumerics plus = , . @ -
SOURCE_IDENTITY_RE = re.compile(r"^[a-zA-Z0-9=,.\@-]{2,64}$")

# AWS-managed policy (partition account "aws", not a customer account).
PROBE_POLICY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"

RESULTS_DIR = Path(__file__).resolve().parent / "results"

DEFAULT_TARGET_ROLE = "vautyn-spike-target"


def generate_session_id() -> str:
    # "v" + 32 hex chars = 33, within 2-64 and the allowed charset.
    return f"v{uuid.uuid4().hex}"


def validate_session_id(value: str) -> str:
    if not SOURCE_IDENTITY_RE.fullmatch(value):
        raise SystemExit(
            "SESSION_ID must be 2-64 characters using only "
            "alphanumerics and = , . @ -"
        )
    if value.lower().startswith("aws:"):
        raise SystemExit("SESSION_ID must not start with 'aws:'")
    return value


def role_name(value: str) -> str:
    if value.startswith("arn:"):
        return value.rsplit("/", 1)[-1]
    return value


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def isoformat_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def main() -> int:
    role_arn = os.environ.get("ROLE_ARN", "").strip()
    target_role = os.environ.get("TARGET_ROLE", DEFAULT_TARGET_ROLE).strip()
    raw_session = os.environ.get("SESSION_ID", "").strip()

    if not role_arn:
        print("ROLE_ARN is required (no account IDs are hardcoded).", file=sys.stderr)
        return 1

    session_id = (
        validate_session_id(raw_session) if raw_session else generate_session_id()
    )
    target_role = role_name(target_role)

    sts = boto3.client("sts")
    assumed = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName=session_id[:64],
        SourceIdentity=session_id,
    )

    creds = assumed["Credentials"]
    assumed_arn = assumed["AssumedRoleUser"]["Arn"]
    iam = boto3.client(
        "iam",
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )

    error_code: str | None = None
    t1 = utc_now()
    try:
        iam.attach_role_policy(RoleName=target_role, PolicyArn=PROBE_POLICY_ARN)
        print(
            "WARNING: attach_role_policy SUCCEEDED. "
            "The agent role is over-permissioned; this spike expects AccessDenied."
        )
    except ClientError as exc:
        error_code = exc.response["Error"]["Code"]
        print(error_code)

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = t1.strftime("%Y%m%dT%H%M%S%fZ")
    out_path = RESULTS_DIR / f"spike-{stamp}.json"
    record = {
        "session_id": session_id,
        "T1": isoformat_z(t1),
        "error_code": error_code,
        "assumed_role_arn": assumed_arn,
    }
    out_path.write_text(json.dumps(record, indent=2) + "\n")
    print(f"wrote {out_path}")
    print(f"session_id={session_id}")
    print(f"T1={record['T1']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
