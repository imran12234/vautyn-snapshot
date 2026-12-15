"""Explicit-credential AWS clients for live independent-agent operations.

These factories do not read ambient credentials unless the caller passes
an already-authorized operator session into `operator_sts_client`.
Agent POST and IAM clients are always bound to a frozen snapshot.
"""

from __future__ import annotations

from collections.abc import Mapping

import boto3

from independent_agent.session_adapter import SDK_CLIENT_CONFIG


def operator_sts_client(*, region: str, session: boto3.Session | None = None):
    """Operator AssumeRole client. Construct only after live authorization."""

    sess = session or boto3.Session(region_name=region)
    return sess.client("sts", config=SDK_CLIENT_CONFIG)


def iam_client_from_snapshot(snapshot: Mapping[str, str], *, region: str):
    """IAM client signed only with the assumed-role snapshot."""

    session = boto3.Session(
        aws_access_key_id=snapshot["AccessKeyId"],
        aws_secret_access_key=snapshot["SecretAccessKey"],
        aws_session_token=snapshot["SessionToken"],
        region_name=region,
    )
    return session.client("iam", config=SDK_CLIENT_CONFIG)
