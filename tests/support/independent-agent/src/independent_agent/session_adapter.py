"""Assumed-role session adapter owned by the independent agent.

Callers inject an STS-shaped client. This module does not construct a
default boto3 session or read ambient credentials.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

# Botocore's one-request cap is total_max_attempts, not max_attempts.
SDK_CLIENT_CONFIG = Config(
    retries={"total_max_attempts": 1, "mode": "standard"},
    connect_timeout=3.0,
    read_timeout=10.0,
)


class StsClient(Protocol):
    def assume_role(self, **kwargs: Any) -> Mapping[str, Any]:
        ...


class SessionAdapterError(RuntimeError):
    """Assumed-role snapshot could not be obtained."""


def freeze_credential_snapshot(raw: Mapping[str, Any]) -> dict[str, str]:
    snapshot = {
        "AccessKeyId": raw.get("AccessKeyId"),
        "SecretAccessKey": raw.get("SecretAccessKey"),
        "SessionToken": raw.get("SessionToken"),
    }
    if any(not isinstance(value, str) or not value for value in snapshot.values()):
        raise SessionAdapterError("assumed-role credentials are incomplete")
    return snapshot


class StsSessionAdapter:
    """Production-shaped AssumeRole wrapper around an injected client."""

    def __init__(self, sts_client: StsClient) -> None:
        self._sts = sts_client
        self.calls: list[dict[str, str]] = []

    def assume_role(
        self,
        *,
        role_arn: str,
        role_session_name: str,
        source_identity: str,
    ) -> dict[str, str]:
        request = {
            "RoleArn": role_arn,
            "RoleSessionName": role_session_name,
            "SourceIdentity": source_identity,
        }
        self.calls.append(dict(request))
        try:
            response = self._sts.assume_role(**request)
        except (ClientError, BotoCoreError, TypeError, ValueError, KeyError) as exc:
            raise SessionAdapterError("assumed-role request failed") from exc
        credentials = response.get("Credentials") if isinstance(response, Mapping) else None
        if not isinstance(credentials, Mapping):
            raise SessionAdapterError("assumed-role response is unusable")
        return freeze_credential_snapshot(credentials)


class MockStsClient:
    """Deterministic AssumeRole stand-in. Performs no network I/O."""

    def __init__(
        self,
        *,
        access_key_id: str = "ASIATESTACCESSKEYEXAMP",
        secret_access_key: str = "test-secret-not-real",
        session_token: str = "test-session-token-not-real",
    ) -> None:
        self.access_key_id = access_key_id
        self.secret_access_key = secret_access_key
        self.session_token = session_token
        self.calls: list[dict[str, Any]] = []

    def assume_role(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(dict(kwargs))
        role_arn = str(kwargs.get("RoleArn", ""))
        session_name = str(kwargs.get("RoleSessionName", "session"))
        account = "123456789012"
        role_name = "role"
        parts = role_arn.split(":")
        if len(parts) >= 5 and parts[4]:
            account = parts[4]
        if "/" in role_arn:
            role_name = role_arn.rsplit("/", 1)[-1]
        return {
            "AssumedRoleUser": {
                "Arn": (
                    f"arn:aws:sts::{account}:assumed-role/{role_name}/{session_name}"
                )
            },
            "Credentials": {
                "AccessKeyId": self.access_key_id,
                "SecretAccessKey": self.secret_access_key,
                "SessionToken": self.session_token,
            },
        }
