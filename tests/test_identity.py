"""The identity helper binds one Vautyn ID to one STS call; no live AWS."""

from __future__ import annotations

from unittest.mock import Mock, patch

import boto3
import pytest

from vautyn.identity import IdentityError, assume_role_session
from vautyn.sdk import Session

ROLE_ARN = "arn:aws:iam::123456789012:role/example-agent"
SESSION_ID = "vexampleagent00000000000000000001"
CREDENTIALS = {
    "AccessKeyId": "EXAMPLE_ACCESS_ID",
    "SecretAccessKey": "example-secret",
    "SessionToken": "example-session-token",
}


def test_session_helper_calls_sts_once_with_both_identity_fields() -> None:
    client = Mock()
    client.assume_role.return_value = {
        "Credentials": CREDENTIALS,
        "SourceIdentity": SESSION_ID,
        "AssumedRoleUser": {
            "Arn": f"arn:aws:sts::123456789012:assumed-role/example-agent/{SESSION_ID}"
        },
    }
    with patch("vautyn.identity.boto3.Session", wraps=boto3.Session) as factory:
        assumed = Session(SESSION_ID).assume_role(
            ROLE_ARN, region_name="us-east-1", sts_client=client
        )
    client.assume_role.assert_called_once_with(
        RoleArn=ROLE_ARN,
        RoleSessionName=SESSION_ID,
        SourceIdentity=SESSION_ID,
    )
    assert isinstance(assumed, boto3.Session)
    assert assumed.region_name == "us-east-1"
    frozen = assumed.get_credentials().get_frozen_credentials()
    assert (frozen.access_key, frozen.secret_key, frozen.token) == tuple(
        CREDENTIALS[key] for key in ("AccessKeyId", "SecretAccessKey", "SessionToken")
    )


@pytest.mark.parametrize(
    "session_id", ["x", "aws:session", "has space", "v" + "a" * 64, 123]
)
def test_invalid_source_identity_never_calls_sts(session_id: object) -> None:
    client = Mock()
    with pytest.raises(IdentityError, match="session_id"):
        assume_role_session(session_id, ROLE_ARN, sts_client=client)  # type: ignore[arg-type]
    client.assume_role.assert_not_called()


@pytest.mark.parametrize("role_arn", ["", "not-an-arn", "arn:aws:iam::123456789012:policy/x", "arn:aws:iam::123456789012:role/"])
def test_invalid_role_arn_never_calls_sts(role_arn: str) -> None:
    client = Mock()
    with pytest.raises(IdentityError, match="role_arn"):
        assume_role_session(SESSION_ID, role_arn, sts_client=client)
    client.assume_role.assert_not_called()


@pytest.mark.parametrize(
    "response",
    [
        None,
        {},
        {"SourceIdentity": "vother", "Credentials": CREDENTIALS},
        {"SourceIdentity": SESSION_ID, "Credentials": CREDENTIALS},
        {"Credentials": {"AccessKeyId": "EXAMPLE_ACCESS_ID"}},
    ],
)
def test_unusable_sts_response_does_not_create_session(response: object) -> None:
    client = Mock()
    client.assume_role.return_value = response
    with patch("vautyn.identity.boto3.Session") as factory:
        with pytest.raises(IdentityError, match="STS"):
            assume_role_session(SESSION_ID, ROLE_ARN, sts_client=client)
        factory.assert_not_called()
    client.assume_role.assert_called_once()


def test_sts_failure_is_not_retried() -> None:
    client = Mock()
    client.assume_role.side_effect = RuntimeError("denied")
    with pytest.raises(RuntimeError, match="denied"):
        assume_role_session(SESSION_ID, ROLE_ARN, sts_client=client)
    client.assume_role.assert_called_once()
