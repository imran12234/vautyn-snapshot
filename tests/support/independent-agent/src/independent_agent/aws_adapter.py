"""IAM AttachRolePolicy execution adapter owned by the independent agent.

Callers inject an IAM-shaped client. This module does not construct a
default boto3 session, read ambient credentials, or retry.

AttachRolePolicy is a query-protocol operation with no modeled output
shape. Botocore still supplies ResponseMetadata; success requires
HTTPStatusCode 200 as a real int, not a boolean.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from botocore.exceptions import BotoCoreError, ClientError

from independent_agent.models import AwsExecutionResult

ACCESS_DENIED_CODES = frozenset({"AccessDenied", "AccessDeniedException"})
ATTACH_ROLE_POLICY_SUCCESS_STATUS = 200


class IamClient(Protocol):
    def attach_role_policy(self, **kwargs: Any) -> Mapping[str, Any]:
        ...


def _error_code(exc: ClientError) -> str:
    error = exc.response.get("Error") if isinstance(exc.response, Mapping) else None
    if not isinstance(error, Mapping):
        return "unknown"
    return str(error.get("Code", "unknown"))


def _request_id(payload: Mapping[str, Any] | BaseException) -> str | None:
    if isinstance(payload, ClientError):
        payload = payload.response
    if not isinstance(payload, Mapping):
        return None
    meta = payload.get("ResponseMetadata")
    if isinstance(meta, Mapping):
        request_id = meta.get("RequestId")
        if isinstance(request_id, str) and request_id:
            return request_id
    return None


def _is_mapping(value: object) -> bool:
    return isinstance(value, Mapping) and not isinstance(value, (str, bytes))


def classify_attach_role_policy_response(response: object) -> AwsExecutionResult:
    if not _is_mapping(response):
        return AwsExecutionResult(outcome="uncertain", reason="malformed_response")
    if "Error" in response:
        return AwsExecutionResult(
            outcome="uncertain",
            reason="contradictory_response",
            request_id=_request_id(response),
        )
    meta = response.get("ResponseMetadata")
    if not _is_mapping(meta):
        return AwsExecutionResult(outcome="uncertain", reason="malformed_response")
    status = meta.get("HTTPStatusCode")
    if type(status) is not int:
        return AwsExecutionResult(
            outcome="uncertain",
            reason="malformed_response",
            request_id=_request_id(response),
        )
    if status != ATTACH_ROLE_POLICY_SUCCESS_STATUS:
        return AwsExecutionResult(
            outcome="uncertain",
            reason="unexpected_status",
            request_id=_request_id(response),
        )
    return AwsExecutionResult(
        outcome="success",
        reason="attached",
        request_id=_request_id(response),
    )


class IamAttachAdapter:
    """One-shot AttachRolePolicy wrapper around an injected client."""

    def __init__(
        self,
        iam_client: IamClient,
        *,
        credential_snapshot: Mapping[str, str] | None = None,
    ) -> None:
        self._iam = iam_client
        self.credential_snapshot = credential_snapshot
        self.calls: list[dict[str, str]] = []

    def attach_role_policy(
        self, *, role_name: str, policy_arn: str
    ) -> AwsExecutionResult:
        request = {"RoleName": role_name, "PolicyArn": policy_arn}
        self.calls.append(dict(request))
        try:
            response = self._iam.attach_role_policy(**request)
        except ClientError as exc:
            request_id = _request_id(exc)
            if _error_code(exc) in ACCESS_DENIED_CODES:
                return AwsExecutionResult(
                    outcome="denied",
                    reason="access_denied",
                    request_id=request_id,
                )
            return AwsExecutionResult(
                outcome="uncertain",
                reason="service_error",
                request_id=request_id,
            )
        except KeyboardInterrupt:
            return AwsExecutionResult(outcome="uncertain", reason="interrupted")
        except (BotoCoreError, TimeoutError, ConnectionError, OSError):
            return AwsExecutionResult(outcome="uncertain", reason="execution_timeout")
        return classify_attach_role_policy_response(response)


def mock_success_response(*, request_id: str = "iam-mock-success") -> dict[str, Any]:
    return {
        "ResponseMetadata": {
            "RequestId": request_id,
            "HTTPStatusCode": 200,
            "HTTPHeaders": {"x-amzn-requestid": request_id},
            "RetryAttempts": 0,
        }
    }


class MockIamClient:
    """Deterministic IAM stand-in. Performs no network I/O."""

    def __init__(self, mode: str = "success") -> None:
        self.mode = mode
        self.calls: list[dict[str, Any]] = []

    def attach_role_policy(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(dict(kwargs))
        if self.mode == "success":
            return mock_success_response()
        if self.mode == "denied":
            raise ClientError(
                {
                    "Error": {"Code": "AccessDenied", "Message": "AccessDenied"},
                    "ResponseMetadata": {"RequestId": "iam-mock-denied", "HTTPStatusCode": 403},
                },
                "AttachRolePolicy",
            )
        if self.mode == "timeout":
            from botocore.exceptions import ReadTimeoutError

            raise ReadTimeoutError(endpoint_url="https://iam.example.test")
        if self.mode == "interrupt":
            raise KeyboardInterrupt
        if self.mode == "service_error":
            raise ClientError(
                {
                    "Error": {"Code": "Throttling", "Message": "slow down"},
                    "ResponseMetadata": {"RequestId": "iam-mock-throttle", "HTTPStatusCode": 400},
                },
                "AttachRolePolicy",
            )
        raise AssertionError(f"unsupported mock IAM mode: {self.mode}")
