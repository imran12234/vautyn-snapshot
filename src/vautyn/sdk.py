"""Local SDK contract for collector-compatible tool-call capture.

This module prepares inbound collector telemetry. Session construction and
tool-call capture do not send HTTP, resolve AWS credentials, assume a role,
evaluate a boundary, or claim that a collector accepted the payload. The
explicit Session.assume_role() method opts into AWS role assumption.

Inbound collector fields: session_id, span_id, tool_name, arguments,
instruction, tool_call_time. Collector-owned fields such as aws_account,
primary_resource, policy_arn, ingested_at, and GSI keys are omitted.

session_id is a local telemetry identifier. It does not prove AWS
identity binding. Session.assume_role() sends the same ID as
RoleSessionName and SourceIdentity; AWS and CloudTrail still supply the
independent evidence of the action.

tool_call_time is the instant the instrumented tool boundary is entered,
not proof of when AWS received a request.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from boto3.session import Session as Boto3Session

from vautyn.bucket_policy import canonicalize_bucket_policy, validate_bucket_name
from vautyn.policy import iam_policy_arn
from vautyn.spans import (
    INBOUND_FIELDS,
    ROLE_NAME_RE,
    generate_session_id,
    generate_span_id,
    isoformat_z,
    validate_session_id,
    validate_span_id,
)

SUPPORTED_TOOL = "aws_iam_attach_policy"
ATTACH_ROLE_POLICY_ARGUMENT_FIELDS = ("RoleName", "PolicyArn")
_ATTACH_ROLE_POLICY_ARGUMENT_SET = frozenset(ATTACH_ROLE_POLICY_ARGUMENT_FIELDS)
_TIMESTAMP_ERRORS = (TypeError, ValueError, OverflowError, OSError)


class SdkError(ValueError):
    """Invalid local SDK session or tool-call capture input."""


class Session:
    """Local telemetry session. Creation performs no network operations."""

    def __init__(
        self,
        session_id: str | None = None,
        *,
        span_id_factory: Callable[[], str] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if session_id is None:
            session_id = generate_session_id()
        self._session_id = _validated_session_id(session_id)
        self._span_id_factory = span_id_factory or generate_span_id
        self._clock = clock or _aware_utc_now

    @property
    def session_id(self) -> str:
        return self._session_id

    def assume_role(
        self,
        role_arn: str,
        *,
        region_name: str | None = None,
        sts_client: Any | None = None,
    ) -> Boto3Session:
        """Assume an AWS role with this session ID as both identity fields.

        This is the only SDK method here that calls AWS. It returns a boto3
        session using the temporary credentials from that one STS response.
        """
        from vautyn.identity import assume_role_session

        return assume_role_session(
            self._session_id,
            role_arn,
            region_name=region_name,
            sts_client=sts_client,
        )

    def start_tool_call(
        self,
        *,
        tool_name: str,
        arguments: Mapping[str, object],
        instruction: str,
    ) -> ToolCall:
        """Capture a unique span ID and tool-start timestamp immediately."""
        captured_at = self._clock()
        span_id = self._span_id_factory()
        tool_call_time = _format_clock_time(captured_at)
        return ToolCall(
            session_id=self._session_id,
            span_id=span_id,
            tool_name=tool_name,
            arguments=arguments,
            instruction=instruction,
            tool_call_time=tool_call_time,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ToolCall:
    """Immutable validated call record. Serialization does not mint identity."""

    session_id: str
    span_id: str
    tool_name: str
    arguments: Mapping[str, object]
    instruction: str
    tool_call_time: str

    def __post_init__(self) -> None:
        session_id = _validated_session_id(self.session_id)
        span_id = _validated_span_id(self.span_id)
        tool_name = _validated_tool_name(self.tool_name)
        instruction = _validated_instruction(self.instruction)
        arguments = _capture_arguments(self.arguments, tool_name)
        tool_call_time = _validated_tool_call_time(self.tool_call_time)
        object.__setattr__(self, "session_id", session_id)
        object.__setattr__(self, "span_id", span_id)
        object.__setattr__(self, "tool_name", tool_name)
        object.__setattr__(self, "arguments", arguments)
        object.__setattr__(self, "instruction", instruction)
        object.__setattr__(self, "tool_call_time", tool_call_time)

    def to_collector_payload(self) -> dict[str, Any]:
        """Return a detached inbound collector payload. Nothing is sent."""
        payload = {
            "session_id": self.session_id,
            "span_id": self.span_id,
            "tool_name": self.tool_name,
            "arguments": dict(self.arguments),
            "instruction": self.instruction,
            "tool_call_time": self.tool_call_time,
        }
        if set(payload) != INBOUND_FIELDS:
            raise SdkError("payload: collector field set mismatch")
        return payload

    def __repr__(self) -> str:
        return (
            f"ToolCall(session_id={self.session_id!r}, span_id={self.span_id!r}, "
            f"tool_name={self.tool_name!r}, tool_call_time={self.tool_call_time!r})"
        )


def _aware_utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _validated_session_id(value: object) -> str:
    if not isinstance(value, str) or isinstance(value, bool):
        raise SdkError("session_id: must be a string")
    try:
        return validate_session_id(value)
    except ValueError as exc:
        raise SdkError(f"session_id: {exc}") from exc


def _validated_span_id(value: object) -> str:
    if not isinstance(value, str) or isinstance(value, bool):
        raise SdkError("span_id: is not a well-formed ULID")
    try:
        return validate_span_id(value)
    except ValueError as exc:
        raise SdkError("span_id: is not a well-formed ULID") from exc


def _validated_tool_name(value: object) -> str:
    text = _require_str(value, "tool_name")
    if text not in {SUPPORTED_TOOL, "aws_s3_put_bucket_policy"}:
        raise SdkError("tool_name: unsupported tool")
    return text


def _validated_instruction(value: object) -> str:
    return _require_str(value, "instruction")


def _require_str(value: object, path: str) -> str:
    if not isinstance(value, str) or isinstance(value, bool):
        raise SdkError(f"{path}: must be a string")
    return value


def _require_aware_datetime(value: object, path: str) -> datetime:
    if not isinstance(value, datetime):
        raise SdkError(f"{path}: must be an aware datetime")
    if value.tzinfo is None:
        raise SdkError(f"{path}: must include a valid UTC offset")
    try:
        offset = value.utcoffset()
    except _TIMESTAMP_ERRORS as exc:
        raise SdkError(f"{path}: must include a valid UTC offset") from exc
    if offset is None:
        raise SdkError(f"{path}: must include a valid UTC offset")
    try:
        value.astimezone(timezone.utc)
    except _TIMESTAMP_ERRORS as exc:
        raise SdkError(f"{path}: must include a valid UTC offset") from exc
    return value


def _format_clock_time(value: object) -> str:
    aware = _require_aware_datetime(value, "clock")
    try:
        return isoformat_z(aware)
    except _TIMESTAMP_ERRORS as exc:
        raise SdkError("clock: must include a valid UTC offset") from exc


def _validated_tool_call_time(value: object) -> str:
    if isinstance(value, datetime):
        aware = _require_aware_datetime(value, "tool_call_time")
        try:
            return isoformat_z(aware)
        except _TIMESTAMP_ERRORS as exc:
            raise SdkError("tool_call_time: must include a valid UTC offset") from exc
    if not isinstance(value, str) or isinstance(value, bool):
        raise SdkError("tool_call_time: must be an aware datetime or UTC timestamp")
    raw = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise SdkError("tool_call_time: invalid timestamp") from exc
    aware = _require_aware_datetime(parsed, "tool_call_time")
    try:
        return isoformat_z(aware)
    except _TIMESTAMP_ERRORS as exc:
        raise SdkError("tool_call_time: must include a valid UTC offset") from exc


def _capture_arguments(arguments: object, tool_name: str = SUPPORTED_TOOL) -> MappingProxyType[str, str]:
    if not isinstance(arguments, Mapping) or isinstance(arguments, (str, bytes)):
        raise SdkError("arguments: must be an object")
    if any(not isinstance(key, str) or isinstance(key, bool) for key in arguments):
        raise SdkError("arguments: field names must be strings")
    if tool_name == "aws_s3_put_bucket_policy":
        if set(arguments) != {"Bucket", "Policy"}:
            raise SdkError("arguments: requires exactly Bucket and Policy")
        try:
            bucket = validate_bucket_name(arguments["Bucket"])
            policy = canonicalize_bucket_policy(arguments["Policy"])
        except ValueError as exc:
            raise SdkError(f"arguments: {exc}") from exc
        return MappingProxyType({"Bucket": bucket, "Policy": policy})
    unexpected = set(arguments) - _ATTACH_ROLE_POLICY_ARGUMENT_SET
    if unexpected:
        extra = ", ".join(f"arguments.{name}" for name in sorted(unexpected))
        raise SdkError(f"{extra}: unsupported field")
    missing = [
        f"arguments.{name}"
        for name in ATTACH_ROLE_POLICY_ARGUMENT_FIELDS
        if name not in arguments
    ]
    if missing:
        raise SdkError(f"{', '.join(missing)}: missing")

    role_name = arguments["RoleName"]
    if not isinstance(role_name, str) or isinstance(role_name, bool):
        raise SdkError("arguments.RoleName: must be a string")
    if not ROLE_NAME_RE.fullmatch(role_name):
        raise SdkError(
            "arguments.RoleName: must be 1-64 characters using only "
            "ASCII letters, digits, or _+=,.@-"
        )

    policy_arn = arguments["PolicyArn"]
    if iam_policy_arn(policy_arn) is None:
        raise SdkError("arguments.PolicyArn: must be an IAM policy ARN")

    return MappingProxyType({"RoleName": role_name, "PolicyArn": policy_arn})
