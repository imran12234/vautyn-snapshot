"""Span model and DynamoDB write path.

The collector owns normalization. The agent is untrusted input and may only
supply session_id, tool_name, arguments, instruction, tool_call_time, and
span_id.

Ingestion identity is SESSION#<session_id> / SPAN#<span_id>. Timestamp order
lives in GSI1SK. Callers must reuse span_id and content across HTTP retries.
generate_span_id() is for tests and the simulator only.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

import boto3
from boto3.dynamodb.conditions import Attr, Key
from botocore.exceptions import ClientError
from ulid import ULID

from vautyn.bucket_policy import bucket_policy_sha256, validate_bucket_name
from vautyn.policy import iam_policy_arn
from vautyn.storage_validation import validate_span_item

# STS SourceIdentity: 2-64 chars, alphanumerics plus _+=,.@-
SOURCE_IDENTITY_RE = re.compile(r"^[A-Za-z0-9_+=,.@-]{2,64}$")
AWS_ACCOUNT_RE = re.compile(r"^\d{12}$")
ROLE_NAME_RE = re.compile(r"^[A-Za-z0-9_+=,.@-]{1,64}$")

SCHEMA_VERSION = 4
NORMALIZER_VERSION = 3
SPAN_TYPE_TOOL_CALL = "tool_call"
MAX_FIELD_CHARS = 4000

INBOUND_FIELDS = frozenset(
    {
        "session_id",
        "tool_name",
        "arguments",
        "instruction",
        "tool_call_time",
        "span_id",
    }
)
COLLECTOR_OWNED_FIELDS = frozenset(
    {
        "source_identity",
        "canonical_service",
        "canonical_action",
        "primary_resource",
        "policy_arn",
        "bucket_policy_sha256",
        "request_sha256",
        "span_type",
        "normalizer_version",
        "ingested_at",
        "raw_s3_version_id",
    }
)


class SpanAlreadyExistsError(Exception):
    """Raised when put_item hits an existing SK (replayed write)."""


class SpanConflictError(Exception):
    """The same session/span identity already belongs to different content."""


class UnknownToolError(ValueError):
    """Raised when tool_name has no normalizer mapping."""


def _require_str(payload: Mapping[str, Any], field: str) -> str:
    value = payload[field]
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a str, got {type(value).__name__}")
    return value


def generate_session_id() -> str:
    # "v" + 32 hex chars = 33, within 2-64 and the allowed charset.
    return f"v{uuid.uuid4().hex}"


def validate_session_id(value: str) -> str:
    if not SOURCE_IDENTITY_RE.fullmatch(value):
        raise ValueError(
            "session ID must be 2-64 characters using only "
            "alphanumerics and _+=,.@-"
        )
    if value.lower().startswith("aws:"):
        raise ValueError("session ID must not start with 'aws:'")
    return value


def validate_aws_account(value: str) -> str:
    if not AWS_ACCOUNT_RE.fullmatch(value):
        raise ValueError("aws_account must be exactly 12 digits")
    return value


def generate_span_id() -> str:
    """Mint a ULID. For tests and the simulator — not for inbound ingestion."""
    return str(ULID())


def validate_span_id(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("span_id is required and must be a well-formed ULID")
    try:
        ULID.from_str(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"span_id is not a well-formed ULID: {value!r}") from exc
    return value


def isoformat_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def collector_now() -> str:
    return isoformat_z(datetime.now(timezone.utc))


def canonicalize_tool_call_time(value: str) -> str:
    """Preserve the instant; emit one fixed-width UTC representation."""
    raw = value
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"invalid tool_call_time: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError("tool_call_time must include an explicit timezone")
    return isoformat_z(parsed)


def request_fingerprint(payload: Mapping[str, Any], aws_account: str) -> str:
    """Hash the full parsed request, including content omitted by field caps.

    Object-key order and equivalent timestamp spellings do not change identity.
    Other values (including string case and numeric types) remain significant.
    The format marker makes this persisted digest contract explicit.
    """
    canonical = dict(payload)
    canonical["tool_call_time"] = canonicalize_tool_call_time(payload["tool_call_time"])
    encoded = json.dumps(
        {"format": 1, "aws_account": aws_account, "payload": canonical},
        sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _cap_text(value: str, limit: int = MAX_FIELD_CHARS) -> tuple[str, bool]:
    if len(value) <= limit:
        return value, False
    return value[:limit], True


def _floats_to_decimal(value: Any) -> Any:
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, float):
        return Decimal(str(value))
    if isinstance(value, dict):
        return {key: _floats_to_decimal(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_floats_to_decimal(item) for item in value]
    if isinstance(value, tuple):
        return [_floats_to_decimal(item) for item in value]
    return value


def _cap_arguments(arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    serialized = json.dumps(
        arguments, default=str, separators=(",", ":"), allow_nan=False
    )
    if len(serialized) <= MAX_FIELD_CHARS:
        return arguments, False
    return {"_truncated_json": serialized[:MAX_FIELD_CHARS]}, True


def _role_arn_from_arguments(arguments: dict[str, Any]) -> str:
    role_name = arguments.get("RoleName")
    account = arguments.get("aws_account")
    if not isinstance(role_name, str) or not ROLE_NAME_RE.fullmatch(role_name):
        raise ValueError(
            "RoleName must be 1-64 characters using only "
            "ASCII letters, digits, or _+=,.@-"
        )
    if not account:
        raise ValueError("aws_iam_attach_policy requires authenticated aws_account")
    return f"arn:aws:iam::{account}:role/{role_name}"


def _normalize_aws_iam_attach_policy(
    arguments: dict[str, Any],
) -> tuple[str, str, str]:
    return ("iam", "AttachRolePolicy", _role_arn_from_arguments(arguments))


def _normalize_aws_s3_put_bucket_policy(arguments: dict[str, Any]) -> tuple[str, str, str]:
    if set(arguments) - {"Bucket", "Policy", "aws_account"}:
        raise ValueError("aws_s3_put_bucket_policy requires exactly Bucket and Policy")
    bucket = validate_bucket_name(arguments.get("Bucket"))
    bucket_policy_sha256(arguments.get("Policy"))
    return "s3", "PutBucketPolicy", f"arn:aws:s3:::{bucket}"


TOOL_NORMALIZERS: dict[str, Callable[[dict[str, Any]], tuple[str, str, str]]] = {
    "aws_iam_attach_policy": _normalize_aws_iam_attach_policy,
    "aws_s3_put_bucket_policy": _normalize_aws_s3_put_bucket_policy,
}


def normalize(tool_name: str, arguments: dict[str, Any]) -> tuple[str, str, str]:
    """Map an agent tool call to canonical AWS service/action/resource.

    Unknown tool names raise. They must not become spans.
    """
    mapper = TOOL_NORMALIZERS.get(tool_name)
    if mapper is None:
        raise UnknownToolError(f"unmapped tool_name: {tool_name}")
    return mapper(arguments)


@dataclass
class Span:
    session_id: str
    aws_account: str
    tool_name: str
    canonical_service: str
    canonical_action: str
    primary_resource: str
    arguments: dict[str, Any]
    instruction: str
    tool_call_time: str
    span_id: str
    source_identity: str = field(init=False)
    policy_arn: str | None = field(default=None, init=False)
    bucket_policy_sha256: str | None = field(default=None, init=False)
    span_type: str = field(default=SPAN_TYPE_TOOL_CALL, init=False)
    schema_version: int = field(default=SCHEMA_VERSION, init=False)
    normalizer_version: int = field(default=NORMALIZER_VERSION, init=False)
    ingested_at: str = field(default_factory=collector_now, init=False)
    raw_s3_version_id: str | None = field(default=None, init=False)
    request_sha256: str = field(default="", init=False)
    replayed: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        self.session_id = validate_session_id(self.session_id)
        self.source_identity = self.session_id
        self.aws_account = validate_aws_account(self.aws_account)
        self.span_id = validate_span_id(self.span_id)
        self.tool_call_time = canonicalize_tool_call_time(self.tool_call_time)
        if (self.canonical_service, self.canonical_action) == (
            "iam", "AttachRolePolicy"
        ):
            policy_arn = iam_policy_arn(self.arguments.get("PolicyArn"))
            if policy_arn is None:
                raise ValueError("aws_iam_attach_policy requires a valid PolicyArn")
            # Derive before arguments can be truncated in the DynamoDB projection.
            self.policy_arn = policy_arn
        if (self.canonical_service, self.canonical_action) == ("s3", "PutBucketPolicy"):
            self.bucket_policy_sha256 = bucket_policy_sha256(self.arguments.get("Policy"))

    @property
    def raw_s3_key(self) -> str:
        return f"spans/{self.session_id}/{self.span_id}.json"

    def to_item(self) -> dict[str, Any]:
        instruction, instruction_truncated = _cap_text(self.instruction)
        arguments, arguments_truncated = _cap_arguments(self.arguments)
        arguments = _floats_to_decimal(arguments)
        item: dict[str, Any] = {
            "PK": f"SESSION#{self.session_id}",
            "SK": f"SPAN#{self.span_id}",
            "schema_version": self.schema_version,
            "normalizer_version": self.normalizer_version,
            "span_type": self.span_type,
            "span_id": self.span_id,
            "session_id": self.session_id,
            "source_identity": self.source_identity,
            "aws_account": self.aws_account,
            "tool_name": self.tool_name,
            "canonical_service": self.canonical_service,
            "canonical_action": self.canonical_action,
            "primary_resource": self.primary_resource,
            "arguments": arguments,
            "instruction": instruction,
            "tool_call_time": self.tool_call_time,
            "ingested_at": self.ingested_at,
            "raw_s3_key": self.raw_s3_key,
        }
        if self.request_sha256:
            item["request_sha256"] = self.request_sha256
        if self.raw_s3_version_id is not None:
            item["raw_s3_version_id"] = self.raw_s3_version_id
        if self.policy_arn is not None:
            item["policy_arn"] = self.policy_arn
        if self.bucket_policy_sha256 is not None:
            item["bucket_policy_sha256"] = self.bucket_policy_sha256
        if instruction_truncated:
            item["instruction_truncated"] = True
        if arguments_truncated:
            item["arguments_truncated"] = True
        if self.span_type == SPAN_TYPE_TOOL_CALL:
            item["GSI1PK"] = (
                f"AWSIDENTITY#{self.aws_account}#{self.source_identity}"
            )
            item["GSI1SK"] = self.tool_call_time
        return item


def span_from_inbound(payload: Mapping[str, Any], aws_account: str) -> Span:
    """Build a Span from an agent payload plus collector-owned account id.

    Rejects collector-owned fields rather than dropping them. span_id is
    required; the collector does not generate it.
    """
    keys = set(payload)
    owned = keys & COLLECTOR_OWNED_FIELDS
    if owned:
        raise ValueError(
            "payload must not contain collector-owned fields: "
            + ", ".join(sorted(owned))
        )
    unexpected = keys - INBOUND_FIELDS
    if unexpected:
        raise ValueError(
            "payload contains unsupported fields: " + ", ".join(sorted(unexpected))
        )
    missing = INBOUND_FIELDS - keys
    if missing:
        raise ValueError(
            "payload missing required fields: " + ", ".join(sorted(missing))
        )

    session_id = _require_str(payload, "session_id")
    validate_session_id(session_id)
    validate_aws_account(aws_account)
    span_id = _require_str(payload, "span_id")
    validate_span_id(span_id)
    arguments = payload["arguments"]
    if not isinstance(arguments, dict):
        raise ValueError("arguments must be an object")
    arguments = dict(arguments)
    tool_name = _require_str(payload, "tool_name")
    instruction = _require_str(payload, "instruction")
    tool_call_time = _require_str(payload, "tool_call_time")
    canonical_service, canonical_action, primary_resource = normalize(
        tool_name, {**arguments, "aws_account": aws_account}
    )
    span = Span(
        session_id=session_id,
        aws_account=aws_account,
        tool_name=tool_name,
        canonical_service=canonical_service,
        canonical_action=canonical_action,
        primary_resource=primary_resource,
        arguments=arguments,
        instruction=instruction,
        tool_call_time=tool_call_time,
        span_id=span_id,
    )
    try:
        span.request_sha256 = request_fingerprint(payload, aws_account)
    except (TypeError, RecursionError, UnicodeError) as exc:
        raise ValueError("span payload must be JSON serializable") from exc
    return span


def find_existing_span(span: Span, table_name: str) -> dict[str, Any] | None:
    """Read the stable key, then look for legacy timestamp-keyed records.

    Legacy discovery uses the base table with strong reads, never the eventual
    GSI. Fully paginate: a filtered page can be empty and still have a cursor.
    Multiple legacy records cannot safely be collapsed into one identity.
    """
    table = boto3.resource("dynamodb").Table(table_name)
    key = {"PK": f"SESSION#{span.session_id}", "SK": f"SPAN#{span.span_id}"}
    existing = table.get_item(Key=key, ConsistentRead=True).get("Item")
    if existing is not None:
        return existing
    query: dict[str, Any] = {
        "KeyConditionExpression": Key("PK").eq(key["PK"]) & Key("SK").begins_with("SPAN#"),
        "FilterExpression": Attr("span_id").eq(span.span_id),
        "ConsistentRead": True,
    }
    found: list[dict[str, Any]] = []
    while True:
        response = table.query(**query)
        found.extend(response.get("Items", []))
        if not response.get("LastEvaluatedKey"):
            break
        query["ExclusiveStartKey"] = response["LastEvaluatedKey"]
    if len(found) > 1:
        raise SpanConflictError("multiple legacy records exist for this span identity")
    return found[0] if found else None


def prepare_span_item(span: Span) -> dict[str, Any]:
    """Build and validate the exact projection before immutable evidence."""
    try:
        item = span.to_item()
    except (TypeError, RecursionError, UnicodeError) as exc:
        raise ValueError("span cannot be represented safely in DynamoDB") from exc
    validate_span_item(item, reserve_version_id=True)
    return item


def write_span(
    span: Span, table_name: str, *, prepared_item: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Put a span. Replays fail: SK must not already exist."""
    # Ingest supplies its preflighted snapshot with the real S3 version added.
    # Standalone callers still receive the same validation before DynamoDB.
    item = prepared_item if prepared_item is not None else prepare_span_item(span)
    validate_span_item(item)
    table = boto3.resource("dynamodb").Table(table_name)
    try:
        table.put_item(
            Item=item,
            ConditionExpression="attribute_not_exists(SK)",
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
            raise SpanAlreadyExistsError(
                f"span already exists SK={item['SK']}"
            ) from exc
        raise
    return item
