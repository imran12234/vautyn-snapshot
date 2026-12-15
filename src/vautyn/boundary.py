"""Operator-authored AWS activity boundary configuration.

This module validates configuration only. It does not authenticate the
author, establish approval, bind a live CloudTrail event, select a
historical version, or evaluate policy findings. Agent telemetry cannot
create, select, modify, or broaden a boundary.

Canonical digest: SHA-256 of UTF-8 JSON produced with sort_keys=True,
separators=(',', ':'), allow_nan=False, and ensure_ascii=False. The
allow list is sorted by (action, role_arn, policy_arn) before
serialization because it has no precedence. The digest is not a field
of that JSON. JSON formatting, object-key order, and allow-list order
do not affect it. The digest identifies configuration content; it does
not prove approval or authorship.

Supported partitions: aws, aws-cn, aws-us-gov. IAM ARN region
components must be empty. STS assumed-role session ARNs are not valid
configuration role ARNs. Role names are 1-64 characters, policy names
are 1-128, and IAM paths including wrapping slashes are 1-512.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

SCHEMA_VERSION = 1
SUPPORTED_ACTION = "iam:AttachRolePolicy"
SUPPORTED_PARTITIONS = frozenset({"aws", "aws-cn", "aws-us-gov"})
MAX_ARN_LENGTH = 2048
MAX_AGENT_ID_LENGTH = 64
MAX_ROLE_NAME_LENGTH = 64
MAX_POLICY_NAME_LENGTH = 128
MAX_IAM_PATH_LENGTH = 512
IAM_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_+=,.@-]+$")
AGENT_ID_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$"
)
ACCOUNT_ID_RE = re.compile(r"^[0-9]{12}$")
WILDCARD_MARKERS = ("*", "?", "${", "{{")
TOP_LEVEL_FIELDS = (
    "schema_version",
    "agent_id",
    "boundary_version",
    "execution_identity",
    "allow",
)
IDENTITY_FIELDS = ("account_id", "role_arn")
ALLOW_FIELDS = ("action", "role_arn", "policy_arn")


class BoundaryConfigurationError(ValueError):
    """Invalid operator-authored boundary configuration."""


class BoundaryFileError(OSError):
    """A boundary configuration file could not be read."""


@dataclass(frozen=True)
class ExecutionIdentity:
    account_id: str
    role_arn: str


@dataclass(frozen=True)
class AllowTuple:
    action: str
    role_arn: str
    policy_arn: str


@dataclass(frozen=True)
class Boundary:
    """Immutable validated boundary. Mutating to_dict() does not affect it."""

    schema_version: int
    agent_id: str
    boundary_version: int
    execution_identity: ExecutionIdentity
    allow: tuple[AllowTuple, ...]
    digest: str

    def to_dict(self) -> dict[str, Any]:
        """Return a detached JSON-ready mapping in authored allow order."""
        return {
            "schema_version": self.schema_version,
            "agent_id": self.agent_id,
            "boundary_version": self.boundary_version,
            "execution_identity": {
                "account_id": self.execution_identity.account_id,
                "role_arn": self.execution_identity.role_arn,
            },
            "allow": [
                {
                    "action": item.action,
                    "role_arn": item.role_arn,
                    "policy_arn": item.policy_arn,
                }
                for item in self.allow
            ],
        }


def parse_boundary(text: str) -> Boundary:
    """Load a boundary from a JSON document string."""
    if not isinstance(text, str):
        raise BoundaryConfigurationError("configuration must be a JSON string")
    document = _parse_strict_json(text)
    return _validate_document(document)


def require_validated_boundary(value: object) -> Boundary:
    """Re-validate a Boundary object. Does not repair invalid input.

    Frozen construction does not prove the object came from parse_boundary
    or load_boundary. Callers that must not treat a forged object as an
    approved configuration should use this helper.
    """
    if not isinstance(value, Boundary):
        raise BoundaryConfigurationError("boundary must be a validated Boundary")
    try:
        payload = value.to_dict()
        text = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, AttributeError) as exc:
        raise BoundaryConfigurationError(
            "boundary is not a valid configuration"
        ) from exc
    parsed = parse_boundary(text)
    if value.digest != parsed.digest:
        raise BoundaryConfigurationError(
            "boundary digest does not match configuration content"
        )
    if (
        value.schema_version != parsed.schema_version
        or value.agent_id != parsed.agent_id
        or value.boundary_version != parsed.boundary_version
        or value.execution_identity != parsed.execution_identity
        or value.allow != parsed.allow
    ):
        raise BoundaryConfigurationError(
            "boundary fields do not match validated configuration"
        )
    return parsed


def iam_role_name(arn: str) -> str | None:
    """Return the IAM role name from an IAM role ARN, or None if unusable."""
    if not isinstance(arn, str):
        return None
    parts = _split_arn(arn)
    if parts is None:
        return None
    _, _partition, service, _region, _account, resource = parts
    if service != "iam" or not resource.startswith("role/"):
        return None
    remainder = resource[len("role/") :]
    if not remainder:
        return None
    name = remainder.rsplit("/", 1)[-1]
    if not name or not IAM_IDENTIFIER_RE.fullmatch(name):
        return None
    if len(name) > MAX_ROLE_NAME_LENGTH:
        return None
    return name


def load_boundary(path: str | Path) -> Boundary:
    """Read UTF-8 JSON from path, then validate it as a boundary."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise BoundaryFileError(
            f"cannot read boundary file {file_path.name}"
        ) from exc
    return parse_boundary(text)


def _fail(path: str, reason: str) -> None:
    location = path if path else "configuration"
    raise BoundaryConfigurationError(f"{location}: {reason}")


def _parse_strict_json(text: str) -> Any:
    idx = _skip_ws(text, 0)
    if idx >= len(text):
        raise BoundaryConfigurationError("invalid JSON")
    try:
        value, idx = _parse_json_value(text, idx, "")
        idx = _skip_ws(text, idx)
        if idx != len(text):
            raise BoundaryConfigurationError("invalid JSON")
        return value
    except json.JSONDecodeError as exc:
        raise BoundaryConfigurationError("invalid JSON") from exc


def _skip_ws(text: str, idx: int) -> int:
    length = len(text)
    while idx < length and text[idx] in " \t\r\n":
        idx += 1
    return idx


def _child_path(path: str, key: str) -> str:
    return f"{path}.{key}" if path else key


def _index_path(path: str, index: int) -> str:
    return f"{path}[{index}]"


def _parse_json_value(text: str, idx: int, path: str) -> tuple[Any, int]:
    idx = _skip_ws(text, idx)
    if idx >= len(text):
        raise BoundaryConfigurationError("invalid JSON")
    char = text[idx]
    if char == "{":
        return _parse_json_object(text, idx, path)
    if char == "[":
        return _parse_json_array(text, idx, path)
    decoder = json.JSONDecoder(parse_constant=_reject_json_constant)
    return decoder.raw_decode(text, idx)


def _reject_json_constant(value: str) -> None:
    raise BoundaryConfigurationError("invalid JSON")


def _parse_json_object(text: str, idx: int, path: str) -> tuple[dict[str, Any], int]:
    idx += 1
    idx = _skip_ws(text, idx)
    if idx < len(text) and text[idx] == "}":
        return {}, idx + 1
    result: dict[str, Any] = {}
    while True:
        idx = _skip_ws(text, idx)
        if idx >= len(text) or text[idx] != '"':
            raise BoundaryConfigurationError("invalid JSON")
        key, idx = json.decoder.scanstring(text, idx + 1)
        child = _child_path(path, key)
        idx = _skip_ws(text, idx)
        if idx >= len(text) or text[idx] != ":":
            raise BoundaryConfigurationError("invalid JSON")
        idx += 1
        value, idx = _parse_json_value(text, idx, child)
        if key in result:
            _fail(child, "duplicate key")
        result[key] = value
        idx = _skip_ws(text, idx)
        if idx >= len(text):
            raise BoundaryConfigurationError("invalid JSON")
        if text[idx] == "}":
            return result, idx + 1
        if text[idx] != ",":
            raise BoundaryConfigurationError("invalid JSON")
        idx += 1


def _parse_json_array(text: str, idx: int, path: str) -> tuple[list[Any], int]:
    idx += 1
    idx = _skip_ws(text, idx)
    if idx < len(text) and text[idx] == "]":
        return [], idx + 1
    result: list[Any] = []
    index = 0
    while True:
        value, idx = _parse_json_value(text, idx, _index_path(path, index))
        result.append(value)
        idx = _skip_ws(text, idx)
        if idx >= len(text):
            raise BoundaryConfigurationError("invalid JSON")
        if text[idx] == "]":
            return result, idx + 1
        if text[idx] != ",":
            raise BoundaryConfigurationError("invalid JSON")
        idx += 1
        index += 1


def _require_object(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict) or isinstance(value, bool):
        _fail(path, "must be an object")
    return value


def _require_keys(obj: Mapping[str, Any], path: str, required: tuple[str, ...]) -> None:
    known = set(required)
    for key in obj:
        if key not in known:
            _fail(_child_path(path, key), "unknown field")
    for key in required:
        if key not in obj:
            _fail(_child_path(path, key), "missing")


def _require_str(value: Any, path: str) -> str:
    if not isinstance(value, str) or isinstance(value, bool):
        _fail(path, "must be a string")
    return value


def _require_int(value: Any, path: str) -> int:
    if type(value) is not int:
        _fail(path, "must be an integer")
    return value


def _contains_wildcard(value: str) -> bool:
    return any(marker in value for marker in WILDCARD_MARKERS)


def _split_arn(value: str) -> tuple[str, str, str, str, str, str] | None:
    parts = value.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn":
        return None
    return parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]


def _require_iam_resource(resource: str, path: str, *, kind: str) -> None:
    prefix = f"{kind}/"
    if not resource.startswith(prefix):
        _fail(path, f"must be an IAM {kind} ARN")
    remainder = resource[len(prefix) :]
    if not remainder or remainder.endswith("/"):
        _fail(path, f"must be an IAM {kind} ARN")
    segments = remainder.split("/")
    if any(not segment or not IAM_IDENTIFIER_RE.fullmatch(segment) for segment in segments):
        _fail(path, f"must be an IAM {kind} ARN")
    name = segments[-1]
    if kind == "role" and len(name) > MAX_ROLE_NAME_LENGTH:
        _fail(path, "role name must be 1-64 characters")
    if kind == "policy" and len(name) > MAX_POLICY_NAME_LENGTH:
        _fail(path, "policy name must be 1-128 characters")
    iam_path = "/" if len(segments) == 1 else "/" + "/".join(segments[:-1]) + "/"
    if len(iam_path) > MAX_IAM_PATH_LENGTH:
        _fail(path, "IAM path must be 1-512 characters")


def _validate_iam_arn(
    value: Any,
    path: str,
    *,
    kind: str,
    allow_aws_account: bool,
) -> str:
    text = _require_str(value, path)
    if _contains_wildcard(text):
        _fail(path, "wildcards and templates are not allowed")
    if len(text) > MAX_ARN_LENGTH:
        _fail(path, "ARN exceeds the maximum length")
    parts = _split_arn(text)
    if parts is None:
        _fail(path, "must be an IAM ARN")
    _, partition, service, region, account, resource = parts
    if partition not in SUPPORTED_PARTITIONS:
        _fail(path, "unsupported partition")
    if service == "sts" or resource.startswith("assumed-role/"):
        _fail(path, "STS assumed-role ARNs are not valid configuration role ARNs")
    if service != "iam":
        _fail(path, "must be an IAM ARN")
    if region != "":
        _fail(path, "IAM ARN region must be empty")
    if kind == "role":
        if account == "aws" or not ACCOUNT_ID_RE.fullmatch(account):
            _fail(path, "role ARN account must be a 12-digit account id")
        _require_iam_resource(resource, path, kind="role")
    else:
        if allow_aws_account:
            if account != "aws" and not ACCOUNT_ID_RE.fullmatch(account):
                _fail(path, "policy ARN account must be aws or a 12-digit account id")
        elif not ACCOUNT_ID_RE.fullmatch(account):
            _fail(path, "policy ARN account must be a 12-digit account id")
        _require_iam_resource(resource, path, kind="policy")
    return text


def _canonical_digest(
    schema_version: int,
    agent_id: str,
    boundary_version: int,
    identity: ExecutionIdentity,
    allow: tuple[AllowTuple, ...],
) -> str:
    payload = {
        "agent_id": agent_id,
        "allow": [
            {
                "action": item.action,
                "policy_arn": item.policy_arn,
                "role_arn": item.role_arn,
            }
            for item in sorted(
                allow, key=lambda item: (item.action, item.role_arn, item.policy_arn)
            )
        ],
        "boundary_version": boundary_version,
        "execution_identity": {
            "account_id": identity.account_id,
            "role_arn": identity.role_arn,
        },
        "schema_version": schema_version,
    }
    canonical = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_document(document: Any) -> Boundary:
    if not isinstance(document, dict):
        raise BoundaryConfigurationError("configuration must be a JSON object")
    _require_keys(document, "", TOP_LEVEL_FIELDS)

    schema_version = _require_int(document["schema_version"], "schema_version")
    if schema_version != SCHEMA_VERSION:
        _fail("schema_version", "unsupported schema version")

    agent_id = _require_str(document["agent_id"], "agent_id")
    if not agent_id or len(agent_id) > MAX_AGENT_ID_LENGTH:
        _fail("agent_id", "must be 1-64 characters in the documented format")
    if not AGENT_ID_RE.fullmatch(agent_id):
        _fail("agent_id", "must match the documented conservative format")
    if _contains_wildcard(agent_id):
        _fail("agent_id", "wildcards and templates are not allowed")

    boundary_version = _require_int(document["boundary_version"], "boundary_version")
    if boundary_version < 1:
        _fail("boundary_version", "must be a positive integer")

    identity_obj = _require_object(
        document["execution_identity"], "execution_identity"
    )
    _require_keys(identity_obj, "execution_identity", IDENTITY_FIELDS)
    account_id = _require_str(identity_obj["account_id"], "execution_identity.account_id")
    if not ACCOUNT_ID_RE.fullmatch(account_id):
        _fail("execution_identity.account_id", "must be a 12-digit string")

    role_arn = _validate_iam_arn(
        identity_obj["role_arn"],
        "execution_identity.role_arn",
        kind="role",
        allow_aws_account=False,
    )
    role_parts = _split_arn(role_arn)
    assert role_parts is not None
    partition = role_parts[1]
    if role_parts[4] != account_id:
        _fail(
            "execution_identity.role_arn",
            "role account does not match execution account",
        )

    allow_value = document["allow"]
    if not isinstance(allow_value, list):
        _fail("allow", "must be an array")

    allow_items: list[AllowTuple] = []
    seen: set[tuple[str, str, str]] = set()
    for index, entry in enumerate(allow_value):
        item_path = _index_path("allow", index)
        item = _require_object(entry, item_path)
        _require_keys(item, item_path, ALLOW_FIELDS)
        action = _require_str(item["action"], _child_path(item_path, "action"))
        if _contains_wildcard(action) or action != SUPPORTED_ACTION:
            _fail(_child_path(item_path, "action"), "unsupported action")
        target_role = _validate_iam_arn(
            item["role_arn"],
            _child_path(item_path, "role_arn"),
            kind="role",
            allow_aws_account=False,
        )
        policy_arn = _validate_iam_arn(
            item["policy_arn"],
            _child_path(item_path, "policy_arn"),
            kind="policy",
            allow_aws_account=True,
        )
        target_parts = _split_arn(target_role)
        policy_parts = _split_arn(policy_arn)
        assert target_parts is not None and policy_parts is not None
        if target_parts[1] != partition or policy_parts[1] != partition:
            _fail(item_path, "partition must match execution identity")
        if target_parts[4] != account_id:
            _fail(
                _child_path(item_path, "role_arn"),
                "role account does not match execution account",
            )
        if policy_parts[4] != "aws" and policy_parts[4] != account_id:
            _fail(
                _child_path(item_path, "policy_arn"),
                "customer-managed policy account does not match execution account",
            )
        key = (action, target_role, policy_arn)
        if key in seen:
            _fail(item_path, "duplicate allow tuple")
        seen.add(key)
        allow_items.append(
            AllowTuple(action=action, role_arn=target_role, policy_arn=policy_arn)
        )

    identity = ExecutionIdentity(account_id=account_id, role_arn=role_arn)
    allow = tuple(allow_items)
    digest = _canonical_digest(
        schema_version, agent_id, boundary_version, identity, allow
    )
    return Boundary(
        schema_version=schema_version,
        agent_id=agent_id,
        boundary_version=boundary_version,
        execution_identity=identity,
        allow=allow,
        digest=digest,
    )
