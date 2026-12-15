"""Validated local policy-finding record. Persistence is a separate adapter.

This module reuses evaluate_boundary. It does not implement a second
evaluator, read agent telemetry, or create AWS clients.

Structural validation and hashing check that a record is internally
consistent. They do not independently prove that evaluate_boundary ran.
The builder is the path that evaluates an event against a boundary.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping

from vautyn.boundary import (
    ACCOUNT_ID_RE,
    AGENT_ID_RE,
    SUPPORTED_ACTION,
    Boundary,
    require_validated_boundary,
)
from vautyn.evaluate import (
    REASON_APPROVED_TUPLE,
    REASON_IDENTITY_MISSING,
    REASON_MALFORMED_EVENT,
    REASON_MALFORMED_IDENTITY,
    REASON_MALFORMED_RESOURCE,
    REASON_NO_APPLICABLE_BOUNDARY,
    REASON_RESOURCE_MISSING,
    REASON_ROLE_COMPARISON_UNSUPPORTED,
    REASON_UNAPPROVED_TUPLE,
    REASON_UNSUPPORTED_ACTION,
    REASON_UNSUPPORTED_IDENTITY,
    RULE_ID,
    RULE_VERSION,
    VIOLATION_SEVERITY,
    PolicyFinding,
    evaluate_boundary,
)
from vautyn.spans import isoformat_z

SCHEMA_VERSION = 1
RECORD_TYPE = "policy_finding"
REGION_UNSPECIFIED = "unspecified"
FINDING_SK_PREFIX = "FINDING"
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
OUTCOMES = frozenset({"within_boundary", "violation", "cannot_evaluate"})
REASONS_FOR_OUTCOME = {
    "within_boundary": frozenset({REASON_APPROVED_TUPLE}),
    "violation": frozenset({REASON_UNAPPROVED_TUPLE}),
    "cannot_evaluate": frozenset(
        {
            REASON_MALFORMED_EVENT,
            REASON_UNSUPPORTED_ACTION,
            REASON_MALFORMED_IDENTITY,
            REASON_IDENTITY_MISSING,
            REASON_UNSUPPORTED_IDENTITY,
            REASON_NO_APPLICABLE_BOUNDARY,
            REASON_RESOURCE_MISSING,
            REASON_MALFORMED_RESOURCE,
            REASON_ROLE_COMPARISON_UNSUPPORTED,
        }
    ),
}
APPLICABLE_REASONS = frozenset(
    {
        REASON_APPROVED_TUPLE,
        REASON_UNAPPROVED_TUPLE,
        REASON_RESOURCE_MISSING,
        REASON_MALFORMED_RESOURCE,
        REASON_ROLE_COMPARISON_UNSUPPORTED,
    }
)
SEMANTIC_KEYS = (
    "schema_version",
    "record_type",
    "finding_id",
    "aws_account",
    "event_id",
    "aws_region",
    "event_time",
    "event_source",
    "source_identity",
    "execution_role_arn",
    "action",
    "observed_role_name",
    "observed_policy_arn",
    "error_code",
    "outcome",
    "reason",
    "severity",
    "rule_id",
    "rule_version",
    "boundary_considered",
    "boundary_applicable",
    "considered_agent_id",
    "considered_boundary_version",
    "considered_boundary_digest",
    "agent_id",
    "missing_evidence",
    "unsupported_evidence",
    "malformed_evidence",
)


class PolicyFindingIdentityError(ValueError):
    """The CloudTrail detail cannot be identified safely for persistence."""


class PolicyFindingProvenanceError(ValueError):
    """Boundary or finding provenance does not match the evaluation inputs."""


class PolicyFindingRecordError(ValueError):
    """A policy-finding record or stored item is malformed."""


@dataclass(frozen=True)
class StoredPolicyFinding:
    """Immutable policy-finding record. Mutating to_dict() does not affect it."""

    schema_version: int
    record_type: str
    aws_account: str
    event_id: str
    aws_region: str | None
    event_time: str | None
    event_source: str | None
    source_identity: str | None
    execution_role_arn: str | None
    action: str | None
    observed_role_name: str | None
    observed_policy_arn: str | None
    error_code: str | None
    outcome: str
    reason: str
    severity: str | None
    rule_id: str
    rule_version: int
    boundary_considered: bool
    boundary_applicable: bool
    considered_agent_id: str
    considered_boundary_version: int
    considered_boundary_digest: str
    agent_id: str | None
    missing_evidence: tuple[str, ...]
    unsupported_evidence: tuple[str, ...]
    malformed_evidence: tuple[str, ...]
    evaluated_at: str
    finding_id: str
    semantic_digest: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "missing_evidence", _frozen_str_tuple(self.missing_evidence, "missing_evidence")
        )
        object.__setattr__(
            self,
            "unsupported_evidence",
            _frozen_str_tuple(self.unsupported_evidence, "unsupported_evidence"),
        )
        object.__setattr__(
            self,
            "malformed_evidence",
            _frozen_str_tuple(self.malformed_evidence, "malformed_evidence"),
        )
        validate_policy_finding_item(
            _record_as_item(self),
            expected_pk=finding_partition_key(self.aws_account),
            expected_sk=finding_sort_key(
                event_id=self.event_id,
                aws_region=self.aws_region,
                rule_id=self.rule_id,
                rule_version=self.rule_version,
                boundary_version=self.considered_boundary_version,
                boundary_digest=self.considered_boundary_digest,
            ),
            allow_decimal=False,
        )

    @property
    def pk(self) -> str:
        return finding_partition_key(self.aws_account)

    @property
    def sk(self) -> str:
        return finding_sort_key(
            event_id=self.event_id,
            aws_region=self.aws_region,
            rule_id=self.rule_id,
            rule_version=self.rule_version,
            boundary_version=self.considered_boundary_version,
            boundary_digest=self.considered_boundary_digest,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a detached JSON-ready mapping, including null optional fields."""
        return {
            "schema_version": self.schema_version,
            "record_type": self.record_type,
            "finding_id": self.finding_id,
            "aws_account": self.aws_account,
            "event_id": self.event_id,
            "aws_region": self.aws_region,
            "event_time": self.event_time,
            "event_source": self.event_source,
            "source_identity": self.source_identity,
            "execution_role_arn": self.execution_role_arn,
            "action": self.action,
            "observed_role_name": self.observed_role_name,
            "observed_policy_arn": self.observed_policy_arn,
            "error_code": self.error_code,
            "outcome": self.outcome,
            "reason": self.reason,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "boundary_considered": self.boundary_considered,
            "boundary_applicable": self.boundary_applicable,
            "considered_agent_id": self.considered_agent_id,
            "considered_boundary_version": self.considered_boundary_version,
            "considered_boundary_digest": self.considered_boundary_digest,
            "agent_id": self.agent_id,
            "missing_evidence": list(self.missing_evidence),
            "unsupported_evidence": list(self.unsupported_evidence),
            "malformed_evidence": list(self.malformed_evidence),
            "evaluated_at": self.evaluated_at,
            "semantic_digest": self.semantic_digest,
        }

    def to_item(self) -> dict[str, Any]:
        """Return a detached DynamoDB item. Null optional attributes are omitted."""
        return _item_from_validated(self.to_dict(), pk=self.pk, sk=self.sk)


def build_policy_finding_record(
    boundary: Boundary,
    event: Mapping[str, object],
    *,
    evaluated_at: datetime,
    finding: PolicyFinding | None = None,
) -> StoredPolicyFinding:
    """Evaluate and build a persistable record. Does not write."""
    validated = require_validated_boundary(boundary)
    if not isinstance(event, Mapping):
        raise PolicyFindingIdentityError("event must be a CloudTrail detail object")
    computed = evaluate_boundary(validated, event)
    if finding is not None:
        if finding.to_dict() != computed.to_dict():
            raise PolicyFindingProvenanceError(
                "supplied finding does not match evaluate_boundary result"
            )
    _require_finding_agrees_with_boundary(computed, validated)
    identity = require_event_identity(event, computed)
    evaluated_stamp = _require_evaluated_at(evaluated_at)
    pk = finding_partition_key(identity.aws_account)
    sk = finding_sort_key(
        event_id=identity.event_id,
        aws_region=identity.aws_region,
        rule_id=computed.rule_id,
        rule_version=computed.rule_version,
        boundary_version=validated.boundary_version,
        boundary_digest=validated.digest,
    )
    finding_id = f"{pk}\n{sk}"
    payload = {
        "schema_version": SCHEMA_VERSION,
        "record_type": RECORD_TYPE,
        "finding_id": finding_id,
        "aws_account": identity.aws_account,
        "event_id": identity.event_id,
        "aws_region": identity.aws_region,
        "event_time": identity.event_time,
        "event_source": identity.event_source,
        "source_identity": computed.source_identity,
        "execution_role_arn": computed.execution_role_arn,
        "action": computed.action,
        "observed_role_name": computed.observed_role_name,
        "observed_policy_arn": computed.observed_policy_arn,
        "error_code": computed.error_code,
        "outcome": computed.outcome,
        "reason": computed.reason,
        "severity": computed.severity,
        "rule_id": computed.rule_id,
        "rule_version": computed.rule_version,
        "boundary_considered": computed.boundary_considered,
        "boundary_applicable": computed.boundary_applicable,
        "considered_agent_id": validated.agent_id,
        "considered_boundary_version": validated.boundary_version,
        "considered_boundary_digest": validated.digest,
        "agent_id": computed.agent_id,
        "missing_evidence": list(computed.missing_evidence),
        "unsupported_evidence": list(computed.unsupported_evidence),
        "malformed_evidence": list(computed.malformed_evidence),
    }
    digest = semantic_digest(payload)
    return StoredPolicyFinding(
        schema_version=SCHEMA_VERSION,
        record_type=RECORD_TYPE,
        aws_account=identity.aws_account,
        event_id=identity.event_id,
        aws_region=identity.aws_region,
        event_time=identity.event_time,
        event_source=identity.event_source,
        source_identity=computed.source_identity,
        execution_role_arn=computed.execution_role_arn,
        action=computed.action,
        observed_role_name=computed.observed_role_name,
        observed_policy_arn=computed.observed_policy_arn,
        error_code=computed.error_code,
        outcome=computed.outcome,
        reason=computed.reason,
        severity=computed.severity,
        rule_id=computed.rule_id,
        rule_version=computed.rule_version,
        boundary_considered=computed.boundary_considered,
        boundary_applicable=computed.boundary_applicable,
        considered_agent_id=validated.agent_id,
        considered_boundary_version=validated.boundary_version,
        considered_boundary_digest=validated.digest,
        agent_id=computed.agent_id,
        missing_evidence=tuple(computed.missing_evidence),
        unsupported_evidence=tuple(computed.unsupported_evidence),
        malformed_evidence=tuple(computed.malformed_evidence),
        evaluated_at=evaluated_stamp,
        finding_id=finding_id,
        semantic_digest=digest,
    )


def require_valid_policy_finding_record(record: StoredPolicyFinding) -> dict[str, Any]:
    """Re-validate a record before persistence. Does not evaluate an event."""
    if not isinstance(record, StoredPolicyFinding):
        raise TypeError("record must be a StoredPolicyFinding")
    return validate_policy_finding_item(
        _record_as_item(record),
        expected_pk=record.pk,
        expected_sk=record.sk,
        allow_decimal=False,
    )


def finding_partition_key(aws_account: str) -> str:
    return f"ACCOUNT#{aws_account}"


def finding_sort_key(
    *,
    event_id: str,
    aws_region: str | None,
    rule_id: str,
    rule_version: int,
    boundary_version: int,
    boundary_digest: str,
) -> str:
    region = aws_region if aws_region is not None else REGION_UNSPECIFIED
    return (
        f"{FINDING_SK_PREFIX}#{event_id}#{region}#{rule_id}#"
        f"{rule_version}#{boundary_version}#{boundary_digest}"
    )


@dataclass(frozen=True)
class _EventIdentity:
    aws_account: str
    event_id: str
    aws_region: str | None
    event_time: str | None
    event_source: str | None


def require_event_identity(
    event: Mapping[str, object], finding: PolicyFinding
) -> _EventIdentity:
    event_id = event.get("eventID")
    if not isinstance(event_id, str) or not event_id or "#" in event_id:
        raise PolicyFindingIdentityError(
            "CloudTrail eventID is required and must not be manufactured"
        )
    account = event.get("recipientAccountId")
    if not isinstance(account, str) or not ACCOUNT_ID_RE.fullmatch(account):
        raise PolicyFindingIdentityError(
            "recipientAccountId is required as a 12-digit account id"
        )
    if finding.event_id is not None and finding.event_id != event_id:
        raise PolicyFindingProvenanceError("finding event_id does not match CloudTrail eventID")
    if finding.aws_account is not None and finding.aws_account != account:
        raise PolicyFindingProvenanceError(
            "finding aws_account does not match recipientAccountId"
        )
    region = _optional_observed_string(event.get("awsRegion"))
    if region is not None and ("#" in region or region == REGION_UNSPECIFIED):
        raise PolicyFindingIdentityError("awsRegion cannot be used as a sort-key component")
    return _EventIdentity(
        aws_account=account,
        event_id=event_id,
        aws_region=region,
        event_time=_optional_observed_string(event.get("eventTime")),
        event_source=_optional_observed_string(event.get("eventSource")),
    )


def semantic_digest(payload: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        {key: payload[key] for key in SEMANTIC_KEYS},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def stored_semantic_digest(item: Mapping[str, Any]) -> str:
    """Return the digest of a stored item after it already validates."""
    validated = validate_policy_finding_item(item, allow_decimal=True)
    return validated["semantic_digest"]


def compute_semantic_digest(item: Mapping[str, Any], *, allow_decimal: bool = False) -> str:
    """Hash validated content. Does not treat a stale stored digest as correct."""
    validated = validate_policy_finding_item(
        item, allow_decimal=allow_decimal, check_digest=False
    )
    return validated["semantic_digest"]


def parse_stored_finding_item(
    item: Mapping[str, Any],
    *,
    expected_pk: str | None = None,
    expected_sk: str | None = None,
) -> dict[str, Any]:
    """Fully validate a stored item before duplicate/conflict classification."""
    return validate_policy_finding_item(
        item,
        expected_pk=expected_pk,
        expected_sk=expected_sk,
        allow_decimal=True,
    )


def validate_policy_finding_item(
    item: Mapping[str, Any],
    *,
    expected_pk: str | None = None,
    expected_sk: str | None = None,
    allow_decimal: bool = False,
    check_digest: bool = True,
) -> dict[str, Any]:
    """Validate construction and persistence fields. Does not evaluate AWS events."""
    if not isinstance(item, Mapping) or isinstance(item, (str, bytes)):
        raise PolicyFindingRecordError("policy finding is not a record")
    schema_version = _require_positive_int(
        item.get("schema_version"), "schema_version", allow_decimal=allow_decimal
    )
    if schema_version != SCHEMA_VERSION:
        raise PolicyFindingRecordError("policy finding has unsupported schema version")
    if item.get("record_type") != RECORD_TYPE:
        raise PolicyFindingRecordError("item is not a policy finding")
    account = _require_account(item.get("aws_account"))
    event_id = _require_event_id(item.get("event_id"))
    aws_region = _optional_key_string(item.get("aws_region"), "aws_region")
    event_time = _optional_observed_field(item.get("event_time"), "event_time")
    event_source = _optional_observed_field(item.get("event_source"), "event_source")
    source_identity = _optional_observed_field(item.get("source_identity"), "source_identity")
    execution_role_arn = _optional_observed_field(
        item.get("execution_role_arn"), "execution_role_arn"
    )
    action = _optional_observed_field(item.get("action"), "action")
    if action is not None and action != SUPPORTED_ACTION:
        raise PolicyFindingRecordError("policy finding action is not supported")
    observed_role_name = _optional_observed_field(
        item.get("observed_role_name"), "observed_role_name"
    )
    observed_policy_arn = _optional_observed_field(
        item.get("observed_policy_arn"), "observed_policy_arn"
    )
    error_code = _optional_observed_field(item.get("error_code"), "error_code")
    outcome = _require_enum_string(item.get("outcome"), "outcome")
    reason = _require_enum_string(item.get("reason"), "reason")
    if outcome not in OUTCOMES:
        raise PolicyFindingRecordError("policy finding outcome is not supported")
    allowed_reasons = REASONS_FOR_OUTCOME[outcome]
    if reason not in allowed_reasons:
        raise PolicyFindingRecordError("policy finding reason does not match outcome")
    applicable = _require_bool(item.get("boundary_applicable"), "boundary_applicable")
    considered = _require_bool(item.get("boundary_considered"), "boundary_considered")
    if considered is not True:
        raise PolicyFindingRecordError("policy finding must record a considered boundary")
    expected_applicable = reason in APPLICABLE_REASONS
    if applicable is not expected_applicable:
        raise PolicyFindingRecordError("policy finding applicability does not match reason")
    severity = item.get("severity")
    if outcome == "violation":
        if severity != VIOLATION_SEVERITY:
            raise PolicyFindingRecordError("violation severity does not match the evaluator")
    elif severity is not None:
        raise PolicyFindingRecordError("non-violation findings must not carry severity")
    rule_id = item.get("rule_id")
    if rule_id != RULE_ID:
        raise PolicyFindingRecordError("policy finding rule_id does not match the evaluator")
    rule_version = _require_positive_int(
        item.get("rule_version"), "rule_version", allow_decimal=allow_decimal
    )
    considered_agent = item.get("considered_agent_id")
    if not isinstance(considered_agent, str) or not AGENT_ID_RE.fullmatch(considered_agent):
        raise PolicyFindingRecordError("policy finding considered_agent_id is malformed")
    boundary_version = _require_positive_int(
        item.get("considered_boundary_version"),
        "considered_boundary_version",
        allow_decimal=allow_decimal,
    )
    boundary_digest = item.get("considered_boundary_digest")
    if not isinstance(boundary_digest, str) or not DIGEST_RE.fullmatch(boundary_digest):
        raise PolicyFindingRecordError("policy finding considered_boundary_digest is malformed")
    agent_id = item.get("agent_id")
    if applicable:
        if agent_id != considered_agent:
            raise PolicyFindingRecordError(
                "applicable finding agent_id must match considered_agent_id"
            )
    elif agent_id is not None:
        raise PolicyFindingRecordError(
            "non-applicable finding must not assign boundary agent_id as the caller"
        )
    missing = _frozen_str_tuple(item.get("missing_evidence"), "missing_evidence")
    unsupported = _frozen_str_tuple(item.get("unsupported_evidence"), "unsupported_evidence")
    malformed = _frozen_str_tuple(item.get("malformed_evidence"), "malformed_evidence")
    evaluated_at = require_evaluated_at_stamp(item.get("evaluated_at"))
    pk = finding_partition_key(account)
    sk = finding_sort_key(
        event_id=event_id,
        aws_region=aws_region,
        rule_id=rule_id,
        rule_version=rule_version,
        boundary_version=boundary_version,
        boundary_digest=boundary_digest,
    )
    finding_id = item.get("finding_id")
    if finding_id != f"{pk}\n{sk}":
        raise PolicyFindingRecordError("policy finding identity is inconsistent")
    stored_pk = item.get("PK")
    stored_sk = item.get("SK")
    if stored_pk != pk or stored_sk != sk:
        raise PolicyFindingRecordError("policy finding keys do not match identity fields")
    if expected_pk is not None and stored_pk != expected_pk:
        raise PolicyFindingRecordError("policy finding PK does not match the requested identity")
    if expected_sk is not None and stored_sk != expected_sk:
        raise PolicyFindingRecordError("policy finding SK does not match the requested identity")
    semantic = {
        "schema_version": schema_version,
        "record_type": RECORD_TYPE,
        "finding_id": finding_id,
        "aws_account": account,
        "event_id": event_id,
        "aws_region": aws_region,
        "event_time": event_time,
        "event_source": event_source,
        "source_identity": source_identity,
        "execution_role_arn": execution_role_arn,
        "action": action,
        "observed_role_name": observed_role_name,
        "observed_policy_arn": observed_policy_arn,
        "error_code": error_code,
        "outcome": outcome,
        "reason": reason,
        "severity": severity,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "boundary_considered": considered,
        "boundary_applicable": applicable,
        "considered_agent_id": considered_agent,
        "considered_boundary_version": boundary_version,
        "considered_boundary_digest": boundary_digest,
        "agent_id": agent_id,
        "missing_evidence": list(missing),
        "unsupported_evidence": list(unsupported),
        "malformed_evidence": list(malformed),
    }
    computed_digest = semantic_digest(semantic)
    digest = item.get("semantic_digest")
    if check_digest:
        if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
            raise PolicyFindingRecordError("policy finding semantic_digest is malformed")
        if digest != computed_digest:
            raise PolicyFindingRecordError(
                "policy finding semantic_digest does not match content"
            )
    return _item_from_validated(
        {**semantic, "evaluated_at": evaluated_at, "semantic_digest": computed_digest},
        pk=pk,
        sk=sk,
    )


def _record_as_item(record: StoredPolicyFinding) -> dict[str, Any]:
    payload = record.to_dict()
    payload["PK"] = record.pk
    payload["SK"] = record.sk
    return payload


def _item_from_validated(payload: Mapping[str, Any], *, pk: str, sk: str) -> dict[str, Any]:
    item: dict[str, Any] = {
        "PK": pk,
        "SK": sk,
        "record_type": payload["record_type"],
        "schema_version": payload["schema_version"],
        "finding_id": payload["finding_id"],
        "aws_account": payload["aws_account"],
        "event_id": payload["event_id"],
        "outcome": payload["outcome"],
        "reason": payload["reason"],
        "rule_id": payload["rule_id"],
        "rule_version": payload["rule_version"],
        "boundary_considered": payload["boundary_considered"],
        "boundary_applicable": payload["boundary_applicable"],
        "considered_agent_id": payload["considered_agent_id"],
        "considered_boundary_version": payload["considered_boundary_version"],
        "considered_boundary_digest": payload["considered_boundary_digest"],
        "missing_evidence": list(payload["missing_evidence"]),
        "unsupported_evidence": list(payload["unsupported_evidence"]),
        "malformed_evidence": list(payload["malformed_evidence"]),
        "evaluated_at": payload["evaluated_at"],
        "semantic_digest": payload["semantic_digest"],
    }
    for key in (
        "aws_region",
        "event_time",
        "event_source",
        "source_identity",
        "execution_role_arn",
        "action",
        "observed_role_name",
        "observed_policy_arn",
        "error_code",
        "severity",
        "agent_id",
    ):
        value = payload.get(key)
        if value is not None:
            item[key] = value
    return item


def _require_finding_agrees_with_boundary(finding: PolicyFinding, boundary: Boundary) -> None:
    if finding.rule_id != RULE_ID:
        raise PolicyFindingProvenanceError("finding rule identity does not match the evaluator")
    if finding.boundary_digest != boundary.digest:
        raise PolicyFindingProvenanceError("finding boundary digest does not match the boundary")
    if finding.boundary_version != boundary.boundary_version:
        raise PolicyFindingProvenanceError("finding boundary version does not match the boundary")
    if finding.boundary_applicable:
        if finding.agent_id != boundary.agent_id:
            raise PolicyFindingProvenanceError(
                "applicable finding agent_id does not match the boundary"
            )
    elif finding.agent_id is not None:
        raise PolicyFindingProvenanceError(
            "non-applicable finding must not assign boundary agent_id as the caller"
        )


def _optional_observed_string(value: object) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def _optional_observed_field(value: object, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or isinstance(value, bool) or not value:
        raise PolicyFindingRecordError(f"policy finding {field} is malformed")
    return value


def _optional_key_string(value: object, field: str) -> str | None:
    text = _optional_observed_field(value, field)
    if text is not None and ("#" in text or text == REGION_UNSPECIFIED):
        raise PolicyFindingRecordError(f"policy finding {field} cannot be a sort-key component")
    return text


def _require_account(value: object) -> str:
    if not isinstance(value, str) or not ACCOUNT_ID_RE.fullmatch(value):
        raise PolicyFindingRecordError("policy finding aws_account is malformed")
    return value


def _require_event_id(value: object) -> str:
    if not isinstance(value, str) or not value or "#" in value:
        raise PolicyFindingRecordError("policy finding event_id is malformed")
    return value


def _require_evaluated_at(value: datetime) -> str:
    if not isinstance(value, datetime):
        raise PolicyFindingProvenanceError("evaluated_at must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise PolicyFindingProvenanceError("evaluated_at must be timezone-aware")
    return isoformat_z(value)


def require_evaluated_at_stamp(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise PolicyFindingRecordError("evaluated_at is missing or malformed")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise PolicyFindingRecordError("evaluated_at is not a timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PolicyFindingRecordError("evaluated_at must be timezone-aware")
    return value


def _require_positive_int(value: object, field: str, *, allow_decimal: bool) -> int:
    if type(value) is int:
        number = value
    elif allow_decimal and isinstance(value, Decimal) and not isinstance(value, bool):
        try:
            integral = int(value)
        except (ValueError, OverflowError, InvalidOperation) as exc:
            raise PolicyFindingRecordError(f"policy finding {field} is malformed") from exc
        if value != integral:
            raise PolicyFindingRecordError(f"policy finding {field} is fractional")
        number = integral
    else:
        raise PolicyFindingRecordError(f"policy finding {field} is malformed")
    if number < 1:
        raise PolicyFindingRecordError(f"policy finding {field} must be a positive integer")
    return number


def _require_enum_string(value: object, field: str) -> str:
    if type(value) is not str:
        raise PolicyFindingRecordError(f"policy finding {field} is malformed")
    return value


def _require_bool(value: object, field: str) -> bool:
    if type(value) is not bool:
        raise PolicyFindingRecordError(f"policy finding {field} is malformed")
    return value


def _frozen_str_tuple(value: object, field: str | None = None) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise PolicyFindingRecordError(
            f"policy finding {field or 'evidence'} is malformed"
        )
    items: list[str] = []
    for entry in value:
        if not isinstance(entry, str) or isinstance(entry, bool):
            raise PolicyFindingRecordError(
                f"policy finding {field or 'evidence'} is malformed"
            )
        items.append(entry)
    return tuple(items)

