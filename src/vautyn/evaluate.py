"""Local AttachRolePolicy boundary evaluator.

This module binds a validated operator-owned Boundary to a CloudTrail
*detail* object and returns an independent policy finding. It does not
read agent telemetry, consult attribution candidates, call AWS, or
perform I/O. It does not unwrap EventBridge envelopes.

Identity binding uses the AWS-observed IAM issuer ARN at
userIdentity.sessionContext.sessionIssuer.arn. SourceIdentity is
retained as observed context only; it never grants a boundary.

CloudTrail requestParameters.roleName is compared to the role name
extracted from an allowed IAM role ARN under the independently bound
account and partition. IAM role names are unique within an account
regardless of path (CreateRole / IAM paths documentation). Configured
paths are never copied into AWS-observed facts, and observed roleName
values that contain a path are not stripped to force a match.

A person using the same configured AWS role cannot automatically be
distinguished from an agent using that role.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Mapping

from vautyn.boundary import (
    ACCOUNT_ID_RE,
    IAM_IDENTIFIER_RE,
    MAX_ARN_LENGTH,
    MAX_IAM_PATH_LENGTH,
    MAX_POLICY_NAME_LENGTH,
    MAX_ROLE_NAME_LENGTH,
    SUPPORTED_ACTION,
    SUPPORTED_PARTITIONS,
    Boundary,
    iam_role_name,
    require_validated_boundary,
    _split_arn,
)

RULE_ID = "VAUTYN-IAM-001"
RULE_VERSION = 1
VIOLATION_SEVERITY = "medium"
SUPPORTED_EVENT_SOURCE = "iam.amazonaws.com"
SUPPORTED_EVENT_NAME = "AttachRolePolicy"
SUPPORTED_IDENTITY_TYPE = "AssumedRole"
SUPPORTED_ISSUER_TYPE = "Role"

Outcome = Literal["within_boundary", "violation", "cannot_evaluate"]

REASON_MALFORMED_EVENT = "malformed_event"
REASON_UNSUPPORTED_ACTION = "unsupported_action"
REASON_MALFORMED_IDENTITY = "malformed_aws_identity"
REASON_IDENTITY_MISSING = "required_aws_identity_missing"
REASON_UNSUPPORTED_IDENTITY = "unsupported_identity_type"
REASON_NO_APPLICABLE_BOUNDARY = "no_applicable_boundary"
REASON_RESOURCE_MISSING = "required_aws_resource_missing"
REASON_MALFORMED_RESOURCE = "malformed_aws_resource"
REASON_ROLE_COMPARISON_UNSUPPORTED = "role_comparison_unsupported"
REASON_APPROVED_TUPLE = "approved_tuple"
REASON_UNAPPROVED_TUPLE = "unapproved_tuple"


class EvaluatorInputError(TypeError):
    """The caller did not pass a CloudTrail detail mapping."""


@dataclass(frozen=True)
class PolicyFinding:
    """Independent policy finding. Mutating to_dict() does not affect it."""

    outcome: Outcome
    reason: str
    rule_id: str
    rule_version: int
    severity: str | None
    boundary_considered: bool
    boundary_applicable: bool
    boundary_version: int
    boundary_digest: str
    agent_id: str | None
    event_id: str | None
    aws_account: str | None
    execution_role_arn: str | None
    action: str | None
    observed_role_name: str | None
    observed_policy_arn: str | None
    error_code: str | None
    source_identity: str | None
    missing_evidence: tuple[str, ...]
    unsupported_evidence: tuple[str, ...]
    malformed_evidence: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a detached JSON-ready mapping."""
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "severity": self.severity,
            "boundary_considered": self.boundary_considered,
            "boundary_applicable": self.boundary_applicable,
            "boundary_version": self.boundary_version,
            "boundary_digest": self.boundary_digest,
            "agent_id": self.agent_id,
            "event_id": self.event_id,
            "aws_account": self.aws_account,
            "execution_role_arn": self.execution_role_arn,
            "action": self.action,
            "observed_role_name": self.observed_role_name,
            "observed_policy_arn": self.observed_policy_arn,
            "error_code": self.error_code,
            "source_identity": self.source_identity,
            "missing_evidence": list(self.missing_evidence),
            "unsupported_evidence": list(self.unsupported_evidence),
            "malformed_evidence": list(self.malformed_evidence),
        }


def evaluate_boundary(
    boundary: Boundary, event: Mapping[str, object]
) -> PolicyFinding:
    """Evaluate a CloudTrail detail object against a validated boundary."""
    validated = require_validated_boundary(boundary)
    if not isinstance(event, Mapping):
        raise EvaluatorInputError("event must be a CloudTrail detail object")
    return _evaluate(validated, event)


def _evaluate(boundary: Boundary, event: Mapping[str, object]) -> PolicyFinding:
    event_id = _optional_string(event.get("eventID"))
    error_code = _optional_string(event.get("errorCode"))
    source_identity = _source_identity(event)

    source = event.get("eventSource")
    name = event.get("eventName")
    source_ok = isinstance(source, str) and bool(source)
    name_ok = isinstance(name, str) and bool(name)
    if not source_ok or not name_ok:
        malformed: list[str] = []
        missing: list[str] = []
        if "eventSource" not in event or source is None:
            missing.append("eventSource")
        elif not source_ok:
            malformed.append("eventSource")
        if "eventName" not in event or name is None:
            missing.append("eventName")
        elif not name_ok:
            malformed.append("eventName")
        return _finding(
            boundary,
            outcome="cannot_evaluate",
            reason=REASON_MALFORMED_EVENT,
            applicable=False,
            event_id=event_id,
            error_code=error_code,
            source_identity=source_identity,
            missing_evidence=tuple(missing),
            malformed_evidence=tuple(malformed),
        )

    if source != SUPPORTED_EVENT_SOURCE or name != SUPPORTED_EVENT_NAME:
        return _finding(
            boundary,
            outcome="cannot_evaluate",
            reason=REASON_UNSUPPORTED_ACTION,
            applicable=False,
            event_id=event_id,
            error_code=error_code,
            source_identity=source_identity,
            unsupported_evidence=_unsupported_action_fields(source, name),
        )

    action = SUPPORTED_ACTION
    identity = _bind_identity(boundary, event)
    if identity.status != "applicable":
        return _finding(
            boundary,
            outcome="cannot_evaluate",
            reason=identity.reason,
            applicable=False,
            event_id=event_id,
            aws_account=identity.aws_account,
            execution_role_arn=identity.role_arn,
            action=action,
            error_code=error_code,
            source_identity=source_identity,
            missing_evidence=identity.missing,
            unsupported_evidence=identity.unsupported,
            malformed_evidence=identity.malformed,
        )

    resources = _extract_resources(event, identity)
    if resources.status != "ok":
        return _finding(
            boundary,
            outcome="cannot_evaluate",
            reason=resources.reason,
            applicable=True,
            event_id=event_id,
            aws_account=identity.aws_account,
            execution_role_arn=identity.role_arn,
            action=action,
            observed_role_name=resources.role_name,
            observed_policy_arn=resources.policy_arn,
            error_code=error_code,
            source_identity=source_identity,
            missing_evidence=resources.missing,
            malformed_evidence=resources.malformed,
        )

    approved = _allowlist_match(
        boundary, identity, resources.role_name or "", resources.policy_arn or ""
    )
    if approved == "unsupported":
        return _finding(
            boundary,
            outcome="cannot_evaluate",
            reason=REASON_ROLE_COMPARISON_UNSUPPORTED,
            applicable=True,
            event_id=event_id,
            aws_account=identity.aws_account,
            execution_role_arn=identity.role_arn,
            action=action,
            observed_role_name=resources.role_name,
            observed_policy_arn=resources.policy_arn,
            error_code=error_code,
            source_identity=source_identity,
        )
    if approved:
        return _finding(
            boundary,
            outcome="within_boundary",
            reason=REASON_APPROVED_TUPLE,
            applicable=True,
            event_id=event_id,
            aws_account=identity.aws_account,
            execution_role_arn=identity.role_arn,
            action=action,
            observed_role_name=resources.role_name,
            observed_policy_arn=resources.policy_arn,
            error_code=error_code,
            source_identity=source_identity,
        )
    return _finding(
        boundary,
        outcome="violation",
        reason=REASON_UNAPPROVED_TUPLE,
        applicable=True,
        event_id=event_id,
        aws_account=identity.aws_account,
        execution_role_arn=identity.role_arn,
        action=action,
        observed_role_name=resources.role_name,
        observed_policy_arn=resources.policy_arn,
        error_code=error_code,
        source_identity=source_identity,
    )


@dataclass(frozen=True)
class _IdentityResult:
    status: Literal["applicable", "reject"]
    reason: str
    aws_account: str | None = None
    role_arn: str | None = None
    partition: str | None = None
    missing: tuple[str, ...] = ()
    malformed: tuple[str, ...] = ()
    unsupported: tuple[str, ...] = ()


@dataclass(frozen=True)
class _ResourceResult:
    status: Literal["ok", "reject"]
    reason: str
    role_name: str | None = None
    policy_arn: str | None = None
    missing: tuple[str, ...] = ()
    malformed: tuple[str, ...] = ()


def _bind_identity(
    boundary: Boundary, event: Mapping[str, object]
) -> _IdentityResult:
    user = event.get("userIdentity")
    if user is None or "userIdentity" not in event:
        return _IdentityResult(
            "reject",
            REASON_IDENTITY_MISSING,
            missing=("userIdentity",),
        )
    if not isinstance(user, Mapping):
        return _IdentityResult(
            "reject",
            REASON_MALFORMED_IDENTITY,
            malformed=("userIdentity",),
        )

    identity_type = user.get("type")
    if "type" not in user or identity_type is None:
        return _IdentityResult(
            "reject",
            REASON_IDENTITY_MISSING,
            missing=("userIdentity.type",),
        )
    if not isinstance(identity_type, str) or not identity_type:
        return _IdentityResult(
            "reject",
            REASON_MALFORMED_IDENTITY,
            malformed=("userIdentity.type",),
        )
    if identity_type != SUPPORTED_IDENTITY_TYPE:
        return _IdentityResult(
            "reject",
            REASON_UNSUPPORTED_IDENTITY,
            unsupported=("userIdentity.type",),
        )

    missing: list[str] = []
    malformed: list[str] = []

    recipient = event.get("recipientAccountId")
    if "recipientAccountId" not in event or recipient is None:
        missing.append("recipientAccountId")
    elif not _account_id(recipient):
        malformed.append("recipientAccountId")

    account = user.get("accountId")
    if "accountId" not in user or account is None:
        missing.append("userIdentity.accountId")
    elif not _account_id(account):
        malformed.append("userIdentity.accountId")

    session = user.get("sessionContext")
    issuer: Mapping[str, object] | None = None
    if "sessionContext" not in user or session is None:
        missing.append("userIdentity.sessionContext")
    elif not isinstance(session, Mapping):
        malformed.append("userIdentity.sessionContext")
    else:
        issuer_value = session.get("sessionIssuer")
        if "sessionIssuer" not in session or issuer_value is None:
            missing.append("userIdentity.sessionContext.sessionIssuer")
        elif not isinstance(issuer_value, Mapping):
            malformed.append("userIdentity.sessionContext.sessionIssuer")
        else:
            issuer = issuer_value

    issuer_type: object = None
    issuer_account: object = None
    issuer_arn: object = None
    if issuer is not None:
        issuer_type = issuer.get("type")
        if "type" not in issuer or issuer_type is None:
            missing.append("userIdentity.sessionContext.sessionIssuer.type")
        elif not isinstance(issuer_type, str) or not issuer_type:
            malformed.append("userIdentity.sessionContext.sessionIssuer.type")
        elif issuer_type != SUPPORTED_ISSUER_TYPE:
            malformed.append("userIdentity.sessionContext.sessionIssuer.type")

        issuer_account = issuer.get("accountId")
        if "accountId" not in issuer or issuer_account is None:
            missing.append("userIdentity.sessionContext.sessionIssuer.accountId")
        elif not _account_id(issuer_account):
            malformed.append("userIdentity.sessionContext.sessionIssuer.accountId")

        issuer_arn = issuer.get("arn")
        if "arn" not in issuer or issuer_arn is None:
            missing.append("userIdentity.sessionContext.sessionIssuer.arn")
        elif not isinstance(issuer_arn, str) or not issuer_arn:
            malformed.append("userIdentity.sessionContext.sessionIssuer.arn")

    if missing:
        return _IdentityResult(
            "reject",
            REASON_IDENTITY_MISSING,
            aws_account=_account_id(recipient) or _account_id(account),
            role_arn=_valid_issuer_arn(issuer_arn),
            missing=tuple(missing),
            malformed=tuple(malformed),
        )
    if malformed:
        return _IdentityResult(
            "reject",
            REASON_MALFORMED_IDENTITY,
            aws_account=_account_id(recipient) or _account_id(account),
            role_arn=_valid_issuer_arn(issuer_arn),
            malformed=tuple(malformed),
        )

    parsed = _parse_iam_role_arn(issuer_arn)
    if parsed is None:
        return _IdentityResult(
            "reject",
            REASON_MALFORMED_IDENTITY,
            aws_account=_account_id(recipient),
            malformed=("userIdentity.sessionContext.sessionIssuer.arn",),
        )
    arn_text, partition, arn_account, role_name = parsed

    if issuer is not None:
        user_name = issuer.get("userName")
        if user_name is not None and (
            not isinstance(user_name, str) or user_name != role_name
        ):
            return _IdentityResult(
                "reject",
                REASON_MALFORMED_IDENTITY,
                aws_account=_account_id(recipient),
                malformed=("userIdentity.sessionContext.sessionIssuer.userName",),
            )

    accounts = {recipient, account, issuer_account, arn_account}
    if len(accounts) != 1:
        contradictory = tuple(
            field
            for field, value in (
                ("recipientAccountId", recipient),
                ("userIdentity.accountId", account),
                (
                    "userIdentity.sessionContext.sessionIssuer.accountId",
                    issuer_account,
                ),
                ("userIdentity.sessionContext.sessionIssuer.arn", arn_account),
            )
            if value != recipient
        )
        return _IdentityResult(
            "reject",
            REASON_MALFORMED_IDENTITY,
            aws_account=_account_id(recipient),
            role_arn=arn_text,
            malformed=contradictory or ("recipientAccountId",),
        )

    bound_account = str(recipient)
    if (
        arn_text != boundary.execution_identity.role_arn
        or bound_account != boundary.execution_identity.account_id
        or partition != _boundary_partition(boundary)
    ):
        return _IdentityResult(
            "reject",
            REASON_NO_APPLICABLE_BOUNDARY,
            aws_account=bound_account,
            role_arn=arn_text,
            partition=partition,
        )
    return _IdentityResult(
        "applicable",
        "",
        aws_account=bound_account,
        role_arn=arn_text,
        partition=partition,
    )


def _extract_resources(
    event: Mapping[str, object], identity: _IdentityResult
) -> _ResourceResult:
    if "requestParameters" not in event or event.get("requestParameters") is None:
        return _ResourceResult(
            "reject",
            REASON_RESOURCE_MISSING,
            missing=("requestParameters",),
        )
    parameters = event.get("requestParameters")
    if not isinstance(parameters, Mapping):
        return _ResourceResult(
            "reject",
            REASON_MALFORMED_RESOURCE,
            malformed=("requestParameters",),
        )

    missing: list[str] = []
    role_raw = parameters.get("roleName")
    policy_raw = parameters.get("policyArn")
    if "roleName" not in parameters or role_raw is None or role_raw == "":
        missing.append("requestParameters.roleName")
    if "policyArn" not in parameters or policy_raw is None or policy_raw == "":
        missing.append("requestParameters.policyArn")
    if missing:
        return _ResourceResult(
            "reject",
            REASON_RESOURCE_MISSING,
            missing=tuple(missing),
        )

    malformed: list[str] = []
    role_name: str | None = None
    policy_arn: str | None = None
    if not isinstance(role_raw, str):
        malformed.append("requestParameters.roleName")
    elif not _valid_role_name(role_raw):
        malformed.append("requestParameters.roleName")
    else:
        role_name = role_raw

    if not isinstance(policy_raw, str):
        malformed.append("requestParameters.policyArn")
    else:
        parsed_policy = _parse_iam_policy_arn(policy_raw)
        if parsed_policy is None:
            malformed.append("requestParameters.policyArn")
        else:
            policy_text, policy_partition, policy_account = parsed_policy
            if policy_partition != identity.partition:
                malformed.append("requestParameters.policyArn")
            elif policy_account != "aws" and policy_account != identity.aws_account:
                malformed.append("requestParameters.policyArn")
            else:
                policy_arn = policy_text

    if malformed:
        return _ResourceResult(
            "reject",
            REASON_MALFORMED_RESOURCE,
            role_name=role_name,
            policy_arn=policy_arn,
            malformed=tuple(malformed),
        )
    return _ResourceResult(
        "ok",
        "",
        role_name=role_name,
        policy_arn=policy_arn,
    )


def _allowlist_match(
    boundary: Boundary,
    identity: _IdentityResult,
    role_name: str,
    policy_arn: str,
) -> bool | Literal["unsupported"]:
    for item in boundary.allow:
        allowed_name = iam_role_name(item.role_arn)
        if allowed_name is None:
            return "unsupported"
        if (
            item.action == SUPPORTED_ACTION
            and allowed_name == role_name
            and item.policy_arn == policy_arn
            and _arn_account(item.role_arn) == identity.aws_account
            and _arn_partition(item.role_arn) == identity.partition
        ):
            return True
    return False


def _finding(
    boundary: Boundary,
    *,
    outcome: Outcome,
    reason: str,
    applicable: bool,
    event_id: str | None = None,
    aws_account: str | None = None,
    execution_role_arn: str | None = None,
    action: str | None = None,
    observed_role_name: str | None = None,
    observed_policy_arn: str | None = None,
    error_code: str | None = None,
    source_identity: str | None = None,
    missing_evidence: tuple[str, ...] = (),
    unsupported_evidence: tuple[str, ...] = (),
    malformed_evidence: tuple[str, ...] = (),
) -> PolicyFinding:
    return PolicyFinding(
        outcome=outcome,
        reason=reason,
        rule_id=RULE_ID,
        rule_version=RULE_VERSION,
        severity=VIOLATION_SEVERITY if outcome == "violation" else None,
        boundary_considered=True,
        boundary_applicable=applicable,
        boundary_version=boundary.boundary_version,
        boundary_digest=boundary.digest,
        agent_id=boundary.agent_id if applicable else None,
        event_id=event_id,
        aws_account=aws_account,
        execution_role_arn=execution_role_arn,
        action=action,
        observed_role_name=observed_role_name,
        observed_policy_arn=observed_policy_arn,
        error_code=error_code,
        source_identity=source_identity,
        missing_evidence=missing_evidence,
        unsupported_evidence=unsupported_evidence,
        malformed_evidence=malformed_evidence,
    )


def _unsupported_action_fields(source: str, name: str) -> tuple[str, ...]:
    fields: list[str] = []
    if source != SUPPORTED_EVENT_SOURCE:
        fields.append("eventSource")
    if name != SUPPORTED_EVENT_NAME:
        fields.append("eventName")
    return tuple(fields)


def _source_identity(event: Mapping[str, object]) -> str | None:
    user = event.get("userIdentity")
    if not isinstance(user, Mapping):
        return None
    session = user.get("sessionContext")
    if not isinstance(session, Mapping):
        return None
    return _optional_string(session.get("sourceIdentity"))


def _optional_string(value: object) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def _account_id(value: object) -> str | None:
    if isinstance(value, str) and ACCOUNT_ID_RE.fullmatch(value):
        return value
    return None


def _valid_role_name(value: str) -> bool:
    return bool(
        value
        and len(value) <= MAX_ROLE_NAME_LENGTH
        and IAM_IDENTIFIER_RE.fullmatch(value)
        and "/" not in value
    )


def _valid_issuer_arn(value: object) -> str | None:
    parsed = _parse_iam_role_arn(value)
    if parsed is None:
        return None
    return parsed[0]


def _parse_iam_role_arn(
    value: object,
) -> tuple[str, str, str, str] | None:
    if not isinstance(value, str) or not value or len(value) > MAX_ARN_LENGTH:
        return None
    parts = _split_arn(value)
    if parts is None:
        return None
    _, partition, service, region, account, resource = parts
    if partition not in SUPPORTED_PARTITIONS or service != "iam" or region != "":
        return None
    if not ACCOUNT_ID_RE.fullmatch(account):
        return None
    if resource.startswith("assumed-role/"):
        return None
    name = iam_role_name(value)
    if name is None:
        return None
    remainder = resource[len("role/") :] if resource.startswith("role/") else ""
    segments = remainder.split("/")
    if any(not segment or not IAM_IDENTIFIER_RE.fullmatch(segment) for segment in segments):
        return None
    iam_path = "/" if len(segments) == 1 else "/" + "/".join(segments[:-1]) + "/"
    if len(iam_path) > MAX_IAM_PATH_LENGTH:
        return None
    return value, partition, account, name


def _parse_iam_policy_arn(value: str) -> tuple[str, str, str] | None:
    if not value or len(value) > MAX_ARN_LENGTH:
        return None
    parts = _split_arn(value)
    if parts is None:
        return None
    _, partition, service, region, account, resource = parts
    if partition not in SUPPORTED_PARTITIONS or service != "iam" or region != "":
        return None
    if account != "aws" and not ACCOUNT_ID_RE.fullmatch(account):
        return None
    if not resource.startswith("policy/"):
        return None
    remainder = resource[len("policy/") :]
    if not remainder or remainder.endswith("/"):
        return None
    segments = remainder.split("/")
    if any(not segment or not IAM_IDENTIFIER_RE.fullmatch(segment) for segment in segments):
        return None
    name = segments[-1]
    if len(name) > MAX_POLICY_NAME_LENGTH:
        return None
    iam_path = "/" if len(segments) == 1 else "/" + "/".join(segments[:-1]) + "/"
    if len(iam_path) > MAX_IAM_PATH_LENGTH:
        return None
    return value, partition, account


def _boundary_partition(boundary: Boundary) -> str:
    parts = _split_arn(boundary.execution_identity.role_arn)
    assert parts is not None
    return parts[1]


def _arn_partition(arn: str) -> str | None:
    parts = _split_arn(arn)
    if parts is None:
        return None
    return parts[1]


def _arn_account(arn: str) -> str | None:
    parts = _split_arn(arn)
    if parts is None:
        return None
    return parts[4]
