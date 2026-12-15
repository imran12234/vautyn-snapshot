"""Account-scoped investigator lookup starting from a CloudTrail event ID."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Mapping
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from vautyn.session_findings import FindingLookupError, lookup_event_findings
from vautyn.session_read import load_finding_fixtures, load_fixture_catalog
from vautyn.spans import validate_aws_account, validate_session_id

logger = logging.getLogger("vautyn.investigator")

EVENT_ID_RE = re.compile(r"^[A-Za-z0-9_+=,.@-]{1,128}$")
POLICY_PROCESSING_COVERAGE = (
    "Event lookup starts from stored policy findings. Events processed while "
    "policy processing was disabled cannot be found by event ID."
)

QueryPage = Callable[..., Mapping[str, Any]]
GetItem = Callable[..., Mapping[str, Any]]


class EventReadError(ValueError):
    """Caller-supplied event lookup input is invalid."""


class EventInspectionError(RuntimeError):
    """Stored event evidence could not be inspected safely."""


def validate_event_id(value: str) -> str:
    if not isinstance(value, str) or EVENT_ID_RE.fullmatch(value) is None:
        raise EventReadError(
            "event ID must be 1-128 characters using only "
            "alphanumerics and _+=,.@-"
        )
    return value


def _fixture_get_item(catalog: Mapping[str, Any]) -> GetItem:
    def get_item(*, Key: Mapping[str, str], ConsistentRead: bool) -> dict[str, Any]:
        if ConsistentRead is not True:
            raise EventInspectionError("fixture correlation read must be consistent")
        sessions = catalog.get("sessions")
        if not isinstance(sessions, Mapping):
            raise EventInspectionError("fixture session catalog is malformed")
        for record in sessions.values():
            if not isinstance(record, Mapping):
                continue
            items = record.get("items")
            if not isinstance(items, list):
                continue
            for item in items:
                if (
                    isinstance(item, Mapping)
                    and item.get("PK") == Key.get("PK")
                    and item.get("SK") == Key.get("SK")
                ):
                    return {"Item": dict(item)}
        return {}

    return get_item


def _source_identity(findings: Mapping[str, Any]) -> str | None:
    presented = findings.get("findings")
    if not isinstance(presented, list):
        raise EventInspectionError("finding response is malformed")
    identities: set[str | None] = set()
    for finding in presented:
        if not isinstance(finding, Mapping):
            raise EventInspectionError("finding response is malformed")
        observation = finding.get("aws_observation")
        if not isinstance(observation, Mapping):
            raise EventInspectionError("finding observation is malformed")
        identity = observation.get("source_identity")
        if identity is not None and not isinstance(identity, str):
            raise EventInspectionError("finding source identity is malformed")
        identities.add(identity)
    if len(identities) > 1:
        raise EventInspectionError("finding revisions disagree on source identity")
    return next(iter(identities)) if identities else None


def _read_correlation_link(
    *,
    findings: Mapping[str, Any],
    account: str,
    event_id: str,
    get_item: GetItem,
) -> dict[str, Any]:
    source_identity = _source_identity(findings)
    if source_identity is None:
        if (
            findings.get("status") == "incomplete"
            and not findings.get("findings")
        ):
            return {
                "status": "finding_lookup_incomplete",
                "message": "Finding lookup is incomplete; no session link can be determined.",
                "session_id": None,
                "events_path": None,
            }
        return {
            "status": "no_session_identity_recorded",
            "message": "No session identity recorded.",
            "session_id": None,
            "events_path": None,
        }
    try:
        session_id = validate_session_id(source_identity)
    except ValueError as exc:
        raise EventInspectionError("finding source identity is not linkable") from exc

    key = {
        "PK": f"SESSION#{session_id}",
        "SK": f"CORRELATION#{event_id}",
    }
    try:
        response = get_item(Key=key, ConsistentRead=True)
    except EventInspectionError:
        raise
    except (ClientError, BotoCoreError, TypeError, ValueError, KeyError) as exc:
        raise EventInspectionError(
            "correlation read is inaccessible or malformed"
        ) from exc
    if not isinstance(response, Mapping):
        raise EventInspectionError("correlation read returned a malformed result")
    if "Item" not in response:
        return {
            "status": "correlation_not_found",
            "message": "No final correlation is stored for this event and session.",
            "session_id": session_id,
            "events_path": None,
        }
    item = response["Item"]
    if not isinstance(item, Mapping) or isinstance(item, (str, bytes)):
        raise EventInspectionError("correlation read returned a malformed item")
    if item.get("PK") != key["PK"] or item.get("SK") != key["SK"]:
        raise EventInspectionError("correlation keys contradict the requested identity")
    if item.get("record_type") != "correlation":
        raise EventInspectionError("linked item is not a correlation record")
    if item.get("terminal") is not True:
        raise EventInspectionError("linked correlation is not final")
    if (
        item.get("aws_account") != account
        or item.get("event_id") != event_id
        or item.get("session_id") != session_id
    ):
        raise EventInspectionError("correlation metadata contradicts its identity")
    return {
        "status": "linked",
        "message": "Final correlation linked to this event.",
        "session_id": session_id,
        "events_path": f"/sessions/{session_id}/events",
    }


def read_event(
    event_id: str,
    *,
    account: str,
    table_name: str | None,
    store: str,
    query_page: QueryPage | None = None,
    get_item: GetItem | None = None,
    fixture_findings: list[dict[str, Any]] | None = None,
    fixture_catalog: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Read stored findings and, when possible, verify one linked correlation."""
    event_id = validate_event_id(event_id)
    try:
        account = validate_aws_account(account)
    except ValueError as exc:
        raise RuntimeError("VAUTYN_AWS_ACCOUNT is invalid") from exc

    if store == "fixtures":
        findings_items = (
            fixture_findings
            if fixture_findings is not None
            else load_finding_fixtures()
        )
        query = None
        getter = get_item or _fixture_get_item(
            fixture_catalog if fixture_catalog is not None else load_fixture_catalog()
        )
    elif store == "dynamodb":
        if not table_name:
            raise RuntimeError("VAUTYN_TABLE is required")
        if query_page is None or get_item is None:
            try:
                table = boto3.resource("dynamodb").Table(table_name)
            except (BotoCoreError, ClientError, TypeError, ValueError) as exc:
                raise EventInspectionError("event store is inaccessible") from exc
            query = query_page or table.query
            getter = get_item or table.get_item
        else:
            query = query_page
            getter = get_item
        findings_items = fixture_findings
    else:
        raise EventReadError("unsupported session store")

    try:
        findings = lookup_event_findings(
            account=account,
            event_id=event_id,
            trusted_region=None,
            query_page=query,
            fixture_items=findings_items,
        )
    except FindingLookupError:
        raise
    finding_status = findings.get("status")
    presented_findings = findings.get("findings")
    if finding_status not in {
        "stored",
        "not_evaluated",
        "incomplete",
    } or not isinstance(presented_findings, list):
        raise EventInspectionError("finding response is malformed")
    found = bool(presented_findings)
    try:
        link = (
            _read_correlation_link(
                findings=findings,
                account=account,
                event_id=event_id,
                get_item=getter,
            )
            if finding_status != "not_evaluated"
            else {
                "status": "finding_not_found",
                "message": "No stored policy finding was found for this event.",
                "session_id": None,
                "events_path": None,
            }
        )
    except EventInspectionError as exc:
        # Findings remain independently inspectable even when the optional link
        # cannot be verified. Do not expose unverified session metadata.
        safe_reasons = {
            "finding source identity is not linkable",
            "correlation read is inaccessible or malformed",
            "correlation read returned a malformed result",
            "correlation read returned a malformed item",
            "correlation keys contradict the requested identity",
            "linked item is not a correlation record",
            "linked correlation is not final",
            "correlation metadata contradicts its identity",
        }
        reason = str(exc) if str(exc) in safe_reasons else "EventInspectionError"
        logger.warning("event correlation link unreadable event=%s reason=%s", event_id, reason)
        link = {
            "status": "correlation_unreadable",
            "message": "The session correlation could not be verified.",
            "session_id": None,
            "events_path": None,
        }
    return {
        "event_id": event_id,
        "aws_account": account,
        "found": found,
        "policy_findings": findings,
        "session_link": link,
        "coverage": {
            "lookup_source": "policy_findings",
            "policy_processing_required": True,
            "message": POLICY_PROCESSING_COVERAGE,
        },
    }
