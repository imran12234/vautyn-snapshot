#!/usr/bin/env python3
"""Case E full-pipeline executor. Review-only unless separately authorized.

Imports and review mode create no AWS clients. The execute path shares the
Part 6 harness's plan, journal, observation, and mandatory shutdown helpers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import uuid
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import run_integrated_worker_acceptance as h
from scripts.prepare_part6_1_case_e import review_plan
from scripts.validate_case_b_iam_plan import (
    ATTACH_ADDRESS as CASE_B_ATTACH_ADDRESS,
    POLICY_ADDRESS as CASE_B_POLICY_ADDRESS,
    require_case_b_iam_preserved,
    require_reviewed_attach_grant,
    require_reviewed_policy_b_document,
)
from scripts.validate_case_e_iam_plan import (
    GRANT, GRANT_NAME, OPERATOR, PERMISSION, POLICY_A, ROLE, ROLE_NAME, TARGET, TRUST,
    WORKER_HASH, require_case_e_iam_preserved,
)
from scripts.validate_correlation_pipeline_plan import (
    DISABLE, ENABLE, classify_correlation_pipeline_plan,
)
from vautyn.boundary import load_boundary
from vautyn.policy_finding import PolicyFindingRecordError, parse_stored_finding_item

AUTH_ENV = "VAUTYN_PART61_CASE_E_AUTHORIZED"
ROLE_ARN = f"arn:aws:iam::623242866475:role/{ROLE_NAME}"
TARGET_NAME = "vautyn-attribution-target-tf"
POLICY_B = "arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only-b"
BOUNDARY_PATH = ROOT / "deploy/boundaries/vautyn-iam-001.json"
BOUNDARY_DIGEST = "82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7"
WINDOW = timedelta(minutes=20)
MAX_CORRELATION_SCAN_PAGES = 40
PROBE_LOG_GROUP = "/vautyn/eventbridge-probe"
WORKER_LOG_GROUP = "/aws/lambda/vautyn-correlation-worker"
SAFE_INSPECTION_CHECKS = frozenset({
    "caller_account_workspace", "operator_identity", "mapping", "correlation_target",
    "queue_counts", "worker_configuration", "worker_concurrency", "boundary",
    "iam_prerequisites", "mapping_and_correlation_target", "broad_final_inspection",
    "final_invariant_comparison", "post_shutdown_evidence_persistence",
})


class EvidenceMismatch(h.WrongOutcomeError):
    def __init__(self, message: str, observed: Mapping[str, Any]) -> None:
        super().__init__(message)
        self.observed = dict(observed)


class InspectionFailure(h.PrerequisiteError):
    """Name the failed read without retaining exception text or response data."""

    def __init__(self, check: str, cause: Exception) -> None:
        self.check = check if check in SAFE_INSPECTION_CHECKS else "unknown_check"
        self.cause_type = _safe_exception_type(cause)
        super().__init__(f"Case E inspection failed at {self.check}")


def _safe_exception_type(exc: BaseException) -> str:
    name = type(exc).__name__
    return name if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", name) else "Exception"


@contextmanager
def inspection_check(check: str):
    try:
        yield
    except InspectionFailure:
        raise
    except Exception as exc:
        raise InspectionFailure(check, exc) from exc


def inspection_diagnostic(exc: BaseException, *, check: str,
                          stage: str = "post_shutdown_final_inspection",
                          status: str = "failed") -> dict[str, Any]:
    """Persist fixed labels and validated AWS identifiers, never error messages."""
    result: dict[str, Any] = {
        "status": status,
        "stage": stage,
        "check": exc.check if isinstance(exc, InspectionFailure) else
                 check if check in SAFE_INSPECTION_CHECKS else "unknown_check",
        "exception_type": exc.cause_type if isinstance(exc, InspectionFailure) else
                          _safe_exception_type(exc),
    }
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ClientError):
            response = current.response
            if isinstance(response, Mapping):
                error = response.get("Error")
                metadata = response.get("ResponseMetadata")
                code = error.get("Code") if isinstance(error, Mapping) else None
                request_id = metadata.get("RequestId") if isinstance(metadata, Mapping) else None
                if isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", code):
                    result["aws_error_code"] = code
                if isinstance(request_id, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", request_id):
                    result["aws_request_id"] = request_id
            break
        current = current.__cause__
    return result


def authorized(env: Mapping[str, str] | None = None) -> bool:
    return (os.environ if env is None else env).get(AUTH_ENV) == "1"


def pipeline_flags(*, enabled: bool) -> list[str]:
    flags = dict(h.STABLE_FLAGS)
    flags.update(correlation_pipeline_enabled=enabled,
                 correlation_mapping_only_enabled=False,
                 attribution_case_b_enabled=True,
                 attribution_case_e_enabled=True)
    return [f"-var={key}={str(value).lower() if isinstance(value, bool) else value}"
            for key, value in flags.items()]


def plan_path(*, enabled: bool, clock: Callable[[], datetime] = h._utc_now) -> Path:
    stamp = clock().strftime("%Y%m%dT%H%M%SZ")
    direction = "enable" if enabled else "disable"
    return ROOT / "build/terraform" / f"part6-case-e-pipeline-{direction}-{stamp}.tfplan"


def generate_plan(*, enabled: bool, clock: Callable[[], datetime] = h._utc_now) -> tuple[Path, dict[str, Any]]:
    path = plan_path(enabled=enabled, clock=clock)
    if path.exists():
        raise h.PrerequisiteError("Case E plan path already exists")
    path.parent.mkdir(parents=True, exist_ok=True)
    h.run_terraform(["plan", "-input=false", *pipeline_flags(enabled=enabled), f"-out={path}"])
    payload = h.read_activation_plan_json(path)
    path.with_suffix(".json").write_text(json.dumps(payload, indent=2) + "\n")
    return path, payload


def _planned_resource(plan: Mapping[str, Any], address: str) -> Mapping[str, Any]:
    root = (plan.get("planned_values") or {}).get("root_module") or {}
    resources = root.get("resources")
    if not isinstance(resources, list):
        raise h.PrerequisiteError("planned resources missing")
    found = [x.get("values") for x in resources if isinstance(x, Mapping) and x.get("address") == address]
    if len(found) != 1 or not isinstance(found[0], Mapping):
        raise h.PrerequisiteError(f"planned {address} missing")
    return found[0]


def validate_plan(plan: Mapping[str, Any], path: Path, *, enabled: bool) -> str:
    direction = "enable" if enabled else "disable"
    if f"case-e-pipeline-{direction}-" not in path.stem:
        raise h.PrerequisiteError("Case E plan direction/name differs")
    expected = ENABLE if enabled else DISABLE
    try:
        actual = classify_correlation_pipeline_plan(plan)
        require_case_b_iam_preserved(plan)
        require_case_e_iam_preserved(plan)
    except ValueError as exc:
        raise h.PrerequisiteError(str(exc)) from exc
    for entry in plan["resource_changes"]:
        if not isinstance(entry, Mapping) or entry.get("address") not in (
            CASE_B_POLICY_ADDRESS, CASE_B_ATTACH_ADDRESS, ROLE, GRANT
        ):
            continue
        change = entry.get("change")
        if not isinstance(change, Mapping):
            raise h.PrerequisiteError("preserved IAM change is malformed")
        unknown = change.get("after_unknown", {})
        if not isinstance(unknown, Mapping):
            raise h.PrerequisiteError("preserved IAM after_unknown is malformed")
        security_fields = ("name", "path", "policy", "role", "assume_role_policy",
                           "permissions_boundary", "managed_policy_arns", "inline_policy")
        if any(unknown.get(field) for field in security_fields):
            raise h.PrerequisiteError("preserved IAM security value is unknown")
        after = change.get("after")
        if after is not None and after != _planned_resource(plan, entry["address"]):
            raise h.PrerequisiteError("preserved IAM change.after and planned_values disagree")
    if actual != expected:
        raise h.PrerequisiteError(f"Case E plan must be {expected}, got {actual}")
    variables = plan.get("variables")
    if not isinstance(variables, Mapping):
        raise h.PrerequisiteError("plan variables missing")
    expected_flags = {
        "attribution_acceptance_enabled": True,
        "attribution_case_b_enabled": True,
        "attribution_case_e_enabled": True,
        "correlation_pipeline_enabled": enabled,
        "correlation_mapping_only_enabled": False,
        "correlation_policy_processing": "required",
        "correlation_boundary_path": "/var/task/boundaries/vautyn-iam-001.json",
        "correlation_concurrency_mode": "demo_shared",
        "collector_ingress_enabled": True,
        "investigator_hosting_enabled": True,
    }
    for name, expected_value in expected_flags.items():
        entry = variables.get(name)
        value = entry.get("value") if isinstance(entry, Mapping) else None
        if value != expected_value and value != str(expected_value).lower():
            raise h.PrerequisiteError(f"Case E plan changes {name}")
    worker = _planned_resource(plan, "aws_lambda_function.correlation_worker")
    env = worker.get("environment")
    values = env[0].get("variables") if isinstance(env, list) and len(env) == 1 and isinstance(env[0], Mapping) else None
    if worker.get("source_code_hash") != WORKER_HASH or not isinstance(values, Mapping) or values.get("VAUTYN_POLICY_PROCESSING") != "required" or values.get("VAUTYN_BOUNDARY_PATH") != "/var/task/boundaries/vautyn-iam-001.json":
        raise h.PrerequisiteError("Case E worker package/configuration differs")
    outputs = plan.get("output_changes", {})
    expected_output_changes = {
        "correlation_eventbridge_target_enabled",
        "correlation_mapping_enabled",
        "correlation_pipeline_enabled",
    }
    if not isinstance(outputs, Mapping):
        raise h.PrerequisiteError("Case E output changes are malformed")
    changed_outputs: set[str] = set()
    for name, change in outputs.items():
        if not isinstance(change, Mapping):
            raise h.PrerequisiteError("Case E output change is malformed")
        if change.get("actions") == ["no-op"]:
            continue
        if (name not in expected_output_changes or change.get("actions") != ["update"] or
                change.get("before") is not (not enabled) or
                change.get("after") is not enabled or change.get("after_unknown") is not False):
            raise h.PrerequisiteError("Case E plan changes an unrelated output")
        changed_outputs.add(name)
    if changed_outputs != expected_output_changes:
        raise h.PrerequisiteError("Case E pipeline output changes are incomplete")
    return actual


def validate_exact_plan(path: Path, generated: Mapping[str, Any], *, enabled: bool,
                        read: Callable[[Path], Mapping[str, Any]] = h.read_activation_plan_json,
                        fingerprint: Callable[[Path], Mapping[str, Any]] = h.plan_fingerprint) -> dict[str, Any]:
    before = dict(fingerprint(path))
    live_json = read(path)
    first = validate_plan(live_json, path, enabled=enabled)
    if validate_plan(generated, path, enabled=enabled) != first or dict(live_json) != dict(generated):
        raise h.PrerequisiteError("Case E generated and exact binary JSON disagree")
    if dict(fingerprint(path)) != before:
        raise h.PrerequisiteError("Case E plan changed during validation")
    return before


def _document(value: Any) -> Any:
    if isinstance(value, str):
        return json.loads(value)
    return value


def _inline_names(iam: Any, role_name: str) -> tuple[list[str], int]:
    names: list[str] = []
    marker: str | None = None
    seen: set[str] = set()
    pages = 0
    while True:
        request = {"RoleName": role_name}
        if marker is not None:
            request["Marker"] = marker
        page = iam.list_role_policies(**request)
        pages += 1
        raw = page.get("PolicyNames")
        if not isinstance(raw, list) or any(not isinstance(x, str) or not x or x in names for x in raw):
            raise h.PrerequisiteError("inline policy page malformed or duplicated")
        names.extend(raw)
        if page.get("IsTruncated") is False:
            return names, pages
        marker = page.get("Marker")
        if not isinstance(marker, str) or not marker or marker in seen:
            raise h.PrerequisiteError("inline policy pagination incomplete")
        seen.add(marker)


def inspect_iam(iam: Any) -> dict[str, Any]:
    role = iam.get_role(RoleName=ROLE_NAME)["Role"]
    if role.get("Arn") != ROLE_ARN or role.get("Path") != "/" or _document(role.get("AssumeRolePolicyDocument")) != TRUST or role.get("PermissionsBoundary") is not None:
        raise h.PrerequisiteError("Case E role identity/trust changed")
    inline, inline_pages = _inline_names(iam, ROLE_NAME)
    if inline != [GRANT_NAME] or _document(iam.get_role_policy(RoleName=ROLE_NAME, PolicyName=GRANT_NAME)["PolicyDocument"]) != PERMISSION:
        raise h.PrerequisiteError("Case E inline grant changed")
    managed, managed_pages = h.collect_role_attachments(iam.list_attached_role_policies, role_name=ROLE_NAME)
    if managed:
        raise h.PrerequisiteError("Case E role has attached managed policies")
    agent = iam.get_role(RoleName="vautyn-agent-role-tf")["Role"]
    if agent.get("Arn") != "arn:aws:iam::623242866475:role/vautyn-agent-role-tf" or agent.get("PermissionsBoundary") is not None:
        raise h.PrerequisiteError("agent role identity changed")
    agent_trust = _document(agent.get("AssumeRolePolicyDocument"))
    expected_agent_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": OPERATOR},
        "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"]}]}
    if agent_trust != expected_agent_trust:
        raise h.PrerequisiteError("agent role trust changed")
    require_reviewed_attach_grant(iam.get_role_policy(RoleName="vautyn-agent-role-tf", PolicyName="vautyn-attribution-attach")["PolicyDocument"])
    for policy_arn in (POLICY_A, POLICY_B):
        policy = iam.get_policy(PolicyArn=policy_arn)["Policy"]
        require_reviewed_policy_b_document(iam.get_policy_version(PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"])["PolicyVersion"]["Document"])
    attachments, attachment_pages = h.collect_role_attachments(iam.list_attached_role_policies, role_name=TARGET_NAME)
    if sorted(attachments) != sorted((POLICY_A, POLICY_B)):
        raise h.PrerequisiteError("target A+B attachments changed")
    return {"role_arn": ROLE_ARN, "trust_exact": True, "grant_exact": True,
            "inline_pages": inline_pages, "managed_pages": managed_pages,
            "target_attachments": sorted(attachments), "target_attachment_pages": attachment_pages,
            "agent_grant_exact": True, "policy_a_exact": True, "policy_b_exact": True}


def inspect_live(clients: Mapping[str, Any], workspace: Callable[[], str], *, active: bool) -> dict[str, Any]:
    with inspection_check("caller_account_workspace"):
        h.inspect_caller(clients, workspace)
    with inspection_check("operator_identity"):
        caller = clients["sts"].get_caller_identity()
        if caller.get("Arn") != OPERATOR:
            raise h.PrerequisiteError("Case E caller is not the reviewed operator IAM user")
    with inspection_check("mapping"):
        mapping = h.inspect_mapping(clients, expected_state="Enabled" if active else "Disabled")
    with inspection_check("correlation_target"):
        if active:
            targets = h.require_correlation_target_present(clients)
        else:
            targets = h.inspect_targets(clients)
    with inspection_check("queue_counts"):
        source, dlq = h.inspect_queues(clients)
    with inspection_check("worker_configuration"):
        worker = clients["lambda"].get_function_configuration(FunctionName=h.WORKER_NAME)
        env = (worker.get("Environment") or {}).get("Variables") or {}
        if worker.get("State") != "Active" or worker.get("LastUpdateStatus") != "Successful" or worker.get("CodeSha256") != WORKER_HASH:
            raise h.PrerequisiteError("deployed Case E worker changed")
        if worker.get("Runtime") != "python3.12" or worker.get("Handler") != "vautyn.worker.lambda_handler" or worker.get("Role") != "arn:aws:iam::623242866475:role/vautyn-correlation-worker-tf" or worker.get("Timeout") != 30 or worker.get("MemorySize") != 256:
            raise h.PrerequisiteError("Case E worker configuration changed")
        if env.get("VAUTYN_POLICY_PROCESSING") != "required" or env.get("VAUTYN_BOUNDARY_PATH") != "/var/task/boundaries/vautyn-iam-001.json" or env.get("VAUTYN_TABLE") != h.TABLE or env.get("VAUTYN_CORRELATION_QUEUE_ARN") != h.EXPECTED_QUEUE_ARN:
            raise h.PrerequisiteError("Case E worker environment changed")
    with inspection_check("worker_concurrency"):
        concurrency = clients["lambda"].get_function_concurrency(FunctionName=h.WORKER_NAME)
        if not isinstance(concurrency, Mapping) or concurrency.get("ReservedConcurrentExecutions") is not None:
            raise h.PrerequisiteError("Case E worker concurrency changed")
    with inspection_check("boundary"):
        boundary = load_boundary(BOUNDARY_PATH)
        if boundary.boundary_version != 1 or boundary.digest != BOUNDARY_DIGEST:
            raise h.PrerequisiteError("Case E boundary changed")
    with inspection_check("iam_prerequisites"):
        iam = inspect_iam(clients["iam"])
    return {"mapping_state": mapping["State"], "targets": targets,
            "source": source, "dlq": dlq, "worker_code_sha256": worker["CodeSha256"],
            "boundary_digest": boundary.digest, "iam": iam}


def case_e_clients() -> dict[str, Any]:
    import boto3
    session = boto3.session.Session(region_name=h.REGION)
    names = ("sts", "lambda", "events", "sqs", "dynamodb", "logs", "iam")
    return {name: session.client(name, region_name=h.REGION, config=h.NO_RETRY)
            for name in names}


def _log_payloads(events: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    payloads = []
    for event in events:
        message = event.get("message")
        if not isinstance(message, str):
            raise h.WrongOutcomeError("log message is malformed")
        try:
            parsed = json.loads(message)
        except ValueError as exc:
            raise h.WrongOutcomeError("matching log message is not JSON") from exc
        if not isinstance(parsed, dict):
            raise h.WrongOutcomeError("matching log message is not an object")
        payloads.append(parsed)
    return payloads


def event_evidence(envelope: Mapping[str, Any], *, request_id: str,
                   assumed_arn: str) -> dict[str, Any]:
    """Validate an unmodified EventBridge probe envelope against the IAM call."""
    detail = envelope.get("detail")
    if not isinstance(detail, Mapping):
        raise h.WrongOutcomeError("probe envelope has no CloudTrail detail")
    identity = detail.get("userIdentity")
    if not isinstance(identity, Mapping):
        raise h.WrongOutcomeError("CloudTrail identity missing")
    context = identity.get("sessionContext")
    issuer = context.get("sessionIssuer") if isinstance(context, Mapping) else None
    params = detail.get("requestParameters")
    event_id = detail.get("eventID")
    observed = {"event_id": event_id, "request_id": detail.get("requestID"),
                "envelope_account": envelope.get("account"),
                "envelope_region": envelope.get("region"),
                "recipient_account": detail.get("recipientAccountId"),
                "identity_account": identity.get("accountId"),
                "issuer_account": issuer.get("accountId") if isinstance(issuer, Mapping) else None,
                "action": detail.get("eventName"), "event_source": detail.get("eventSource"),
                "issuer_arn": issuer.get("arn") if isinstance(issuer, Mapping) else None,
                "assumed_arn": identity.get("arn"),
                "source_identity_present": isinstance(context, Mapping) and "sourceIdentity" in context,
                "target_role": params.get("roleName") if isinstance(params, Mapping) else None,
                "policy_arn": params.get("policyArn") if isinstance(params, Mapping) else None}
    def fail(reason: str) -> None:
        raise EvidenceMismatch(reason, observed)
    if not isinstance(event_id, str) or not event_id or "#" in event_id:
        fail("CloudTrail event ID unusable")
    if detail.get("requestID") != request_id:
        fail("CloudTrail request ID does not bind to IAM response")
    if (envelope.get("account") != h.ACCOUNT or envelope.get("region") != h.REGION or
            detail.get("recipientAccountId") != h.ACCOUNT or detail.get("awsRegion") != h.REGION or
            identity.get("accountId") != h.ACCOUNT or
            not isinstance(issuer, Mapping) or issuer.get("accountId") != h.ACCOUNT):
        fail("CloudTrail account or region differs")
    if detail.get("eventSource") != "iam.amazonaws.com" or detail.get("eventName") != "AttachRolePolicy":
        fail("CloudTrail action differs")
    if detail.get("errorCode") is not None or detail.get("errorMessage") is not None:
        fail("CloudTrail action has an error")
    if not isinstance(params, Mapping) or params.get("roleName") != TARGET_NAME or params.get("policyArn") != POLICY_A:
        fail("CloudTrail role/policy parameters differ")
    if identity.get("type") != "AssumedRole" or identity.get("arn") != assumed_arn:
        fail("CloudTrail assumed identity differs")
    if not isinstance(issuer, Mapping) or issuer.get("arn") != ROLE_ARN:
        fail("CloudTrail issuer is not the unrelated Case E role")
    if not isinstance(context, Mapping) or "sourceIdentity" in context or "sourceIdentity" in identity:
        fail("CloudTrail SourceIdentity is present or identity malformed")
    if envelope.get("detail-type") != "AWS API Call via CloudTrail" or envelope.get("source") != "aws.iam":
        fail("probe is not an AWS API Call via CloudTrail envelope")
    return {"event_id": event_id, "request_id": request_id,
            "eventbridge_id": envelope.get("id"), "issuer_arn": issuer["arn"],
            "assumed_arn": identity["arn"], "source_identity_absent": True,
            "action": "iam:AttachRolePolicy", "target_role": TARGET_NAME,
            "policy_arn": POLICY_A, "envelope_sha256": hashlib.sha256(
                json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()}


def find_probe_event(filter_page: Callable[..., Any], *, request_id: str,
                     assumed_arn: str, start_ms: int, deadline: datetime,
                     clock: Callable[[], datetime]) -> dict[str, Any] | None:
    pages = h.collect_worker_log_events(filter_page, log_group_name=PROBE_LOG_GROUP,
                                       message_id=request_id, start_time_ms=start_ms,
                                       deadline=deadline, clock=clock)
    if not pages:
        return None
    envelopes = _log_payloads(pages)
    if len(envelopes) != 1:
        raise h.WrongOutcomeError("probe produced duplicate or ambiguous matching events")
    return event_evidence(envelopes[0], request_id=request_id, assumed_arn=assumed_arn)


def finding_for_event(query: Callable[..., Any], get_item: Callable[..., Any],
                      *, event_id: str, deadline: datetime,
                      clock: Callable[[], datetime]) -> dict[str, Any] | None:
    keys = h.collect_finding_keys(query, deadline=deadline, clock=clock,
                                  event_id=event_id, account=h.ACCOUNT)
    if not keys:
        return None
    if len(keys) != 1:
        raise h.WrongOutcomeError("multiple finding keys for Case E event")
    key = keys[0]
    response = get_item(TableName=h.TABLE, Key=key, ConsistentRead=True)
    item = response.get("Item") if isinstance(response, Mapping) else None
    if item is None:
        return None
    native = h.deserialize_typed_item(item, label="Case E finding")
    try:
        stored = parse_stored_finding_item(native, expected_pk=key["PK"]["S"], expected_sk=key["SK"]["S"])
    except PolicyFindingRecordError as exc:
        raise h.WrongOutcomeError(str(exc)) from exc
    if stored.get("event_id") != event_id or stored.get("aws_account") != h.ACCOUNT:
        raise EvidenceMismatch("finding event identity differs", {
            "expected_event_id": event_id, "event_id": stored.get("event_id"),
            "aws_account": stored.get("aws_account")})
    if stored.get("outcome") != "cannot_evaluate" or stored.get("reason") != "no_applicable_boundary":
        raise EvidenceMismatch("Case E policy outcome differs", {"event_id": event_id,
            "outcome": stored.get("outcome"), "reason": stored.get("reason")})
    if stored.get("boundary_applicable") is not False or "agent_id" in native or "severity" in native or stored.get("agent_id") is not None or stored.get("severity") is not None:
        raise EvidenceMismatch("Case E finding invents boundary applicability, agent, or severity",
                               {"event_id": event_id, "boundary_applicable": stored.get("boundary_applicable"),
                                "agent_id_present": "agent_id" in native, "severity_present": "severity" in native})
    if stored.get("execution_role_arn") != ROLE_ARN or stored.get("action") != "iam:AttachRolePolicy" or "source_identity" in native or stored.get("source_identity") is not None:
        raise EvidenceMismatch("Case E finding identity or action differs", {
            "event_id": event_id, "execution_role_arn": stored.get("execution_role_arn"),
            "action": stored.get("action"),
            "source_identity_present": "source_identity" in native or stored.get("source_identity") is not None})
    if stored.get("considered_boundary_digest") != BOUNDARY_DIGEST:
        raise h.WrongOutcomeError("Case E finding boundary digest differs")
    return {"event_id": event_id, "key": key, "outcome": stored["outcome"], "reason": stored["reason"],
            "boundary_applicable": False, "agent_id": None, "severity": None,
            "semantic_digest": stored["semantic_digest"]}


def completion_for_event(filter_page: Callable[..., Any], *, event_id: str,
                         start_ms: int, deadline: datetime,
                         clock: Callable[[], datetime]) -> dict[str, Any] | None:
    events = h.collect_worker_log_events(filter_page, log_group_name=WORKER_LOG_GROUP,
                                         message_id=event_id, start_time_ms=start_ms,
                                         deadline=deadline, clock=clock)
    matching = [p for p in _log_payloads(events) if p.get("cloudtrail_event_id") == event_id]
    if not matching:
        return None
    for payload in matching:
        if payload.get("attribution_state") not in (None, "skipped") or payload.get("category") in ("finalized", "already_final"):
            raise EvidenceMismatch("unexpected attribution state for Case E event",
                                   {"event_id": event_id, "category": payload.get("category"),
                                    "attribution_state": payload.get("attribution_state"),
                                    "message_completed": payload.get("message_completed")})
        if payload.get("message_completed") is True and (
            payload.get("category") != "attribution_skipped" or
            payload.get("attribution_state") != "skipped" or
            payload.get("attribution_reason") != "source_identity_absent" or
            payload.get("policy_outcome") != "cannot_evaluate" or
            payload.get("policy_reason") != "no_applicable_boundary" or
            payload.get("policy_processing") != "required" or
            payload.get("finding_status") not in ("created", "already_present")
        ):
            raise EvidenceMismatch("unexpected completed attribution for Case E event",
                                   {"event_id": event_id, "category": payload.get("category"),
                                    "attribution_reason": payload.get("attribution_reason"),
                                    "policy_outcome": payload.get("policy_outcome"),
                                    "policy_reason": payload.get("policy_reason"),
                                    "message_completed": payload.get("message_completed")})
    completed = [p for p in matching if p.get("category") == "attribution_skipped" and
                 p.get("attribution_state") == "skipped" and
                 p.get("attribution_reason") == "source_identity_absent" and
                 p.get("message_completed") is True and
                 p.get("policy_processing") == "required" and
                 p.get("finding_status") in ("created", "already_present") and
                 p.get("policy_outcome") == "cannot_evaluate" and
                 p.get("policy_reason") == "no_applicable_boundary"]
    if not completed:
        return None
    ids = {p.get("message_id") for p in completed}
    if len(ids) != 1 or not all(isinstance(x, str) and x for x in ids):
        raise h.WrongOutcomeError("worker completion MessageId ambiguous")
    return {"event_id": event_id, "message_id": next(iter(ids)), "category": "attribution_skipped",
            "attribution_state": "skipped", "attribution_reason": "source_identity_absent",
            "message_completed": True, "finding_status": completed[-1]["finding_status"]}


def correlation_absent(scan_page: Callable[..., Any], *, event_id: str,
                       deadline: datetime, clock: Callable[[], datetime],
                       max_pages: int = MAX_CORRELATION_SCAN_PAGES) -> dict[str, Any]:
    """Exhaust a bounded strongly consistent table scan; never invent a session key."""
    if not isinstance(event_id, str) or not event_id or "#" in event_id:
        raise h.PrerequisiteError("correlation scan event ID unusable")
    token: Mapping[str, Any] | None = None
    seen: set[str] = set()
    for page_number in range(1, max_pages + 1):
        if clock() >= deadline:
            raise h.PrerequisiteError("deadline expired before correlation scan page")
        request: dict[str, Any] = {"TableName": h.TABLE, "ConsistentRead": True,
                                  "FilterExpression": "SK = :sk",
                                  "ExpressionAttributeValues": {":sk": {"S": f"CORRELATION#{event_id}"}},
                                  "ProjectionExpression": "PK, SK"}
        if token is not None:
            request["ExclusiveStartKey"] = dict(token)
        response = scan_page(**request)
        if clock() >= deadline:
            raise h.PrerequisiteError("correlation scan page returned after deadline")
        if not isinstance(response, Mapping) or not isinstance(response.get("Items"), list):
            raise h.PrerequisiteError("correlation scan page malformed")
        count = response.get("Count")
        scanned = response.get("ScannedCount")
        if (type(count) is not int or type(scanned) is not int or
                count != len(response["Items"]) or scanned < count):
            raise h.PrerequisiteError("correlation scan page counts missing or inconsistent")
        if response["Items"]:
            raise EvidenceMismatch("correlation exists for Case E event", {
                "event_id": event_id, "page": page_number,
                "matching_count_on_page": len(response["Items"]),
                "keys": [{"PK": item.get("PK"), "SK": item.get("SK")}
                         for item in response["Items"][:5] if isinstance(item, Mapping)]})
        nxt = response.get("LastEvaluatedKey")
        if nxt is None:
            if "LastEvaluatedKey" in response:
                raise h.PrerequisiteError("correlation scan continuation is null")
            return {"event_id": event_id, "complete": True, "pages": page_number,
                    "consistent_read": True, "correlation_count": 0}
        if not isinstance(nxt, Mapping) or set(nxt) != {"PK", "SK"}:
            raise h.PrerequisiteError("correlation scan continuation malformed")
        if any(not isinstance(nxt.get(key), Mapping) or not isinstance(nxt[key].get("S"), str) or not nxt[key]["S"] for key in ("PK", "SK")):
            raise h.PrerequisiteError("correlation scan continuation key malformed")
        marker = json.dumps(nxt, sort_keys=True)
        if marker in seen:
            raise h.PrerequisiteError("correlation scan continuation repeated")
        seen.add(marker)
        token = nxt
    raise h.PrerequisiteError("correlation scan page cap reached; absence unproven")


def persist_deadline(journal: h.RunJournal, *, attempted_at: datetime) -> datetime:
    deadline = attempted_at + WINDOW
    journal.data["observation_deadline"] = {
        "mode": "case-e", "attach_attempted_at": h.isoformat_z(attempted_at),
        "window_seconds": int(WINDOW.total_seconds()), "deadline": h.isoformat_z(deadline),
        "derived_from": "first and only AttachRolePolicy attempt", "extended": False,
    }
    journal.persist()
    return deadline


@dataclass(frozen=True)
class AssumeResult:
    assumed_arn: str
    credentials: Mapping[str, str]
    request_id: str
    retry_count: int


@dataclass(frozen=True)
class AttachResult:
    request_id: str
    retry_count: int
    http_status: int


@dataclass
class WriteCaps:
    activation: int = 0
    assumption: int = 0
    attachment: int = 0

    def take(self, kind: str) -> None:
        limit = {"activation": 1, "assumption": 1, "attachment": 1}
        if kind not in limit or getattr(self, kind) >= limit[kind]:
            raise h.PrerequisiteError(f"Case E {kind} operation cap exceeded")
        setattr(self, kind, getattr(self, kind) + 1)


def assume_once(sts: Any, session_name: str) -> AssumeResult:
    """Assume directly as the preflight operator, with no SourceIdentity argument."""
    response = sts.assume_role(RoleArn=ROLE_ARN, RoleSessionName=session_name)
    metadata = response.get("ResponseMetadata") or {}
    user = response.get("AssumedRoleUser") or {}
    credentials = response.get("Credentials") or {}
    expected = f"arn:aws:sts::623242866475:assumed-role/{ROLE_NAME}/{session_name}"
    if user.get("Arn") != expected or not isinstance(metadata.get("RequestId"), str) or metadata.get("HTTPStatusCode") != 200 or metadata.get("RetryAttempts", 0) != 0:
        raise h.UncertainWriteError("AssumeRole response identity or delivery is uncertain")
    if not all(isinstance(credentials.get(key), str) and credentials[key] for key in ("AccessKeyId", "SecretAccessKey", "SessionToken")):
        raise h.UncertainWriteError("AssumeRole credentials missing")
    return AssumeResult(expected, credentials, metadata["RequestId"], 0)


def attach_once(credentials: Mapping[str, str]) -> AttachResult:
    import boto3
    iam = boto3.client("iam", aws_access_key_id=credentials["AccessKeyId"],
                       aws_secret_access_key=credentials["SecretAccessKey"],
                       aws_session_token=credentials["SessionToken"], config=h.NO_RETRY)
    response = iam.attach_role_policy(RoleName=TARGET_NAME, PolicyArn=POLICY_A)
    metadata = response.get("ResponseMetadata") or {}
    if not isinstance(metadata.get("RequestId"), str) or not metadata["RequestId"] or metadata.get("HTTPStatusCode") != 200 or metadata.get("RetryAttempts", 0) != 0:
        raise h.UncertainWriteError("AttachRolePolicy response is uncertain")
    return AttachResult(metadata["RequestId"], 0, 200)


def _dispatch(journal: h.RunJournal, caps: WriteCaps, kind: str,
              operation: Mapping[str, Any], call: Callable[[], Any],
              summarize: Callable[[Any], Mapping[str, Any]]) -> Any:
    index = journal.begin({"op": kind, **operation})
    caps.take(kind)
    try:
        result = call()
    except BaseException as exc:
        # The request may have reached AWS. Persist uncertainty and never retry.
        try:
            journal.complete(index, {"status": "uncertain", "error": type(exc).__name__,
                                     "resubmitted": False})
        except h.JournalError:
            pass
        raise
    journal.complete(index, {"status": "confirmed", "delivery": dict(summarize(result)),
                             "acceptance": "pending", "resubmitted": False})
    return result


def poll_evidence(clients: Mapping[str, Any], *, request_id: str, assumed_arn: str,
                  start_ms: int, deadline: datetime, clock: Callable[[], datetime],
                  on_event: Callable[[Mapping[str, Any]], None] | None = None) -> dict[str, Any]:
    event = find_probe_event(clients["logs"].filter_log_events, request_id=request_id,
                             assumed_arn=assumed_arn, start_ms=start_ms,
                             deadline=deadline, clock=clock)
    source = h.require_queue_counts(clients["sqs"].get_queue_attributes(
        QueueUrl=h.SOURCE_QUEUE_URL, AttributeNames=list(h.QUEUE_COUNT_NAMES)
    ).get("Attributes"), label="source")
    dlq = h.require_queue_counts(clients["sqs"].get_queue_attributes(
        QueueUrl=h.DLQ_URL, AttributeNames=list(h.QUEUE_COUNT_NAMES)
    ).get("Attributes"), label="dlq")
    mapping = clients["lambda"].get_event_source_mapping(UUID=h.MAPPING_UUID)
    worker = clients["lambda"].get_function_configuration(FunctionName=h.WORKER_NAME)
    snapshot: dict[str, Any] = {"event": event, "source": source, "dlq": dlq,
                                "mapping_state": mapping.get("State"),
                                "worker_code_sha256": worker.get("CodeSha256")}
    if event is not None:
        if on_event is not None:
            on_event(event)
        event_id = event["event_id"]
        snapshot["finding"] = finding_for_event(clients["dynamodb"].query,
                                                  clients["dynamodb"].get_item,
                                                  event_id=event_id, deadline=deadline, clock=clock)
        snapshot["completion"] = completion_for_event(clients["logs"].filter_log_events,
                                                       event_id=event_id, start_ms=start_ms,
                                                       deadline=deadline, clock=clock)
        snapshot["correlation_scan"] = correlation_absent(clients["dynamodb"].scan,
                                                           event_id=event_id, deadline=deadline,
                                                           clock=clock)
    return snapshot


def require_observation(snapshot: Mapping[str, Any], *, dlq_baseline: Mapping[str, int]) -> None:
    if snapshot.get("dlq") != dlq_baseline:
        raise h.WrongOutcomeError("Case E DLQ changed")
    if snapshot.get("mapping_state") != "Enabled" or snapshot.get("worker_code_sha256") != WORKER_HASH:
        raise h.WrongOutcomeError("Case E processing or worker changed during observation")
    if snapshot.get("event") is None or snapshot.get("finding") is None or snapshot.get("completion") is None:
        raise h.AcceptanceError("waiting for real Case E event, finding, and completion")
    event, finding, completion = (snapshot[name] for name in ("event", "finding", "completion"))
    if not isinstance(event, Mapping) or event.get("source_identity_absent") is not True or event.get("issuer_arn") != ROLE_ARN or event.get("action") != "iam:AttachRolePolicy" or event.get("target_role") != TARGET_NAME or event.get("policy_arn") != POLICY_A:
        raise h.WrongOutcomeError("Case E event evidence differs")
    if not isinstance(finding, Mapping) or finding.get("outcome") != "cannot_evaluate" or finding.get("reason") != "no_applicable_boundary" or finding.get("boundary_applicable") is not False or finding.get("agent_id") is not None or finding.get("severity") is not None:
        raise h.WrongOutcomeError("Case E policy finding differs")
    if not isinstance(completion, Mapping) or completion.get("category") != "attribution_skipped" or completion.get("attribution_state") != "skipped" or completion.get("attribution_reason") != "source_identity_absent" or completion.get("message_completed") is not True or completion.get("finding_status") not in ("created", "already_present"):
        raise h.WrongOutcomeError("Case E worker completion differs")
    if finding.get("event_id") != event.get("event_id") or completion.get("event_id") != event.get("event_id"):
        raise h.WrongOutcomeError("Case E event, finding, and completion are not linked")
    scan = snapshot.get("correlation_scan") or {}
    if scan.get("event_id") != event.get("event_id") or scan.get("complete") is not True or scan.get("correlation_count") != 0:
        raise h.WrongOutcomeError("Case E correlation absence is unproven")
    if snapshot.get("source") != h.EMPTY_QUEUE:
        raise h.AcceptanceError("waiting for source queue to drain")


def _safe_snapshot(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    return {key: snapshot.get(key) for key in (
        "event", "finding", "completion", "correlation_scan", "source", "dlq",
        "mapping_state", "worker_code_sha256", "observation", "observed_at",
        "unexpected_reason",
    ) if key in snapshot}


def execute(*, env: Mapping[str, str] | None = None, journal_dir: Path = h.JOURNAL_DIR,
            clients: Mapping[str, Any] | None = None,
            inspect: Callable[[Mapping[str, Any], Callable[[], str], bool], Mapping[str, Any]] | None = None,
            workspace: Callable[[], str] = h.terraform_workspace_name,
            generate_enable: Callable[[], tuple[Path, Mapping[str, Any]]] | None = None,
            generate_shutdown: Callable[[], tuple[Path, Mapping[str, Any]]] | None = None,
            apply_enable: Callable[[Path], Any] | None = None,
            apply_shutdown: Callable[[Path], Any] | None = None,
            assume: Callable[[str], AssumeResult] | None = None,
            attach: Callable[[Mapping[str, str]], AttachResult] | None = None,
            poll: Callable[..., dict[str, Any]] | None = None,
            read_plan: Callable[[Path], Mapping[str, Any]] = h.read_activation_plan_json,
            fingerprint: Callable[[Path], Mapping[str, Any]] = h.plan_fingerprint,
            clock: Callable[[], datetime] = h._utc_now,
            sleep: Callable[[float], None] | None = None) -> dict[str, Any]:
    if not authorized(env):
        raise h.PrerequisiteError(f"{AUTH_ENV}=1 is required for Case E execution")
    run_id = clock().strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    journal = h.RunJournal.create_exclusive(journal_dir, run_id, {
        "part": "6.1", "case": "E", "state": "attempting",
        "run_kind": "unrelated-identity / full-pipeline",
        "authorized_env": AUTH_ENV, "operations": [],
        "operation_caps": {"activation": 1, "shutdown": 1,
                           "assumption": 1, "attachment": 1,
                           "collector_posts": 0, "manual_queue_sends": 0, "resends": 0},
    }, name=f"part6-1-case-e-{run_id}.json")
    live: Mapping[str, Any] = clients or {}
    inspect_fn = inspect or (lambda current, work, active: inspect_live(current, work, active=active))
    caps = WriteCaps()
    activation_attempted = False
    observation: dict[str, Any] = {}
    shutdown: dict[str, Any] = {"status": "skipped", "reason": "activation_not_attempted"}
    original_error: BaseException | None = None
    baseline: Mapping[str, Any] | None = None
    try:
        if clients is None:
            live = case_e_clients()
        baseline = inspect_fn(live, workspace, False)
        if baseline.get("source") != h.EMPTY_QUEUE or baseline.get("dlq") != h.REVIEWED_DLQ_BASELINE:
            raise h.PrerequisiteError("Case E queue baselines differ")
        journal.data["preflight"] = {"mapping_state": baseline.get("mapping_state"),
                                     "source": baseline.get("source"), "dlq": baseline.get("dlq"),
                                     "worker_code_sha256": baseline.get("worker_code_sha256"),
                                     "boundary_digest": baseline.get("boundary_digest"),
                                     "iam": baseline.get("iam")}
        journal.persist()
        producer = generate_enable or (lambda: generate_plan(enabled=True, clock=clock))
        path, generated = producer()
        identity = validate_exact_plan(path, generated, enabled=True, read=read_plan,
                                       fingerprint=fingerprint)
        journal.data["activation_plan"] = {"path": str(path), "sha256": identity.get("sha256"),
                                           "classification": ENABLE}
        journal.persist()
        if dict(fingerprint(path)) != identity:
            raise h.PrerequisiteError("Case E activation plan changed before apply")
        index = journal.begin({"op": "apply_activation", "plan": str(path),
                               "plan_sha256": identity.get("sha256"),
                               "attempted_at": h.isoformat_z(clock())})
        caps.take("activation")
        activation_attempted = True
        try:
            (apply_enable or (lambda p: h.run_terraform(["apply", "-input=false", str(p)])))(path)
        except BaseException as exc:
            try:
                journal.complete(index, {"status": "uncertain", "error": type(exc).__name__,
                                         "reapplied": False})
            except h.JournalError:
                pass
            raise
        journal.complete(index, {"status": "confirmed", "apply_outcome": "confirmed",
                                 "reapplied": False})
        h.wait_for_mapping_state(lambda: live["lambda"].get_event_source_mapping(UUID=h.MAPPING_UUID),
                                 expected="Enabled", deadline=clock() + h.MAPPING_TRANSITION_WINDOW,
                                 sleep=h.resolve_sleep(sleep), clock=clock)
        h.require_correlation_target_present(live)
        inspect_fn(live, workspace, True)
        session_name = "case-e-" + uuid.uuid4().hex[:24]
        assumed = _dispatch(journal, caps, "assumption",
                            {"role_arn": ROLE_ARN, "role_session_name": session_name,
                             "source_identity_argument": "omitted",
                             "attempted_at": h.isoformat_z(clock())},
                            lambda: (assume or (lambda name: assume_once(live["sts"], name)))(session_name),
                            lambda result: {"request_id": result.request_id,
                                            "assumed_arn": result.assumed_arn,
                                            "retry_count": result.retry_count})
        expected_assumed_arn = f"arn:aws:sts::{h.ACCOUNT}:assumed-role/{ROLE_NAME}/{session_name}"
        if not isinstance(assumed, AssumeResult) or assumed.assumed_arn != expected_assumed_arn:
            raise h.UncertainWriteError("assumed role identity differs")
        attempted_at = clock()
        attached = _dispatch(journal, caps, "attachment",
                             {"target_role": TARGET_NAME, "policy_arn": POLICY_A,
                              "attempted_at": h.isoformat_z(attempted_at)},
                             lambda: (attach or attach_once)(assumed.credentials),
                             lambda result: {"request_id": result.request_id,
                                             "http_status": result.http_status,
                                             "retry_count": result.retry_count})
        if not isinstance(attached, AttachResult) or not attached.request_id or attached.http_status != 200 or attached.retry_count != 0:
            raise h.UncertainWriteError("AttachRolePolicy delivery cannot be confirmed")
        journal.data["delivery"] = {"iam_request_id": attached.request_id,
                                    "kind": "confirmed", "acceptance": "pending"}
        journal.persist()
        deadline = persist_deadline(journal, attempted_at=attempted_at)
        start_ms = int((attempted_at - timedelta(minutes=1)).timestamp() * 1000)

        def _poll() -> dict[str, Any]:
            def _save_event(event: Mapping[str, Any]) -> None:
                if "event_evidence" not in journal.data:
                    journal.data["event_evidence"] = dict(event)
                    journal.persist()
            try:
                result = (poll or (lambda **kw: poll_evidence(live, **kw)))(
                    request_id=attached.request_id, assumed_arn=assumed.assumed_arn,
                    start_ms=start_ms, deadline=deadline, clock=clock, on_event=_save_event)
            except h.WrongOutcomeError as exc:
                journal.data["unexpected_evidence"] = {
                    "reason": str(exc), "iam_request_id": attached.request_id,
                    "observed": exc.observed if isinstance(exc, EvidenceMismatch) else {},
                }
                journal.persist()
                raise
            if result.get("event") is not None:
                _save_event(result["event"])
            return result

        def _accept(result: dict[str, Any]) -> None:
            try:
                require_observation(result, dlq_baseline=baseline["dlq"])
            except h.WrongOutcomeError as exc:
                journal.data["unexpected_evidence"] = {
                    "reason": str(exc), "snapshot": _safe_snapshot(result)}
                journal.persist()
                raise

        observation = h.observe_case_d_until(
            deadline=deadline, poll=_poll, sleep=h.resolve_sleep(sleep), clock=clock,
            accept=_accept,
        )
        journal.data["observation"] = _safe_snapshot(observation)
        journal.persist()
        if observation.get("observation") != "passed":
            raise h.AcceptanceError("Case E observation timed out or failed")
    except BaseException as exc:
        original_error = exc
        observation = {**observation, "observation": "failed", "error": type(exc).__name__}
        journal.data["observation"] = _safe_snapshot(observation)
        journal.data["error"] = type(exc).__name__
        try:
            journal.persist()
        except h.JournalError:
            pass
    finally:
        if activation_attempted:
            def _fresh_shutdown() -> tuple[Path, Mapping[str, Any]]:
                producer = generate_shutdown or (lambda: generate_plan(enabled=False, clock=clock))
                shutdown_path, shutdown_json = producer()
                validate_exact_plan(shutdown_path, shutdown_json, enabled=False,
                                    read=read_plan, fingerprint=fingerprint)
                return shutdown_path, shutdown_json

            immediate_failure: dict[str, Any] | None = None

            def _verify_immediate() -> Mapping[str, Any]:
                nonlocal immediate_failure
                try:
                    with inspection_check("mapping_and_correlation_target"):
                        observed = h.verify_shutdown_state(live)
                        h.require_live_inactive(observed.get("mapping_state"),
                                                list(observed.get("targets") or []))
                        return observed
                except InspectionFailure as exc:
                    immediate_failure = inspection_diagnostic(
                        exc, check="mapping_and_correlation_target",
                        stage="shutdown_immediate_verification",
                    )
                    raise

            try:
                shutdown = h.run_mandatory_shutdown(
                    journal=journal, mode="case-e", generate=_fresh_shutdown,
                    validate=lambda p, path: validate_plan(p, path, enabled=False),
                    apply=apply_shutdown or h.default_apply_shutdown,
                    verify=_verify_immediate, clock=clock,
                    read_plan=read_plan, fingerprint=fingerprint,
                )
            except BaseException as exc:
                shutdown = {"status": "failed", "reason": "shutdown_interrupted_or_failed",
                            "error": type(exc).__name__}
            if immediate_failure is not None:
                shutdown = {**shutdown, "immediate_inspection": immediate_failure}
            if shutdown.get("status") == "passed":
                check = "broad_final_inspection"
                try:
                    final = inspect_fn(live, workspace, False)
                    check = "final_invariant_comparison"
                    if baseline is None or final.get("source") != h.EMPTY_QUEUE or final.get("dlq") != baseline.get("dlq") or final.get("iam") != baseline.get("iam") or final.get("worker_code_sha256") != baseline.get("worker_code_sha256") or final.get("boundary_digest") != baseline.get("boundary_digest"):
                        raise h.ShutdownError("Case E final state differs from preflight")
                    journal.data["post_shutdown"] = {"mapping_state": final.get("mapping_state"),
                                                      "source": final.get("source"),
                                                      "dlq": final.get("dlq"),
                                                      "worker_code_sha256": final.get("worker_code_sha256"),
                                                      "boundary_digest": final.get("boundary_digest"),
                                                      "iam": final.get("iam")}
                    check = "post_shutdown_evidence_persistence"
                    journal.persist()
                    shutdown = {**shutdown, "final_inspection": {"status": "passed"}}
                except BaseException as exc:
                    diagnostic = inspection_diagnostic(
                        exc, check=check,
                        status="incomplete" if check == "post_shutdown_evidence_persistence" or
                        isinstance(exc, (KeyboardInterrupt, SystemExit)) else "failed",
                    )
                    diagnostic["shutdown_apply_confirmed"] = shutdown.get("apply_outcome") == "confirmed"
                    diagnostic["immediate_disable_verified"] = (
                        shutdown.get("verification", {}).get("status") == "passed"
                    )
                    shutdown = {**shutdown, "status": "failed", "reason": "post_shutdown_verification_failed",
                                "error": type(exc).__name__, "final_inspection": diagnostic}
        h.persist_final_verdict(journal=journal, observation=observation, shutdown_status=shutdown)
    if original_error is not None:
        raise original_error
    if journal.data.get("acceptance") != "passed":
        raise h.AcceptanceError("Case E acceptance failed; see durable journal")
    return journal.data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--review-only", action="store_true")
    mode.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if args.review_only:
        print(json.dumps(review_plan(), indent=2, sort_keys=True))
        return 0
    if not authorized():
        parser.error(f"--execute requires {AUTH_ENV}=1")
    try:
        result = execute()
    except BaseException as exc:
        print(f"Case E failed: {type(exc).__name__}; inspect the run journal", file=sys.stderr)
        return 1
    print(json.dumps({"acceptance": result["acceptance"], "journal_path": result["journal_path"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
