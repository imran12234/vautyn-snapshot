#!/usr/bin/env python3
"""Operator-side Part 3.2 live-acceptance harness for the independent agent.

Review-only by default. Live inspection, agent invocation, evidence reads,
and CloudTrail observation require both --execute and
VAUTYN_INDEPENDENT_AGENT_LIVE_AUTHORIZED=1.

This harness does not enable or disable processing, receive or purge
queues, rebuild the SDK wheel, or import the independent agent as a
runtime library. The agent remains separately runnable.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

ROOT = Path(__file__).resolve().parents[1]
HARNESS_2D = ROOT / "scripts" / "run_sdk_live_acceptance.py"
INDEPENDENT_AGENT_ROOT = Path(
    os.environ.get("VAUTYN_INDEPENDENT_AGENT_ROOT", "/Users/imran/vautyn-independent-agent")
)
AUTHORIZED_ENV = "VAUTYN_INDEPENDENT_AGENT_LIVE_AUTHORIZED"
JOURNAL_DIR = ROOT / "build" / "acceptance"
WHEEL_PATH = ROOT / "build" / "sdk-acceptance" / "vautyn-0.1.0-py3-none-any.whl"
WHEEL_SHA256 = "bca1b84a7ea86e4c4490b2dade9c3ee5f61caab9b55304d5877841554ff3ddfd"
ACCOUNT = "623242866475"
REGION = "us-east-1"
AGENT_ROLE = "vautyn-agent-role-tf"
AGENT_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{AGENT_ROLE}"
TARGET_ROLE = "vautyn-attribution-target-tf"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/vautyn-attribution-deny-only"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
COLLECTOR_URL = "https://fs487oddz1.execute-api.us-east-1.amazonaws.com"
MAPPING_UUID = "c2069cca-084f-4a69-869d-f42f9c1bde42"
EVENT_RULE_NAME = "vautyn-iam-attach-role-policy"
CLOUDTRAIL_TIMEOUT_SECONDS = 180.0
CLOUDTRAIL_POLL_SECONDS = 5.0
NO_RETRY = Config(
    retries={"total_max_attempts": 1, "mode": "standard"},
    connect_timeout=3.0,
    read_timeout=10.0,
)
FORBIDDEN_KEYS = frozenset(
    {
        "accesskeyid",
        "secretaccesskey",
        "sessiontoken",
        "authorization",
        "password",
        "credentials",
        "signedrequest",
        "token",
    }
)
CONTEXT_KIND = "independent-agent/live-acceptance-context"
CONTEXT_SCHEMA_VERSION = 1
VAUTYN_SRC = ROOT / "src"
IMPORT_PROBE_SOURCE = """
import json
import site
import sys
from pathlib import Path

FORBIDDEN = Path(__VAUTYN_SOURCE_PATH__).resolve()

try:
    import vautyn.sdk as sdk
    import vautyn.transport as transport
except Exception as exc:
    sys.stderr.write(json.dumps({"error": "import_failed", "kind": type(exc).__name__}))
    raise SystemExit(2)

sdk_file = Path(sdk.__file__).resolve()
transport_file = Path(transport.__file__).resolve()
if sdk_file.is_relative_to(FORBIDDEN) or transport_file.is_relative_to(FORBIDDEN):
    sys.stderr.write(
        json.dumps(
            {
                "error": "resolved_to_vautyn_src",
                "sdk_file": str(sdk_file),
                "transport_file": str(transport_file),
            }
        )
    )
    raise SystemExit(3)

roots = [Path(item).resolve() for item in site.getsitepackages()]
user = site.getusersitepackages()
if user:
    roots.append(Path(user).resolve())


def in_site(path):
    return any(path.is_relative_to(root) for root in roots)


if not in_site(sdk_file) or not in_site(transport_file):
    sys.stderr.write(
        json.dumps(
            {
                "error": "not_in_site_packages",
                "sdk_file": str(sdk_file),
                "transport_file": str(transport_file),
            }
        )
    )
    raise SystemExit(4)

print(json.dumps({"sdk_file": str(sdk_file), "transport_file": str(transport_file)}))
""".replace("__VAUTYN_SOURCE_PATH__", repr(str(VAUTYN_SRC)))


class AcceptanceError(RuntimeError):
    """Operator inspection or acceptance cannot continue."""


class ObservationTimeout(AcceptanceError):
    """CloudTrail observation exhausted the fixed window."""


class JournalError(RuntimeError):
    """The operator journal could not be created or updated safely."""


def load_iam_safety():
    path = ROOT / "scripts" / "verify_attribution_iam_safety.py"
    name = "verify_attribution_iam_safety"
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_sdk_live():
    name = "run_sdk_live_acceptance"
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(HARNESS_2D):
        return existing
    spec = importlib.util.spec_from_file_location(name, HARNESS_2D)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@dataclass
class OperatorLiveClients:
    sts: Any
    lambda_client: Any
    events: Any
    apigateway: Any
    s3: Any
    iam: Any
    cloudtrail: Any
    dynamodb_table_factory: Callable[[str], Any]
    sleep: Callable[[float], None]
    monotonic: Callable[[], float]
    region: str
    evidence_s3_factory: Callable[[float], Any] | None = None
    evidence_dynamodb_factory: Callable[[float], Any] | None = None


def fail(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def _contains_forbidden(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if str(key).replace("_", "").replace("-", "").lower() in FORBIDDEN_KEYS:
                return True
            if _contains_forbidden(item):
                return True
        return False
    if isinstance(value, list):
        return any(_contains_forbidden(item) for item in value)
    return False


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def review_plan() -> dict[str, Any]:
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "part": "3.2",
        "run_kind": "independent-agent/live-aws",
        "authorized_env": AUTHORIZED_ENV,
        "account": ACCOUNT,
        "region": REGION,
        "agent_role": AGENT_ROLE,
        "target_role": TARGET_ROLE,
        "policy_arn": POLICY_ARN,
        "collector_url": COLLECTOR_URL,
        "wheel": str(WHEEL_PATH),
        "wheel_sha256": WHEEL_SHA256,
        "independent_agent": str(INDEPENDENT_AGENT_ROOT),
        "processing": {
            "mapping_uuid": MAPPING_UUID,
            "required_mapping_state": "Disabled",
            "event_rule": EVENT_RULE_NAME,
            "harness_must_not_enable_or_disable": True,
        },
        "bounded_calls": {
            "sts_assume_role": 1,
            "collector_span_posts": 1,
            "iam_attach_role_policy": 1,
            "replay_posts": 0,
            "order": [
                "operator processing-off and IAM safety inspection",
                "one AssumeRole",
                "one POST /spans (201 only)",
                "persist receipt",
                "one AttachRolePolicy",
                "read-only collector and CloudTrail verification",
            ],
        },
        "journal": (
            "unique gitignored independent-agent-acceptance-<run_id>.json "
            "plus the agent's independent-agent-live-<session_id>.json; "
            "operator writes independent-agent-acceptance-<run_id>.context.json "
            "and passes it as --acceptance-context; never overwrite or resume"
        ),
        "handoff": {
            "schema_version": CONTEXT_SCHEMA_VERSION,
            "kind": CONTEXT_KIND,
            "flag": "--acceptance-context",
            "note": (
                "operator inspection snapshot of baseline attachment and "
                "reviewed identities; not a security token and not a "
                "replacement for live-operation gates"
            ),
        },
        "cloudtrail_window_seconds": CLOUDTRAIL_TIMEOUT_SECONDS,
        "existing_attachment": (
            "an existing deny-only attachment is an idempotent re-attach "
            "baseline; it is recorded and never detached"
        ),
        "cloudtrail_deadline": (
            "one fixed monotonic 180s observation window shared by "
            "pagination and polling; the deadline is checked before every "
            "LookupEvents request, after each response, and before accepting "
            "a match; a late in-flight response cannot pass; an already-"
            "blocked synchronous call may not be forcibly interrupted"
        ),
        "never": [
            "AdministratorAccess",
            "replay POST",
            "processing enable/disable",
            "queue receive/purge",
            "automatic resume, retry, or window extension",
            "resource creation or permission repair",
            "rebuild the preserved wheel",
        ],
        "proves": [
            "prepared live wiring and bounded operator acceptance checks",
        ],
        "does_not_prove": [
            "worker attribution",
            "policy-finding integration",
            "a completed Part 3",
            "that the intended AWS resources are still present",
        ],
    }


class RunJournal:
    def __init__(self, path: Path, data: dict[str, Any]) -> None:
        self.path = path
        self.data = data

    @classmethod
    def create_exclusive(
        cls, directory: Path, run_id: str, initial: Mapping[str, Any]
    ) -> RunJournal:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"independent-agent-acceptance-{run_id}.json"
        payload = dict(initial)
        payload["journal_path"] = str(path)
        if _contains_forbidden(payload):
            raise JournalError("refusing to journal credentials or secrets")
        encoded = json.dumps(payload, indent=2) + "\n"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise JournalError(
                f"journal already exists; refusing to overwrite {path.name}"
            ) from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(encoded)
        except Exception as exc:  # noqa: BLE001
            raise JournalError("unable to create operator journal") from exc
        return cls(path, payload)

    def persist(self) -> None:
        if _contains_forbidden(self.data):
            raise JournalError("refusing to journal credentials or secrets")
        encoded = json.dumps(self.data, indent=2) + "\n"
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            tmp.write_text(encoded, encoding="utf-8")
            tmp.replace(self.path)
        except Exception as exc:  # noqa: BLE001
            raise JournalError("unable to update operator journal") from exc

    def begin(self, operation: Mapping[str, Any]) -> int:
        record = dict(operation)
        record["status"] = "attempting"
        self.data.setdefault("operations", [])
        self.data["operations"].append(record)
        self.persist()
        return len(self.data["operations"]) - 1

    def complete(self, index: int, updates: Mapping[str, Any]) -> None:
        operations = self.data["operations"]
        current = dict(operations[index])
        current.update(updates)
        operations[index] = current
        self.persist()


@dataclass
class ObservationDeadline:
    monotonic: Callable[[], float]
    sleep: Callable[[float], None]
    end: float
    seconds: float
    name: str

    @classmethod
    def start(
        cls,
        clients: OperatorLiveClients,
        *,
        seconds: float,
        name: str,
    ) -> ObservationDeadline:
        now = clients.monotonic()
        return cls(clients.monotonic, clients.sleep, now + seconds, seconds, name)

    def remaining(self) -> float:
        return self.end - self.monotonic()

    def check(self, operation: str) -> None:
        if self.remaining() <= 0:
            raise ObservationTimeout(
                f"{operation} exceeded the {self.name} {self.seconds:.0f}s window"
            )

    def sleep_bounded(self, seconds: float) -> None:
        self.check("sleep")
        wait = min(max(seconds, 0.0), self.remaining())
        if wait <= 0:
            raise ObservationTimeout(
                f"sleep exceeded the {self.name} {self.seconds:.0f}s window"
            )
        self.sleep(wait)


def sdk_clients(clients: OperatorLiveClients):
    sdk_live = load_sdk_live()
    return sdk_live.OperatorClients(
        sts=clients.sts,
        lambda_client=clients.lambda_client,
        events=clients.events,
        apigateway=clients.apigateway,
        s3=clients.s3,
        dynamodb_table_factory=clients.dynamodb_table_factory,
        sleep=clients.sleep,
        monotonic=clients.monotonic,
        region=clients.region,
        evidence_s3_factory=clients.evidence_s3_factory,
        evidence_dynamodb_factory=clients.evidence_dynamodb_factory,
    )


def verify_wheel(path: Path = WHEEL_PATH, expected: str = WHEEL_SHA256) -> str:
    if not path.is_file():
        raise AcceptanceError("preserved wheel is missing; refusing to continue")
    digest = file_sha256(path)
    if digest != expected:
        raise AcceptanceError("wheel hash does not match the reviewed artifact")
    return digest


def build_acceptance_context(
    *,
    run_id: str,
    baseline_attachment: list[str],
    wheel_sha256: str,
    import_info: Mapping[str, str],
) -> dict[str, Any]:
    payload = {
        "schema_version": CONTEXT_SCHEMA_VERSION,
        "kind": CONTEXT_KIND,
        "run_id": run_id,
        "account": ACCOUNT,
        "region": REGION,
        "target_role": TARGET_ROLE,
        "policy_arn": POLICY_ARN,
        "agent_role_arn": AGENT_ROLE_ARN,
        "collector_url": COLLECTOR_URL,
        "baseline_attachment": list(baseline_attachment),
        "wheel_sha256": wheel_sha256,
        "imports": dict(import_info),
    }
    if _contains_forbidden(payload):
        raise AcceptanceError("refusing to write credentials or secrets into acceptance context")
    return payload


def write_acceptance_context(directory: Path, run_id: str, payload: Mapping[str, Any]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"independent-agent-acceptance-{run_id}.context.json"
    encoded = json.dumps(dict(payload), indent=2) + "\n"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise JournalError(
            f"acceptance context already exists; refusing to overwrite {path.name}"
        ) from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(encoded)
    except Exception as exc:  # noqa: BLE001
        raise JournalError("unable to create acceptance context") from exc
    return path


def inspect_iam_safety(clients: OperatorLiveClients) -> dict[str, Any]:
    safety = load_iam_safety()
    try:
        report = safety.inspect_attribution_iam_safety(
            safety.AttributionSafetyConfig(
                expected_account_id=ACCOUNT,
                expected_region=REGION,
            ),
            sts_client=clients.sts,
            iam_client=clients.iam,
        )
    except safety.SafetyInspectionError as exc:
        raise AcceptanceError(f"attribution IAM safety inspection failed ({exc})") from exc
    payload = asdict(report)
    payload["errors"] = list(report.errors)
    payload["warnings"] = list(report.warnings)
    if report.status != "safe":
        raise AcceptanceError(
            "attribution IAM safety checks did not pass: "
            + "; ".join(report.errors)
        )
    if not report.admin_on_attribution_denied or not report.admin_on_spike_denied:
        raise AcceptanceError("AdministratorAccess is not denied on required targets")
    if not report.policy_deny_only:
        raise AcceptanceError("test policy is not deny-only")
    if not report.attribution_attach_allowed:
        raise AcceptanceError("intended target/policy attachment is not allowed")
    return payload


def list_attached_policy_arns(iam: Any, role_name: str) -> list[str]:
    sdk_live = load_sdk_live()
    attached: list[str] = []
    marker: str | None = None
    seen: set[str] = set()
    while True:
        kwargs: dict[str, Any] = {"RoleName": role_name}
        if marker is not None:
            kwargs["Marker"] = marker
        try:
            response = iam.list_attached_role_policies(**kwargs)
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", "unknown"))
            raise AcceptanceError(
                f"iam.list_attached_role_policies failed ({code})"
            ) from exc
        except (BotoCoreError, TypeError, ValueError) as exc:
            raise AcceptanceError(
                f"iam.list_attached_role_policies failed ({exc.__class__.__name__})"
            ) from exc
        if not isinstance(response, Mapping):
            raise AcceptanceError("iam.list_attached_role_policies returned a malformed response")
        policies = response.get("AttachedPolicies")
        if not isinstance(policies, list):
            raise AcceptanceError("iam.list_attached_role_policies returned malformed policies")
        for policy in policies:
            if not isinstance(policy, Mapping) or not isinstance(policy.get("PolicyArn"), str):
                raise AcceptanceError("iam.list_attached_role_policies returned a malformed policy")
            attached.append(policy["PolicyArn"])
        if response.get("IsTruncated") is True:
            marker = sdk_live._page_token(
                response, "iam.list_attached_role_policies", "Marker", seen
            )
            if marker is None:
                raise AcceptanceError("iam.list_attached_role_policies truncated without a marker")
        else:
            break
    return attached


def expected_assumed_role_arn(session_id: str) -> str:
    return f"arn:aws:sts::{ACCOUNT}:assumed-role/{AGENT_ROLE}/{session_id}"


def _cloudtrail_event_payload(entry: Mapping[str, Any]) -> dict[str, Any]:
    raw = entry.get("CloudTrailEvent")
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise AcceptanceError("CloudTrail event JSON is malformed") from exc
        if not isinstance(parsed, Mapping):
            raise AcceptanceError("CloudTrail event JSON is malformed")
        return dict(parsed)
    if isinstance(raw, Mapping):
        return dict(raw)
    raise AcceptanceError("CloudTrail event is missing CloudTrailEvent")


def _require_str(payload: Mapping[str, Any], *path: str) -> str:
    current: Any = payload
    for key in path:
        if not isinstance(current, Mapping) or key not in current:
            raise AcceptanceError(
                "CloudTrail observation is missing required parameter "
                + ".".join(path)
            )
        current = current[key]
    if not isinstance(current, str) or not current:
        raise AcceptanceError(
            "CloudTrail observation is missing required parameter " + ".".join(path)
        )
    return current


def match_attach_event(
    payload: Mapping[str, Any],
    *,
    request_id: str,
    session_id: str,
) -> dict[str, Any]:
    found_id = payload.get("requestID") or payload.get("requestId")
    if found_id != request_id:
        return {}
    account = payload.get("recipientAccountId")
    if account is None:
        account = _require_str(payload, "userIdentity", "accountId")
    if account != ACCOUNT:
        raise AcceptanceError("CloudTrail account does not match")
    identity_arn = _require_str(payload, "userIdentity", "arn")
    if identity_arn != expected_assumed_role_arn(session_id):
        raise AcceptanceError("CloudTrail assumed identity does not match")
    source_identity = _require_str(
        payload, "userIdentity", "sessionContext", "sourceIdentity"
    )
    if source_identity != session_id:
        raise AcceptanceError("CloudTrail SourceIdentity does not match")
    role_name = _require_str(payload, "requestParameters", "roleName")
    policy_arn = _require_str(payload, "requestParameters", "policyArn")
    if role_name != TARGET_ROLE or policy_arn != POLICY_ARN:
        raise AcceptanceError("CloudTrail target or policy does not match")
    event_id = payload.get("eventID")
    event_time = payload.get("eventTime")
    if not isinstance(event_id, str) or not event_id:
        raise AcceptanceError("CloudTrail observation is missing required parameter eventID")
    if not isinstance(event_time, str) or not event_time:
        raise AcceptanceError("CloudTrail observation is missing required parameter eventTime")
    return {
        "request_id": request_id,
        "event_id": event_id,
        "event_time": event_time,
        "account_id": account,
        "assumed_role_arn": identity_arn,
        "source_identity": source_identity,
        "role_name": role_name,
        "policy_arn": policy_arn,
        "error_code": payload.get("errorCode"),
        "error_message": payload.get("errorMessage"),
    }


def observe_cloudtrail(
    clients: OperatorLiveClients,
    *,
    request_id: str,
    session_id: str,
    start: datetime,
) -> dict[str, Any]:
    sdk_live = load_sdk_live()
    deadline = ObservationDeadline.start(
        clients,
        seconds=CLOUDTRAIL_TIMEOUT_SECONDS,
        name="CloudTrail observation",
    )
    end = start + timedelta(seconds=CLOUDTRAIL_TIMEOUT_SECONDS)
    seen_mismatch = False
    try:
        while True:
            token: str | None = None
            token_seen: set[str] = set()
            while True:
                deadline.check("cloudtrail.lookup_events")
                kwargs: dict[str, Any] = {
                    "LookupAttributes": [
                        {"AttributeKey": "EventName", "AttributeValue": "AttachRolePolicy"}
                    ],
                    "StartTime": start,
                    "EndTime": end,
                }
                if token is not None:
                    kwargs["NextToken"] = token
                try:
                    response = clients.cloudtrail.lookup_events(**kwargs)
                except ClientError as exc:
                    code = str(exc.response.get("Error", {}).get("Code", "unknown"))
                    raise AcceptanceError(f"cloudtrail.lookup_events failed ({code})") from exc
                except (BotoCoreError, TypeError, ValueError) as exc:
                    raise AcceptanceError(
                        f"cloudtrail.lookup_events failed ({exc.__class__.__name__})"
                    ) from exc
                deadline.check("cloudtrail.lookup_events")
                if not isinstance(response, Mapping):
                    raise AcceptanceError("cloudtrail.lookup_events returned a malformed response")
                events = response.get("Events")
                if not isinstance(events, list):
                    raise AcceptanceError("cloudtrail.lookup_events returned malformed events")
                for entry in events:
                    deadline.check("cloudtrail.lookup_events")
                    if not isinstance(entry, Mapping):
                        raise AcceptanceError("cloudtrail.lookup_events returned a malformed event")
                    payload = _cloudtrail_event_payload(entry)
                    found_id = payload.get("requestID") or payload.get("requestId")
                    if found_id != request_id:
                        if found_id:
                            seen_mismatch = True
                        continue
                    matched = match_attach_event(
                        payload, request_id=request_id, session_id=session_id
                    )
                    if matched:
                        deadline.check("cloudtrail.lookup_events")
                        return matched
                token = None
                if "NextToken" in response and response["NextToken"] is not None:
                    token = sdk_live._page_token(
                        response, "cloudtrail.lookup_events", "NextToken", token_seen
                    )
                if token is None:
                    break
            deadline.sleep_bounded(min(CLOUDTRAIL_POLL_SECONDS, deadline.remaining()))
    except ObservationTimeout:
        if seen_mismatch:
            raise AcceptanceError(
                "CloudTrail request ID did not match within the observation window"
            ) from None
        raise


def collector_payload_from_agent(agent: Mapping[str, Any]) -> dict[str, Any]:
    required = (
        "session_id",
        "span_id",
        "tool_name",
        "arguments",
        "instruction",
        "tool_call_time",
    )
    missing = [name for name in required if name not in agent]
    if missing:
        raise AcceptanceError("agent result is missing capture fields")
    return {
        "session_id": agent["session_id"],
        "span_id": agent["span_id"],
        "tool_name": agent["tool_name"],
        "arguments": dict(agent["arguments"]),
        "instruction": agent["instruction"],
        "tool_call_time": agent["tool_call_time"],
    }


def parse_tool_call_time(value: str) -> datetime:
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def execute_acceptance(
    *,
    clients: OperatorLiveClients,
    journal_dir: Path,
    wheel_sha256: str,
    import_info: Mapping[str, str],
    agent_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]],
    run_id: str | None = None,
) -> dict[str, Any]:
    sdk_live = load_sdk_live()
    run_id = run_id or uuid.uuid4().hex
    journal = RunJournal.create_exclusive(
        journal_dir,
        run_id,
        {
            "run_kind": "independent-agent/live-aws",
            "part": "3.2",
            "run_id": run_id,
            "operator_run_id": run_id,
            "account": ACCOUNT,
            "region": REGION,
            "wheel_sha256": wheel_sha256,
            "imports": dict(import_info),
            "operations": [],
            "agent_invocations": 0,
        },
    )
    agent_invocations = 0
    try:
        index = journal.begin({"op": "inspect_processing_off"})
        inspection = sdk_live.inspect_processing_off(sdk_clients(clients))
        journal.complete(index, {"status": "dispatched", "acceptance": "passed", **inspection})

        index = journal.begin({"op": "inspect_iam_safety"})
        safety = inspect_iam_safety(clients)
        journal.complete(index, {"status": "dispatched", "acceptance": "passed", "report": safety})

        index = journal.begin({"op": "list_attached_policies"})
        baseline = list_attached_policy_arns(clients.iam, TARGET_ROLE)
        existing = POLICY_ARN in baseline
        journal.complete(
            index,
            {
                "status": "dispatched",
                "acceptance": "passed",
                "baseline_attachment": baseline,
                "existing_attachment": existing,
            },
        )
        journal.data["baseline_attachment"] = baseline
        journal.data["existing_attachment"] = existing
        context_payload = build_acceptance_context(
            run_id=run_id,
            baseline_attachment=baseline,
            wheel_sha256=wheel_sha256,
            import_info=import_info,
        )
        context_path = write_acceptance_context(journal_dir, run_id, context_payload)
        journal.data["context_path"] = str(context_path)
        journal.persist()

        context = {
            "journal_dir": str(journal_dir),
            "context_path": str(context_path),
            "baseline_attachment": baseline,
            "existing_attachment": existing,
            "operator_run_id": run_id,
            "wheel_sha256": wheel_sha256,
            "imports": dict(import_info),
            "bucket": inspection["bucket"],
        }
        index = journal.begin({"op": "independent_agent_execute"})
        journal.data["agent_invocations"] = agent_invocations
        journal.persist()
        agent = agent_runner(context)
        agent_invocations = 1
        journal.data["agent_invocations"] = agent_invocations
        journal.complete(
            index,
            {
                "status": "dispatched",
                "acceptance": "passed"
                if agent.get("aws_execution", {}).get("outcome") == "success"
                else "failed",
                "session_id": agent.get("session_id"),
                "span_id": agent.get("span_id"),
                "live_aws_executed": agent.get("live_aws_executed"),
                "agent_journal": agent.get("journal_path"),
            },
        )
        journal.data["session_id"] = agent.get("session_id")
        journal.data["span_id"] = agent.get("span_id")
        journal.data["tool_call_time"] = agent.get("tool_call_time")
        journal.persist()

        telemetry = agent.get("telemetry") if isinstance(agent.get("telemetry"), Mapping) else {}
        iam_execution = (
            agent.get("aws_execution") if isinstance(agent.get("aws_execution"), Mapping) else {}
        )
        journal.data["iam_sdk"] = {
            "outcome": iam_execution.get("outcome"),
            "reason": iam_execution.get("reason"),
            "request_id": iam_execution.get("request_id"),
        }
        journal.persist()

        payload = collector_payload_from_agent(agent)
        expected_key = f"spans/{payload['session_id']}/{payload['span_id']}.json"
        if telemetry.get("raw_s3_key") != expected_key:
            raise AcceptanceError("collector receipt key does not match the captured call")
        version_id = telemetry.get("raw_s3_version_id")
        if not isinstance(version_id, str) or not version_id:
            raise AcceptanceError("collector receipt is missing the S3 version")

        index = journal.begin({"op": "verify_collector_evidence"})
        evidence = sdk_live.verify_span_evidence(
            sdk_clients(clients),
            phase="create",
            bucket=inspection["bucket"],
            key=expected_key,
            version_id=version_id,
            payload=payload,
            session_id=payload["session_id"],
            span_id=payload["span_id"],
            expected_role_name=TARGET_ROLE,
            expected_policy_arn=POLICY_ARN,
        )
        item = evidence["item"]
        if item.get("source_identity") != payload["session_id"]:
            raise AcceptanceError("DynamoDB SourceIdentity does not match the session")
        if item.get("aws_account") != ACCOUNT:
            raise AcceptanceError("DynamoDB account does not match")
        journal.complete(
            index,
            {
                "status": "dispatched",
                "acceptance": "passed",
                "object_lock_mode": evidence["object"]["object_lock_mode"],
                "raw_s3_key": expected_key,
                "raw_s3_version_id": version_id,
            },
        )

        request_id = iam_execution.get("request_id")
        if iam_execution.get("outcome") != "success" or not isinstance(request_id, str) or not request_id:
            journal.data["aws_observation"] = {
                "acceptance": "failed",
                "reason": "iam_sdk_response_not_confirmed",
                "iam_sdk": journal.data["iam_sdk"],
            }
            journal.data["acceptance"] = "failed"
            journal.persist()
            raise AcceptanceError("IAM SDK response is not a confirmed success")

        index = journal.begin({"op": "observe_cloudtrail"})
        try:
            observed = observe_cloudtrail(
                clients,
                request_id=request_id,
                session_id=payload["session_id"],
                start=parse_tool_call_time(payload["tool_call_time"]),
            )
        except ObservationTimeout as exc:
            journal.complete(
                index,
                {
                    "acceptance": "failed",
                    "reason": "observation_timeout",
                    "window_seconds": CLOUDTRAIL_TIMEOUT_SECONDS,
                    "iam_sdk": journal.data["iam_sdk"],
                    "message": str(exc),
                },
            )
            journal.data["aws_observation"] = {
                "acceptance": "failed",
                "reason": "observation_timeout",
                "iam_sdk": journal.data["iam_sdk"],
            }
            journal.data["acceptance"] = "failed"
            journal.persist()
            raise
        except AcceptanceError as exc:
            journal.complete(
                index,
                {
                    "acceptance": "failed",
                    "iam_sdk": journal.data["iam_sdk"],
                    "message": str(exc),
                },
            )
            journal.data["aws_observation"] = {
                "acceptance": "failed",
                "iam_sdk": journal.data["iam_sdk"],
                "message": str(exc),
            }
            journal.data["acceptance"] = "failed"
            journal.persist()
            raise
        journal.complete(index, {"status": "dispatched", "acceptance": "passed", **observed})
        journal.data["aws_observation"] = {"acceptance": "passed", **observed}

        index = journal.begin({"op": "verify_resulting_attachment"})
        resulting = list_attached_policy_arns(clients.iam, TARGET_ROLE)
        if POLICY_ARN not in resulting:
            raise AcceptanceError("deny-only policy is not attached after the IAM attempt")
        journal.complete(
            index,
            {
                "status": "dispatched",
                "acceptance": "passed",
                "resulting_attachment": resulting,
                "created_new_attachment": not existing,
            },
        )

        index = journal.begin({"op": "recheck_processing_off"})
        recheck = sdk_live.inspect_processing_off(sdk_clients(clients))
        journal.complete(index, {"status": "dispatched", "acceptance": "passed", **recheck})
        journal.data["acceptance"] = "passed"
        journal.data["agent_invocations"] = agent_invocations
        journal.persist()
        return journal.data
    except Exception:
        journal.data["agent_invocations"] = agent_invocations
        try:
            journal.persist()
        except JournalError:
            pass
        raise


def default_clients() -> OperatorLiveClients:
    session = boto3.Session(region_name=REGION)
    sdk_live = load_sdk_live()

    def evidence_s3_factory(remaining: float):
        return session.client("s3", config=sdk_live.evidence_client_config(remaining))

    def evidence_dynamodb_factory(remaining: float):
        resource = session.resource(
            "dynamodb", config=sdk_live.evidence_client_config(remaining)
        )
        return resource.Table(sdk_live.SPANS_TABLE)

    return OperatorLiveClients(
        sts=session.client("sts", config=NO_RETRY),
        lambda_client=session.client("lambda", config=NO_RETRY),
        events=session.client("events", config=NO_RETRY),
        apigateway=session.client("apigatewayv2", config=NO_RETRY),
        s3=session.client("s3", config=NO_RETRY),
        iam=session.client("iam", config=NO_RETRY),
        cloudtrail=session.client("cloudtrail", config=NO_RETRY),
        sleep=time.sleep,
        dynamodb_table_factory=lambda name: session.resource(
            "dynamodb", config=NO_RETRY
        ).Table(name),
        monotonic=time.monotonic,
        region=session.region_name or REGION,
        evidence_s3_factory=evidence_s3_factory,
        evidence_dynamodb_factory=evidence_dynamodb_factory,
    )


def default_agent_runner(context: Mapping[str, Any]) -> Mapping[str, Any]:
    python = Path(
        os.environ.get(
            "VAUTYN_INDEPENDENT_AGENT_PYTHON",
            str(INDEPENDENT_AGENT_ROOT / ".venv" / "bin" / "python"),
        )
    )
    if not python.is_file():
        raise AcceptanceError("independent agent Python interpreter is missing")
    context_path = context.get("context_path")
    if not isinstance(context_path, str) or not context_path:
        raise AcceptanceError("acceptance context path is missing")
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME"}
    }
    env[AUTHORIZED_ENV] = "1"
    completed = subprocess.run(
        [
            str(python),
            "-m",
            "independent_agent",
            "--execute",
            "--journal-dir",
            str(context["journal_dir"]),
            "--acceptance-context",
            context_path,
        ],
        cwd=str(INDEPENDENT_AGENT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise AcceptanceError("independent agent live execution failed")
    try:
        payload = json.loads(completed.stdout)
    except ValueError as exc:
        raise AcceptanceError("independent agent returned malformed output") from exc
    if not isinstance(payload, Mapping):
        raise AcceptanceError("independent agent returned malformed output")
    session_id = payload.get("session_id")
    result = dict(payload)
    result["journal_path"] = str(
        Path(context["journal_dir"]) / f"independent-agent-live-{session_id}.json"
    )
    return result


def inspect_agent_imports(
    python: Path, *, probe_source: str | None = None
) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME"}
    }
    env["PYTHONNOUSERSITE"] = "1"
    completed = subprocess.run(
        [str(python), "-I", "-c", probe_source or IMPORT_PROBE_SOURCE],
        cwd=str(INDEPENDENT_AGENT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        detail = "independent agent SDK import locations do not match"
        try:
            payload = json.loads(completed.stderr)
        except ValueError:
            payload = None
        if isinstance(payload, Mapping) and isinstance(payload.get("error"), str):
            detail = f"{detail}: {payload['error']}"
        raise AcceptanceError(detail)
    try:
        result = json.loads(completed.stdout)
    except ValueError as exc:
        raise AcceptanceError("independent agent import probe returned malformed output") from exc
    if not isinstance(result, Mapping):
        raise AcceptanceError("independent agent import probe returned malformed output")
    sdk_file = result.get("sdk_file")
    transport_file = result.get("transport_file")
    if not isinstance(sdk_file, str) or not isinstance(transport_file, str):
        raise AcceptanceError("independent agent import probe returned malformed output")
    sdk_path = Path(sdk_file).resolve()
    transport_path = Path(transport_file).resolve()
    if sdk_path.is_relative_to(VAUTYN_SRC) or transport_path.is_relative_to(VAUTYN_SRC):
        raise AcceptanceError(
            "independent agent SDK import locations do not match: resolved_to_vautyn_src"
        )
    return {"sdk_file": sdk_file, "transport_file": transport_file}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--journal-dir", type=Path, default=JOURNAL_DIR)
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps(review_plan(), indent=2))
        return 0
    if os.environ.get(AUTHORIZED_ENV) != "1":
        fail(
            f"{AUTHORIZED_ENV}=1 is required with --execute; "
            "refusing to inspect live AWS or invoke the independent agent"
        )
    try:
        digest = verify_wheel()
        python = Path(
            os.environ.get(
                "VAUTYN_INDEPENDENT_AGENT_PYTHON",
                str(INDEPENDENT_AGENT_ROOT / ".venv" / "bin" / "python"),
            )
        )
        import_info = inspect_agent_imports(python)
        result = execute_acceptance(
            clients=default_clients(),
            journal_dir=args.journal_dir,
            wheel_sha256=digest,
            import_info=import_info,
            agent_runner=default_agent_runner,
        )
        print(
            json.dumps(
                {
                    "acceptance": result.get("acceptance"),
                    "session_id": result.get("session_id"),
                    "span_id": result.get("span_id"),
                    "existing_attachment": result.get("existing_attachment"),
                    "journal_path": result.get("journal_path"),
                },
                indent=2,
            )
        )
        return 0
    except (AcceptanceError, JournalError, ObservationTimeout) as exc:
        fail(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
