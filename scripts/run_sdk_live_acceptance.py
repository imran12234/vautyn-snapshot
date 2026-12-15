#!/usr/bin/env python3
"""Bounded live collector acceptance for an independently installed SDK wheel.

Review-only by default. Live STS, collector POSTs, and evidence reads
require both --execute and VAUTYN_SDK_LIVE_ACCEPTANCE_AUTHORIZED=1.

This is synthetic SDK delivery telemetry. It does not execute
AttachRolePolicy or any other instrumented tool.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import site
import subprocess
import sys
import tempfile
import time
import venv
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from importlib.metadata import version as distribution_version

from vautyn import sdk as sdk_module
from vautyn import transport as transport_module
from vautyn.sdk import Session
from vautyn.transport import CollectorTransport

ROOT = Path(__file__).resolve().parents[1]
AUTHORIZED_ENV = "VAUTYN_SDK_LIVE_ACCEPTANCE_AUTHORIZED"
ARTIFACT_DIR = ROOT / "build" / "sdk-acceptance"
JOURNAL_DIR = ROOT / "build" / "acceptance"
ACCOUNT = "623242866475"
REGION = "us-east-1"
AGENT_ROLE = "vautyn-agent-role-tf"
AGENT_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{AGENT_ROLE}"
COLLECTOR_URL = "https://fs487oddz1.execute-api.us-east-1.amazonaws.com"
COLLECTOR_API_ID = "fs487oddz1"
COLLECTOR_FUNCTION = "vautyn-collector"
COLLECTOR_AUTH_MODE = "api_gateway_iam"
MAPPING_UUID = "c2069cca-084f-4a69-869d-f42f9c1bde42"
EVENT_RULE_NAME = "vautyn-iam-attach-role-policy"
EXPECTED_QUEUE_ARN = f"arn:aws:sqs:{REGION}:{ACCOUNT}:vautyn-correlation"
EXPECTED_WORKER_ARN = (
    f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:vautyn-correlation-worker"
)
COLLECTOR_FUNCTION_ARN = (
    f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{COLLECTOR_FUNCTION}"
)
SPANS_TABLE = "vautyn-spans"
ROLE_NAME = "sdk-acceptance-synthetic-role"
POLICY_ARN = "arn:aws:iam::123456789012:policy/sdk-acceptance-synthetic-deny-only"
INSTRUCTION = (
    "Synthetic SDK delivery acceptance. No AttachRolePolicy or other "
    "tool execution is performed."
)
PAYLOAD_FIELDS = {
    "session_id",
    "span_id",
    "tool_name",
    "arguments",
    "instruction",
    "tool_call_time",
}
NO_RETRY = Config(
    retries={"total_max_attempts": 1, "mode": "standard"},
    connect_timeout=3.0,
    read_timeout=10.0,
)
MAX_ASSUME_CALLS = 1
MAX_SPAN_POSTS = 2
EVIDENCE_TIMEOUT_SECONDS = 30.0
EVIDENCE_POLL_SECONDS = 1.0
EVIDENCE_CONNECT_TIMEOUT = 3.0
EVIDENCE_READ_TIMEOUT = 10.0
EVIDENCE_BODY_MAX_BYTES = 65536
EVIDENCE_BODY_CHUNK_BYTES = 4096
OBJECT_LOCK_MODE = "COMPLIANCE"
TRANSIENT_S3_CODES = frozenset({"NoSuchKey", "NoSuchVersion", "NotFound", "404"})
PERMANENT_S3_CODES = frozenset(
    {"AccessDenied", "403", "AllAccessDisabled", "InvalidObjectState", "AccessDeniedException"}
)
PERMANENT_DDB_CODES = frozenset(
    {"AccessDeniedException", "AccessDenied", "UnrecognizedClientException", "ResourceNotFoundException"}
)
RESERVED_SESSION_IDS = frozenset(
    {
        "v3e7e83aec4da47cc8f7856f3f961628d",
        "v6275e6533ee24722955c7e185bd11a06",
        "vsyntheticdelayedtelemetry00000001",
        "vsyntheticterminalnocand000000001",
        "vlocaltestambiguity00000000000001",
        "vsdkpart2cindependent000000000001",
        "vsdkpart2blocaltransport00000001",
        "vsdkpart2alocalcapture00000000001",
    }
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
REQUIRED_WHEEL_FILES = (
    "vautyn/__init__.py",
    "vautyn/sdk.py",
    "vautyn/transport.py",
    "vautyn/policy.py",
    "vautyn/spans.py",
    "vautyn/storage_validation.py",
)
FORBIDDEN_WHEEL_MARKERS = (
    "/tests/",
    "tests/",
    ".tfstate",
    ".terraform/",
    "terraform.tfstate",
    ".env",
    "credentials.json",
    "acceptance/",
    "build-journal",
)


class AcceptanceError(RuntimeError):
    """Live acceptance cannot continue."""


class UncertainDeliveryError(RuntimeError):
    """A write returned neither a clear success nor a clear rejection."""


class VerificationTimeout(AcceptanceError):
    """Evidence verification exhausted its shared time budget."""


class TransientVisibility(AcceptanceError):
    """A read-only check may still become visible within the budget."""


class PermanentEvidenceError(AcceptanceError):
    """Evidence is present but contradictory, unauthorized, or malformed."""


class JournalError(RuntimeError):
    """The run journal could not be created or updated safely."""


@dataclass
class Caps:
    assume_calls: int = 0
    span_posts: int = 0

    def assume(self) -> None:
        if self.assume_calls >= MAX_ASSUME_CALLS:
            raise AcceptanceError("AssumeRole cap exceeded")
        self.assume_calls += 1

    def post(self) -> None:
        if self.span_posts >= MAX_SPAN_POSTS:
            raise AcceptanceError("collector POST cap exceeded")
        self.span_posts += 1


@dataclass
class OperatorClients:
    sts: Any
    lambda_client: Any
    events: Any
    apigateway: Any
    s3: Any
    dynamodb_table_factory: Callable[[str], Any]
    sleep: Callable[[float], None]
    monotonic: Callable[[], float]
    region: str
    evidence_s3_factory: Callable[[float], Any] | None = None
    evidence_dynamodb_factory: Callable[[float], Any] | None = None


def fail(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def payload_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload, separators=(",", ":"), sort_keys=True, allow_nan=False
    ).encode("utf-8")


def payload_sha256(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(payload_bytes(payload)).hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _contains_forbidden(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if str(key).replace("_", "").lower() in FORBIDDEN_KEYS:
                return True
            if _contains_forbidden(item):
                return True
        return False
    if isinstance(value, list):
        return any(_contains_forbidden(item) for item in value)
    return False


def jsonable(value: Any) -> Any:
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(value, Mapping):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [jsonable(item) for item in value]
    return value


def review_plan() -> dict[str, Any]:
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "test_kind": "synthetic-telemetry/live-collector",
        "tool_executed": False,
        "authorized_env": AUTHORIZED_ENV,
        "account": ACCOUNT,
        "region": REGION,
        "agent_role": AGENT_ROLE,
        "collector_url": COLLECTOR_URL,
        "bounded_calls": {
            "sts_assume_role": MAX_ASSUME_CALLS,
            "collector_span_posts": MAX_SPAN_POSTS,
            "order": [
                "read-only processing-off inspection",
                "one AssumeRole",
                "one POST /spans (201)",
                "read-only evidence verification",
                "one explicit identical replay POST /spans (200)",
            ],
            "retries": "total_max_attempts=1; CollectorTransport does not retry",
        },
        "processing": {
            "mapping_uuid": MAPPING_UUID,
            "required_mapping_state": "Disabled",
            "event_rule": EVENT_RULE_NAME,
            "correlation_queue_target": "must be absent",
            "harness_must_not_enable_or_disable": True,
        },
        "telemetry": {
            "tool_name": "aws_iam_attach_policy",
            "role_name": ROLE_NAME,
            "policy_arn": POLICY_ARN,
            "instruction": INSTRUCTION,
            "note": "fictional identity; not proof of an AttachRolePolicy call",
        },
        "evidence": {
            "table": SPANS_TABLE,
            "key": "spans/{session_id}/{span_id}.json",
            "object_lock_mode": OBJECT_LOCK_MODE,
            "timeout_seconds": EVIDENCE_TIMEOUT_SECONDS,
            "budgets": {
                "initial_verification_seconds": EVIDENCE_TIMEOUT_SECONDS,
                "post_replay_verification_seconds": EVIDENCE_TIMEOUT_SECONDS,
                "shared_per_phase": True,
                "in_flight_overrun": (
                    "connect_timeout and read_timeout are inactivity limits, "
                    "not a total duration cap; an already-blocked synchronous "
                    "chunk read is not cancelled at the shared deadline"
                ),
            },
            "connect_timeout_cap": EVIDENCE_CONNECT_TIMEOUT,
            "read_timeout_cap": EVIDENCE_READ_TIMEOUT,
            "body_max_bytes": EVIDENCE_BODY_MAX_BYTES,
            "body_chunk_bytes": EVIDENCE_BODY_CHUNK_BYTES,
            "body_read": "read1 when available, else read(amt)",
            "retries": "total_max_attempts=1",
        },
        "journal": (
            "unique build/acceptance/sdk-live-run-<session_id>.json; "
            "attempting before dispatch; delivery outcome separate from "
            "acceptance; never overwrite an earlier run"
        ),
        "wheel": str(ARTIFACT_DIR / "vautyn-0.1.0-py3-none-any.whl"),
        "never": [
            "AttachRolePolicy or other tool execution",
            "Terraform apply or pipeline activation",
            "queue send/receive/delete/purge/redrive",
            "IAM or Cognito changes",
            "evidence deletion",
            "automatic resume, resend, or a third POST",
            "package publication",
        ],
    }


class RunJournal:
    def __init__(self, path: Path, data: dict[str, Any]) -> None:
        self.path = path
        self.data = data

    @classmethod
    def create_exclusive(
        cls, directory: Path, session_id: str, initial: Mapping[str, Any]
    ) -> RunJournal:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"sdk-live-run-{session_id}.json"
        payload = dict(initial)
        payload["evidence_path"] = str(path)
        if _contains_forbidden(payload):
            raise JournalError("refusing to journal credentials or secrets")
        encoded = json.dumps(payload, indent=2) + "\n"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise JournalError(
                f"evidence file already exists; refusing to overwrite {path.name}"
            ) from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(encoded)
        except Exception as exc:  # noqa: BLE001
            raise JournalError(f"unable to create run journal: {exc}") from exc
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
            raise JournalError(f"unable to update run journal: {exc}") from exc

    def begin(self, operation: Mapping[str, Any]) -> int:
        record = dict(operation)
        record["status"] = "attempting"
        self.data.setdefault("operations", [])
        if not isinstance(self.data["operations"], list):
            raise JournalError("journal operations must be a list")
        self.data["operations"].append(record)
        self.persist()
        return len(self.data["operations"]) - 1

    def complete(self, index: int, updates: Mapping[str, Any]) -> None:
        operations = self.data["operations"]
        current = dict(operations[index])
        current.update(updates)
        operations[index] = current
        self.persist()

    def mark_uncertain(self, index: int | None, message: str) -> None:
        self.data["stop_reason"] = message
        self.data["acceptance"] = "incomplete"
        if index is None:
            self.persist()
            return
        operations = self.data["operations"]
        current = dict(operations[index])
        if current.get("status") == "attempting":
            current["acceptance"] = "incomplete"
            current["message"] = message
            if current.get("op") == "collector_post" and "delivery" not in current:
                current["delivery"] = {"outcome": "uncertain", "reason": "interrupted"}
            operations[index] = current
        self.persist()


def _page_token(
    response: Mapping[str, Any], operation: str, key: str, seen: set[str]
) -> str | None:
    if key not in response or response[key] is None:
        return None
    raw = response[key]
    if not isinstance(raw, str) or not raw:
        raise AcceptanceError(f"{operation} returned a malformed page token")
    if raw in seen:
        raise AcceptanceError(f"{operation} repeated a page token")
    seen.add(raw)
    return raw


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "unknown"))


def evidence_client_config(remaining: float) -> Config:
    usable = max(remaining, 0.001)
    return Config(
        retries={"total_max_attempts": 1, "mode": "standard"},
        connect_timeout=min(EVIDENCE_CONNECT_TIMEOUT, usable),
        read_timeout=min(EVIDENCE_READ_TIMEOUT, usable),
    )


@dataclass
class Deadline:
    monotonic: Callable[[], float]
    sleep: Callable[[float], None]
    end: float
    name: str

    @classmethod
    def start(
        cls,
        clients: OperatorClients,
        *,
        seconds: float = EVIDENCE_TIMEOUT_SECONDS,
        name: str,
    ) -> Deadline:
        now = clients.monotonic()
        return cls(clients.monotonic, clients.sleep, now + seconds, name)

    def remaining(self) -> float:
        return self.end - self.monotonic()

    def check(self, operation: str) -> None:
        if self.remaining() <= 0:
            raise VerificationTimeout(
                f"{operation} exceeded the {self.name} {EVIDENCE_TIMEOUT_SECONDS:.0f}s budget"
            )

    def sleep_bounded(self, seconds: float) -> None:
        self.check("sleep")
        wait = min(max(seconds, 0.0), self.remaining())
        if wait <= 0:
            raise VerificationTimeout(
                f"sleep exceeded the {self.name} {EVIDENCE_TIMEOUT_SECONDS:.0f}s budget"
            )
        self.sleep(wait)


def _evidence_s3(clients: OperatorClients, deadline: Deadline) -> Any:
    deadline.check("s3")
    remaining = deadline.remaining()
    if clients.evidence_s3_factory is not None:
        return clients.evidence_s3_factory(remaining)
    return clients.s3


def _evidence_table(clients: OperatorClients, deadline: Deadline) -> Any:
    deadline.check("dynamodb")
    remaining = deadline.remaining()
    if clients.evidence_dynamodb_factory is not None:
        return clients.evidence_dynamodb_factory(remaining)
    return clients.dynamodb_table_factory(SPANS_TABLE)


def _call(operation: str, function: Any, **kwargs: Any) -> Mapping[str, Any]:
    try:
        response = function(**kwargs)
    except ClientError as exc:
        code = _error_code(exc)
        raise AcceptanceError(f"{operation} failed ({code})") from exc
    except (BotoCoreError, TypeError, ValueError) as exc:
        raise AcceptanceError(f"{operation} failed ({exc.__class__.__name__})") from exc
    if not isinstance(response, Mapping):
        raise AcceptanceError(f"{operation} returned a malformed response")
    return response


def inspect_processing_off(clients: OperatorClients) -> dict[str, Any]:
    if clients.region != REGION:
        raise AcceptanceError("caller region does not match the expected environment")
    caller = _call("sts.get_caller_identity", clients.sts.get_caller_identity)
    account = caller.get("Account")
    if account != ACCOUNT:
        raise AcceptanceError("caller account does not match the expected environment")
    mapping = _call(
        "lambda.get_event_source_mapping",
        clients.lambda_client.get_event_source_mapping,
        UUID=MAPPING_UUID,
    )
    state = mapping.get("State")
    if state != "Disabled":
        raise AcceptanceError(
            "correlation mapping is not Disabled; processing appears active; "
            "the harness will not enable or disable it"
        )
    if mapping.get("UUID") != MAPPING_UUID:
        raise AcceptanceError("correlation mapping UUID does not match")
    if mapping.get("EventSourceArn") != EXPECTED_QUEUE_ARN:
        raise AcceptanceError("correlation mapping event source does not match")
    if mapping.get("FunctionArn") != EXPECTED_WORKER_ARN:
        raise AcceptanceError("correlation mapping function does not match")
    sqs_targets = 0
    token: str | None = None
    seen: set[str] = set()
    while True:
        kwargs: dict[str, Any] = {"Rule": EVENT_RULE_NAME}
        if token is not None:
            kwargs["NextToken"] = token
        response = _call(
            "events.list_targets_by_rule",
            clients.events.list_targets_by_rule,
            **kwargs,
        )
        targets = response.get("Targets")
        if not isinstance(targets, list):
            raise AcceptanceError("events.list_targets_by_rule returned malformed targets")
        for target in targets:
            if not isinstance(target, Mapping) or not isinstance(target.get("Arn"), str):
                raise AcceptanceError("events.list_targets_by_rule returned a malformed target")
            if ":sqs:" in target["Arn"]:
                sqs_targets += 1
        token = _page_token(response, "events.list_targets_by_rule", "NextToken", seen)
        if token is None:
            break
    if sqs_targets:
        raise AcceptanceError(
            "EventBridge still has a correlation-queue target; "
            "processing appears active"
        )
    config = _call(
        "lambda.get_function_configuration",
        clients.lambda_client.get_function_configuration,
        FunctionName=COLLECTOR_FUNCTION,
    )
    variables = config.get("Environment", {}).get("Variables")
    if not isinstance(variables, Mapping):
        raise AcceptanceError("collector environment is missing")
    function_arn = config.get("FunctionArn")
    if function_arn != COLLECTOR_FUNCTION_ARN:
        raise AcceptanceError("collector function region or identity does not match")
    if variables.get("VAUTYN_AWS_ACCOUNT") != ACCOUNT:
        raise AcceptanceError("collector account configuration does not match")
    if variables.get("VAUTYN_AUTH_MODE") != COLLECTOR_AUTH_MODE:
        raise AcceptanceError("collector authentication mode does not match")
    if variables.get("VAUTYN_COLLECTOR_CALLER_ROLE_ARN") != AGENT_ROLE_ARN:
        raise AcceptanceError("collector caller role does not match the agent role")
    if variables.get("VAUTYN_TABLE") != SPANS_TABLE:
        raise AcceptanceError("collector table configuration does not match")
    bucket = variables.get("VAUTYN_BUCKET")
    if not isinstance(bucket, str) or not bucket:
        raise AcceptanceError("collector evidence bucket is missing")
    api_id = variables.get("VAUTYN_COLLECTOR_API_ID")
    if api_id != COLLECTOR_API_ID:
        raise AcceptanceError("collector API id does not match the expected endpoint")
    api = _call("apigatewayv2.get_api", clients.apigateway.get_api, ApiId=COLLECTOR_API_ID)
    endpoint = api.get("ApiEndpoint")
    if not isinstance(endpoint, str) or endpoint.rstrip("/") != COLLECTOR_URL:
        raise AcceptanceError("collector API endpoint does not match")
    return {
        "account_id": account,
        "region": clients.region,
        "mapping_state": state,
        "sqs_target_count": sqs_targets,
        "bucket": bucket,
        "table": SPANS_TABLE,
        "auth_mode": COLLECTOR_AUTH_MODE,
        "collector_url": COLLECTOR_URL,
    }


def assume_agent_role(sts: Any, session_id: str, caps: Caps) -> dict[str, str]:
    caps.assume()
    try:
        response = sts.assume_role(
            RoleArn=AGENT_ROLE_ARN,
            RoleSessionName=session_id,
            SourceIdentity=session_id,
        )
    except ClientError as exc:
        raise AcceptanceError(
            "the role/trust configuration does not permit the required "
            "SourceIdentity-bound session"
        ) from exc
    except (BotoCoreError, TypeError, ValueError) as exc:
        raise UncertainDeliveryError(
            f"uncertain AssumeRole response: {exc.__class__.__name__}"
        ) from exc
    user = response.get("AssumedRoleUser") if isinstance(response, Mapping) else None
    arn = user.get("Arn") if isinstance(user, Mapping) else None
    expected_suffix = f"/{session_id}"
    if not isinstance(arn, str) or not arn.endswith(expected_suffix):
        raise AcceptanceError("assumed-role session name does not match session_id")
    credentials = response.get("Credentials")
    if not isinstance(credentials, Mapping):
        raise UncertainDeliveryError("AssumeRole returned unusable credentials")
    snapshot = {
        "AccessKeyId": credentials.get("AccessKeyId"),
        "SecretAccessKey": credentials.get("SecretAccessKey"),
        "SessionToken": credentials.get("SessionToken"),
    }
    if any(not isinstance(value, str) or not value for value in snapshot.values()):
        raise UncertainDeliveryError("AssumeRole returned incomplete credentials")
    return snapshot


def capture_call(session_id: str):
    session = Session(session_id)
    return session.start_tool_call(
        tool_name="aws_iam_attach_policy",
        arguments={"RoleName": ROLE_NAME, "PolicyArn": POLICY_ARN},
        instruction=INSTRUCTION,
    )


def send_once(transport: CollectorTransport, call: Any, caps: Caps):
    caps.post()
    return transport.send(call)


def delivery_record(result: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "outcome": result.outcome,
        "reason": result.reason,
    }
    if result.status_code is not None:
        record["status_code"] = result.status_code
    if result.span_id:
        record["span_id"] = result.span_id
    if result.request_id:
        record["request_id"] = result.request_id
    if result.raw_s3_key:
        record["raw_s3_key"] = result.raw_s3_key
    if result.raw_s3_version_id:
        record["raw_s3_version_id"] = result.raw_s3_version_id
    return record


def _classify_s3_error(exc: ClientError) -> AcceptanceError:
    code = _error_code(exc)
    if code in TRANSIENT_S3_CODES:
        return TransientVisibility(f"s3.get_object not visible ({code})")
    if code in PERMANENT_S3_CODES:
        return PermanentEvidenceError(f"s3.get_object failed ({code})")
    return PermanentEvidenceError(f"s3.get_object failed ({code})")


def _poll_visible(deadline: Deadline, operation: str, reader: Callable[[], Any]) -> Any:
    last_error = "not visible"
    attempts = 0
    max_attempts = int(EVIDENCE_TIMEOUT_SECONDS / EVIDENCE_POLL_SECONDS) + 2
    while attempts < max_attempts:
        attempts += 1
        deadline.check(operation)
        try:
            return reader()
        except TransientVisibility as exc:
            last_error = str(exc)
            if deadline.remaining() <= 0 or attempts >= max_attempts:
                break
            deadline.sleep_bounded(min(EVIDENCE_POLL_SECONDS, deadline.remaining()))
    raise VerificationTimeout(f"{operation} not visible within timeout: {last_error}")


def _close_body(stream: Any, *, pending: BaseException | None = None) -> None:
    closer = getattr(stream, "close", None)
    if not callable(closer):
        return
    try:
        closer()
    except Exception:
        if pending is not None:
            return
        raise


def _next_body_chunk(stream: Any, max_bytes: int) -> bytes:
    """Return the next available chunk from an S3 streaming body.

    urllib3.HTTPResponse.read1 is documented as at most one underlying
    raw read, so the shared deadline can be checked between available
    chunks. botocore.StreamingBody does not expose read1; its public
    read(amt) may block until amt bytes arrive or the socket inactivity
    timeout fires. An already-blocked synchronous read is not cancelled.
    """
    if max_bytes <= 0:
        return b""
    read1 = getattr(stream, "read1", None)
    if callable(read1):
        chunk = read1(max_bytes)
    else:
        read = getattr(stream, "read", None)
        if not callable(read):
            raise PermanentEvidenceError("evidence body is not readable")
        chunk = read(max_bytes)
    if chunk in (None, b""):
        return b""
    if isinstance(chunk, memoryview):
        chunk = chunk.tobytes()
    if not isinstance(chunk, (bytes, bytearray)):
        raise PermanentEvidenceError("evidence body is malformed")
    return bytes(chunk)


def _read_evidence_body(stream: Any, deadline: Deadline) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        deadline.check("s3.get_object body")
        remaining_cap = EVIDENCE_BODY_MAX_BYTES + 1 - total
        if remaining_cap <= 0:
            raise PermanentEvidenceError(
                f"evidence body exceeds {EVIDENCE_BODY_MAX_BYTES} bytes"
            )
        try:
            chunk = _next_body_chunk(
                stream, min(EVIDENCE_BODY_CHUNK_BYTES, remaining_cap)
            )
        except (VerificationTimeout, PermanentEvidenceError, TransientVisibility):
            raise
        except Exception as exc:  # noqa: BLE001
            raise PermanentEvidenceError("evidence body read failed") from exc
        deadline.check("s3.get_object body")
        if not chunk:
            break
        total += len(chunk)
        if total > EVIDENCE_BODY_MAX_BYTES:
            raise PermanentEvidenceError(
                f"evidence body exceeds {EVIDENCE_BODY_MAX_BYTES} bytes"
            )
        chunks.append(chunk)
    return b"".join(chunks)


def read_evidence(
    clients: OperatorClients,
    *,
    deadline: Deadline,
    bucket: str,
    key: str,
    version_id: str,
    payload: Mapping[str, Any],
    session_id: str,
    span_id: str,
    expected_role_name: str | None = None,
    expected_policy_arn: str | None = None,
) -> dict[str, Any]:
    def reader() -> dict[str, Any]:
        deadline.check("s3.get_object")
        s3 = _evidence_s3(clients, deadline)
        pending: BaseException | None = None
        stream = None
        try:
            try:
                response = s3.get_object(Bucket=bucket, Key=key, VersionId=version_id)
            except ClientError as exc:
                raise _classify_s3_error(exc) from exc
            except (BotoCoreError, TypeError, ValueError) as exc:
                raise PermanentEvidenceError(
                    f"s3.get_object failed ({exc.__class__.__name__})"
                ) from exc
            if not isinstance(response, Mapping):
                raise PermanentEvidenceError("s3.get_object returned a malformed response")
            stream = response.get("Body")
            returned = response.get("VersionId")
            if returned != version_id:
                raise PermanentEvidenceError("S3 returned an unexpected evidence version")
            if stream is None:
                raise PermanentEvidenceError("evidence body is missing")
            raw_bytes = _read_evidence_body(stream, deadline)
            try:
                body = json.loads(raw_bytes)
            except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
                raise PermanentEvidenceError("evidence body is malformed") from exc
            if not isinstance(body, dict):
                raise PermanentEvidenceError("evidence body is malformed")
            raw = body.get("raw_payload")
            if raw != payload:
                raise PermanentEvidenceError(
                    "stored evidence does not match the submitted payload"
                )
            if body.get("session_id") != session_id or body.get("span_id") != span_id:
                raise PermanentEvidenceError("stored evidence identity does not match")
            if body.get("aws_account") != ACCOUNT:
                raise PermanentEvidenceError("stored evidence account does not match")
            normalization = body.get("normalization")
            if not isinstance(normalization, Mapping):
                raise PermanentEvidenceError(
                    "stored evidence is missing collector normalization"
                )
            expected_role = (
                f"arn:aws:iam::{ACCOUNT}:role/{expected_role_name or ROLE_NAME}"
            )
            expected_policy = expected_policy_arn or POLICY_ARN
            if (
                normalization.get("canonical_service") != "iam"
                or normalization.get("canonical_action") != "AttachRolePolicy"
                or normalization.get("primary_resource") != expected_role
                or normalization.get("policy_arn") != expected_policy
            ):
                raise PermanentEvidenceError("stored evidence normalization does not match")
            mode = response.get("ObjectLockMode")
            retain = response.get("ObjectLockRetainUntilDate")
            if mode != OBJECT_LOCK_MODE or retain in (None, ""):
                raise PermanentEvidenceError(
                    "evidence Object Lock metadata is missing or unexpected"
                )
            return {
                "body": body,
                "object_lock_mode": mode,
                "object_lock_retain_until": jsonable(retain),
                "version_id": returned,
            }
        except BaseException as exc:
            pending = exc
            raise
        finally:
            _close_body(stream, pending=pending)

    return _poll_visible(deadline, "s3.get_object", reader)


def list_key_versions(
    clients: OperatorClients, deadline: Deadline, bucket: str, key: str
) -> list[str]:
    versions: list[str] = []
    kwargs: dict[str, Any] = {"Bucket": bucket, "Prefix": key}
    seen: set[str] = set()
    while True:
        deadline.check("s3.list_object_versions")
        s3 = _evidence_s3(clients, deadline)
        response = _call("s3.list_object_versions", s3.list_object_versions, **kwargs)
        raw_versions = response.get("Versions") or []
        if not isinstance(raw_versions, list):
            raise PermanentEvidenceError("s3.list_object_versions returned malformed versions")
        markers = response.get("DeleteMarkers") or []
        if not isinstance(markers, list):
            raise PermanentEvidenceError(
                "s3.list_object_versions returned malformed delete markers"
            )
        for item in markers:
            if isinstance(item, Mapping) and item.get("Key") == key:
                raise PermanentEvidenceError("evidence key has a delete marker")
        for item in raw_versions:
            if not isinstance(item, Mapping):
                raise PermanentEvidenceError(
                    "s3.list_object_versions returned a malformed version"
                )
            if item.get("Key") != key:
                continue
            version_id = item.get("VersionId")
            if not isinstance(version_id, str) or not version_id or version_id == "null":
                raise PermanentEvidenceError("s3.list_object_versions omitted VersionId")
            versions.append(version_id)
        if not response.get("IsTruncated"):
            return versions
        next_key = response.get("NextKeyMarker")
        next_version = response.get("NextVersionIdMarker")
        token = f"{next_key}:{next_version}"
        if not isinstance(next_key, str) or not isinstance(next_version, str) or not next_version:
            raise PermanentEvidenceError(
                "s3.list_object_versions returned a malformed page token"
            )
        if token in seen:
            raise PermanentEvidenceError("s3.list_object_versions repeated a page token")
        seen.add(token)
        deadline.check("s3.list_object_versions pagination")
        kwargs["KeyMarker"] = next_key
        kwargs["VersionIdMarker"] = next_version


def read_span_item(
    clients: OperatorClients,
    *,
    deadline: Deadline,
    session_id: str,
    span_id: str,
    payload: Mapping[str, Any],
    key: str,
    version_id: str,
    expected_role_name: str | None = None,
    expected_policy_arn: str | None = None,
) -> dict[str, Any]:
    def reader() -> dict[str, Any]:
        deadline.check("dynamodb.get_item")
        table = _evidence_table(clients, deadline)
        try:
            response = table.get_item(
                Key={"PK": f"SESSION#{session_id}", "SK": f"SPAN#{span_id}"},
                ConsistentRead=True,
            )
        except ClientError as exc:
            code = _error_code(exc)
            if code in PERMANENT_DDB_CODES:
                raise PermanentEvidenceError(f"dynamodb.get_item failed ({code})") from exc
            raise PermanentEvidenceError(f"dynamodb.get_item failed ({code})") from exc
        except (BotoCoreError, TypeError, ValueError) as exc:
            raise PermanentEvidenceError(
                f"dynamodb.get_item failed ({exc.__class__.__name__})"
            ) from exc
        if not isinstance(response, Mapping):
            raise PermanentEvidenceError("dynamodb.get_item returned a malformed response")
        item = response.get("Item")
        if not isinstance(item, Mapping):
            raise TransientVisibility("DynamoDB span item is not visible")
        if item.get("session_id") != session_id or item.get("span_id") != span_id:
            raise PermanentEvidenceError("DynamoDB identity does not match")
        if item.get("source_identity") != session_id:
            raise PermanentEvidenceError("DynamoDB source_identity does not match session_id")
        if item.get("aws_account") != ACCOUNT:
            raise PermanentEvidenceError("DynamoDB aws_account does not match")
        if item.get("canonical_service") != "iam" or item.get("canonical_action") != "AttachRolePolicy":
            raise PermanentEvidenceError("DynamoDB normalization does not match AttachRolePolicy")
        expected_role = f"arn:aws:iam::{ACCOUNT}:role/{expected_role_name or ROLE_NAME}"
        if item.get("primary_resource") != expected_role:
            raise PermanentEvidenceError("DynamoDB primary_resource does not match")
        if item.get("policy_arn") != (expected_policy_arn or POLICY_ARN):
            raise PermanentEvidenceError("DynamoDB policy_arn does not match")
        if item.get("tool_call_time") != payload["tool_call_time"]:
            raise PermanentEvidenceError(
                "DynamoDB tool_call_time does not match the original capture"
            )
        if item.get("raw_s3_key") != key or item.get("raw_s3_version_id") != version_id:
            raise PermanentEvidenceError("DynamoDB evidence reference does not match the receipt")
        return jsonable(dict(item))

    return _poll_visible(deadline, "dynamodb.get_item", reader)


def verify_span_evidence(
    clients: OperatorClients,
    *,
    phase: str,
    bucket: str,
    key: str,
    version_id: str,
    payload: Mapping[str, Any],
    session_id: str,
    span_id: str,
    baseline_item: Mapping[str, Any] | None = None,
    lock_mode: str | None = None,
    lock_retain: Any = None,
    expected_role_name: str | None = None,
    expected_policy_arn: str | None = None,
) -> dict[str, Any]:
    deadline = Deadline.start(clients, name=f"{phase} evidence verification")
    started = clients.monotonic()
    obj = read_evidence(
        clients,
        deadline=deadline,
        bucket=bucket,
        key=key,
        version_id=version_id,
        payload=payload,
        session_id=session_id,
        span_id=span_id,
        expected_role_name=expected_role_name,
        expected_policy_arn=expected_policy_arn,
    )
    item = read_span_item(
        clients,
        deadline=deadline,
        session_id=session_id,
        span_id=span_id,
        payload=payload,
        key=key,
        version_id=version_id,
        expected_role_name=expected_role_name,
        expected_policy_arn=expected_policy_arn,
    )
    versions = list_key_versions(clients, deadline, bucket, key)
    if set(versions) != {version_id} or len(versions) != 1:
        if phase == "replay":
            raise PermanentEvidenceError("replay created or replaced an S3 version")
        raise PermanentEvidenceError(
            "S3 version list does not contain exactly the accepted version"
        )
    if baseline_item is not None and item != baseline_item:
        raise PermanentEvidenceError("DynamoDB projection changed after replay")
    if lock_mode is not None and obj["object_lock_mode"] != lock_mode:
        raise PermanentEvidenceError("Object Lock mode changed after replay")
    if lock_retain is not None and obj["object_lock_retain_until"] != lock_retain:
        raise PermanentEvidenceError("Object Lock retention changed after replay")
    return {
        "object": obj,
        "item": item,
        "versions": versions,
        "budget_seconds": EVIDENCE_TIMEOUT_SECONDS,
        "elapsed_seconds": clients.monotonic() - started,
    }


def evaluate_create(result: Any, *, span_id: str, expected_key: str) -> None:
    if result.outcome == "uncertain":
        raise UncertainDeliveryError(f"collector result uncertain: {result.reason}")
    if result.outcome == "rejected":
        raise AcceptanceError(f"collector rejected delivery: {result.reason}")
    if result.outcome != "accepted":
        raise AcceptanceError(f"collector result was not accepted: {result.outcome}")
    if result.reason != "accepted" or result.status_code != 201:
        raise AcceptanceError("initial delivery was not a validated 201 creation")
    if result.span_id != span_id or result.raw_s3_key != expected_key:
        raise AcceptanceError("201 receipt identity or key does not match the submitted call")
    if not result.raw_s3_version_id:
        raise AcceptanceError("accepted receipt is missing identity or evidence references")


def evaluate_replay(
    result: Any, *, span_id: str, expected_key: str, expected_version: str
) -> None:
    if result.outcome == "uncertain":
        raise UncertainDeliveryError(f"collector result uncertain: {result.reason}")
    if result.outcome == "rejected":
        raise AcceptanceError(f"collector rejected delivery: {result.reason}")
    if result.outcome != "accepted":
        raise AcceptanceError(f"collector result was not accepted: {result.outcome}")
    if result.reason != "replayed" or result.status_code != 200:
        raise AcceptanceError("replay was not a validated 200 replay")
    if (
        result.span_id != span_id
        or result.raw_s3_key != expected_key
        or result.raw_s3_version_id != expected_version
    ):
        raise AcceptanceError("replay receipt mutated span identity or evidence references")


def dispatch_collector_post(
    journal: RunJournal,
    *,
    phase: Literal["create", "replay"],
    transport: Any,
    call: Any,
    caps: Caps,
    expected_key: str,
    expected_version: str | None = None,
):
    index = journal.begin(
        {"op": "collector_post", "phase": phase, "span_id": call.span_id}
    )
    try:
        caps.post()
    except AcceptanceError as exc:
        journal.complete(
            index,
            {
                "delivery": {"outcome": "not_attempted"},
                "acceptance": "failed",
                "message": str(exc),
            },
        )
        raise
    try:
        result = transport.send(call)
    except KeyboardInterrupt:
        journal.mark_uncertain(index, "KeyboardInterrupt")
        raise
    except SystemExit as exc:
        journal.mark_uncertain(index, f"SystemExit: {exc}")
        raise
    except Exception as exc:  # noqa: BLE001
        journal.mark_uncertain(index, f"{exc.__class__.__name__}: {exc}")
        raise UncertainDeliveryError(f"{exc.__class__.__name__}: {exc}") from exc
    delivery = delivery_record(result)
    journal.complete(
        index,
        {
            "status": "dispatched",
            "delivery": delivery,
            "acceptance": "incomplete",
        },
    )
    try:
        if phase == "create":
            evaluate_create(result, span_id=call.span_id, expected_key=expected_key)
        else:
            evaluate_replay(
                result,
                span_id=call.span_id,
                expected_key=expected_key,
                expected_version=expected_version or "",
            )
    except UncertainDeliveryError as exc:
        journal.complete(
            index,
            {
                "status": "dispatched",
                "delivery": delivery,
                "acceptance": "incomplete",
                "message": str(exc),
            },
        )
        raise
    except AcceptanceError as exc:
        journal.complete(
            index,
            {
                "status": "dispatched",
                "delivery": delivery,
                "acceptance": "failed",
                "message": str(exc),
            },
        )
        raise
    journal.complete(
        index,
        {
            "status": "dispatched",
            "delivery": delivery,
            "acceptance": "passed",
        },
    )
    return result


def _run_operation(journal: RunJournal, operation: Mapping[str, Any], dispatch):
    try:
        index = journal.begin(operation)
    except JournalError:
        raise
    try:
        result = dispatch()
    except KeyboardInterrupt:
        journal.mark_uncertain(index, "KeyboardInterrupt")
        raise
    except SystemExit as exc:
        journal.mark_uncertain(index, f"SystemExit: {exc}")
        raise
    except UncertainDeliveryError as exc:
        journal.mark_uncertain(index, str(exc))
        raise
    except VerificationTimeout as exc:
        journal.complete(
            index,
            {
                "acceptance": "failed",
                "reason": "verification_timeout",
                "budget_seconds": EVIDENCE_TIMEOUT_SECONDS,
                "message": str(exc),
            },
        )
        raise
    except AcceptanceError as exc:
        journal.complete(index, {"acceptance": "failed", "message": str(exc)})
        raise
    except Exception as exc:  # noqa: BLE001
        journal.mark_uncertain(index, f"{exc.__class__.__name__}: {exc}")
        raise
    return index, result


def default_clients() -> OperatorClients:
    session = boto3.Session(region_name=REGION)

    def evidence_s3_factory(remaining: float):
        return session.client("s3", config=evidence_client_config(remaining))

    def evidence_dynamodb_factory(remaining: float):
        resource = session.resource("dynamodb", config=evidence_client_config(remaining))
        return resource.Table(SPANS_TABLE)

    return OperatorClients(
        sts=session.client("sts", config=NO_RETRY),
        lambda_client=session.client("lambda", config=NO_RETRY),
        events=session.client("events", config=NO_RETRY),
        apigateway=session.client("apigatewayv2", config=NO_RETRY),
        s3=session.client("s3", config=NO_RETRY),
        dynamodb_table_factory=lambda name: session.resource("dynamodb", config=NO_RETRY).Table(
            name
        ),
        sleep=time.sleep,
        monotonic=time.monotonic,
        region=session.region_name or REGION,
        evidence_s3_factory=evidence_s3_factory,
        evidence_dynamodb_factory=evidence_dynamodb_factory,
    )


def require_installed_modules(repo_root: Path) -> dict[str, str]:
    sdk_file = Path(sdk_module.__file__).resolve()
    transport_file = Path(transport_module.__file__).resolve()
    repo_src = (repo_root / "src").resolve()
    if sdk_file.is_relative_to(repo_src) or transport_file.is_relative_to(repo_src):
        raise AcceptanceError("SDK imports resolved to the repository source tree")
    roots = [Path(item).resolve() for item in site.getsitepackages()]
    user = site.getusersitepackages()
    if user:
        roots.append(Path(user).resolve())
    if not any(sdk_file.is_relative_to(root) for root in roots):
        raise AcceptanceError("SDK import is not in the environment site-packages")
    if not any(transport_file.is_relative_to(root) for root in roots):
        raise AcceptanceError("transport import is not in the environment site-packages")
    return {
        "sdk_file": str(sdk_file),
        "transport_file": str(transport_file),
        "distribution_version": distribution_version("vautyn"),
        "python": sys.version.split()[0],
    }


def execute_acceptance(
    *,
    clients: OperatorClients,
    journal_dir: Path,
    wheel_sha256: str,
    distribution_version_value: str,
    python_version: str,
    assume: Callable[[Any, str, Caps], dict[str, str]] | None = None,
    transport_factory: Callable[..., CollectorTransport] | None = None,
    import_info: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    assume_role = assume or assume_agent_role
    make_transport = transport_factory or (
        lambda **kwargs: CollectorTransport(collector_url=COLLECTOR_URL, region=REGION, **kwargs)
    )
    session_id = Session().session_id
    if session_id in RESERVED_SESSION_IDS:
        raise AcceptanceError("generated session_id collided with a reserved identity")
    journal = RunJournal.create_exclusive(
        journal_dir,
        session_id,
        {
            "test_kind": "synthetic-telemetry/live-collector",
            "tool_executed": False,
            "account": ACCOUNT,
            "region": REGION,
            "collector_url": COLLECTOR_URL,
            "distribution_version": distribution_version_value,
            "python_version": python_version,
            "wheel_sha256": wheel_sha256,
            "session_id": session_id,
            "source_identity": session_id,
            "role_session_name": session_id,
            "imports": dict(import_info or {}),
            "operations": [],
        },
    )
    caps = Caps()
    current: int | None = None
    try:
        current, inspection = _run_operation(
            journal,
            {"op": "inspect_processing_off"},
            lambda: inspect_processing_off(clients),
        )
        journal.complete(current, {"acceptance": "passed", **inspection})
        bucket = inspection["bucket"]

        current, snapshot = _run_operation(
            journal,
            {"op": "assume_role", "role_session_name": session_id},
            lambda: assume_role(clients.sts, session_id, caps),
        )
        journal.complete(current, {"acceptance": "passed"})
        credentials = snapshot

        call = capture_call(session_id)
        payload = call.to_collector_payload()
        if set(payload) != PAYLOAD_FIELDS:
            raise AcceptanceError("collector payload field set mismatch")
        journal.data["span_id"] = call.span_id
        journal.data["tool_call_time"] = call.tool_call_time
        journal.data["payload_sha256"] = payload_sha256(payload)
        journal.persist()
        expected_key = f"spans/{call.session_id}/{call.span_id}.json"
        transport = make_transport(credentials=lambda: credentials)

        created = dispatch_collector_post(
            journal,
            phase="create",
            transport=transport,
            call=call,
            caps=caps,
            expected_key=expected_key,
        )

        current, evidence = _run_operation(
            journal,
            {"op": "verify_evidence", "phase": "create"},
            lambda: verify_span_evidence(
                clients,
                phase="create",
                bucket=bucket,
                key=expected_key,
                version_id=created.raw_s3_version_id,
                payload=payload,
                session_id=call.session_id,
                span_id=call.span_id,
            ),
        )
        journal.complete(
            current,
            {
                "acceptance": "passed",
                "object_lock_mode": evidence["object"]["object_lock_mode"],
                "object_lock_retain_until": evidence["object"]["object_lock_retain_until"],
                "versions": evidence["versions"],
                "budget_seconds": evidence["budget_seconds"],
                "elapsed_seconds": evidence["elapsed_seconds"],
            },
        )
        journal.data["baseline_item"] = evidence["item"]
        journal.persist()

        dispatch_collector_post(
            journal,
            phase="replay",
            transport=transport,
            call=call,
            caps=caps,
            expected_key=expected_key,
            expected_version=created.raw_s3_version_id,
        )

        current, after = _run_operation(
            journal,
            {"op": "verify_evidence", "phase": "replay"},
            lambda: verify_span_evidence(
                clients,
                phase="replay",
                bucket=bucket,
                key=expected_key,
                version_id=created.raw_s3_version_id,
                payload=payload,
                session_id=call.session_id,
                span_id=call.span_id,
                baseline_item=evidence["item"],
                lock_mode=evidence["object"]["object_lock_mode"],
                lock_retain=evidence["object"]["object_lock_retain_until"],
            ),
        )
        journal.complete(
            current,
            {
                "acceptance": "passed",
                "versions": after["versions"],
                "budget_seconds": after["budget_seconds"],
                "elapsed_seconds": after["elapsed_seconds"],
            },
        )
        journal.data["acceptance"] = "passed"
        journal.persist()
        return journal.data
    except JournalError:
        if "acceptance" not in journal.data:
            journal.data["acceptance"] = "incomplete"
            try:
                journal.persist()
            except JournalError:
                pass
        raise
    except UncertainDeliveryError as exc:
        journal.data["acceptance"] = "incomplete"
        journal.mark_uncertain(current, str(exc))
        raise
    except KeyboardInterrupt:
        journal.data["acceptance"] = "incomplete"
        journal.mark_uncertain(current, "KeyboardInterrupt")
        raise
    except VerificationTimeout as exc:
        journal.data["acceptance"] = "failed"
        journal.data["stop_reason"] = str(exc)
        journal.persist()
        raise
    except AcceptanceError as exc:
        journal.data.setdefault("acceptance", "failed")
        journal.data["stop_reason"] = str(exc)
        journal.persist()
        raise


def _inspect_wheel_names(names: list[str]) -> None:
    forbidden = [
        name for name in names if any(marker in name for marker in FORBIDDEN_WHEEL_MARKERS)
    ]
    if forbidden:
        raise AcceptanceError(f"wheel contains excluded paths: {forbidden}")
    missing = [name for name in REQUIRED_WHEEL_FILES if name not in names]
    if missing:
        raise AcceptanceError(f"wheel is missing required modules: {missing}")


def prepare_wheel(dest: Path | None = None) -> dict[str, str]:
    directory = dest or ARTIFACT_DIR
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vautyn-sdk-wheel-") as raw:
        built = Path(raw)
        try:
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "wheel",
                    "--no-deps",
                    "--no-cache-dir",
                    "-w",
                    str(built),
                    str(ROOT),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
        except subprocess.CalledProcessError as exc:
            details = exc.stderr or exc.stdout or ""
            raise AcceptanceError(f"wheel build failed: {details}") from exc
        wheels = sorted(built.glob("vautyn-*.whl"))
        if len(wheels) != 1:
            raise AcceptanceError("expected one vautyn wheel")
        source = wheels[0]
        with zipfile.ZipFile(source) as archive:
            _inspect_wheel_names(archive.namelist())
        target = directory / source.name
        shutil.copy2(source, target)
    digest = file_sha256(target)
    record = {
        "wheel": str(target),
        "sha256": digest,
        "version": "0.1.0",
        "python": sys.version.split()[0],
    }
    (directory / "wheel.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def load_prepared_wheel(directory: Path | None = None) -> dict[str, str]:
    artifact_dir = directory or ARTIFACT_DIR
    record_path = artifact_dir / "wheel.json"
    if not record_path.is_file():
        raise AcceptanceError("missing prepared wheel; run --prepare-wheel first")
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AcceptanceError("prepared wheel metadata is unreadable") from exc
    wheel = Path(record.get("wheel", ""))
    if not wheel.is_file() or wheel.suffix != ".whl":
        raise AcceptanceError("prepared wheel file is missing")
    digest = file_sha256(wheel)
    if digest != record.get("sha256"):
        raise AcceptanceError("prepared wheel hash does not match wheel.json")
    with zipfile.ZipFile(wheel) as archive:
        _inspect_wheel_names(archive.namelist())
    record["sha256"] = digest
    record["wheel"] = str(wheel)
    return record


def _venv_python(venv_dir: Path) -> Path:
    unix = venv_dir / "bin" / "python"
    windows = venv_dir / "Scripts" / "python.exe"
    if unix.exists():
        return unix
    if windows.exists():
        return windows
    raise AcceptanceError("virtual environment python was not created")


def isolated_execute(wheel: Path, journal_dir: Path, record: Mapping[str, str]) -> int:
    with tempfile.TemporaryDirectory(prefix="vautyn-sdk-live-") as raw:
        workspace = Path(raw).resolve()
        venv_dir = workspace / "venv"
        venv.EnvBuilder(system_site_packages=False, clear=True, with_pip=True, symlinks=True).create(
            venv_dir
        )
        python = _venv_python(venv_dir)
        env = {
            key: value
            for key, value in os.environ.items()
            if key not in {"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE"}
        }
        env["VIRTUAL_ENV"] = str(venv_dir)
        env["PATH"] = str(python.parent) + os.pathsep + env.get("PATH", "")
        env["AWS_EC2_METADATA_DISABLED"] = "true"
        install_cwd = workspace / "cwd"
        install_cwd.mkdir()
        subprocess.run(
            [str(python), "-m", "pip", "install", "--upgrade", "pip"],
            check=True,
            cwd=install_cwd,
            env=env,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            [str(python), "-m", "pip", "install", str(wheel)],
            check=True,
            cwd=install_cwd,
            env=env,
            capture_output=True,
            text=True,
        )
        consumer_dir = workspace / "consumer"
        consumer_dir.mkdir()
        copied = consumer_dir / Path(__file__).name
        shutil.copy2(Path(__file__), copied)
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONHOME", None)
        completed = subprocess.run(
            [
                str(python),
                "-I",
                str(copied),
                "--isolated-execute",
                "--journal-dir",
                str(journal_dir),
                "--wheel-sha256",
                record["sha256"],
                "--repo-root",
                str(ROOT),
            ],
            cwd=consumer_dir,
            env=env,
            check=False,
            text=True,
        )
        if completed.returncode != 0:
            raise SystemExit(completed.returncode)
    return 0


def isolated_main(journal_dir: Path, wheel_sha256: str, repo_root: Path) -> int:
    if os.environ.get(AUTHORIZED_ENV) != "1":
        fail(
            f"{AUTHORIZED_ENV}=1 is required; refusing to assume the agent role or POST spans"
        )
    info = require_installed_modules(repo_root)
    result = execute_acceptance(
        clients=default_clients(),
        journal_dir=journal_dir,
        wheel_sha256=wheel_sha256,
        distribution_version_value=info["distribution_version"],
        python_version=info["python"],
        import_info=info,
    )
    print(
        json.dumps(
            {
                "acceptance": result.get("acceptance"),
                "session_id": result.get("session_id"),
                "span_id": result.get("span_id"),
                "wheel_sha256": result.get("wheel_sha256"),
                "evidence_path": result.get("evidence_path"),
                "tool_executed": result.get("tool_executed"),
            },
            indent=2,
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-wheel", action="store_true")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--isolated-execute", action="store_true")
    parser.add_argument("--journal-dir", type=Path, default=JOURNAL_DIR)
    parser.add_argument("--wheel-sha256", default="")
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    if args.isolated_execute:
        try:
            return isolated_main(args.journal_dir, args.wheel_sha256, args.repo_root)
        except (AcceptanceError, JournalError, UncertainDeliveryError) as exc:
            fail(str(exc))
    if args.prepare_wheel:
        record = prepare_wheel()
        print(json.dumps(record, indent=2))
        return 0
    if not args.execute:
        print(json.dumps(review_plan(), indent=2))
        return 0
    if os.environ.get(AUTHORIZED_ENV) != "1":
        fail(
            f"{AUTHORIZED_ENV}=1 is required with --execute; "
            "refusing to assume the agent role or POST spans"
        )
    try:
        record = load_prepared_wheel()
        return isolated_execute(Path(record["wheel"]), args.journal_dir, record)
    except (AcceptanceError, JournalError, UncertainDeliveryError, subprocess.CalledProcessError) as exc:
        fail(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
