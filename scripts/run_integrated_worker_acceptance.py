#!/usr/bin/env python3
"""Part 4.4 first-processing, Part 6.1 Case F duplicate-delivery,
Part 6.1 Case C missing-finding, and Part 6.1 Case D competing-eligible-spans
harness.

Review-only by default. Part 4.4 --execute requires
VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED=1 and still rejects existing
records. Case F requires --duplicate-delivery --execute and
VAUTYN_PART61_DUPLICATE_DELIVERY_AUTHORIZED=1. Original Case C requires
--missing-finding --execute and VAUTYN_PART61_MISSING_FINDING_AUTHORIZED=1
and stays blocked until the original denied envelope is recovered.
Synthetic Case C requires --synthetic-missing-params --execute and
VAUTYN_PART61_SYNTHETIC_MISSING_PARAMS_AUTHORIZED=1. Case B replay
requires --case-b-replay --execute and
VAUTYN_PART61_CASE_B_REPLAY_AUTHORIZED=1 and stays blocked until the
independent-agent EventBridge envelope is recovered. Case D
requires --case-d --execute and VAUTYN_PART61_CASE_D_AUTHORIZED=1; it
uses the full correlation pipeline (not mapping-only replay) and is not
yet authorized to run live. Authorization for one mode cannot authorize
another.

Default mode performs no writes and constructs no AWS clients. Original
Case C live execute stays blocked; do not reconstruct that envelope from
LookupEvents. Synthetic Case C is synthetic-event / live-collector and
does not execute IAM. Case B replay is preserved-live-event /
worker-replay of a later independent-agent action, not EventBridge-to-SQS
proof. Case D needs live competing eligible spans and is not represented
by any preserved envelope.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal, NoReturn

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validate_case_b_iam_plan import require_case_b_iam_preserved
from scripts.validate_correlation_mapping_plan import (
    DISABLE,
    DISABLED_MAPPING_STATE,
    ENABLE,
    EVENT_RULE_NAME,
    EXPECTED_FUNCTION_ARN,
    EXPECTED_QUEUE_ARN,
    MAPPING_UUID,
    PlanValidationError,
    classify_correlation_mapping_plan,
    collect_event_rule_targets,
    expect_classification,
    require_preserved_policy_worker_configuration,
)
from scripts.validate_correlation_pipeline_plan import (
    ALREADY_INACTIVE,
    EXPECTED_TARGET_ADDRESS,
    classify_correlation_pipeline_plan,
)
from vautyn.policy_finding import (
    PolicyFindingRecordError,
    finding_partition_key,
    finding_sort_key,
    parse_stored_finding_item,
)
from vautyn.record import (
    DEFAULT_RETRY_HORIZON,
    CorrelationRecoveryError,
    _validate_existing_final,
)
from vautyn.sdk import ToolCall
from vautyn.spans import INBOUND_FIELDS, generate_session_id, generate_span_id

AUTHORIZED_ENV = "VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED"
DUPLICATE_IDENTITY = json.loads(
    (ROOT / "tests" / "fixtures" / "part6_1_duplicate_delivery.json").read_text(
        encoding="utf-8"
    )
)
DUPLICATE_AUTHORIZED_ENV = DUPLICATE_IDENTITY["future_authorization_env"]
DUPLICATE_KIND = DUPLICATE_IDENTITY["kind"]
DUPLICATE_OBSERVATION_WINDOW = timedelta(minutes=5)
ORIGINAL_EVALUATED_AT = DUPLICATE_IDENTITY["original_finding"]["evaluated_at"]
ORIGINAL_FIRST_RECEIVED_AT = DUPLICATE_IDENTITY["original_correlation"][
    "first_received_at"
]
ORIGINAL_RETRY_DEADLINE = DUPLICATE_IDENTITY["original_correlation"]["retry_deadline"]
MISSING_FINDING_IDENTITY = json.loads(
    (ROOT / "tests" / "fixtures" / "part6_1_missing_finding.json").read_text(
        encoding="utf-8"
    )
)
MISSING_FINDING_AUTHORIZED_ENV = MISSING_FINDING_IDENTITY["future_authorization_env"]
MISSING_FINDING_KIND = MISSING_FINDING_IDENTITY["kind"]
MISSING_FINDING_OBSERVATION_WINDOW = timedelta(minutes=5)
MISSING_FINDING_FIRST_RECEIVED_AT = MISSING_FINDING_IDENTITY["original_correlation"][
    "first_received_at"
]
MISSING_FINDING_RETRY_DEADLINE = MISSING_FINDING_IDENTITY["original_correlation"][
    "retry_deadline"
]
MISSING_FINDING_CORRELATED_AT = MISSING_FINDING_IDENTITY["original_correlation"][
    "correlated_at"
]
SYNTHETIC_IDENTITY = json.loads(
    (ROOT / "tests" / "fixtures" / "part6_1_synthetic_missing_params.json").read_text(
        encoding="utf-8"
    )
)
SYNTHETIC_AUTHORIZED_ENV = SYNTHETIC_IDENTITY["future_authorization_env"]
SYNTHETIC_KIND = SYNTHETIC_IDENTITY["kind"]
SYNTHETIC_OBSERVATION_WINDOW = timedelta(minutes=25)
SYNTHETIC_EVENT_OFFSET = timedelta(seconds=2)
SYNTHETIC_COLLECTOR_URL = SYNTHETIC_IDENTITY["collector_url"]
SYNTHETIC_COLLECTOR_FUNCTION = SYNTHETIC_IDENTITY["collector_function"]
SYNTHETIC_INSTRUCTION = (
    "SYNTHETIC Case C missing-params acceptance; tool_executed=false; "
    "no live IAM attachment"
)
CASE_B_IDENTITY = json.loads(
    (ROOT / "tests" / "fixtures" / "part6_1_wrong_policy.json").read_text(
        encoding="utf-8"
    )
)
CASE_B_AUTHORIZED_ENV = CASE_B_IDENTITY["future_authorization_env"]
CASE_B_AGENT_AUTHORIZED_ENV = CASE_B_IDENTITY["agent_authorization_env"]
CASE_B_KIND = CASE_B_IDENTITY["kind"]
CASE_B_OBSERVATION_WINDOW = timedelta(
    minutes=int(CASE_B_IDENTITY["observation_window_minutes"])
)
CASE_B_POLICY_ARN = CASE_B_IDENTITY["policy_arn"]
CASE_B_APPROVED_POLICY_ARN = CASE_B_IDENTITY["boundary_allowlist_policy_arn"]
CASE_B_ROLE_NAME = CASE_B_IDENTITY["role_name"]
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
RESERVED_SESSION_IDS = frozenset(
    {
        "v3e7e83aec4da47cc8f7856f3f961628d",
        "v6275e6533ee24722955c7e185bd11a06",
        "v48450e2cfdb14a3386b267b8dc78deed",
        "v8cc00d1ab7dd4f119b6ebf48ac53e646",
        "vsyntheticdelayedtelemetry00000001",
        "vsyntheticterminalnocand000000001",
        "vlocaltestambiguity00000000000001",
        "vsdkpart2cindependent000000000001",
        "vsdkpart2blocaltransport00000001",
        "vsdkpart2alocalcapture00000000001",
        "vfixturedeniednullparams00000001",
        "vcasebwrongpolicy000000000000001",
    }
)
RESERVED_EVENT_IDS = frozenset(
    {
        "b0dbaad7-ac41-4115-afa7-33089e2871ae",
        "72aabfac-dee0-4411-8787-17dadd91b03e",
        "ba924586-edb6-41d5-9c80-ae534cd3fe3f",
        "a281e2b3-af09-56ac-bab0-41eaf6913f1a",
        "5e283752-f446-574a-8a63-1f40d2e30e44",
        "00000000-1111-2222-3333-444444444444",
        "cbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    }
)
RESERVED_SPAN_IDS = frozenset(
    {
        "01M27DRKHXWS5GXMPZMK8FSRST",
        "01M2KN025T8006YPJJD1QT1FA9",
        "01M27G17HS8TB9GWX03BT7ETA8",
        "01M27HCMP0VP7GNRAPQJMJN5RE",
        "01CASEBWRONGPOLICYSPAN0000001",
    }
)
JOURNAL_DIR = ROOT / "build" / "acceptance"
IDENTITY = json.loads(
    (ROOT / "tests" / "fixtures" / "part4_4_preserved_live_event.json").read_text(
        encoding="utf-8"
    )
)
ENVELOPE_PATH = ROOT / IDENTITY["envelope_path"]
ENVELOPE_SHA256 = IDENTITY["envelope_sha256"]
ENVELOPE_BYTES = IDENTITY["envelope_bytes"]
ACCOUNT = IDENTITY["account"]
REGION = IDENTITY["region"]
EVENT_ID = IDENTITY["event_id"]
REQUEST_ID = IDENTITY["request_id"]
SESSION = IDENTITY["session_id"]
SPAN = IDENTITY["span_id"]
ROLE_NAME = IDENTITY["role_name"]
POLICY_ARN = IDENTITY["policy_arn"]
EVENT_TIME = IDENTITY["event_time"]
BOUNDARY_DIGEST = IDENTITY["expected_finding"]["considered_boundary_digest"]
FINDING_KEY = IDENTITY["finding_key"]
CORRELATION_KEY = IDENTITY["correlation_key"]
SPAN_KEY = IDENTITY["span_key"]
EVIDENCE = IDENTITY["evidence"]
TABLE = "vautyn-spans"
CASE_D_AUTHORIZED_ENV = "VAUTYN_PART61_CASE_D_AUTHORIZED"
CASE_D_KIND = "competing-call / worker-attribution"
CASE_D_OBSERVATION_WINDOW = timedelta(minutes=20)
CASE_D_TARGET_ROLE = ROLE_NAME
CASE_D_POLICY_ARN = POLICY_ARN
CASE_D_EXPECTED_POLICY = {"outcome": "within_boundary", "reason": "approved_tuple"}
CASE_D_EXPECTED_ATTRIBUTION = "ambiguous"
CASE_D_AGENT_ROLE_ARN = "arn:aws:iam::623242866475:role/vautyn-agent-role-tf"
SOURCE_QUEUE_URL = (
    f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/vautyn-correlation"
)
DLQ_URL = f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/vautyn-correlation-dlq"
WORKER_NAME = "vautyn-correlation-worker"
WORKER_LOG_GROUP = f"/aws/lambda/{WORKER_NAME}"
EXPECTED_CODE_SHA256 = "r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w="
EXPECTED_POLICY_MODE = "required"
EXPECTED_BOUNDARY_PATH = "/var/task/boundaries/vautyn-iam-001.json"
REVIEWED_ENABLE_PLAN = (
    ROOT
    / "build"
    / "terraform"
    / "alpha01-part4-4-mapping-only-enable-20260916.tfplan"
)
REVIEWED_ENABLE_JSON = (
    ROOT
    / "build"
    / "terraform"
    / "alpha01-part4-4-mapping-only-enable-20260916.json"
)
OBSERVATION_WINDOW = timedelta(minutes=20)
POLL_SECONDS = 15.0
MAPPING_TRANSITION_WINDOW = timedelta(seconds=120)
MAPPING_POLL_SECONDS = 2.0
MAX_SEND_ATTEMPTS = 1
ENABLED_MAPPING_STATE = "Enabled"
EXPECTED_WORKSPACE = "default"
EMPTY_QUEUE = {"visible": 0, "in_flight": 0, "delayed": 0}
REVIEWED_DLQ_BASELINE = {"visible": 2, "in_flight": 0, "delayed": 0}
QUEUE_COUNT_NAMES = (
    "ApproximateNumberOfMessages",
    "ApproximateNumberOfMessagesNotVisible",
    "ApproximateNumberOfMessagesDelayed",
)
CONNECT_TIMEOUT = 3.0
READ_TIMEOUT = 10.0
production_sleep = time.sleep
NO_RETRY = Config(
    retries={"total_max_attempts": 1, "mode": "standard"},
    connect_timeout=CONNECT_TIMEOUT,
    read_timeout=READ_TIMEOUT,
)
FORBIDDEN_QUEUE_OPS = frozenset(
    {
        "ReceiveMessage",
        "DeleteMessage",
        "DeleteMessageBatch",
        "PurgeQueue",
        "ChangeMessageVisibility",
        "StartMessageMoveTask",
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
STABLE_FLAGS = {
    "collector_ingress_enabled": True,
    "correlation_pipeline_enabled": False,
    "correlation_concurrency_mode": "demo_shared",
    "attribution_acceptance_enabled": True,
    "attribution_case_b_enabled": False,
    "investigator_hosting_enabled": True,
    "correlation_policy_processing": "required",
    "correlation_boundary_path": EXPECTED_BOUNDARY_PATH,
}
FORBIDDEN_SHUTDOWN_STEMS = frozenset(
    {
        "alpha01-part4-4-mapping-only-enable-20260916",
        "alpha01-part4-3-disabled-followup-20260916",
        "alpha01-part4-3-disabled-20260916",
    }
)

SendKind = Literal["success", "rejected", "uncertain"]


class JournalError(RuntimeError):
    """The run journal could not be created or updated safely."""


class EnvelopeError(ValueError):
    """The preserved envelope is missing, mutated, or not the reviewed event."""


class BaselineConflictError(RuntimeError):
    """A finding or correlation already exists for this event and boundary."""


class AcceptanceError(RuntimeError):
    """A required acceptance assertion failed."""


class ShutdownError(RuntimeError):
    """Mapping-only shutdown did not reach an exact Disabled state."""


class PrerequisiteError(AcceptanceError):
    """A required live inspection or plan-validation gate failed."""


class UncertainWriteError(AcceptanceError):
    """AssumeRole, collector POST, or SendMessage was neither success nor rejection."""


class ClockConflictError(AcceptanceError):
    """Retry-clock evidence is contradictory or malformed and cannot be retried away."""


@dataclass
class SyntheticWriteCaps:
    assume_calls: int = 0
    span_posts: int = 0

    def assume(self) -> None:
        if self.assume_calls >= 1:
            raise AcceptanceError("AssumeRole cap exceeded")
        self.assume_calls += 1

    def post(self) -> None:
        if self.span_posts >= 1:
            raise AcceptanceError("collector POST cap exceeded")
        self.span_posts += 1


def fail(message: str, code: int = 1) -> NoReturn:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def isoformat_z(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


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


def _attr(item: Mapping[str, Any], name: str, kind: str) -> Any:
    field = item.get(name)
    if not isinstance(field, Mapping) or kind not in field:
        raise AcceptanceError(f"record field {name}.{kind} is missing")
    return field[kind]


def dynamodb_key(key: Mapping[str, str]) -> dict[str, dict[str, str]]:
    return {name: {"S": value} for name, value in key.items()}


def review_plan() -> dict[str, Any]:
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "part": "4.4",
        "run_kind": IDENTITY["kind"],
        "authorized_env": AUTHORIZED_ENV,
        "account": ACCOUNT,
        "region": REGION,
        "envelope": {
            "path": str(ENVELOPE_PATH),
            "bytes": ENVELOPE_BYTES,
            "sha256": ENVELOPE_SHA256,
            "event_id": EVENT_ID,
            "request_id": REQUEST_ID,
            "provenance": IDENTITY["provenance"],
        },
        "activation": {
            "plan": str(REVIEWED_ENABLE_PLAN),
            "validate_before_apply": (
                "terraform show -json of the exact binary plan, then "
                "validate_activation_plan including required policy configuration"
            ),
            "sidecar_json_not_authoritative": str(REVIEWED_ENABLE_JSON),
            "expected_action": (
                "in-place enabled=false → true on mapping "
                f"{MAPPING_UUID}; no EventBridge SQS target"
            ),
            "apply_only_the_validated_binary": True,
        },
        "live_prerequisites": {
            "account": ACCOUNT,
            "region": REGION,
            "workspace": EXPECTED_WORKSPACE,
            "mapping_before": DISABLED_MAPPING_STATE,
            "mapping_after": ENABLED_MAPPING_STATE,
            "mapping_transition_seconds": int(MAPPING_TRANSITION_WINDOW.total_seconds()),
            "source_queue": EMPTY_QUEUE,
            "dlq": REVIEWED_DLQ_BASELINE,
            "finding_and_correlation": "absent",
            "explicit_region_selection": True,
            "missing_or_malformed_results_block": True,
        },
        "future_writes": {
            "apply_reviewed_activation": 1,
            "sqs_send_message": MAX_SEND_ATTEMPTS,
            "apply_fresh_shutdown": 1,
            "retries": "total_max_attempts=1; no automatic resend",
        },
        "observation": {
            "window_minutes": 20,
            "begins_at": "send attempt",
            "sleep": "time.sleep; each wait is capped to the remaining window",
            "scheduler": (
                "the execute process polls every 15s with time.sleep; there is "
                "no EventBridge or cron deadline"
            ),
            "log_pagination": (
                "FilterLogEvents follows every nextToken, including empty pages; "
                "logGroupName, the SQS MessageId filter, and SendMessage startTime "
                "stay fixed; malformed or repeated tokens fail inspection; the "
                "20-minute deadline is shared across pages and polls"
            ),
            "synchronous_limits": (
                "GetItem, GetQueueAttributes, FilterLogEvents, STS, S3 HeadObject, "
                "ListTargetsByRule, and terraform show/apply are synchronous and "
                "cannot be cancelled mid-call. Botocore uses total_max_attempts=1 "
                f"with connect_timeout={CONNECT_TIMEOUT}s and "
                f"read_timeout={READ_TIMEOUT}s, but an in-flight call that "
                "started before the deadline may still return after it. The "
                "deadline is checked before each poll and after each response; "
                "a late in-flight response cannot pass. Log pagination does not "
                "reset the deadline."
            ),
        },
        "shutdown": {
            "generate_after_activation": True,
            "reuse_pre_activation_noop": False,
            "require_state": DISABLED_MAPPING_STATE,
            "on": [
                "successful completion",
                "failed assertions",
                "timeout",
                "uncertain send",
                "unexpected processing activity",
                "partial or uncertain activation",
                "interruption where cleanup can still run",
            ],
            "skipped_if_activation_not_attempted": True,
        },
        "never": [
            "apply or SendMessage from review-only mode",
            "reconstruct the envelope from LookupEvents",
            "ReceiveMessage, purge, delete, or redrive",
            "automatic resend after timeout, interruption, or an uncertain response",
            "delete findings, correlations, or evidence",
            "rerun the independent agent",
            "mark Part 4 or Part 3 integration complete",
        ],
        "proves_when_later_executed": [
            "packaged operator boundary loaded",
            "policy finding persisted",
            "terminal attribution produced",
            "ack only after both branches completed",
        ],
        "does_not_prove": [
            "Part 4 end-to-end acceptance",
            "Part 3 worker-attribution integration",
            "a fresh EventBridge delivery path",
        ],
    }


def duplicate_review_plan() -> dict[str, Any]:
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "part": "6.1",
        "case": "F",
        "run_kind": DUPLICATE_KIND,
        "authorized_env": DUPLICATE_AUTHORIZED_ENV,
        "must_not_reuse_env": AUTHORIZED_ENV,
        "account": ACCOUNT,
        "region": REGION,
        "future_command": (
            f"{DUPLICATE_AUTHORIZED_ENV}=1 python3 "
            "scripts/run_integrated_worker_acceptance.py "
            "--duplicate-delivery --execute"
        ),
        "envelope": {
            "path": str(ENVELOPE_PATH),
            "bytes": ENVELOPE_BYTES,
            "sha256": ENVELOPE_SHA256,
            "event_id": EVENT_ID,
            "session_id": SESSION,
            "span_id": SPAN,
            "unmodified": True,
        },
        "activation": {
            "generate_fresh_mapping_only_enable_at_runtime": True,
            "do_not_reuse_part44_enable_plan": str(REVIEWED_ENABLE_PLAN),
            "validate_before_apply": (
                "terraform show -json of the exact generated binary, then "
                "validate_activation_plan including required policy configuration"
            ),
            "expected_action": (
                "in-place enabled=false → true on mapping "
                f"{MAPPING_UUID}; no EventBridge SQS target, worker, IAM, or UI changes"
            ),
            "apply_only_the_validated_binary": True,
        },
        "live_prerequisites": {
            "account": ACCOUNT,
            "region": REGION,
            "workspace": EXPECTED_WORKSPACE,
            "mapping_before": DISABLED_MAPPING_STATE,
            "mapping_after": ENABLED_MAPPING_STATE,
            "mapping_transition_seconds": int(MAPPING_TRANSITION_WINDOW.total_seconds()),
            "source_queue": EMPTY_QUEUE,
            "dlq": REVIEWED_DLQ_BASELINE,
            "finding_and_correlation": "complete items already present",
            "original_evaluated_at": ORIGINAL_EVALUATED_AT,
            "original_first_received_at": ORIGINAL_FIRST_RECEIVED_AT,
            "original_retry_deadline": ORIGINAL_RETRY_DEADLINE,
            "require_duplicate_replay_is_not_complete_baseline": True,
            "explicit_region_selection": True,
            "missing_or_malformed_results_block": True,
        },
        "future_writes": {
            "generate_fresh_activation_plan": 1,
            "apply_validated_activation": 1,
            "sqs_send_message": MAX_SEND_ATTEMPTS,
            "apply_fresh_shutdown": 1,
            "retries": "total_max_attempts=1; no automatic resend",
        },
        "observation": {
            "window_minutes": 5,
            "begins_at": "send attempt",
            "terminal_duplicate_handling": True,
            "does_not_wait_for_new_attribution_retry_deadline": True,
            "sleep": "time.sleep; each wait is capped to the remaining window",
            "log_pagination": (
                "FilterLogEvents follows every nextToken, including empty pages; "
                "logGroupName, the SQS MessageId filter, and SendMessage startTime "
                "stay fixed; malformed or repeated tokens fail inspection; the "
                "five-minute deadline is shared across pages and polls"
            ),
            "finding_key_pagination": (
                "Query FINDING#{event_id}# under ACCOUNT#{account} with ConsistentRead; "
                "malformed or repeated LastEvaluatedKey fail; later-page failures "
                "never pass; late success is rejected"
            ),
        },
        "shutdown": {
            "generate_after_activation": True,
            "reuse_pre_activation_noop": False,
            "require_state": DISABLED_MAPPING_STATE,
            "on": [
                "successful completion",
                "failed assertions",
                "timeout",
                "uncertain send",
                "unexpected processing activity",
                "partial or uncertain activation",
                "interruption where cleanup can still run",
            ],
            "skipped_if_activation_not_attempted": True,
        },
        "never": [
            "apply or SendMessage from review-only mode",
            "reuse VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED",
            "reuse the Part 4.4 enable binary",
            "alter the preserved envelope",
            "ReceiveMessage, purge, delete, or redrive",
            "automatic resend after timeout, interruption, or an uncertain response",
            "delete findings, correlations, or evidence",
            "treat first_received_at as belonging to this send",
            "mark Part 6, Part 4, or the original denied Scenario 1 complete",
        ],
        "proves_when_later_executed": [
            "duplicate SQS delivery leaves both original records unchanged",
            "already_present / already_final completion log for the new MessageId",
            "finding-key set unchanged",
        ],
        "does_not_prove": [
            "Part 6 as a whole",
            "Part 4 end-to-end acceptance",
            "the original denied-path match",
            "a fresh EventBridge delivery path",
        ],
    }


class RunJournal:
    def __init__(self, path: Path, data: dict[str, Any]) -> None:
        self.path = path
        self.data = data

    @classmethod
    def create_exclusive(
        cls,
        directory: Path,
        run_id: str,
        initial: Mapping[str, Any],
        *,
        name: str | None = None,
    ) -> RunJournal:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / (name or f"part4-4-integrated-worker-{run_id}.json")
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
        try:
            self.persist()
        except BaseException:
            # Roll the in-memory mutation back so a later successful
            # persist cannot write a retrospective "attempting" entry that
            # was never durable before dispatch.
            self.data["operations"].pop()
            raise
        return len(self.data["operations"]) - 1

    def complete(self, index: int, updates: Mapping[str, Any]) -> None:
        operations = self.data["operations"]
        current = dict(operations[index])
        current.update(updates)
        operations[index] = current
        self.persist()

    def mark_uncertain(self, index: int | None, message: str) -> None:
        self.data["stop_reason"] = message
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
            elif current.get("op") == "assume_role" and "delivery" not in current:
                current["result"] = {"outcome": "uncertain", "reason": "interrupted"}
            operations[index] = current
        self.persist()


@dataclass(frozen=True)
class SendResult:
    kind: SendKind
    attempted_at: str
    envelope_sha256: str
    message_id: str | None = None
    request_id: str | None = None
    http_status: int | None = None
    error_code: str | None = None
    message: str = ""


@dataclass
class SendLimiter:
    maximum: int = MAX_SEND_ATTEMPTS
    attempts: int = 0

    def record_attempt(self) -> None:
        if self.attempts >= self.maximum:
            raise AcceptanceError("SendMessage already attempted; refusing a resend")
        self.attempts += 1


def load_preserved_envelope(path: Path = ENVELOPE_PATH) -> bytes:
    if not path.is_file():
        raise EnvelopeError(
            f"original EventBridge envelope is missing at {path}; "
            "do not reconstruct a replacement from LookupEvents"
        )
    body = path.read_bytes()
    digest = hashlib.sha256(body).hexdigest()
    if len(body) != ENVELOPE_BYTES or digest != ENVELOPE_SHA256:
        raise EnvelopeError(
            "envelope byte length or SHA-256 does not match the preserved artifact"
        )
    try:
        envelope = json.loads(body)
    except json.JSONDecodeError as exc:
        raise EnvelopeError("preserved envelope is not JSON") from exc
    if not isinstance(envelope, dict):
        raise EnvelopeError("preserved envelope must be a JSON object")
    detail = envelope.get("detail")
    if not isinstance(detail, Mapping):
        raise EnvelopeError("preserved envelope is missing CloudTrail detail")
    if envelope.get("account") != ACCOUNT or envelope.get("region") != REGION:
        raise EnvelopeError("envelope account or region does not match the reviewed event")
    if detail.get("eventID") != EVENT_ID or detail.get("requestID") != REQUEST_ID:
        raise EnvelopeError("envelope eventID or requestID does not match the reviewed event")
    if detail.get("eventTime") != EVENT_TIME:
        raise EnvelopeError("envelope eventTime must stay unaltered")
    if detail.get("errorCode"):
        raise EnvelopeError("preserved event must not have a CloudTrail error")
    identity = detail.get("userIdentity") or {}
    session = (identity.get("sessionContext") or {}).get("sourceIdentity")
    if session != SESSION:
        raise EnvelopeError("envelope SourceIdentity does not match the reviewed event")
    params = detail.get("requestParameters") or {}
    if params.get("roleName") != ROLE_NAME or params.get("policyArn") != POLICY_ARN:
        raise EnvelopeError("envelope role or policy does not match the reviewed event")
    return body


def existing_record_baseline(
    items: Mapping[str, Mapping[str, Any] | None],
) -> dict[str, Any]:
    finding = items.get("finding")
    correlation = items.get("correlation")
    report = {
        "finding_exists": finding is not None,
        "correlation_exists": correlation is not None,
        "first_processing": finding is None and correlation is None,
    }
    if finding is not None and correlation is None:
        report["proposed_run"] = "partial-state recovery"
    elif finding is None and correlation is not None:
        report["proposed_run"] = "partial-state recovery"
    elif finding is not None and correlation is not None:
        report["proposed_run"] = "duplicate handling"
    else:
        report["proposed_run"] = "first processing"
    return report


def require_first_processing(baseline: Mapping[str, Any]) -> None:
    if baseline.get("first_processing") is True:
        return
    raise BaselineConflictError(
        "finding or correlation already exists for this event and boundary; "
        f"the proposed run would test {baseline.get('proposed_run')} "
        "rather than first processing. Do not delete the record or change "
        "the event ID."
    )


def require_duplicate_replay(baseline: Mapping[str, Any]) -> None:
    """Presence gate only. Not complete Case F baseline validation."""
    if (
        baseline.get("finding_exists") is True
        and baseline.get("correlation_exists") is True
        and baseline.get("proposed_run") == "duplicate handling"
        and baseline.get("first_processing") is False
    ):
        return
    raise BaselineConflictError(
        "duplicate delivery requires both the finding and correlation to "
        "already exist unchanged; "
        f"the proposed run would test {baseline.get('proposed_run')} "
        "rather than duplicate handling. Do not delete records or change "
        "the event ID."
    )


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def baseline_digest(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


ATTRIBUTE_VALUE_TYPES = frozenset({"S", "N", "BOOL", "NULL", "M", "L"})


def deserialize_attribute(value: Any, *, label: str) -> Any:
    """Decode one DynamoDB AttributeValue. Numbers stay Decimal, never float."""
    if not isinstance(value, Mapping) or isinstance(value, (str, bytes)):
        raise PrerequisiteError(f"{label} AttributeValue is malformed")
    kinds = [key for key in value if key in ATTRIBUTE_VALUE_TYPES]
    if len(kinds) != 1 or any(key not in ATTRIBUTE_VALUE_TYPES for key in value):
        raise PrerequisiteError(f"{label} AttributeValue is malformed")
    kind = kinds[0]
    raw = value[kind]
    if kind == "S":
        if not isinstance(raw, str):
            raise PrerequisiteError(f"{label} AttributeValue is malformed")
        return raw
    if kind == "N":
        if not isinstance(raw, str) or not raw:
            raise PrerequisiteError(f"{label} AttributeValue is malformed")
        try:
            number = Decimal(raw)
        except (InvalidOperation, ValueError) as exc:
            raise PrerequisiteError(f"{label} DynamoDB number is malformed") from exc
        if not number.is_finite():
            raise PrerequisiteError(f"{label} DynamoDB number is not finite")
        return number
    if kind == "BOOL":
        if type(raw) is not bool:
            raise PrerequisiteError(f"{label} AttributeValue is malformed")
        return raw
    if kind == "NULL":
        if raw is not True:
            raise PrerequisiteError(f"{label} AttributeValue is malformed")
        return None
    if kind == "M":
        if not isinstance(raw, Mapping) or isinstance(raw, (str, bytes)):
            raise PrerequisiteError(f"{label} AttributeValue is malformed")
        return {
            key: deserialize_attribute(item, label=label) for key, item in raw.items()
        }
    if kind == "L":
        if not isinstance(raw, list):
            raise PrerequisiteError(f"{label} AttributeValue is malformed")
        return [deserialize_attribute(item, label=label) for item in raw]
    raise PrerequisiteError(f"{label} AttributeValue is malformed")


def deserialize_typed_item(item: Mapping[str, Any], *, label: str) -> dict[str, Any]:
    """Decode a complete low-level DynamoDB item. Preserves Decimal precision."""
    if not isinstance(item, Mapping) or isinstance(item, (str, bytes)):
        raise PrerequisiteError(f"{label} item is malformed")
    decoded: dict[str, Any] = {}
    for key, value in item.items():
        if not isinstance(key, str) or not key:
            raise PrerequisiteError(f"{label} item is malformed")
        decoded[key] = deserialize_attribute(value, label=label)
    return decoded


def require_aware_timestamp(value: object, *, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise PrerequisiteError(f"{field} is missing or malformed")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise PrerequisiteError(f"{field} is not a timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PrerequisiteError(f"{field} must be timezone-aware")
    return value


def parse_aware_instant(value: object, *, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ClockConflictError(f"{field} is missing or malformed")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ClockConflictError(f"{field} is not a timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ClockConflictError(f"{field} must be timezone-aware")
    return parsed.astimezone(timezone.utc)


def require_positive_integral_count(value: object, *, field: str) -> int:
    if type(value) is bool:
        raise PrerequisiteError(f"{field} must be a positive integer")
    if type(value) is int:
        number = value
    elif isinstance(value, Decimal):
        if not value.is_finite():
            raise PrerequisiteError(f"{field} is not finite")
        try:
            integral = int(value)
        except (ValueError, OverflowError, InvalidOperation) as exc:
            raise PrerequisiteError(f"{field} is malformed") from exc
        if value != integral:
            raise PrerequisiteError(f"{field} is fractional")
        number = integral
    else:
        raise PrerequisiteError(f"{field} is malformed")
    if number < 1:
        raise PrerequisiteError(f"{field} must be a positive integer")
    return number


def finding_sk_prefix(event_id: str = EVENT_ID) -> str:
    if not isinstance(event_id, str) or not event_id or "#" in event_id:
        raise PrerequisiteError("CloudTrail event_id is missing or unsafe")
    return f"FINDING#{event_id}#"


def _typed_s(value: Any, *, label: str) -> str:
    if not isinstance(value, Mapping) or not isinstance(value.get("S"), str) or not value["S"]:
        raise PrerequisiteError(f"{label} must be a DynamoDB S string")
    return value["S"]


def finding_key_identities(
    items: list[Mapping[str, Any]],
    *,
    event_id: str = EVENT_ID,
    account: str = ACCOUNT,
) -> list[dict[str, dict[str, str]]]:
    keys: list[dict[str, dict[str, str]]] = []
    seen: set[str] = set()
    prefix = finding_sk_prefix(event_id)
    expected_pk = f"ACCOUNT#{account}"
    for item in items:
        if not isinstance(item, Mapping):
            raise PrerequisiteError("finding-key item must be an object")
        pk = _typed_s(item.get("PK"), label="finding-key PK")
        sk = _typed_s(item.get("SK"), label="finding-key SK")
        if pk != expected_pk or not sk.startswith(prefix):
            raise PrerequisiteError("finding-key set contains an item outside the event prefix")
        identity = {"PK": {"S": pk}, "SK": {"S": sk}}
        token = canonical_json(identity)
        if token in seen:
            raise PrerequisiteError("finding-key set contains a repeated key")
        seen.add(token)
        keys.append(identity)
    keys.sort(key=lambda key: key["SK"]["S"])
    return keys


def require_fresh_duplicate_enable_plan(path: Path) -> None:
    stem = path.stem
    if stem in {
        "alpha01-part4-4-mapping-only-enable-20260916",
    } or "part4-4" in stem:
        raise PrerequisiteError("refusing to reuse the Part 4.4 enable plan")
    if "enable" not in stem:
        raise PrerequisiteError("duplicate enable plan name must include enable")


def duplicate_enable_plan_path(generated_at: datetime) -> Path:
    stamp = generated_at.strftime("%Y%m%dT%H%M%SZ")
    return (
        ROOT
        / "build"
        / "terraform"
        / f"alpha01-part6-1-mapping-only-enable-{stamp}.tfplan"
    )


def duplicate_journal_name(run_id: str) -> str:
    return f"part6-1-duplicate-delivery-{run_id}.json"


def require_queue_counts(attributes: Any, *, label: str) -> dict[str, int]:
    if not isinstance(attributes, Mapping):
        raise PrerequisiteError(f"{label} queue attributes are missing")
    counts: dict[str, int] = {}
    for name, key in (
        ("visible", "ApproximateNumberOfMessages"),
        ("in_flight", "ApproximateNumberOfMessagesNotVisible"),
        ("delayed", "ApproximateNumberOfMessagesDelayed"),
    ):
        raw = attributes.get(key)
        if not isinstance(raw, str) or not raw.isdigit():
            raise PrerequisiteError(f"{label} {key} is missing or malformed")
        counts[name] = int(raw)
    return counts


def queue_counts(attributes: Mapping[str, str]) -> dict[str, int]:
    return require_queue_counts(attributes, label="queue")


def classify_send_error(exc: Exception) -> SendKind:
    if isinstance(exc, ClientError):
        code = (exc.response.get("Error") or {}).get("Code")
        if isinstance(code, str) and code:
            return "rejected"
        return "uncertain"
    if isinstance(exc, BotoCoreError):
        return "uncertain"
    return "uncertain"


def send_preserved_envelope(
    *,
    journal: RunJournal,
    limiter: SendLimiter,
    send_message: Callable[..., Mapping[str, Any]],
    body: bytes,
    queue_url: str = SOURCE_QUEUE_URL,
    clock: Callable[[], datetime] = _utc_now,
    expected_sha256: str | None = None,
) -> SendResult:
    digest = hashlib.sha256(body).hexdigest()
    if digest != (expected_sha256 or ENVELOPE_SHA256):
        raise EnvelopeError("refusing to send a mutated or reconstructed envelope")
    limiter.record_attempt()
    attempted_at = isoformat_z(clock())
    try:
        index = journal.begin(
            {
                "op": "send_message",
                "queue_url": queue_url,
                "envelope_sha256": digest,
                "attempted_at": attempted_at,
            }
        )
    except JournalError:
        limiter.attempts = limiter.maximum
        raise
    try:
        response = send_message(
            QueueUrl=queue_url,
            MessageBody=body.decode("utf-8"),
        )
    except Exception as exc:  # noqa: BLE001
        kind = classify_send_error(exc)
        result = SendResult(
            kind=kind,
            attempted_at=attempted_at,
            envelope_sha256=digest,
            error_code=getattr(exc, "response", {}).get("Error", {}).get("Code")
            if isinstance(exc, ClientError)
            else type(exc).__name__,
            message=str(type(exc).__name__),
        )
        try:
            journal.complete(
                index,
                {
                    "status": kind,
                    "error_code": result.error_code,
                    "resend": False,
                },
            )
        except JournalError:
            pass
        return result
    message_id = response.get("MessageId")
    metadata = response.get("ResponseMetadata") or {}
    if not isinstance(message_id, str) or not message_id:
        result = SendResult(
            kind="uncertain",
            attempted_at=attempted_at,
            envelope_sha256=digest,
            request_id=metadata.get("RequestId"),
            http_status=metadata.get("HTTPStatusCode"),
            message="SendMessage returned no MessageId",
        )
    else:
        result = SendResult(
            kind="success",
            attempted_at=attempted_at,
            envelope_sha256=digest,
            message_id=message_id,
            request_id=metadata.get("RequestId"),
            http_status=metadata.get("HTTPStatusCode"),
        )
    try:
        journal.complete(
            index,
            {
                "status": result.kind,
                "message_id": result.message_id,
                "request_id": result.request_id,
                "http_status": result.http_status,
                "resend": False,
            },
        )
    except JournalError:
        # Dispatch already happened. Never resend to repair the journal.
        limiter.attempts = limiter.maximum
    return result


def validate_activation_plan(plan: Mapping[str, Any]) -> str:
    actual = classify_correlation_mapping_plan(plan)
    require_preserved_policy_worker_configuration(plan)
    expect_classification(actual, ENABLE)
    return actual


def validate_shutdown_plan(
    plan: Mapping[str, Any],
    *,
    path: Path | None = None,
) -> str:
    if path is not None and (
        path.stem in FORBIDDEN_SHUTDOWN_STEMS or "enable" in path.stem
    ):
        raise PlanValidationError(
            "refusing to reuse a pre-activation plan as shutdown"
        )
    actual = classify_correlation_mapping_plan(plan)
    require_preserved_policy_worker_configuration(plan)
    expect_classification(actual, DISABLE)
    return actual


def validate_case_b_activation_plan(plan: Mapping[str, Any]) -> str:
    """Enable only the mapping while preserving post-prerequisite Case B IAM."""
    require_case_b_iam_preserved(plan)
    return validate_activation_plan(plan)


def validate_case_b_shutdown_plan(
    plan: Mapping[str, Any],
    *,
    path: Path | None = None,
) -> str:
    """Disable only the mapping while preserving post-prerequisite Case B IAM."""
    if path is not None and "case-b-replay-disable" not in path.stem:
        raise PlanValidationError(
            "Case B shutdown plan name must include case-b-replay-disable"
        )
    require_case_b_iam_preserved(plan)
    return validate_shutdown_plan(plan, path=path)


def terraform_flag_args(
    *,
    mapping_only: bool,
    attribution_case_b_enabled: bool | None = None,
) -> list[str]:
    flags = dict(STABLE_FLAGS)
    flags["correlation_mapping_only_enabled"] = mapping_only
    if attribution_case_b_enabled is not None:
        flags["attribution_case_b_enabled"] = attribution_case_b_enabled
    args: list[str] = []
    for key, value in flags.items():
        rendered = "true" if value is True else "false" if value is False else str(value)
        args.append(f"-var={key}={rendered}")
    return args


def case_b_mapping_flag_args(*, mapping_only: bool) -> list[str]:
    """Case B enable/shutdown keep policy B after the prerequisite IAM apply."""
    return terraform_flag_args(
        mapping_only=mapping_only,
        attribution_case_b_enabled=True,
    )


def shutdown_plan_path(generated_at: datetime) -> Path:
    stamp = generated_at.strftime("%Y%m%dT%H%M%SZ")
    return ROOT / "build" / "terraform" / f"alpha01-part4-4-mapping-only-disable-{stamp}.tfplan"


def require_live_inactive(
    mapping_state: Any,
    targets: list[Mapping[str, Any]],
) -> None:
    if mapping_state != DISABLED_MAPPING_STATE:
        raise ShutdownError(
            f"live mapping state must be exactly {DISABLED_MAPPING_STATE}, "
            f"got {mapping_state!r}"
        )
    processing = [
        target.get("Arn")
        for target in targets
        if target.get("Arn") == EXPECTED_QUEUE_ARN
    ]
    if processing:
        raise ShutdownError("EventBridge correlation-queue target is still present")


def finding_assertions(item: Mapping[str, Any]) -> None:
    expected = IDENTITY["expected_finding"]
    if _attr(item, "aws_account", "S") != ACCOUNT:
        raise AcceptanceError("finding account does not match")
    if _attr(item, "event_id", "S") != EVENT_ID:
        raise AcceptanceError("finding event_id does not match")
    if _attr(item, "rule_id", "S") != expected["rule_id"]:
        raise AcceptanceError("finding rule_id does not match")
    if _attr(item, "rule_version", "N") != str(expected["rule_version"]):
        raise AcceptanceError("finding rule_version does not match")
    if _attr(item, "considered_boundary_version", "N") != str(
        expected["considered_boundary_version"]
    ):
        raise AcceptanceError("finding boundary version does not match")
    if _attr(item, "considered_boundary_digest", "S") != BOUNDARY_DIGEST:
        raise AcceptanceError("finding boundary digest does not match")
    if item.get("boundary_applicable", {}).get("BOOL") is not True:
        raise AcceptanceError("finding must be applicable to the configured agent role")
    if _attr(item, "outcome", "S") != "within_boundary":
        raise AcceptanceError("finding outcome must be within_boundary")
    if _attr(item, "reason", "S") != "approved_tuple":
        raise AcceptanceError("finding reason must be approved_tuple")
    if "severity" in item and item["severity"] != {"NULL": True}:
        raise AcceptanceError("evaluator-defined severity for within_boundary is null")
    if _attr(item, "observed_role_name", "S") != ROLE_NAME:
        raise AcceptanceError("finding observed role does not match")
    if _attr(item, "observed_policy_arn", "S") != POLICY_ARN:
        raise AcceptanceError("finding observed policy does not match")
    forbidden = {"status", "terminal", "matched_span_id", "finalization_reason"}
    if forbidden & set(item):
        raise AcceptanceError("finding must not invent an attribution result")


def correlation_assertions(
    item: Mapping[str, Any],
    *,
    send: SendResult,
) -> None:
    if _attr(item, "session_id", "S") != SESSION:
        raise AcceptanceError("correlation session does not match")
    if _attr(item, "event_id", "S") != EVENT_ID:
        raise AcceptanceError("correlation event_id does not match")
    if item.get("terminal", {}).get("BOOL") is not True:
        raise AcceptanceError("correlation must be terminal")
    if _attr(item, "status", "S") != "match":
        raise AcceptanceError("correlation status must be match")
    if _attr(item, "matched_span_id", "S") != SPAN:
        raise AcceptanceError("correlation matched_span_id does not match")
    candidates = item.get("candidates", {}).get("L") or []
    eligible = False
    for raw in candidates:
        candidate = raw.get("M") or {}
        if candidate.get("span_id", {}).get("S") != SPAN:
            continue
        if candidate.get("eligible", {}).get("BOOL") is True:
            eligible = True
            reason = candidate.get("eligibility_reason", {})
            if "NULL" not in reason and reason.get("S") not in {None, ""}:
                raise AcceptanceError("selected span failed a role/policy eligibility gate")
    if not eligible:
        raise AcceptanceError("required role/policy eligibility gates did not pass")
    first_received = _attr(item, "first_received_at", "S")
    if first_received < send.attempted_at:
        raise AcceptanceError(
            "retry metadata predates this SendMessage; refusing a copied earlier clock"
        )


def log_assertions(
    events: list[Mapping[str, Any]],
    *,
    message_id: str,
) -> Mapping[str, Any]:
    matched = []
    for event in events:
        message = event.get("message")
        if not isinstance(message, str) or message_id not in message:
            continue
        try:
            payload = json.loads(message)
        except json.JSONDecodeError:
            payload = {"raw": message}
        matched.append(payload)
    if not matched:
        raise AcceptanceError("worker logs do not mention the new SQS MessageId")
    completed = None
    for payload in matched:
        if payload.get("cloudtrail_event_id") not in {None, EVENT_ID}:
            continue
        if (
            payload.get("policy_processing") == EXPECTED_POLICY_MODE
            and payload.get("finding_status") in {"created", "already_present"}
            and payload.get("attribution_state") in {"finalized", "already_final"}
            and payload.get("message_completed") is True
        ):
            completed = payload
            break
    if completed is None:
        raise AcceptanceError(
            "logs do not show required policy and terminal attribution completion "
            "for this MessageId"
        )
    return completed


def duplicate_log_assertions(
    events: list[Mapping[str, Any]],
    *,
    message_id: str,
) -> Mapping[str, Any]:
    matched = []
    for event in events:
        message = event.get("message")
        if not isinstance(message, str) or message_id not in message:
            continue
        try:
            payload = json.loads(message)
        except json.JSONDecodeError:
            payload = {"raw": message}
        matched.append(payload)
    if not matched:
        raise AcceptanceError("worker logs do not mention the new SQS MessageId")
    completed = None
    for payload in matched:
        if payload.get("cloudtrail_event_id") != EVENT_ID:
            continue
        if (
            payload.get("policy_processing") == EXPECTED_POLICY_MODE
            and payload.get("finding_status") == "already_present"
            and payload.get("attribution_state") == "already_final"
            and payload.get("message_completed") is True
        ):
            completed = payload
            break
    if completed is None:
        raise AcceptanceError(
            "logs do not show already_present / already_final completion "
            "for this MessageId and CloudTrail event"
        )
    return completed


def validate_duplicate_baseline(
    finding: Mapping[str, Any] | None,
    correlation: Mapping[str, Any] | None,
    finding_keys: list[Mapping[str, Any]],
) -> dict[str, Any]:
    presence = existing_record_baseline(
        {"finding": finding, "correlation": correlation}
    )
    require_duplicate_replay(presence)
    if not isinstance(finding, Mapping) or not isinstance(correlation, Mapping):
        raise PrerequisiteError("complete finding and correlation items are required")
    native_finding = deserialize_typed_item(finding, label="finding")
    native_correlation = deserialize_typed_item(correlation, label="correlation")
    try:
        validated_finding = parse_stored_finding_item(
            native_finding,
            expected_pk=FINDING_KEY["PK"],
            expected_sk=FINDING_KEY["SK"],
        )
    except PolicyFindingRecordError as exc:
        raise PrerequisiteError(str(exc)) from exc
    try:
        _validate_existing_final(
            native_correlation,
            expected_pk=CORRELATION_KEY["PK"],
            expected_sk=CORRELATION_KEY["SK"],
            expected_account=ACCOUNT,
        )
    except CorrelationRecoveryError as exc:
        raise PrerequisiteError(str(exc)) from exc
    if validated_finding.get("aws_account") != ACCOUNT:
        raise PrerequisiteError("finding account does not match")
    if validated_finding.get("event_id") != EVENT_ID:
        raise PrerequisiteError("finding event_id does not match")
    if validated_finding.get("record_type") != "policy_finding":
        raise PrerequisiteError("finding record_type does not match")
    if validated_finding.get("outcome") != "within_boundary":
        raise PrerequisiteError("finding outcome must be within_boundary")
    if validated_finding.get("reason") != "approved_tuple":
        raise PrerequisiteError("finding reason must be approved_tuple")
    if validated_finding.get("considered_boundary_digest") != BOUNDARY_DIGEST:
        raise PrerequisiteError("finding boundary digest does not match")
    if validated_finding.get("considered_boundary_version") != 1:
        raise PrerequisiteError("finding boundary version does not match")
    if validated_finding.get("evaluated_at") != ORIGINAL_EVALUATED_AT:
        raise PrerequisiteError("finding evaluated_at does not match the prepared original")
    source_identity = native_finding.get("source_identity")
    if source_identity not in {None, SESSION}:
        raise PrerequisiteError("finding source_identity does not match")
    if native_correlation.get("session_id") != SESSION:
        raise PrerequisiteError("correlation session does not match")
    if native_correlation.get("event_id") != EVENT_ID:
        raise PrerequisiteError("correlation event_id does not match")
    if native_correlation.get("status") != "match":
        raise PrerequisiteError("correlation status must be match")
    if native_correlation.get("terminal") is not True:
        raise PrerequisiteError("correlation must be terminal")
    if native_correlation.get("matched_span_id") != SPAN:
        raise PrerequisiteError("correlation matched_span_id does not match")
    require_aware_timestamp(validated_finding.get("evaluated_at"), field="evaluated_at")
    require_aware_timestamp(native_correlation.get("correlated_at"), field="correlated_at")
    first_received = require_aware_timestamp(
        native_correlation.get("first_received_at"), field="first_received_at"
    )
    retry_deadline = require_aware_timestamp(
        native_correlation.get("retry_deadline"), field="retry_deadline"
    )
    if first_received != ORIGINAL_FIRST_RECEIVED_AT:
        raise PrerequisiteError(
            "correlation first_received_at does not match the prepared original"
        )
    if retry_deadline != ORIGINAL_RETRY_DEADLINE:
        raise PrerequisiteError(
            "correlation retry_deadline does not match the prepared original"
        )
    require_positive_integral_count(
        native_correlation.get("receive_count"), field="receive_count"
    )
    try:
        correlated_at = _attr(correlation, "correlated_at", "S")
        receive_count = _attr(correlation, "receive_count", "N")
    except AcceptanceError as exc:
        raise PrerequisiteError(str(exc)) from exc
    keys = finding_key_identities(list(finding_keys))
    expected_key = {"PK": {"S": FINDING_KEY["PK"]}, "SK": {"S": FINDING_KEY["SK"]}}
    if keys != [expected_key]:
        raise PrerequisiteError(
            "finding-key set must be exactly the prepared finding key; "
            "extra revisions or missing keys are contradictory"
        )
    correlated_at = _attr(correlation, "correlated_at", "S")
    receive_count = _attr(correlation, "receive_count", "N")
    baseline = {
        "finding": finding,
        "correlation": correlation,
        "finding_keys": keys,
        "evaluated_at": ORIGINAL_EVALUATED_AT,
        "first_received_at": ORIGINAL_FIRST_RECEIVED_AT,
        "retry_deadline": ORIGINAL_RETRY_DEADLINE,
        "correlated_at": correlated_at,
        "receive_count": receive_count,
    }
    baseline["digest"] = baseline_digest(
        {
            "finding": finding,
            "correlation": correlation,
            "finding_keys": keys,
        }
    )
    if _contains_forbidden(baseline):
        raise PrerequisiteError("refusing to persist credentials in the duplicate baseline")
    return baseline


def items_equal(left: Mapping[str, Any] | None, right: Mapping[str, Any] | None) -> bool:
    if left is None or right is None:
        return False
    return canonical_json(left) == canonical_json(right)


def evaluate_duplicate_acceptance(
    *,
    finding: Mapping[str, Any] | None,
    correlation: Mapping[str, Any] | None,
    finding_keys: list[Mapping[str, Any]] | None,
    logs: list[Mapping[str, Any]],
    send: SendResult,
    source: Mapping[str, int],
    dlq: Mapping[str, int],
    dlq_baseline: Mapping[str, int],
    baseline: Mapping[str, Any],
) -> None:
    if send.kind != "success" or not send.message_id:
        raise AcceptanceError("acceptance requires a definite SendMessage success")
    if finding is None:
        raise AcceptanceError("finding is missing after duplicate delivery")
    if correlation is None:
        raise AcceptanceError("correlation is missing after duplicate delivery")
    if _attr(finding, "evaluated_at", "S") != ORIGINAL_EVALUATED_AT:
        raise AcceptanceError("finding evaluated_at changed")
    if _attr(correlation, "first_received_at", "S") != ORIGINAL_FIRST_RECEIVED_AT:
        raise AcceptanceError("correlation first_received_at changed")
    if _attr(correlation, "retry_deadline", "S") != ORIGINAL_RETRY_DEADLINE:
        raise AcceptanceError("correlation retry_deadline changed")
    if _attr(correlation, "correlated_at", "S") != baseline.get("correlated_at"):
        raise AcceptanceError("correlation correlated_at changed")
    if _attr(correlation, "receive_count", "N") != baseline.get("receive_count"):
        raise AcceptanceError("correlation receive_count changed")
    if _attr(finding, "considered_boundary_digest", "S") != BOUNDARY_DIGEST:
        raise AcceptanceError("finding boundary digest changed")
    expected_finding = baseline.get("finding")
    expected_correlation = baseline.get("correlation")
    if not items_equal(
        finding, expected_finding if isinstance(expected_finding, Mapping) else None
    ):
        raise AcceptanceError("complete finding item does not equal the captured baseline")
    if not items_equal(
        correlation,
        expected_correlation if isinstance(expected_correlation, Mapping) else None,
    ):
        raise AcceptanceError(
            "complete correlation item does not equal the captured baseline"
        )
    actual_keys = finding_key_identities(list(finding_keys or []))
    expected_keys = finding_key_identities(list(baseline.get("finding_keys") or []))
    if actual_keys != expected_keys:
        raise AcceptanceError("finding-key set changed")
    duplicate_log_assertions(logs, message_id=send.message_id)
    if source != {"visible": 0, "in_flight": 0, "delayed": 0}:
        raise AcceptanceError(
            f"source queue did not return to empty: {source}; "
            "approximate counts alone are not proof of acknowledgement"
        )
    if dlq != dlq_baseline:
        raise AcceptanceError("DLQ counts moved from the recorded baseline")


def worker_log_filter_pattern(message_id: str) -> str:
    if not isinstance(message_id, str) or not message_id:
        raise PrerequisiteError("worker log filter requires the SQS MessageId")
    return f'"{message_id}"'


def send_attempt_start_ms(attempted_at: str) -> int:
    if not isinstance(attempted_at, str) or not attempted_at:
        raise PrerequisiteError("SendMessage attempt timestamp is missing")
    try:
        moment = datetime.fromisoformat(attempted_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PrerequisiteError("SendMessage attempt timestamp is malformed") from exc
    if moment.tzinfo is None:
        raise PrerequisiteError("SendMessage attempt timestamp is missing timezone")
    return int(moment.timestamp() * 1000)


def collect_worker_log_events(
    filter_page: Callable[..., Any],
    *,
    log_group_name: str,
    message_id: str,
    start_time_ms: int,
    deadline: datetime,
    clock: Callable[[], datetime] = _utc_now,
) -> list[dict[str, Any]]:
    """Paginate FilterLogEvents under the shared observation deadline."""
    pattern = worker_log_filter_pattern(message_id)
    events: list[dict[str, Any]] = []
    token: str | None = None
    seen: set[str] = set()
    while True:
        if clock() >= deadline:
            raise PrerequisiteError(
                "observation deadline expired before FilterLogEvents page"
            )
        kwargs: dict[str, Any] = {
            "logGroupName": log_group_name,
            "filterPattern": pattern,
            "startTime": start_time_ms,
        }
        if token is not None:
            kwargs["nextToken"] = token
        response = _inspect(
            "logs FilterLogEvents",
            lambda request=kwargs: filter_page(**request),
        )
        if clock() >= deadline:
            raise PrerequisiteError(
                "FilterLogEvents page returned after the observation deadline"
            )
        if not isinstance(response, Mapping):
            raise PrerequisiteError("FilterLogEvents must return an object")
        page = response.get("events")
        if not isinstance(page, list):
            raise PrerequisiteError("FilterLogEvents events must be a list")
        for item in page:
            if not isinstance(item, Mapping):
                raise PrerequisiteError("FilterLogEvents event must be an object")
            events.append(dict(item))
        nxt = response.get("nextToken")
        if nxt is None or nxt == "":
            return events
        if not isinstance(nxt, str) or not nxt.strip():
            raise PrerequisiteError("FilterLogEvents nextToken is malformed")
        if nxt in seen:
            raise PrerequisiteError("FilterLogEvents nextToken repeated")
        seen.add(nxt)
        token = nxt


def collect_finding_keys(
    query_page: Callable[..., Any],
    *,
    deadline: datetime,
    clock: Callable[[], datetime] = _utc_now,
    event_id: str = EVENT_ID,
    account: str = ACCOUNT,
) -> list[dict[str, dict[str, str]]]:
    """Paginate FINDING#{event_id}# keys under the shared observation deadline."""
    pk = f"ACCOUNT#{account}"
    prefix = finding_sk_prefix(event_id)
    items: list[dict[str, Any]] = []
    token: Mapping[str, Any] | None = None
    seen: set[str] = set()
    expression_values = {":pk": {"S": pk}, ":prefix": {"S": prefix}}
    while True:
        if clock() >= deadline:
            raise PrerequisiteError(
                "observation deadline expired before DynamoDB finding-key page"
            )
        kwargs: dict[str, Any] = {
            "TableName": TABLE,
            "KeyConditionExpression": "PK = :pk AND begins_with(SK, :prefix)",
            "ExpressionAttributeValues": expression_values,
            "ProjectionExpression": "PK, SK",
            "ConsistentRead": True,
        }
        if token is not None:
            kwargs["ExclusiveStartKey"] = dict(token)
        response = _inspect(
            "dynamodb Query",
            lambda request=kwargs: query_page(**request),
        )
        if clock() >= deadline:
            raise PrerequisiteError(
                "DynamoDB finding-key page returned after the observation deadline"
            )
        if not isinstance(response, Mapping):
            raise PrerequisiteError("finding query must return an object")
        if "Items" not in response:
            raise PrerequisiteError("finding query Items must be a list")
        page = response["Items"]
        if not isinstance(page, list):
            raise PrerequisiteError("finding query Items must be a list")
        for item in page:
            if not isinstance(item, Mapping):
                raise PrerequisiteError("finding query item must be an object")
            items.append(dict(item))
        nxt = response.get("LastEvaluatedKey")
        if nxt is None or nxt == {}:
            return finding_key_identities(items, event_id=event_id, account=account)
        if not isinstance(nxt, Mapping):
            raise PrerequisiteError("finding query continuation key is malformed")
        if set(nxt) != {"PK", "SK"}:
            raise PrerequisiteError("finding query continuation key is malformed")
        token_pk = _typed_s(nxt.get("PK"), label="finding continuation PK")
        token_sk = _typed_s(nxt.get("SK"), label="finding continuation SK")
        if token_pk != pk or not token_sk.startswith(prefix):
            raise PrerequisiteError("finding query continuation key is malformed")
        token_json = canonical_json({"PK": {"S": token_pk}, "SK": {"S": token_sk}})
        if token_json in seen:
            raise PrerequisiteError("finding query continuation key repeated")
        seen.add(token_json)
        token = {"PK": {"S": token_pk}, "SK": {"S": token_sk}}


def evaluate_acceptance(
    *,
    finding: Mapping[str, Any] | None,
    correlation: Mapping[str, Any] | None,
    logs: list[Mapping[str, Any]],
    send: SendResult,
    source: Mapping[str, int],
    dlq: Mapping[str, int],
    dlq_baseline: Mapping[str, int],
) -> None:
    if send.kind != "success" or not send.message_id:
        raise AcceptanceError("acceptance requires a definite SendMessage success")
    if finding is None and correlation is None:
        raise AcceptanceError("neither finding nor correlation is present")
    if finding is None:
        raise AcceptanceError("attribution-only completion does not pass")
    if correlation is None:
        raise AcceptanceError("finding-only completion does not pass")
    finding_assertions(finding)
    correlation_assertions(correlation, send=send)
    log_assertions(logs, message_id=send.message_id)
    if source != {"visible": 0, "in_flight": 0, "delayed": 0}:
        raise AcceptanceError(
            f"source queue did not return to empty: {source}; "
            "approximate counts alone are not proof of acknowledgement"
        )
    if dlq != dlq_baseline:
        raise AcceptanceError("DLQ counts moved from the recorded baseline")


def observe_until(
    *,
    deadline: datetime,
    poll: Callable[[], dict[str, Any]],
    sleep: Callable[[float], None],
    clock: Callable[[], datetime] = _utc_now,
    unexpected: Callable[[dict[str, Any]], str | None] | None = None,
    accept: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    last: dict[str, Any] = {}
    while True:
        now = clock()
        if now >= deadline:
            last["observation"] = "timeout"
            return last
        last = poll()
        now = clock()
        last["observed_at"] = isoformat_z(now)
        if unexpected is not None:
            reason = unexpected(last)
            if reason:
                last["observation"] = "unexpected"
                last["unexpected_reason"] = reason
                return last
        if now >= deadline:
            last["observation"] = "timeout"
            return last
        if "send" not in last:
            remaining = (deadline - now).total_seconds()
            sleep(min(POLL_SECONDS, max(remaining, 0)))
            continue
        try:
            if accept is not None:
                accept(last)
            else:
                evaluate_acceptance(
                    finding=last.get("finding"),
                    correlation=last.get("correlation"),
                    logs=last.get("logs") or [],
                    send=last["send"],
                    source=last["source"],
                    dlq=last["dlq"],
                    dlq_baseline=last["dlq_baseline"],
                )
        except ClockConflictError:
            raise
        except AcceptanceError:
            remaining = (deadline - clock()).total_seconds()
            if remaining <= 0:
                last["observation"] = "timeout"
                return last
            sleep(min(POLL_SECONDS, remaining))
            continue
        last["observation"] = "passed"
        return last


def unexpected_activity(snapshot: Mapping[str, Any]) -> str | None:
    if snapshot.get("correlation_target_present"):
        return "EventBridge correlation-queue target appeared"
    mapping = snapshot.get("mapping_state")
    if mapping not in {None, "Enabled", "Enabling", DISABLED_MAPPING_STATE}:
        return f"unexpected mapping state {mapping!r}"
    if snapshot.get("worker_code_sha256") not in {None, EXPECTED_CODE_SHA256}:
        return "deployed worker CodeSha256 changed"
    return None


def overall_verdict(
    *,
    observation: Mapping[str, Any],
    shutdown: Mapping[str, Any],
) -> str:
    if shutdown.get("status") == "skipped":
        return "blocked"
    if shutdown.get("status") != "passed":
        return "failed_shutdown"
    if observation.get("observation") == "passed":
        return "passed"
    return "failed"


def authorized(env: Mapping[str, str] | None = None) -> bool:
    values = os.environ if env is None else env
    return values.get(AUTHORIZED_ENV) == "1"


def authorized_duplicate(env: Mapping[str, str] | None = None) -> bool:
    values = os.environ if env is None else env
    return values.get(DUPLICATE_AUTHORIZED_ENV) == "1"


def run_terraform(args: list[str]) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        ["terraform", f"-chdir={ROOT / 'infra'}", *args],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "terraform failed"
        raise AcceptanceError(detail)
    return completed


def resolve_sleep(sleep: Callable[[float], None] | None) -> Callable[[float], None]:
    return production_sleep if sleep is None else sleep


def plan_fingerprint(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise PrerequisiteError(f"activation plan is missing: {path}")
    stat = path.stat()
    return {
        "path": str(path.resolve()),
        "sha256": file_sha256(path),
        "size": stat.st_size,
        "mtime_ns": getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1_000_000_000)),
    }


def read_activation_plan_json(path: Path) -> dict[str, Any]:
    try:
        shown = run_terraform(["show", "-json", str(path)])
    except AcceptanceError as exc:
        raise PrerequisiteError(str(exc)) from exc
    try:
        loaded = json.loads(shown.stdout)
    except json.JSONDecodeError as exc:
        raise PrerequisiteError(
            "activation plan JSON from terraform show is invalid"
        ) from exc
    if not isinstance(loaded, dict):
        raise PrerequisiteError("activation plan JSON must be an object")
    return loaded


def validate_exact_activation_plan(
    path: Path,
    *,
    read_plan: Callable[[Path], Mapping[str, Any]],
    fingerprint: Callable[[Path], Mapping[str, Any]],
) -> dict[str, Any]:
    before = fingerprint(path)
    try:
        loaded = read_plan(path)
        if not isinstance(loaded, Mapping):
            raise PrerequisiteError("activation plan JSON must be an object")
        validate_activation_plan(loaded)
    except PrerequisiteError:
        raise
    except PlanValidationError as exc:
        raise PrerequisiteError(str(exc)) from exc
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise PrerequisiteError("activation plan JSON is invalid") from exc
    after = fingerprint(path)
    if dict(after) != dict(before):
        raise PrerequisiteError(
            "activation plan was replaced between validation and apply"
        )
    return dict(before)


def apply_validated_activation(
    path: Path,
    *,
    apply: Callable[[Path], None],
    read_plan: Callable[[Path], Mapping[str, Any]],
    fingerprint: Callable[[Path], Mapping[str, Any]],
) -> None:
    identity = validate_exact_activation_plan(
        path,
        read_plan=read_plan,
        fingerprint=fingerprint,
    )
    current = fingerprint(path)
    if dict(current) != identity:
        raise PrerequisiteError(
            "activation plan was replaced between validation and apply"
        )
    apply(path)


def default_apply_activation(path: Path = REVIEWED_ENABLE_PLAN) -> None:
    apply_validated_activation(
        path,
        apply=lambda plan_path: run_terraform(
            ["apply", "-input=false", str(plan_path)]
        ),
        read_plan=read_activation_plan_json,
        fingerprint=plan_fingerprint,
    )


def default_generate_shutdown(
    *,
    clock: Callable[[], datetime] = _utc_now,
) -> tuple[Path, dict[str, Any]]:
    path = shutdown_plan_path(clock())
    if path.stem in FORBIDDEN_SHUTDOWN_STEMS:
        raise PlanValidationError("refusing to reuse a pre-activation plan as shutdown")
    path.parent.mkdir(parents=True, exist_ok=True)
    run_terraform(
        [
            "plan",
            "-input=false",
            *terraform_flag_args(mapping_only=False),
            f"-out={path}",
        ]
    )
    shown = run_terraform(["show", "-json", str(path)])
    json_path = path.with_suffix(".json")
    json_path.write_text(shown.stdout, encoding="utf-8")
    plan = json.loads(shown.stdout)
    if not isinstance(plan, dict):
        raise PlanValidationError("shutdown plan JSON must be an object")
    return path, plan


def default_generate_enable(
    *,
    clock: Callable[[], datetime] = _utc_now,
) -> tuple[Path, dict[str, Any]]:
    path = duplicate_enable_plan_path(clock())
    require_fresh_duplicate_enable_plan(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    run_terraform(
        [
            "plan",
            "-input=false",
            *terraform_flag_args(mapping_only=True),
            f"-out={path}",
        ]
    )
    shown = run_terraform(["show", "-json", str(path)])
    json_path = path.with_suffix(".json")
    json_path.write_text(shown.stdout, encoding="utf-8")
    plan = json.loads(shown.stdout)
    if not isinstance(plan, dict):
        raise PlanValidationError("activation plan JSON must be an object")
    return path, plan


def default_apply_shutdown(
    path: Path, clients: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Dispatch the validated shutdown binary.

    A confirmed apply command is not proof that the mapping is
    ``Disabled``; ``verify_shutdown_state`` performs that check
    separately from live reads.
    """
    run_terraform(["apply", "-input=false", str(path)])
    return {"outcome": "confirmed", "command": "terraform apply", "plan": str(path)}


def verify_shutdown_state(clients: Mapping[str, Any]) -> dict[str, Any]:
    """Read the live mapping and paginated targets after a shutdown apply."""
    mapping = _inspect(
        "lambda GetEventSourceMapping",
        lambda: clients["lambda"].get_event_source_mapping(UUID=MAPPING_UUID),
    )
    if not isinstance(mapping, Mapping):
        raise ShutdownError("shutdown verification returned a malformed mapping")
    targets = _inspect(
        "events ListTargetsByRule",
        lambda: collect_event_rule_targets(
            clients["events"].list_targets_by_rule,
            rule_name=EVENT_RULE_NAME,
        ),
    )
    return {"mapping_state": mapping.get("State"), "targets": list(targets)}


SHUTDOWN_OP = "apply_shutdown"
UNCERTAIN_APPLY_ERRORS = (
    BotoCoreError,
    OSError,
    TimeoutError,
    subprocess.TimeoutExpired,
)


def classify_shutdown_apply(exc: BaseException) -> str:
    """Definite refusal versus an outcome that cannot be known.

    An uncertain apply is never repeated automatically; the observed
    final state is reported instead.
    """
    if isinstance(exc, (KeyboardInterrupt, SystemExit)):
        return "uncertain"
    if isinstance(exc, ClientError):
        code = (exc.response.get("Error") or {}).get("Code")
        return "failed" if isinstance(code, str) and code else "uncertain"
    if isinstance(exc, UNCERTAIN_APPLY_ERRORS):
        return "uncertain"
    return "failed"


def _journal_quietly(call: Callable[[], Any]) -> str:
    """Best-effort journal write that never masks a shutdown outcome."""
    try:
        call()
    except JournalError:
        return "unavailable"
    return "persisted"


def _observe_final_state(verify: Callable[[], Mapping[str, Any]]) -> dict[str, Any]:
    """Read the final state after a failed or uncertain apply. No re-apply."""
    try:
        observed = verify()
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "unknown",
            "error": type(exc).__name__,
            "message": str(exc),
        }
    mapping_state = observed.get("mapping_state")
    targets = list(observed.get("targets") or [])
    report: dict[str, Any] = {
        "status": "observed",
        "mapping_state": mapping_state,
        "correlation_target_present": any(
            target.get("Arn") == EXPECTED_QUEUE_ARN for target in targets
        ),
    }
    try:
        require_live_inactive(mapping_state, targets)
    except ShutdownError as exc:
        report["inactive"] = False
        report["message"] = str(exc)
    else:
        report["inactive"] = True
    return report


def run_mandatory_shutdown(
    *,
    journal: RunJournal,
    mode: str,
    generate: Callable[[], tuple[Path, Mapping[str, Any]]],
    validate: Callable[[Mapping[str, Any], Path], str],
    apply: Callable[[Path], Any],
    verify: Callable[[], Mapping[str, Any]],
    clock: Callable[[], datetime] = _utc_now,
    read_plan: Callable[[Path], Mapping[str, Any]] | None = None,
    fingerprint: Callable[[Path], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate, validate, journal, apply, and verify a fresh shutdown.

    The write-ahead ``attempting`` entry is persisted before Terraform
    apply is dispatched. If that entry cannot be persisted the shutdown
    is still attempted with the freshly validated plan -- the
    exceptional cleanup path -- but the original journal error is kept,
    no ``attempting`` entry is fabricated, and the run cannot pass.
    """
    prints = fingerprint or plan_fingerprint
    status: dict[str, Any] = {
        "status": "failed",
        "mode": mode,
        "stage": "plan_generation",
        "apply_dispatched": False,
    }
    try:
        path, generated = generate()
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:  # noqa: BLE001
        status["error"] = type(exc).__name__
        status["message"] = str(exc)
        return status

    status["plan"] = str(path)
    status["stage"] = "plan_validation"
    try:
        identity = dict(prints(path))
        loaded = generated if read_plan is None else read_plan(path)
        if not isinstance(loaded, Mapping):
            raise ShutdownError("shutdown plan JSON must be an object")
        classification = validate(loaded, path)
        if read_plan is not None and validate(generated, path) != classification:
            raise ShutdownError(
                "shutdown plan binary and generated JSON disagree"
            )
        if dict(prints(path)) != identity:
            raise ShutdownError(
                "shutdown plan was replaced between validation and apply"
            )
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:  # noqa: BLE001
        status["error"] = type(exc).__name__
        status["message"] = str(exc)
        return status

    status["plan_sha256"] = identity.get("sha256")
    status["validation"] = classification
    status["stage"] = "journal_attempt"
    attempted_at = isoformat_z(clock())
    status["attempted_at"] = attempted_at
    index: int | None = None
    try:
        index = journal.begin(
            {
                "op": SHUTDOWN_OP,
                "mode": mode,
                "plan": str(path),
                "plan_sha256": identity.get("sha256"),
                "validation": classification,
                "attempted_at": attempted_at,
                "generated": True,
            }
        )
        status["write_ahead_evidence"] = {"persisted": True}
    except JournalError as exc:
        # Never fabricate a persisted attempting entry. Mandatory
        # cleanup still runs with the freshly validated plan.
        status["write_ahead_evidence"] = {
            "persisted": False,
            "error": type(exc).__name__,
            "message": str(exc),
        }
        status["cleanup_path"] = "exceptional"

    status["stage"] = "apply"
    try:
        applied = apply(path)
    except BaseException as exc:  # noqa: BLE001
        outcome = classify_shutdown_apply(exc)
        status["apply_dispatched"] = True
        status["apply_outcome"] = outcome
        status["error"] = type(exc).__name__
        status["message"] = str(exc)
        if index is not None:
            _journal_quietly(
                lambda: journal.complete(
                    index,
                    {
                        "status": outcome,
                        "apply_outcome": outcome,
                        "error": type(exc).__name__,
                        "reapplied": False,
                    },
                )
            )
        status["verification"] = _observe_final_state(verify)
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        return status

    status["apply_dispatched"] = True
    status["apply_outcome"] = "confirmed"
    status["apply_result"] = (
        dict(applied) if isinstance(applied, Mapping) else {"outcome": "confirmed"}
    )
    apply_record_persisted = True
    if index is not None:
        apply_record_persisted = (
            _journal_quietly(
                lambda: journal.complete(
                    index,
                    {
                        "status": "applied",
                        "apply_outcome": "confirmed",
                        "apply_result": status["apply_result"],
                        "reapplied": False,
                    },
                )
            )
            == "persisted"
        )

    status["stage"] = "verification"
    try:
        observed = verify()
        if not isinstance(observed, Mapping):
            raise ShutdownError("shutdown verification returned a malformed result")
        mapping_state = observed.get("mapping_state")
        targets = list(observed.get("targets") or [])
        require_live_inactive(mapping_state, targets)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:  # noqa: BLE001
        status["error"] = type(exc).__name__
        status["message"] = str(exc)
        status["verification"] = {
            "status": "failed",
            "error": type(exc).__name__,
            "message": str(exc),
        }
        if index is not None:
            _journal_quietly(
                lambda: journal.complete(index, {"verification": status["verification"]})
            )
        return status

    verification = {
        "status": "passed",
        "mapping_state": mapping_state,
        "correlation_target_present": False,
        "source": "live read after apply",
    }
    status["verification"] = verification
    status["mapping_state"] = mapping_state
    verification_persisted = True
    if index is not None:
        verification_persisted = (
            _journal_quietly(
                lambda: journal.complete(index, {"verification": verification})
            )
            == "persisted"
        )
    if status["write_ahead_evidence"].get("persisted") is not True:
        status["reason"] = "write_ahead_evidence_unavailable"
        status["stage"] = "complete"
        return status
    if not apply_record_persisted or not verification_persisted:
        status["reason"] = "shutdown_result_evidence_unavailable"
        status["stage"] = "complete"
        return status
    status["status"] = "passed"
    status["stage"] = "complete"
    return status


def persist_final_verdict(
    *,
    journal: RunJournal,
    observation: Mapping[str, Any],
    shutdown_status: dict[str, Any],
) -> None:
    """Persist the shutdown result and the final acceptance verdict.

    A failed shutdown-result persistence is already reflected in
    ``shutdown_status`` (its status never becomes ``passed``), so the
    verdict below cannot pass. If the verdict itself cannot be persisted
    while the run would otherwise pass, acceptance is marked failed and
    the run must not exit zero. The confirmed apply outcome and observed
    final state are preserved; no apply is repeated and no message is
    resent to compensate for the journal failure.
    """
    verdict = overall_verdict(
        observation=observation,
        shutdown=shutdown_status,
    )
    journal.data["shutdown"] = shutdown_status
    journal.data["acceptance"] = verdict
    try:
        journal.persist()
    except JournalError as exc:
        if verdict == "passed":
            journal.data["acceptance"] = "failed"
            journal.data["verdict_persistence"] = {
                "persisted": False,
                "error": type(exc).__name__,
                "message": str(exc),
            }
            try:
                journal.persist()
            except JournalError:
                pass
            raise ShutdownError(
                "final verdict could not be persisted; "
                "overall acceptance cannot pass"
            )


def persist_observation_deadline(
    journal: RunJournal,
    *,
    send: SendResult,
    window: timedelta,
    mode: str,
) -> datetime:
    """Derive the observation deadline once and persist it before polling.

    The deadline is the send attempt plus the scenario window. It is
    never reset or extended; polls, pagination, and acceptance share it.
    A journal failure here stops observation without resending.
    """
    started = parse_aware_instant(send.attempted_at, field="attempted_at")
    deadline = started + window
    journal.data["observation_deadline"] = {
        "mode": mode,
        "send_attempted_at": isoformat_z(started),
        "window_seconds": int(window.total_seconds()),
        "window_minutes": window.total_seconds() / 60,
        "deadline": isoformat_z(deadline),
        "derived_from": "send attempt plus the scenario observation window",
        "extended": False,
    }
    journal.persist()
    return deadline


def _inspect(label: str, call: Callable[[], Any]) -> Any:
    try:
        return call()
    except PrerequisiteError:
        raise
    except (
        ClientError,
        BotoCoreError,
        PlanValidationError,
        TypeError,
        ValueError,
        KeyError,
        OSError,
    ) as exc:
        raise PrerequisiteError(f"{label} is inaccessible or malformed") from exc


GLOBAL_SCOPE_REGIONS = {"iam": "aws-global"}


def require_client_region(client: Any, *, label: str) -> None:
    region = getattr(getattr(client, "meta", None), "region_name", None)
    if isinstance(region, str) and region not in {
        REGION,
        GLOBAL_SCOPE_REGIONS.get(label),
    }:
        raise PrerequisiteError(f"{label} must use region {REGION}")


def _get_item(client: Any, key: Mapping[str, str]) -> dict[str, Any] | None:
    require_client_region(client, label="dynamodb")
    response = _inspect(
        "dynamodb GetItem",
        lambda: client.get_item(
            TableName=TABLE,
            Key=dynamodb_key(key),
            ConsistentRead=True,
        ),
    )
    if not isinstance(response, Mapping):
        raise PrerequisiteError("dynamodb GetItem returned a malformed result")
    item = response.get("Item")
    if item is None:
        return None
    if not isinstance(item, dict):
        raise PrerequisiteError("dynamodb Item is malformed")
    return item


def terraform_workspace_name() -> str:
    try:
        shown = run_terraform(["workspace", "show"])
    except AcceptanceError as exc:
        raise PrerequisiteError(str(exc)) from exc
    name = shown.stdout.strip()
    if not name:
        raise PrerequisiteError("terraform workspace name is missing")
    return name


def regional_clients() -> dict[str, Any]:
    import boto3

    session = boto3.session.Session(region_name=REGION)
    names = ("sts", "lambda", "events", "sqs", "dynamodb", "logs", "s3")
    return {
        name: session.client(name, region_name=REGION, config=NO_RETRY)
        for name in names
    }


def inspect_caller(clients: Mapping[str, Any], workspace: Callable[[], str]) -> None:
    sts = clients.get("sts")
    if sts is None:
        raise PrerequisiteError("sts client is required")
    require_client_region(sts, label="sts")
    identity = _inspect("sts GetCallerIdentity", sts.get_caller_identity)
    if not isinstance(identity, Mapping) or identity.get("Account") != ACCOUNT:
        raise PrerequisiteError("caller account must be 623242866475")
    name = _inspect("terraform workspace", workspace)
    if name != EXPECTED_WORKSPACE:
        raise PrerequisiteError(
            f"terraform workspace must be {EXPECTED_WORKSPACE}, got {name!r}"
        )


def inspect_mapping_payload(
    mapping: Mapping[str, Any], *, expected_state: str
) -> dict[str, Any]:
    if mapping.get("UUID") not in {None, MAPPING_UUID}:
        raise PrerequisiteError("mapping uuid does not match the reviewed mapping")
    if mapping.get("State") != expected_state:
        raise PrerequisiteError(
            f"mapping state must be exactly {expected_state}, got {mapping.get('State')!r}"
        )
    if mapping.get("EventSourceArn") != EXPECTED_QUEUE_ARN:
        raise PrerequisiteError("mapping event source is not the correlation queue")
    function = mapping.get("FunctionArn")
    if function not in {None, EXPECTED_FUNCTION_ARN, WORKER_NAME}:
        raise PrerequisiteError("mapping function does not match the correlation worker")
    return dict(mapping)


def inspect_mapping(clients: Mapping[str, Any], *, expected_state: str) -> dict[str, Any]:
    client = clients.get("lambda")
    if client is None:
        raise PrerequisiteError("lambda client is required")
    require_client_region(client, label="lambda")
    mapping = _inspect(
        "lambda GetEventSourceMapping",
        lambda: client.get_event_source_mapping(UUID=MAPPING_UUID),
    )
    if not isinstance(mapping, Mapping):
        raise PrerequisiteError("mapping inspection returned a malformed result")
    return inspect_mapping_payload(mapping, expected_state=expected_state)


def inspect_targets(clients: Mapping[str, Any]) -> list[dict[str, Any]]:
    events = clients.get("events")
    if events is None:
        raise PrerequisiteError("events client is required")
    require_client_region(events, label="events")
    targets = _inspect(
        "events ListTargetsByRule",
        lambda: collect_event_rule_targets(
            events.list_targets_by_rule,
            rule_name=EVENT_RULE_NAME,
        ),
    )
    processing = [
        target.get("Arn")
        for target in targets
        if isinstance(target, Mapping) and target.get("Arn") == EXPECTED_QUEUE_ARN
    ]
    if processing:
        raise PrerequisiteError("EventBridge correlation-queue target is present")
    return list(targets)


def inspect_worker(clients: Mapping[str, Any]) -> dict[str, Any]:
    client = clients.get("lambda")
    if client is None:
        raise PrerequisiteError("lambda client is required")
    require_client_region(client, label="lambda")
    worker = _inspect(
        "lambda GetFunctionConfiguration",
        lambda: client.get_function_configuration(FunctionName=WORKER_NAME),
    )
    if not isinstance(worker, Mapping):
        raise PrerequisiteError("worker inspection returned a malformed result")
    if worker.get("State") != "Active":
        raise PrerequisiteError(f"worker State must be Active, got {worker.get('State')!r}")
    if worker.get("LastUpdateStatus") != "Successful":
        raise PrerequisiteError("worker LastUpdateStatus must be Successful")
    if worker.get("CodeSha256") != EXPECTED_CODE_SHA256:
        raise PrerequisiteError("worker CodeSha256 does not match the reviewed package")
    environment = worker.get("Environment")
    variables = environment.get("Variables") if isinstance(environment, Mapping) else None
    if not isinstance(variables, Mapping):
        raise PrerequisiteError("worker environment is missing")
    if variables.get("VAUTYN_POLICY_PROCESSING") != EXPECTED_POLICY_MODE:
        raise PrerequisiteError("worker policy processing is not required")
    if variables.get("VAUTYN_BOUNDARY_PATH") != EXPECTED_BOUNDARY_PATH:
        raise PrerequisiteError("worker boundary path does not match the packaged file")
    return dict(worker)


def inspect_queues(
    clients: Mapping[str, Any],
) -> tuple[dict[str, int], dict[str, int]]:
    sqs = clients.get("sqs")
    if sqs is None:
        raise PrerequisiteError("sqs client is required")
    require_client_region(sqs, label="sqs")

    def _counts(url: str, label: str) -> dict[str, int]:
        response = _inspect(
            f"{label} GetQueueAttributes",
            lambda: sqs.get_queue_attributes(
                QueueUrl=url,
                AttributeNames=list(QUEUE_COUNT_NAMES),
            ),
        )
        if not isinstance(response, Mapping):
            raise PrerequisiteError(
                f"{label} GetQueueAttributes returned a malformed result"
            )
        return require_queue_counts(response.get("Attributes"), label=label)

    source = _counts(SOURCE_QUEUE_URL, "source")
    dlq = _counts(DLQ_URL, "dlq")
    if source != EMPTY_QUEUE:
        raise PrerequisiteError(
            f"source queue must be empty before activation, got {source}"
        )
    if dlq != REVIEWED_DLQ_BASELINE:
        raise PrerequisiteError(
            f"DLQ must match the reviewed 2/0/0 baseline, got {dlq}"
        )
    return source, dlq


def inspect_evidence(
    clients: Mapping[str, Any],
    *,
    span_key: Mapping[str, str] | None = None,
    evidence: Mapping[str, Any] | None = None,
    session: str | None = None,
    span: str | None = None,
) -> dict[str, Any]:
    ddb = clients.get("dynamodb")
    s3 = clients.get("s3")
    if ddb is None:
        raise PrerequisiteError("dynamodb client is required")
    if s3 is None:
        raise PrerequisiteError("s3 client is required")
    require_client_region(s3, label="s3")
    resolved_span_key = dict(span_key or SPAN_KEY)
    resolved_evidence = dict(evidence or EVIDENCE)
    expected_session = session or SESSION
    expected_span = span or SPAN
    item = _get_item(ddb, resolved_span_key)
    if item is None:
        raise PrerequisiteError("expected span projection is missing")
    if item.get("span_id", {}).get("S") != expected_span:
        raise PrerequisiteError("span_id does not match the prepared identity")
    if item.get("session_id", {}).get("S") != expected_session:
        raise PrerequisiteError("span session_id does not match the prepared identity")
    if item.get("raw_s3_key", {}).get("S") != resolved_evidence["raw_s3_key"]:
        raise PrerequisiteError("span S3 key does not match the prepared evidence")
    if item.get("raw_s3_version_id", {}).get("S") != resolved_evidence["raw_s3_version_id"]:
        raise PrerequisiteError("span S3 version does not match the prepared evidence")
    head = _inspect(
        "s3 HeadObject",
        lambda: s3.head_object(
            Bucket=resolved_evidence["bucket"],
            Key=resolved_evidence["raw_s3_key"],
            VersionId=resolved_evidence["raw_s3_version_id"],
        ),
    )
    if not isinstance(head, Mapping) or head.get("VersionId") != resolved_evidence[
        "raw_s3_version_id"
    ]:
        raise PrerequisiteError("S3 evidence version does not match the prepared identity")
    return {"span": item, "s3_version": head.get("VersionId")}


def inspect_live(
    clients: Mapping[str, Any],
    *,
    workspace: Callable[[], str],
    mapping_state: str,
) -> dict[str, Any]:
    inspect_caller(clients, workspace)
    mapping = inspect_mapping(clients, expected_state=mapping_state)
    targets = inspect_targets(clients)
    worker = inspect_worker(clients)
    source, dlq = inspect_queues(clients)
    ddb = clients.get("dynamodb")
    if ddb is None:
        raise PrerequisiteError("dynamodb client is required")
    existing = existing_record_baseline(
        {
            "finding": _get_item(ddb, FINDING_KEY),
            "correlation": _get_item(ddb, CORRELATION_KEY),
        }
    )
    require_first_processing(existing)
    evidence = inspect_evidence(clients)
    return {
        "mapping": mapping,
        "targets": targets,
        "worker": worker,
        "source": source,
        "dlq": dlq,
        "existing_records": existing,
        "evidence": evidence,
    }


def inspect_duplicate_live(
    clients: Mapping[str, Any],
    *,
    workspace: Callable[[], str],
    mapping_state: str,
    deadline: datetime,
    clock: Callable[[], datetime] = _utc_now,
) -> dict[str, Any]:
    inspect_caller(clients, workspace)
    mapping = inspect_mapping(clients, expected_state=mapping_state)
    targets = inspect_targets(clients)
    worker = inspect_worker(clients)
    source, dlq = inspect_queues(clients)
    ddb = clients.get("dynamodb")
    if ddb is None:
        raise PrerequisiteError("dynamodb client is required")
    finding = _get_item(ddb, FINDING_KEY)
    correlation = _get_item(ddb, CORRELATION_KEY)
    finding_keys = collect_finding_keys(
        ddb.query,
        deadline=deadline,
        clock=clock,
    )
    evidence = inspect_evidence(clients)
    baseline = validate_duplicate_baseline(finding, correlation, finding_keys)
    return {
        "mapping": mapping,
        "targets": targets,
        "worker": worker,
        "source": source,
        "dlq": dlq,
        "finding": finding,
        "correlation": correlation,
        "finding_keys": finding_keys,
        "baseline": baseline,
        "evidence": evidence,
        "existing_records": existing_record_baseline(
            {"finding": finding, "correlation": correlation}
        ),
    }


def wait_for_mapping_state(
    get_mapping: Callable[[], Any],
    *,
    expected: str,
    deadline: datetime,
    sleep: Callable[[float], None],
    clock: Callable[[], datetime],
) -> Mapping[str, Any]:
    last_state: Any = None
    while True:
        remaining = (deadline - clock()).total_seconds()
        if remaining <= 0:
            raise PrerequisiteError(
                f"mapping did not become exactly {expected} before the "
                f"transition deadline; last state {last_state!r}"
            )
        mapping = _inspect("lambda GetEventSourceMapping", get_mapping)
        if not isinstance(mapping, Mapping):
            raise PrerequisiteError("mapping inspection returned a malformed result")
        last_state = mapping.get("State")
        if last_state == expected:
            return inspect_mapping_payload(mapping, expected_state=expected)
        if last_state not in {
            DISABLED_MAPPING_STATE,
            ENABLED_MAPPING_STATE,
            "Enabling",
            "Disabling",
        }:
            raise PrerequisiteError(f"unexpected mapping state {last_state!r}")
        remaining = (deadline - clock()).total_seconds()
        if remaining <= 0:
            raise PrerequisiteError(
                f"mapping did not become exactly {expected}; last state {last_state!r}"
            )
        sleep(min(MAPPING_POLL_SECONDS, remaining))


def execute(
    *,
    env: Mapping[str, str] | None = None,
    journal_dir: Path = JOURNAL_DIR,
    envelope_path: Path = ENVELOPE_PATH,
    plan_path: Path = REVIEWED_ENABLE_PLAN,
    clients: Mapping[str, Any] | None = None,
    apply_activation: Callable[[Path], None] | None = None,
    apply_shutdown: Callable[[Path], Mapping[str, Any]] | None = None,
    generate_shutdown: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    read_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    read_shutdown_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    fingerprint: Callable[[Path], Mapping[str, Any]] | None = None,
    workspace: Callable[[], str] | None = None,
    clock: Callable[[], datetime] = _utc_now,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    if not authorized(env):
        fail(f"{AUTHORIZED_ENV}=1 is required for --execute")
    sleeper = resolve_sleep(sleep)
    body = load_preserved_envelope(envelope_path)
    run_id = clock().strftime("%Y%m%dT%H%M%SZ")
    journal = RunJournal.create_exclusive(
        journal_dir,
        run_id,
        {
            "part": "4.4",
            "run_kind": IDENTITY["kind"],
            "run_id": run_id,
            "account": ACCOUNT,
            "region": REGION,
            "envelope_sha256": ENVELOPE_SHA256,
        },
    )
    limiter = SendLimiter()
    shutdown_status: dict[str, Any] = {"status": "not_started"}
    observation: dict[str, Any] = {}
    send: SendResult | None = None
    activation_attempted = False
    live_clients = clients if clients is not None else regional_clients()
    read_plan = read_plan_json or read_activation_plan_json
    read_shutdown_plan = read_shutdown_plan_json or read_activation_plan_json
    prints = fingerprint or plan_fingerprint
    workspace_fn = workspace or terraform_workspace_name
    apply_fn = apply_activation or (
        lambda path: run_terraform(["apply", "-input=false", str(path)])
    )

    def _shutdown() -> None:
        nonlocal shutdown_status
        produce = generate_shutdown or (lambda: default_generate_shutdown(clock=clock))
        consume = apply_shutdown or (lambda path: default_apply_shutdown(path))
        shutdown_status = run_mandatory_shutdown(
            journal=journal,
            mode="part4.4",
            generate=produce,
            validate=lambda plan, path: validate_shutdown_plan(plan, path=path),
            apply=consume,
            verify=lambda: verify_shutdown_state(live_clients),
            clock=clock,
            read_plan=read_shutdown_plan,
            fingerprint=prints,
        )

    def _apply(path: Path) -> None:
        nonlocal activation_attempted
        activation_attempted = True
        apply_fn(path)

    try:
        snapshot = inspect_live(
            live_clients,
            workspace=workspace_fn,
            mapping_state=DISABLED_MAPPING_STATE,
        )
        journal.data["existing_records"] = snapshot["existing_records"]
        journal.data["source_baseline"] = snapshot["source"]
        journal.data["dlq_baseline"] = snapshot["dlq"]
        journal.persist()
        index = journal.begin(
            {"op": "apply_activation", "plan": str(plan_path)}
        )
        apply_validated_activation(
            plan_path,
            apply=_apply,
            read_plan=read_plan,
            fingerprint=prints,
        )
        journal.complete(index, {"status": "applied"})
        wait_for_mapping_state(
            lambda: live_clients["lambda"].get_event_source_mapping(
                UUID=MAPPING_UUID
            ),
            expected=ENABLED_MAPPING_STATE,
            deadline=clock() + MAPPING_TRANSITION_WINDOW,
            sleep=sleeper,
            clock=clock,
        )
        inspect_targets(live_clients)
        inspect_worker(live_clients)
        send = send_preserved_envelope(
            journal=journal,
            limiter=limiter,
            send_message=live_clients["sqs"].send_message,
            body=body,
            clock=clock,
        )
        journal.data["send"] = {
            "kind": send.kind,
            "message_id": send.message_id,
            "attempted_at": send.attempted_at,
            "envelope_sha256": send.envelope_sha256,
        }
        journal.persist()
        if send.kind != "success":
            raise AcceptanceError(f"SendMessage was {send.kind}; not retrying")
        if not send.message_id:
            raise AcceptanceError("SendMessage success is missing MessageId")
        message_id = send.message_id
        start_time_ms = send_attempt_start_ms(send.attempted_at)
        deadline = persist_observation_deadline(
            journal, send=send, window=OBSERVATION_WINDOW, mode="part4.4"
        )

        def poll() -> dict[str, Any]:
            source = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=SOURCE_QUEUE_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="source",
            )
            dlq = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=DLQ_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="dlq",
            )
            require_client_region(live_clients["logs"], label="logs")
            logs = collect_worker_log_events(
                live_clients["logs"].filter_log_events,
                log_group_name=WORKER_LOG_GROUP,
                message_id=message_id,
                start_time_ms=start_time_ms,
                deadline=deadline,
                clock=clock,
            )
            mapping = live_clients["lambda"].get_event_source_mapping(
                UUID=MAPPING_UUID
            )
            targets = collect_event_rule_targets(
                live_clients["events"].list_targets_by_rule,
                rule_name=EVENT_RULE_NAME,
            )
            worker = live_clients["lambda"].get_function_configuration(
                FunctionName=WORKER_NAME
            )
            return {
                "send": send,
                "finding": _get_item(live_clients["dynamodb"], FINDING_KEY),
                "correlation": _get_item(live_clients["dynamodb"], CORRELATION_KEY),
                "logs": logs,
                "source": source,
                "dlq": dlq,
                "dlq_baseline": journal.data.get("dlq_baseline")
                or REVIEWED_DLQ_BASELINE,
                "mapping_state": mapping.get("State"),
                "correlation_target_present": any(
                    target.get("Arn") == EXPECTED_QUEUE_ARN for target in targets
                ),
                "worker_code_sha256": worker.get("CodeSha256"),
            }

        observation = observe_until(
            deadline=deadline,
            poll=poll,
            sleep=sleeper,
            clock=clock,
            unexpected=unexpected_activity,
        )
        journal.data["observation"] = {
            "status": observation.get("observation"),
            "unexpected_reason": observation.get("unexpected_reason"),
        }
        journal.persist()
        if observation.get("observation") != "passed":
            raise AcceptanceError(
                observation.get("unexpected_reason")
                or observation.get("observation")
                or "observation failed"
            )
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        journal.data["error"] = type(exc).__name__
        try:
            journal.persist()
        except JournalError:
            pass
        raise
    finally:
        if activation_attempted:
            try:
                _shutdown()
            except Exception as exc:  # noqa: BLE001
                shutdown_status = {
                    "status": "failed",
                    "error": type(exc).__name__,
                    "message": str(exc),
                }
        elif shutdown_status.get("status") == "not_started":
            shutdown_status = {
                "status": "skipped",
                "reason": "activation_not_attempted",
            }
        persist_final_verdict(
            journal=journal,
            observation=observation,
            shutdown_status=shutdown_status,
        )
    if activation_attempted and shutdown_status.get("status") != "passed":
        raise ShutdownError("shutdown failed; overall acceptance cannot pass")
    return journal.data


def execute_duplicate_delivery(
    *,
    env: Mapping[str, str] | None = None,
    journal_dir: Path = JOURNAL_DIR,
    envelope_path: Path = ENVELOPE_PATH,
    clients: Mapping[str, Any] | None = None,
    apply_activation: Callable[[Path], None] | None = None,
    apply_shutdown: Callable[[Path], Mapping[str, Any]] | None = None,
    generate_activation: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    generate_shutdown: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    read_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    read_shutdown_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    fingerprint: Callable[[Path], Mapping[str, Any]] | None = None,
    workspace: Callable[[], str] | None = None,
    clock: Callable[[], datetime] = _utc_now,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    if not authorized_duplicate(env):
        fail(f"{DUPLICATE_AUTHORIZED_ENV}=1 is required for --duplicate-delivery --execute")
    sleeper = resolve_sleep(sleep)
    body = load_preserved_envelope(envelope_path)
    run_id = clock().strftime("%Y%m%dT%H%M%SZ")
    journal = RunJournal.create_exclusive(
        journal_dir,
        run_id,
        {
            "part": "6.1",
            "case": "F",
            "run_kind": DUPLICATE_KIND,
            "run_id": run_id,
            "account": ACCOUNT,
            "region": REGION,
            "envelope_sha256": ENVELOPE_SHA256,
            "authorized_env": DUPLICATE_AUTHORIZED_ENV,
        },
        name=duplicate_journal_name(run_id),
    )
    limiter = SendLimiter()
    shutdown_status: dict[str, Any] = {"status": "not_started"}
    observation: dict[str, Any] = {}
    send: SendResult | None = None
    activation_attempted = False
    live_clients = clients if clients is not None else regional_clients()
    read_plan = read_plan_json or read_activation_plan_json
    prints = fingerprint or plan_fingerprint
    workspace_fn = workspace or terraform_workspace_name
    apply_fn = apply_activation or (
        lambda path: run_terraform(["apply", "-input=false", str(path)])
    )
    produce_enable = generate_activation or (
        lambda: default_generate_enable(clock=clock)
    )
    read_shutdown_plan = read_shutdown_plan_json or read_activation_plan_json

    def _shutdown() -> None:
        nonlocal shutdown_status
        produce = generate_shutdown or (lambda: default_generate_shutdown(clock=clock))
        consume = apply_shutdown or (lambda path: default_apply_shutdown(path))
        shutdown_status = run_mandatory_shutdown(
            journal=journal,
            mode="case-f-duplicate-delivery",
            generate=produce,
            validate=lambda plan, path: validate_shutdown_plan(plan, path=path),
            apply=consume,
            verify=lambda: verify_shutdown_state(live_clients),
            clock=clock,
            read_plan=read_shutdown_plan,
            fingerprint=prints,
        )

    def _apply(path: Path) -> None:
        nonlocal activation_attempted
        activation_attempted = True
        apply_fn(path)

    try:
        snapshot = inspect_duplicate_live(
            live_clients,
            workspace=workspace_fn,
            mapping_state=DISABLED_MAPPING_STATE,
            deadline=clock() + DUPLICATE_OBSERVATION_WINDOW,
            clock=clock,
        )
        baseline = snapshot["baseline"]
        journal.data["existing_records"] = snapshot["existing_records"]
        journal.data["source_baseline"] = snapshot["source"]
        journal.data["dlq_baseline"] = snapshot["dlq"]
        journal.data["duplicate_baseline"] = baseline
        journal.persist()
        plan_path, generated_plan = produce_enable()
        require_fresh_duplicate_enable_plan(plan_path)
        try:
            validate_activation_plan(generated_plan)
        except PlanValidationError as exc:
            raise PrerequisiteError(str(exc)) from exc
        index = journal.begin(
            {"op": "apply_activation", "plan": str(plan_path), "generated": True}
        )
        apply_validated_activation(
            plan_path,
            apply=_apply,
            read_plan=read_plan,
            fingerprint=prints,
        )
        journal.complete(index, {"status": "applied"})
        wait_for_mapping_state(
            lambda: live_clients["lambda"].get_event_source_mapping(
                UUID=MAPPING_UUID
            ),
            expected=ENABLED_MAPPING_STATE,
            deadline=clock() + MAPPING_TRANSITION_WINDOW,
            sleep=sleeper,
            clock=clock,
        )
        inspect_targets(live_clients)
        inspect_worker(live_clients)
        send = send_preserved_envelope(
            journal=journal,
            limiter=limiter,
            send_message=live_clients["sqs"].send_message,
            body=body,
            clock=clock,
        )
        journal.data["send"] = {
            "kind": send.kind,
            "message_id": send.message_id,
            "attempted_at": send.attempted_at,
            "envelope_sha256": send.envelope_sha256,
        }
        journal.persist()
        if send.kind != "success":
            raise AcceptanceError(f"SendMessage was {send.kind}; not retrying")
        if not send.message_id:
            raise AcceptanceError("SendMessage success is missing MessageId")
        message_id = send.message_id
        start_time_ms = send_attempt_start_ms(send.attempted_at)
        deadline = persist_observation_deadline(
            journal,
            send=send,
            window=DUPLICATE_OBSERVATION_WINDOW,
            mode="case-f-duplicate-delivery",
        )

        def poll() -> dict[str, Any]:
            source = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=SOURCE_QUEUE_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="source",
            )
            dlq = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=DLQ_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="dlq",
            )
            require_client_region(live_clients["logs"], label="logs")
            logs = collect_worker_log_events(
                live_clients["logs"].filter_log_events,
                log_group_name=WORKER_LOG_GROUP,
                message_id=message_id,
                start_time_ms=start_time_ms,
                deadline=deadline,
                clock=clock,
            )
            finding_keys = collect_finding_keys(
                live_clients["dynamodb"].query,
                deadline=deadline,
                clock=clock,
            )
            mapping = live_clients["lambda"].get_event_source_mapping(
                UUID=MAPPING_UUID
            )
            targets = collect_event_rule_targets(
                live_clients["events"].list_targets_by_rule,
                rule_name=EVENT_RULE_NAME,
            )
            worker = live_clients["lambda"].get_function_configuration(
                FunctionName=WORKER_NAME
            )
            return {
                "send": send,
                "finding": _get_item(live_clients["dynamodb"], FINDING_KEY),
                "correlation": _get_item(live_clients["dynamodb"], CORRELATION_KEY),
                "finding_keys": finding_keys,
                "logs": logs,
                "source": source,
                "dlq": dlq,
                "dlq_baseline": journal.data.get("dlq_baseline")
                or REVIEWED_DLQ_BASELINE,
                "mapping_state": mapping.get("State"),
                "correlation_target_present": any(
                    target.get("Arn") == EXPECTED_QUEUE_ARN for target in targets
                ),
                "worker_code_sha256": worker.get("CodeSha256"),
            }

        def accept(snapshot: dict[str, Any]) -> None:
            evaluate_duplicate_acceptance(
                finding=snapshot.get("finding"),
                correlation=snapshot.get("correlation"),
                finding_keys=snapshot.get("finding_keys") or [],
                logs=snapshot.get("logs") or [],
                send=snapshot["send"],
                source=snapshot["source"],
                dlq=snapshot["dlq"],
                dlq_baseline=snapshot["dlq_baseline"],
                baseline=baseline,
            )

        observation = observe_until(
            deadline=deadline,
            poll=poll,
            sleep=sleeper,
            clock=clock,
            unexpected=unexpected_activity,
            accept=accept,
        )
        journal.data["observation"] = {
            "status": observation.get("observation"),
            "unexpected_reason": observation.get("unexpected_reason"),
        }
        journal.persist()
        if observation.get("observation") != "passed":
            raise AcceptanceError(
                observation.get("unexpected_reason")
                or observation.get("observation")
                or "observation failed"
            )
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        journal.data["error"] = type(exc).__name__
        try:
            journal.persist()
        except JournalError:
            pass
        raise
    finally:
        if activation_attempted:
            try:
                _shutdown()
            except Exception as exc:  # noqa: BLE001
                shutdown_status = {
                    "status": "failed",
                    "error": type(exc).__name__,
                    "message": str(exc),
                }
        elif shutdown_status.get("status") == "not_started":
            shutdown_status = {
                "status": "skipped",
                "reason": "activation_not_attempted",
            }
        persist_final_verdict(
            journal=journal,
            observation=observation,
            shutdown_status=shutdown_status,
        )
    if activation_attempted and shutdown_status.get("status") != "passed":
        raise ShutdownError("shutdown failed; overall acceptance cannot pass")
    return journal.data


def authorized_missing_finding(env: Mapping[str, str] | None = None) -> bool:
    values = os.environ if env is None else env
    return values.get(MISSING_FINDING_AUTHORIZED_ENV) == "1"


def missing_finding_spec(identity: Mapping[str, Any] | None = None) -> dict[str, Any]:
    return dict(identity or MISSING_FINDING_IDENTITY)


def missing_finding_review_plan() -> dict[str, Any]:
    spec = missing_finding_spec()
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "live_execute_blocked": spec.get("envelope_recovered") is not True,
        "part": "6.1",
        "case": "C",
        "run_kind": MISSING_FINDING_KIND,
        "authorized_env": MISSING_FINDING_AUTHORIZED_ENV,
        "must_not_reuse_env": spec.get("must_not_reuse_env"),
        "account": spec["account"],
        "region": spec["region"],
        "envelope_recovered": spec.get("envelope_recovered"),
        "envelope_blocker": spec.get("envelope_blocker"),
        "future_command": spec.get("future_command"),
        "envelope": {
            "path": str(ROOT / spec["envelope_path"]),
            "bytes": spec.get("envelope_bytes"),
            "sha256": spec.get("envelope_sha256"),
            "event_id": spec["event_id"],
            "session_id": spec["session_id"],
            "span_id": spec["span_id"],
            "request_parameters": None,
            "error_code": spec["error_code"],
            "reconstructed_from_lookup_events": False,
        },
        "activation": {
            "generate_fresh_mapping_only_enable_at_runtime": True,
            "do_not_reuse_part44_enable_plan": str(REVIEWED_ENABLE_PLAN),
            "validate_before_apply": (
                "terraform show -json of the exact generated binary, then "
                "validate_activation_plan including required policy configuration"
            ),
            "expected_action": (
                "in-place enabled=false → true on mapping "
                f"{MAPPING_UUID}; no EventBridge SQS target, worker, IAM, or UI changes"
            ),
            "apply_only_the_validated_binary": True,
        },
        "live_prerequisites": {
            "account": spec["account"],
            "region": spec["region"],
            "workspace": EXPECTED_WORKSPACE,
            "mapping_before": DISABLED_MAPPING_STATE,
            "mapping_after": ENABLED_MAPPING_STATE,
            "source_queue": EMPTY_QUEUE,
            "dlq": REVIEWED_DLQ_BASELINE,
            "finding": "absent",
            "correlation": "complete terminal no_match already present",
            "original_first_received_at": MISSING_FINDING_FIRST_RECEIVED_AT,
            "original_retry_deadline": MISSING_FINDING_RETRY_DEADLINE,
            "original_correlated_at": MISSING_FINDING_CORRELATED_AT,
            "missing_or_malformed_results_block": True,
        },
        "future_writes": {
            "generate_fresh_activation_plan": 1,
            "apply_validated_activation": 1,
            "sqs_send_message": MAX_SEND_ATTEMPTS,
            "apply_fresh_shutdown": 1,
            "retries": "total_max_attempts=1; no automatic resend",
        },
        "observation": {
            "window_minutes": 5,
            "begins_at": "send attempt",
            "does_not_reset_attribution_retry_clock": True,
        },
        "shutdown": {
            "generate_after_activation": True,
            "reuse_pre_activation_noop": False,
            "require_state": DISABLED_MAPPING_STATE,
            "skipped_if_activation_not_attempted": True,
        },
        "never": [
            "apply or SendMessage from review-only mode",
            "reuse Part 4.4 or Case F authorization",
            "reconstruct the envelope from LookupEvents",
            "copy role or policy from telemetry into AWS-observed fields",
            "treat already_present as first-write evidence",
            "claim the original denied-path match",
            "mark Part 6 complete",
        ],
        "proves_when_later_executed": [
            "cannot_evaluate / required_aws_resource_missing finding is created",
            "existing terminal no_match correlation remains byte-equal",
        ],
        "does_not_prove": [
            "Part 6 as a whole",
            "the original denied-path match",
            "a fresh EventBridge delivery path",
        ],
    }


def missing_finding_enable_plan_path(generated_at: datetime) -> Path:
    stamp = generated_at.strftime("%Y%m%dT%H%M%SZ")
    return (
        ROOT
        / "build"
        / "terraform"
        / f"alpha01-part6-1-missing-finding-enable-{stamp}.tfplan"
    )


def require_fresh_missing_finding_enable_plan(path: Path) -> None:
    require_fresh_duplicate_enable_plan(path)
    if "missing-finding-enable" not in path.stem:
        raise PrerequisiteError(
            "missing-finding enable plan name must include missing-finding-enable"
        )


def missing_finding_journal_name(run_id: str) -> str:
    return f"part6-1-missing-finding-{run_id}.json"


def default_generate_missing_finding_enable(
    *,
    clock: Callable[[], datetime] = _utc_now,
) -> tuple[Path, dict[str, Any]]:
    path = missing_finding_enable_plan_path(clock())
    require_fresh_missing_finding_enable_plan(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    run_terraform(
        [
            "plan",
            "-input=false",
            *terraform_flag_args(mapping_only=True),
            f"-out={path}",
        ]
    )
    shown = run_terraform(["show", "-json", str(path)])
    json_path = path.with_suffix(".json")
    json_path.write_text(shown.stdout, encoding="utf-8")
    plan = json.loads(shown.stdout)
    if not isinstance(plan, dict):
        raise PlanValidationError("activation plan JSON must be an object")
    return path, plan


def load_missing_finding_envelope(path: Path, spec: Mapping[str, Any]) -> bytes:
    if spec.get("envelope_recovered") is not True:
        raise EnvelopeError(
            "original EventBridge envelope was not recovered from probe logs; "
            "do not reconstruct a replacement from LookupEvents"
        )
    expected_bytes = spec.get("envelope_bytes")
    expected_sha = spec.get("envelope_sha256")
    if not isinstance(expected_bytes, int) or not isinstance(expected_sha, str):
        raise EnvelopeError("recovered envelope is missing byte count or SHA-256")
    if not path.is_file():
        raise EnvelopeError(
            f"original EventBridge envelope is missing at {path}; "
            "do not reconstruct a replacement from LookupEvents"
        )
    body = path.read_bytes()
    digest = hashlib.sha256(body).hexdigest()
    if len(body) != expected_bytes or digest != expected_sha:
        raise EnvelopeError(
            "envelope byte length or SHA-256 does not match the preserved artifact"
        )
    try:
        envelope = json.loads(body)
    except json.JSONDecodeError as exc:
        raise EnvelopeError("preserved envelope is not JSON") from exc
    if not isinstance(envelope, dict):
        raise EnvelopeError("preserved envelope must be a JSON object")
    detail = envelope.get("detail")
    if not isinstance(detail, Mapping):
        raise EnvelopeError("preserved envelope is missing CloudTrail detail")
    if envelope.get("account") != spec["account"] or envelope.get("region") != spec["region"]:
        raise EnvelopeError("envelope account or region does not match the reviewed event")
    if detail.get("eventID") != spec["event_id"]:
        raise EnvelopeError("envelope eventID does not match the reviewed event")
    if detail.get("eventTime") != spec["event_time"]:
        raise EnvelopeError("envelope eventTime must stay unaltered")
    if detail.get("eventName") != "AttachRolePolicy":
        raise EnvelopeError("envelope eventName does not match the reviewed event")
    if detail.get("errorCode") != "AccessDenied":
        raise EnvelopeError("denied envelope must preserve AccessDenied")
    if "requestParameters" not in detail or detail.get("requestParameters") is not None:
        raise EnvelopeError("denied envelope requestParameters must remain null")
    identity = detail.get("userIdentity") or {}
    session = (identity.get("sessionContext") or {}).get("sourceIdentity")
    if session != spec["session_id"]:
        raise EnvelopeError("envelope SourceIdentity does not match the reviewed event")
    expected_request = spec.get("request_id")
    if expected_request is not None and detail.get("requestID") != expected_request:
        raise EnvelopeError("envelope requestID does not match the reviewed event")
    return body


def require_missing_finding_replay(baseline: Mapping[str, Any]) -> None:
    if (
        baseline.get("finding_exists") is False
        and baseline.get("correlation_exists") is True
        and baseline.get("proposed_run") == "partial-state recovery"
        and baseline.get("first_processing") is False
    ):
        return
    if baseline.get("finding_exists") is True:
        raise BaselineConflictError(
            "a policy finding already exists for this event; reclassify rather "
            "than deleting the record or converting this into duplicate handling"
        )
    raise BaselineConflictError(
        "missing-finding completion requires an existing terminal correlation "
        "and an absent finding; "
        f"the proposed run would test {baseline.get('proposed_run')}"
    )


def validate_missing_finding_baseline(
    finding: Mapping[str, Any] | None,
    correlation: Mapping[str, Any] | None,
    finding_keys: list[Mapping[str, Any]],
    spec: Mapping[str, Any],
) -> dict[str, Any]:
    presence = existing_record_baseline(
        {"finding": finding, "correlation": correlation}
    )
    require_missing_finding_replay(presence)
    if finding is not None:
        raise BaselineConflictError(
            "a policy finding already exists for this event; reclassify rather "
            "than deleting the record or converting this into duplicate handling"
        )
    if not isinstance(correlation, Mapping):
        raise PrerequisiteError("complete correlation item is required")
    native_correlation = deserialize_typed_item(correlation, label="correlation")
    corr_key = spec["correlation_key"]
    try:
        _validate_existing_final(
            native_correlation,
            expected_pk=corr_key["PK"],
            expected_sk=corr_key["SK"],
            expected_account=spec["account"],
        )
    except CorrelationRecoveryError as exc:
        raise PrerequisiteError(str(exc)) from exc
    original = spec["original_correlation"]
    if native_correlation.get("session_id") != spec["session_id"]:
        raise PrerequisiteError("correlation session does not match")
    if native_correlation.get("event_id") != spec["event_id"]:
        raise PrerequisiteError("correlation event_id does not match")
    if native_correlation.get("aws_account") != spec["account"]:
        raise PrerequisiteError("correlation account does not match")
    if native_correlation.get("status") != "no_match":
        raise PrerequisiteError("correlation status must be no_match")
    if native_correlation.get("terminal") is not True:
        raise PrerequisiteError("correlation must be terminal")
    if native_correlation.get("matched_span_id") is not None:
        raise PrerequisiteError("no_match correlation must not name a matched span")
    if native_correlation.get("finalization_reason") != original["finalization_reason"]:
        raise PrerequisiteError("correlation finalization_reason does not match")
    candidates = native_correlation.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise PrerequisiteError("correlation candidates are missing")
    reasons = [
        candidate.get("eligibility_reason")
        for candidate in candidates
        if isinstance(candidate, Mapping)
    ]
    if original["eligibility_reason"] not in reasons:
        raise PrerequisiteError("candidate evidence must record event_resource_unavailable")
    first_received = require_aware_timestamp(
        native_correlation.get("first_received_at"), field="first_received_at"
    )
    retry_deadline = require_aware_timestamp(
        native_correlation.get("retry_deadline"), field="retry_deadline"
    )
    correlated_at = require_aware_timestamp(
        native_correlation.get("correlated_at"), field="correlated_at"
    )
    if first_received != original["first_received_at"]:
        raise PrerequisiteError(
            "correlation first_received_at does not match the prepared original"
        )
    if retry_deadline != original["retry_deadline"]:
        raise PrerequisiteError(
            "correlation retry_deadline does not match the prepared original"
        )
    if correlated_at != original["correlated_at"]:
        raise PrerequisiteError(
            "correlation correlated_at does not match the prepared original"
        )
    require_positive_integral_count(
        native_correlation.get("receive_count"), field="receive_count"
    )
    expected_count = original.get("receive_count")
    if expected_count is not None:
        actual_count = native_correlation.get("receive_count")
        if int(actual_count) != int(expected_count):
            raise PrerequisiteError(
                "correlation receive_count does not match the prepared original"
            )
    keys = finding_key_identities(
        list(finding_keys),
        event_id=spec["event_id"],
        account=spec["account"],
    )
    if keys:
        raise BaselineConflictError(
            "a policy finding key already exists for this event; reclassify "
            "rather than deleting records"
        )
    try:
        typed_correlated_at = _attr(correlation, "correlated_at", "S")
        typed_receive_count = _attr(correlation, "receive_count", "N")
    except AcceptanceError as exc:
        raise PrerequisiteError(str(exc)) from exc
    baseline = {
        "finding": None,
        "correlation": correlation,
        "finding_keys": keys,
        "first_received_at": original["first_received_at"],
        "retry_deadline": original["retry_deadline"],
        "correlated_at": typed_correlated_at,
        "receive_count": typed_receive_count,
    }
    baseline["digest"] = baseline_digest(
        {"correlation": correlation, "finding_keys": keys}
    )
    if _contains_forbidden(baseline):
        raise PrerequisiteError(
            "refusing to persist credentials in the missing-finding baseline"
        )
    return baseline


def missing_finding_log_assertions(
    events: list[Mapping[str, Any]],
    *,
    message_id: str,
    event_id: str,
) -> Mapping[str, Any]:
    matched = []
    for event in events:
        message = event.get("message")
        if not isinstance(message, str) or message_id not in message:
            continue
        try:
            payload = json.loads(message)
        except json.JSONDecodeError:
            payload = {"raw": message}
        matched.append(payload)
    if not matched:
        raise AcceptanceError("worker logs do not mention the new SQS MessageId")
    already_present = None
    created = None
    for payload in matched:
        if payload.get("cloudtrail_event_id") != event_id:
            continue
        if (
            payload.get("policy_processing") == EXPECTED_POLICY_MODE
            and payload.get("attribution_state") == "already_final"
            and payload.get("message_completed") is True
        ):
            if payload.get("finding_status") == "already_present":
                already_present = payload
            if payload.get("finding_status") == "created":
                created = payload
    if already_present is not None and created is None:
        raise AcceptanceError(
            "finding_status=already_present; this delivery is not first-write evidence"
        )
    if created is None:
        raise AcceptanceError(
            "logs do not show created / already_final completion for this "
            "MessageId and CloudTrail event"
        )
    return created


def evaluate_missing_finding_acceptance(
    *,
    finding: Mapping[str, Any] | None,
    correlation: Mapping[str, Any] | None,
    finding_keys: list[Mapping[str, Any]] | None,
    logs: list[Mapping[str, Any]],
    send: SendResult,
    source: Mapping[str, int],
    dlq: Mapping[str, int],
    dlq_baseline: Mapping[str, int],
    baseline: Mapping[str, Any],
    spec: Mapping[str, Any],
) -> None:
    if send.kind != "success" or not send.message_id:
        raise AcceptanceError("acceptance requires a definite SendMessage success")
    if finding is None:
        raise AcceptanceError("finding is missing after missing-finding delivery")
    if correlation is None:
        raise AcceptanceError("correlation is missing after missing-finding delivery")
    expected = spec["expected_finding"]
    finding_key = spec["finding_key"]
    native_finding = deserialize_typed_item(finding, label="finding")
    try:
        validated = parse_stored_finding_item(
            native_finding,
            expected_pk=finding_key["PK"],
            expected_sk=finding_key["SK"],
        )
    except PolicyFindingRecordError as exc:
        raise AcceptanceError(str(exc)) from exc
    if validated.get("outcome") != expected["outcome"]:
        raise AcceptanceError("finding outcome is not cannot_evaluate")
    if validated.get("reason") != expected["reason"]:
        raise AcceptanceError("finding reason is not required_aws_resource_missing")
    if validated.get("severity") is not None:
        raise AcceptanceError("cannot_evaluate must not invent violation severity")
    if validated.get("aws_account") != spec["account"]:
        raise AcceptanceError("finding account does not match")
    if validated.get("event_id") != spec["event_id"]:
        raise AcceptanceError("finding event_id does not match")
    if validated.get("considered_boundary_digest") != expected["considered_boundary_digest"]:
        raise AcceptanceError("finding boundary digest does not match")
    if validated.get("considered_boundary_version") != expected["considered_boundary_version"]:
        raise AcceptanceError("finding boundary version does not match")
    if validated.get("error_code") != expected["error_code"]:
        raise AcceptanceError("finding must preserve AccessDenied")
    missing = list(validated.get("missing_evidence") or ())
    if "requestParameters" not in missing:
        raise AcceptanceError("finding must record missing requestParameters")
    if validated.get("observed_role_name") is not None:
        raise AcceptanceError("finding must not copy a role from telemetry")
    if validated.get("observed_policy_arn") is not None:
        raise AcceptanceError("finding must not copy a policy from telemetry")
    expected_correlation = baseline.get("correlation")
    if not items_equal(
        correlation,
        expected_correlation if isinstance(expected_correlation, Mapping) else None,
    ):
        raise AcceptanceError(
            "complete correlation item does not equal the captured baseline"
        )
    if _attr(correlation, "first_received_at", "S") != baseline.get("first_received_at"):
        raise AcceptanceError("correlation first_received_at changed")
    if _attr(correlation, "retry_deadline", "S") != baseline.get("retry_deadline"):
        raise AcceptanceError("correlation retry_deadline changed")
    if _attr(correlation, "correlated_at", "S") != baseline.get("correlated_at"):
        raise AcceptanceError("correlation correlated_at changed")
    if _attr(correlation, "receive_count", "N") != baseline.get("receive_count"):
        raise AcceptanceError("correlation receive_count changed")
    if "matched_span_id" in correlation:
        field = correlation.get("matched_span_id")
        if isinstance(field, Mapping) and "S" in field:
            raise AcceptanceError("correlation unexpectedly named a matched span")
    actual_keys = finding_key_identities(
        list(finding_keys or []),
        event_id=spec["event_id"],
        account=spec["account"],
    )
    expected_keys = [
        {"PK": {"S": finding_key["PK"]}, "SK": {"S": finding_key["SK"]}}
    ]
    if actual_keys != expected_keys:
        raise AcceptanceError("finding-key set did not add exactly the expected key")
    missing_finding_log_assertions(
        logs, message_id=send.message_id, event_id=spec["event_id"]
    )
    if source != EMPTY_QUEUE:
        raise AcceptanceError(
            f"source queue did not return to empty: {source}; "
            "approximate counts alone are not proof of acknowledgement"
        )
    if dlq != dlq_baseline:
        raise AcceptanceError("DLQ counts moved from the recorded baseline")


def inspect_missing_finding_live(
    clients: Mapping[str, Any],
    *,
    spec: Mapping[str, Any],
    workspace: Callable[[], str],
    mapping_state: str,
    deadline: datetime,
    clock: Callable[[], datetime] = _utc_now,
) -> dict[str, Any]:
    inspect_caller(clients, workspace)
    mapping = inspect_mapping(clients, expected_state=mapping_state)
    targets = inspect_targets(clients)
    worker = inspect_worker(clients)
    if worker.get("ReservedConcurrentExecutions") not in {None}:
        raise PrerequisiteError("worker reserved concurrency is not demo_shared")
    source, dlq = inspect_queues(clients)
    ddb = clients.get("dynamodb")
    if ddb is None:
        raise PrerequisiteError("dynamodb client is required")
    finding = _get_item(ddb, spec["finding_key"])
    correlation = _get_item(ddb, spec["correlation_key"])
    finding_keys = collect_finding_keys(
        ddb.query,
        deadline=deadline,
        clock=clock,
        event_id=spec["event_id"],
        account=spec["account"],
    )
    evidence = inspect_evidence(
        clients,
        span_key=spec["span_key"],
        evidence=spec["evidence"],
        session=spec["session_id"],
        span=spec["span_id"],
    )
    baseline = validate_missing_finding_baseline(
        finding, correlation, finding_keys, spec
    )
    return {
        "mapping": mapping,
        "targets": targets,
        "worker": worker,
        "source": source,
        "dlq": dlq,
        "finding": finding,
        "correlation": correlation,
        "finding_keys": finding_keys,
        "baseline": baseline,
        "evidence": evidence,
        "existing_records": existing_record_baseline(
            {"finding": finding, "correlation": correlation}
        ),
    }


def execute_missing_finding(
    *,
    env: Mapping[str, str] | None = None,
    identity: Mapping[str, Any] | None = None,
    journal_dir: Path = JOURNAL_DIR,
    envelope_path: Path | None = None,
    clients: Mapping[str, Any] | None = None,
    apply_activation: Callable[[Path], None] | None = None,
    apply_shutdown: Callable[[Path], Mapping[str, Any]] | None = None,
    generate_activation: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    generate_shutdown: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    read_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    read_shutdown_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    fingerprint: Callable[[Path], Mapping[str, Any]] | None = None,
    workspace: Callable[[], str] | None = None,
    clock: Callable[[], datetime] = _utc_now,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    if not authorized_missing_finding(env):
        fail(
            f"{MISSING_FINDING_AUTHORIZED_ENV}=1 is required for "
            "--missing-finding --execute"
        )
    spec = missing_finding_spec(identity)
    body = load_missing_finding_envelope(
        Path(envelope_path or (ROOT / spec["envelope_path"])),
        spec,
    )
    sleeper = resolve_sleep(sleep)
    run_id = clock().strftime("%Y%m%dT%H%M%SZ")
    journal = RunJournal.create_exclusive(
        journal_dir,
        run_id,
        {
            "part": "6.1",
            "case": "C",
            "run_kind": MISSING_FINDING_KIND,
            "run_id": run_id,
            "account": spec["account"],
            "region": spec["region"],
            "envelope_sha256": spec.get("envelope_sha256"),
            "authorized_env": MISSING_FINDING_AUTHORIZED_ENV,
        },
        name=missing_finding_journal_name(run_id),
    )
    limiter = SendLimiter()
    shutdown_status: dict[str, Any] = {"status": "not_started"}
    observation: dict[str, Any] = {}
    send: SendResult | None = None
    activation_attempted = False
    live_clients = clients if clients is not None else regional_clients()
    read_plan = read_plan_json or read_activation_plan_json
    prints = fingerprint or plan_fingerprint
    workspace_fn = workspace or terraform_workspace_name
    apply_fn = apply_activation or (
        lambda path: run_terraform(["apply", "-input=false", str(path)])
    )
    produce_enable = generate_activation or (
        lambda: default_generate_missing_finding_enable(clock=clock)
    )
    read_shutdown_plan = read_shutdown_plan_json or read_activation_plan_json

    def _shutdown() -> None:
        nonlocal shutdown_status
        produce = generate_shutdown or (lambda: default_generate_shutdown(clock=clock))
        consume = apply_shutdown or (lambda path: default_apply_shutdown(path))
        shutdown_status = run_mandatory_shutdown(
            journal=journal,
            mode="case-c-missing-finding",
            generate=produce,
            validate=lambda plan, path: validate_shutdown_plan(plan, path=path),
            apply=consume,
            verify=lambda: verify_shutdown_state(live_clients),
            clock=clock,
            read_plan=read_shutdown_plan,
            fingerprint=prints,
        )

    def _apply(path: Path) -> None:
        nonlocal activation_attempted
        activation_attempted = True
        apply_fn(path)

    try:
        snapshot = inspect_missing_finding_live(
            live_clients,
            spec=spec,
            workspace=workspace_fn,
            mapping_state=DISABLED_MAPPING_STATE,
            deadline=clock() + MISSING_FINDING_OBSERVATION_WINDOW,
            clock=clock,
        )
        baseline = snapshot["baseline"]
        journal.data["existing_records"] = snapshot["existing_records"]
        journal.data["source_baseline"] = snapshot["source"]
        journal.data["dlq_baseline"] = snapshot["dlq"]
        journal.data["missing_finding_baseline"] = baseline
        journal.persist()
        plan_path, generated_plan = produce_enable()
        require_fresh_missing_finding_enable_plan(plan_path)
        try:
            validate_activation_plan(generated_plan)
        except PlanValidationError as exc:
            raise PrerequisiteError(str(exc)) from exc
        index = journal.begin(
            {"op": "apply_activation", "plan": str(plan_path), "generated": True}
        )
        apply_validated_activation(
            plan_path,
            apply=_apply,
            read_plan=read_plan,
            fingerprint=prints,
        )
        journal.complete(index, {"status": "applied"})
        wait_for_mapping_state(
            lambda: live_clients["lambda"].get_event_source_mapping(
                UUID=MAPPING_UUID
            ),
            expected=ENABLED_MAPPING_STATE,
            deadline=clock() + MAPPING_TRANSITION_WINDOW,
            sleep=sleeper,
            clock=clock,
        )
        inspect_targets(live_clients)
        inspect_worker(live_clients)
        send = send_preserved_envelope(
            journal=journal,
            limiter=limiter,
            send_message=live_clients["sqs"].send_message,
            body=body,
            clock=clock,
            expected_sha256=str(spec.get("envelope_sha256") or ""),
        )
        journal.data["send"] = {
            "kind": send.kind,
            "message_id": send.message_id,
            "attempted_at": send.attempted_at,
            "envelope_sha256": send.envelope_sha256,
        }
        journal.persist()
        if send.kind != "success":
            raise AcceptanceError(f"SendMessage was {send.kind}; not retrying")
        if not send.message_id:
            raise AcceptanceError("SendMessage success is missing MessageId")
        message_id = send.message_id
        start_time_ms = send_attempt_start_ms(send.attempted_at)
        deadline = persist_observation_deadline(
            journal,
            send=send,
            window=MISSING_FINDING_OBSERVATION_WINDOW,
            mode="case-c-missing-finding",
        )

        def poll() -> dict[str, Any]:
            source = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=SOURCE_QUEUE_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="source",
            )
            dlq = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=DLQ_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="dlq",
            )
            require_client_region(live_clients["logs"], label="logs")
            logs = collect_worker_log_events(
                live_clients["logs"].filter_log_events,
                log_group_name=WORKER_LOG_GROUP,
                message_id=message_id,
                start_time_ms=start_time_ms,
                deadline=deadline,
                clock=clock,
            )
            finding_keys = collect_finding_keys(
                live_clients["dynamodb"].query,
                deadline=deadline,
                clock=clock,
                event_id=spec["event_id"],
                account=spec["account"],
            )
            mapping = live_clients["lambda"].get_event_source_mapping(
                UUID=MAPPING_UUID
            )
            targets = collect_event_rule_targets(
                live_clients["events"].list_targets_by_rule,
                rule_name=EVENT_RULE_NAME,
            )
            worker = live_clients["lambda"].get_function_configuration(
                FunctionName=WORKER_NAME
            )
            return {
                "send": send,
                "finding": _get_item(live_clients["dynamodb"], spec["finding_key"]),
                "correlation": _get_item(
                    live_clients["dynamodb"], spec["correlation_key"]
                ),
                "finding_keys": finding_keys,
                "logs": logs,
                "source": source,
                "dlq": dlq,
                "dlq_baseline": journal.data.get("dlq_baseline")
                or REVIEWED_DLQ_BASELINE,
                "mapping_state": mapping.get("State"),
                "correlation_target_present": any(
                    target.get("Arn") == EXPECTED_QUEUE_ARN for target in targets
                ),
                "worker_code_sha256": worker.get("CodeSha256"),
            }

        def accept(snapshot: dict[str, Any]) -> None:
            evaluate_missing_finding_acceptance(
                finding=snapshot.get("finding"),
                correlation=snapshot.get("correlation"),
                finding_keys=snapshot.get("finding_keys") or [],
                logs=snapshot.get("logs") or [],
                send=snapshot["send"],
                source=snapshot["source"],
                dlq=snapshot["dlq"],
                dlq_baseline=snapshot["dlq_baseline"],
                baseline=baseline,
                spec=spec,
            )

        observation = observe_until(
            deadline=deadline,
            poll=poll,
            sleep=sleeper,
            clock=clock,
            unexpected=unexpected_activity,
            accept=accept,
        )
        journal.data["observation"] = {
            "status": observation.get("observation"),
            "unexpected_reason": observation.get("unexpected_reason"),
        }
        journal.persist()
        if observation.get("observation") != "passed":
            raise AcceptanceError(
                observation.get("unexpected_reason")
                or observation.get("observation")
                or "observation failed"
            )
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        journal.data["error"] = type(exc).__name__
        try:
            journal.persist()
        except JournalError:
            pass
        raise
    finally:
        if activation_attempted:
            try:
                _shutdown()
            except Exception as exc:  # noqa: BLE001
                shutdown_status = {
                    "status": "failed",
                    "error": type(exc).__name__,
                    "message": str(exc),
                }
        elif shutdown_status.get("status") == "not_started":
            shutdown_status = {
                "status": "skipped",
                "reason": "activation_not_attempted",
            }
        persist_final_verdict(
            journal=journal,
            observation=observation,
            shutdown_status=shutdown_status,
        )
    if activation_attempted and shutdown_status.get("status") != "passed":
        raise ShutdownError("shutdown failed; overall acceptance cannot pass")
    return journal.data


def authorized_synthetic(env: Mapping[str, str] | None = None) -> bool:
    values = os.environ if env is None else env
    return values.get(SYNTHETIC_AUTHORIZED_ENV) == "1"


def synthetic_spec(identity: Mapping[str, Any] | None = None) -> dict[str, Any]:
    return dict(identity or SYNTHETIC_IDENTITY)


def synthetic_review_plan() -> dict[str, Any]:
    spec = synthetic_spec()
    expected = spec["expected_finding"]
    correlation = spec["expected_correlation"]
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "part": "6.1",
        "case": "C",
        "variant": "synthetic",
        "run_kind": SYNTHETIC_KIND,
        "label": "SYNTHETIC",
        "tool_executed": False,
        "live_iam_action_executed": False,
        "identities_minted_at_execute": True,
        "original_denied_case_blocked": True,
        "authorized_env": SYNTHETIC_AUTHORIZED_ENV,
        "must_not_reuse_env": spec.get("must_not_reuse_env"),
        "account": spec["account"],
        "region": spec["region"],
        "collector_url": SYNTHETIC_COLLECTOR_URL,
        "envelope_template": str(ROOT / spec["envelope_template_path"]),
        "span_template": str(ROOT / spec["span_template_path"]),
        "request_parameters": None,
        "error_code": spec["error_code"],
        "future_command": spec.get("future_command"),
        "expected_finding": {
            "outcome": expected["outcome"],
            "reason": expected["reason"],
            "severity": expected["severity"],
            "rule_id": expected["rule_id"],
            "boundary_digest": expected["considered_boundary_digest"],
        },
        "expected_correlation": {
            "status": correlation["status"],
            "finalization_reason": correlation["finalization_reason"],
            "eligibility_reason": correlation["eligibility_reason"],
            "matched_span_id": None,
            "retry_horizon_minutes": correlation["retry_horizon_minutes"],
        },
        "activation": {
            "generate_fresh_mapping_only_enable_at_runtime": True,
            "do_not_reuse_part44_enable_plan": str(REVIEWED_ENABLE_PLAN),
            "expected_action": (
                "in-place enabled=false → true on mapping "
                f"{MAPPING_UUID}; no EventBridge SQS target, worker, IAM, or UI changes"
            ),
            "eventbridge_correlation_queue_target": "must remain absent",
        },
        "live_prerequisites": {
            "account": spec["account"],
            "region": spec["region"],
            "workspace": EXPECTED_WORKSPACE,
            "mapping_before": DISABLED_MAPPING_STATE,
            "source_queue": EMPTY_QUEUE,
            "dlq": REVIEWED_DLQ_BASELINE,
            "minted_span_finding_correlation": "absent",
            "missing_or_malformed_results_block": True,
        },
        "future_writes": spec["write_caps"]
        | {
            "retries": "total_max_attempts=1; no automatic resend, replay POST, or resume",
            "order": [
                "read-only inspection",
                "persist SYNTHETIC journal and inputs",
                "one AssumeRole",
                "one collector POST /spans (201)",
                "read-only evidence/projection verification",
                "fresh mapping-only enable apply",
                "one SendMessage",
                "fresh mapping-only shutdown apply",
            ],
        },
        "observation": {
            "window_minutes": int(SYNTHETIC_OBSERVATION_WINDOW.total_seconds() // 60),
            "begins_at": "send attempt",
            "uses_worker_first_receive_clock": True,
            "does_not_pre_age_or_forge_sqs_metadata": True,
            "retry_clock": (
                "capture the first valid attribution_retry.retry_deadline for this "
                "exact SQS MessageId and synthetic CloudTrail event ID; require every "
                "later matching log deadline and the terminal correlation deadline to "
                "equal that instant; require terminal first_received_at to equal that "
                "deadline minus the production 15-minute retry horizon and label it "
                "derived_from_retry_deadline; missing or malformed required clock "
                "evidence cannot pass; contradictory clocks fail immediately"
            ),
            "journaling": (
                "persist attempting before each AssumeRole and collector POST; persist "
                "DeliveryResult before the HTTP 201 acceptance check; accepted "
                "delivery with HTTP 200 remains accepted delivery and fails this run; "
                "interrupted or unconfirmed attempts stay uncertain; a journal "
                "persist failure does not dispatch or continue; no retry, replay, "
                "second POST, or SendMessage after a failed or uncertain POST"
            ),
        },
        "never": [
            "apply, AssumeRole, collector POST, or SendMessage from review-only mode",
            "reconstruct or reuse the original denied EventBridge envelope",
            "reuse original denied session, event, or span identities",
            "AttachRolePolicy or any other instrumented IAM action",
            "copy telemetry role/policy into AWS-observed event fields",
            "ReceiveMessage, purge, delete, or redrive",
            "automatic resend after timeout, interruption, or an uncertain response",
            "change evaluator, attribution gates, retry settings, or operator boundary",
            "mark Part 6 or the original denied Scenario 1 complete",
        ],
        "does_not_prove": [
            "recovery alongside the original denied correlation",
            "the original denied-path match",
            "Part 6 as a whole",
        ],
    }


def synthetic_enable_plan_path(generated_at: datetime) -> Path:
    stamp = generated_at.strftime("%Y%m%dT%H%M%SZ")
    return (
        ROOT
        / "build"
        / "terraform"
        / f"alpha01-part6-1-synthetic-missing-params-enable-{stamp}.tfplan"
    )


def require_fresh_synthetic_enable_plan(path: Path) -> None:
    stem = path.stem
    if "part4-4" in stem or "missing-finding-enable" in stem:
        raise PrerequisiteError("refusing to reuse another case's enable plan")
    if "synthetic-missing-params-enable" not in stem:
        raise PrerequisiteError(
            "synthetic enable plan name must include synthetic-missing-params-enable"
        )


def synthetic_journal_name(run_id: str) -> str:
    return f"part6-1-synthetic-missing-params-{run_id}.json"


def default_generate_synthetic_enable(
    *,
    clock: Callable[[], datetime] = _utc_now,
) -> tuple[Path, dict[str, Any]]:
    path = synthetic_enable_plan_path(clock())
    require_fresh_synthetic_enable_plan(path)
    run_terraform(
        ["plan", "-input=false", "-out", str(path), *terraform_flag_args(mapping_only=True)]
    )
    return path, read_activation_plan_json(path)


def mint_synthetic_identities(
    *,
    clock: Callable[[], datetime] = _utc_now,
    session_factory: Callable[[], str] = generate_session_id,
    span_factory: Callable[[], str] = generate_span_id,
    uuid_factory: Callable[[], str] | None = None,
) -> dict[str, str]:
    new_uuid = uuid_factory or (lambda: str(uuid.uuid4()))

    def _fresh(factory: Callable[[], str], reserved: frozenset[str], label: str) -> str:
        for _ in range(8):
            value = factory()
            if not isinstance(value, str) or not value:
                raise EnvelopeError(f"{label} factory returned an empty identity")
            if value not in reserved:
                return value
        raise EnvelopeError(f"{label} factory reused a reserved identity")

    now = clock()
    if now.tzinfo is None or now.utcoffset() is None:
        raise EnvelopeError("synthetic clock must be timezone-aware")
    tool_call = now.astimezone(timezone.utc)
    event_at = tool_call + SYNTHETIC_EVENT_OFFSET
    return {
        "session_id": _fresh(session_factory, RESERVED_SESSION_IDS, "session_id"),
        "span_id": _fresh(span_factory, RESERVED_SPAN_IDS, "span_id"),
        "event_id": _fresh(new_uuid, RESERVED_EVENT_IDS, "event_id"),
        "envelope_id": new_uuid(),
        "request_id": new_uuid(),
        "tool_call_time": isoformat_z(tool_call),
        "event_time": event_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "session_creation": tool_call.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def require_isolated_identities(minted: Mapping[str, str]) -> None:
    session = minted["session_id"]
    event_id = minted["event_id"]
    span_id = minted["span_id"]
    if session in RESERVED_SESSION_IDS:
        raise EnvelopeError("synthetic session_id reuses a reserved identity")
    if event_id in RESERVED_EVENT_IDS:
        raise EnvelopeError("synthetic event_id reuses a reserved identity")
    if span_id in RESERVED_SPAN_IDS:
        raise EnvelopeError("synthetic span_id reuses a reserved identity")
    if session == MISSING_FINDING_IDENTITY["session_id"]:
        raise EnvelopeError("synthetic session_id reuses the original denied session")
    if event_id == MISSING_FINDING_IDENTITY["event_id"]:
        raise EnvelopeError("synthetic event_id reuses the original denied event")
    if span_id == MISSING_FINDING_IDENTITY["span_id"]:
        raise EnvelopeError("synthetic span_id reuses the original denied span")


def _replace_placeholders(text: str, minted: Mapping[str, str]) -> str:
    rendered = text
    for name, value in minted.items():
        rendered = rendered.replace(f"__{name.upper()}__", value)
    if "__" in rendered:
        raise EnvelopeError("synthetic template still contains unresolved placeholders")
    return rendered


def render_synthetic_envelope(
    minted: Mapping[str, str],
    spec: Mapping[str, Any] | None = None,
) -> bytes:
    identity = synthetic_spec(spec)
    require_isolated_identities(minted)
    path = ROOT / identity["envelope_template_path"]
    rendered = _replace_placeholders(path.read_text(encoding="utf-8"), minted)
    body = rendered.encode("utf-8")
    try:
        envelope = json.loads(body)
    except json.JSONDecodeError as exc:
        raise EnvelopeError("synthetic envelope template is not JSON") from exc
    if not isinstance(envelope, dict):
        raise EnvelopeError("synthetic envelope must be a JSON object")
    label = envelope.get("vautyn_acceptance")
    if not isinstance(label, Mapping) or "SYNTHETIC" not in str(label.get("label") or ""):
        raise EnvelopeError("synthetic envelope must be labeled SYNTHETIC")
    if label.get("kind") != SYNTHETIC_KIND:
        raise EnvelopeError("synthetic envelope kind does not match")
    detail = envelope.get("detail")
    if not isinstance(detail, Mapping):
        raise EnvelopeError("synthetic envelope is missing CloudTrail detail")
    if envelope.get("account") != identity["account"] or envelope.get("region") != identity["region"]:
        raise EnvelopeError("envelope account or region does not match")
    if detail.get("eventID") != minted["event_id"]:
        raise EnvelopeError("envelope eventID does not match the minted identity")
    if detail.get("eventTime") != minted["event_time"]:
        raise EnvelopeError("envelope eventTime does not match the minted timestamp")
    if detail.get("eventName") != "AttachRolePolicy":
        raise EnvelopeError("envelope eventName does not match AttachRolePolicy")
    if detail.get("errorCode") != "AccessDenied":
        raise EnvelopeError("synthetic envelope must preserve AccessDenied")
    if "requestParameters" not in detail or detail.get("requestParameters") is not None:
        raise EnvelopeError("synthetic envelope requestParameters must remain null")
    user = detail.get("userIdentity") or {}
    issuer = ((user.get("sessionContext") or {}).get("sessionIssuer") or {})
    if issuer.get("arn") != identity["execution_role_arn"]:
        raise EnvelopeError("synthetic envelope issuer is not the configured execution role")
    session = (user.get("sessionContext") or {}).get("sourceIdentity")
    if session != minted["session_id"]:
        raise EnvelopeError("envelope SourceIdentity does not match the minted session")
    if user.get("accountId") != identity["account"]:
        raise EnvelopeError("envelope userIdentity.accountId does not match")
    if detail.get("roleName") or detail.get("policyArn"):
        raise EnvelopeError("envelope must not invent AWS-observed role or policy fields")
    telemetry_role = identity["telemetry_role_name"]
    telemetry_policy = identity["telemetry_policy_arn"]
    raw = json.dumps(detail.get("requestParameters"))
    if telemetry_role in raw or telemetry_policy in raw:
        raise EnvelopeError("telemetry role/policy leaked into AWS-observed requestParameters")
    return body


def render_synthetic_payload(
    minted: Mapping[str, str],
    spec: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    identity = synthetic_spec(spec)
    require_isolated_identities(minted)
    path = ROOT / identity["span_template_path"]
    rendered = json.loads(_replace_placeholders(path.read_text(encoding="utf-8"), minted))
    if not isinstance(rendered, Mapping):
        raise EnvelopeError("synthetic collector payload must be an object")
    if set(rendered) != INBOUND_FIELDS:
        raise EnvelopeError("synthetic collector payload field set is not the inbound contract")
    call = ToolCall(
        session_id=minted["session_id"],
        span_id=minted["span_id"],
        tool_name="aws_iam_attach_policy",
        arguments={
            "RoleName": identity["telemetry_role_name"],
            "PolicyArn": identity["telemetry_policy_arn"],
        },
        instruction=SYNTHETIC_INSTRUCTION,
        tool_call_time=minted["tool_call_time"],
    )
    payload = call.to_collector_payload()
    if payload["session_id"] != rendered["session_id"] or payload["span_id"] != rendered["span_id"]:
        raise EnvelopeError("collector payload identities do not match the template")
    if "SYNTHETIC" not in payload["instruction"]:
        raise EnvelopeError("collector instruction must be labeled SYNTHETIC")
    return payload


def synthetic_finding_key(minted: Mapping[str, str], spec: Mapping[str, Any] | None = None) -> dict[str, str]:
    identity = synthetic_spec(spec)
    expected = identity["expected_finding"]
    return {
        "PK": finding_partition_key(identity["account"]),
        "SK": finding_sort_key(
            event_id=minted["event_id"],
            aws_region=identity["region"],
            rule_id=expected["rule_id"],
            rule_version=expected["rule_version"],
            boundary_version=expected["considered_boundary_version"],
            boundary_digest=expected["considered_boundary_digest"],
        ),
    }


def synthetic_record_keys(minted: Mapping[str, str], spec: Mapping[str, Any] | None = None) -> dict[str, dict[str, str]]:
    identity = synthetic_spec(spec)
    finding = synthetic_finding_key(minted, identity)
    return {
        "finding": finding,
        "correlation": {
            "PK": f"SESSION#{minted['session_id']}",
            "SK": f"CORRELATION#{minted['event_id']}",
        },
        "span": {
            "PK": f"SESSION#{minted['session_id']}",
            "SK": f"SPAN#{minted['span_id']}",
        },
    }


def inspect_collector_bucket(clients: Mapping[str, Any]) -> str:
    client = clients.get("lambda")
    if client is None:
        raise PrerequisiteError("lambda client is required")
    require_client_region(client, label="lambda")
    config = _inspect(
        "lambda GetFunctionConfiguration collector",
        lambda: client.get_function_configuration(FunctionName=SYNTHETIC_COLLECTOR_FUNCTION),
    )
    if not isinstance(config, Mapping):
        raise PrerequisiteError("collector inspection returned a malformed result")
    variables = (config.get("Environment") or {}).get("Variables")
    if not isinstance(variables, Mapping):
        raise PrerequisiteError("collector environment is missing")
    bucket = variables.get("VAUTYN_BUCKET")
    if not isinstance(bucket, str) or not bucket:
        raise PrerequisiteError("collector evidence bucket is missing")
    return bucket


def inspect_synthetic_live(
    clients: Mapping[str, Any],
    *,
    workspace: Callable[[], str],
    minted: Mapping[str, str],
    spec: Mapping[str, Any],
    mapping_state: str,
) -> dict[str, Any]:
    if "iam" in clients:
        raise PrerequisiteError("synthetic Case C must not construct an IAM client")
    inspect_caller(clients, workspace)
    mapping = inspect_mapping(clients, expected_state=mapping_state)
    targets = inspect_targets(clients)
    worker = inspect_worker(clients)
    source, dlq = inspect_queues(clients)
    bucket = inspect_collector_bucket(clients)
    ddb = clients.get("dynamodb")
    if ddb is None:
        raise PrerequisiteError("dynamodb client is required")
    keys = synthetic_record_keys(minted, spec)
    span = _get_item(ddb, keys["span"])
    finding = _get_item(ddb, keys["finding"])
    correlation = _get_item(ddb, keys["correlation"])
    if span is not None or finding is not None or correlation is not None:
        raise BaselineConflictError(
            "synthetic identities already exist; minting must not reuse live records"
        )
    return {
        "mapping": mapping,
        "targets": targets,
        "worker": worker,
        "source": source,
        "dlq": dlq,
        "bucket": bucket,
        "keys": keys,
        "existing_records": existing_record_baseline(
            {"finding": finding, "correlation": correlation}
        ),
    }


def synthetic_delivery_record(result: Any) -> dict[str, Any]:
    record: dict[str, Any] = {}
    outcome = getattr(result, "outcome", None)
    reason = getattr(result, "reason", None)
    if isinstance(outcome, str):
        record["outcome"] = outcome
    if isinstance(reason, str):
        record["reason"] = reason
    status_code = getattr(result, "status_code", None)
    if isinstance(status_code, int) and not isinstance(status_code, bool):
        record["status_code"] = status_code
    for name in ("span_id", "session_id", "request_id", "raw_s3_key", "raw_s3_version_id"):
        value = getattr(result, name, None)
        if isinstance(value, str) and value:
            record[name] = value
    if _contains_forbidden(record):
        raise JournalError("refusing to journal credentials or secrets")
    return record


def dispatch_synthetic_assume(
    journal: RunJournal,
    caps: SyntheticWriteCaps,
    session_id: str,
    assume: Callable[[], Mapping[str, str]],
) -> Mapping[str, str]:
    try:
        index = journal.begin(
            {
                "op": "assume_role",
                "role_arn": SYNTHETIC_IDENTITY["execution_role_arn"],
                "role_session_name": session_id,
                "source_identity": session_id,
            }
        )
    except JournalError:
        raise
    try:
        caps.assume()
    except AcceptanceError as exc:
        journal.complete(
            index,
            {
                "status": "not_attempted",
                "acceptance": "failed",
                "message": str(exc),
            },
        )
        raise
    try:
        credentials = assume()
    except KeyboardInterrupt:
        journal.mark_uncertain(index, "KeyboardInterrupt")
        raise
    except SystemExit as exc:
        journal.mark_uncertain(index, f"SystemExit: {exc}")
        raise
    except UncertainWriteError as exc:
        journal.mark_uncertain(index, str(exc))
        raise
    except AcceptanceError as exc:
        journal.complete(
            index,
            {"status": "rejected", "acceptance": "failed", "message": str(exc)},
        )
        raise
    except Exception as exc:  # noqa: BLE001
        journal.mark_uncertain(index, f"{type(exc).__name__}: {exc}")
        raise UncertainWriteError(f"uncertain AssumeRole response: {type(exc).__name__}") from exc
    journal.complete(
        index,
        {
            "status": "dispatched",
            "acceptance": "passed",
            "assumed_session": session_id,
        },
    )
    if not isinstance(credentials, Mapping):
        raise UncertainWriteError("AssumeRole returned unusable credentials")
    return credentials


def dispatch_synthetic_post(
    journal: RunJournal,
    caps: SyntheticWriteCaps,
    *,
    span_id: str,
    post: Callable[[], Any],
) -> Any:
    try:
        index = journal.begin(
            {"op": "collector_post", "span_id": span_id, "replay": False}
        )
    except JournalError:
        raise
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
        result = post()
    except KeyboardInterrupt:
        journal.mark_uncertain(index, "KeyboardInterrupt")
        raise
    except SystemExit as exc:
        journal.mark_uncertain(index, f"SystemExit: {exc}")
        raise
    except Exception as exc:  # noqa: BLE001
        journal.mark_uncertain(index, f"{type(exc).__name__}: {exc}")
        raise UncertainWriteError(f"{type(exc).__name__}: {exc}") from exc
    delivery = synthetic_delivery_record(result)
    journal.complete(
        index,
        {
            "status": "dispatched",
            "delivery": delivery,
            "acceptance": "incomplete",
        },
    )
    try:
        require_accepted_span(result)
    except UncertainWriteError as exc:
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


def matching_retry_payloads(
    events: list[Mapping[str, Any]],
    *,
    message_id: str,
    event_id: str,
) -> list[dict[str, Any]]:
    matched: list[dict[str, Any]] = []
    for event in events:
        message = event.get("message")
        if not isinstance(message, str) or message_id not in message:
            continue
        try:
            payload = json.loads(message)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, Mapping):
            continue
        if payload.get("message_id") != message_id:
            continue
        if payload.get("cloudtrail_event_id") != event_id:
            continue
        if payload.get("category") != "attribution_retry":
            continue
        matched.append(dict(payload))
    return matched


def ingest_synthetic_retry_clock(
    events: list[Mapping[str, Any]],
    *,
    message_id: str,
    event_id: str,
    captured: dict[str, Any] | None,
) -> dict[str, Any] | None:
    payloads = matching_retry_payloads(
        events, message_id=message_id, event_id=event_id
    )
    state = dict(captured) if captured is not None else None
    for payload in payloads:
        raw = payload.get("retry_deadline")
        instant = parse_aware_instant(raw, field="retry_deadline")
        if state is None:
            derived = instant - DEFAULT_RETRY_HORIZON
            state = {
                "retry_deadline": instant,
                "first_received_at": derived,
                "first_received_at_source": "derived_from_retry_deadline",
                "retry_deadline_text": raw,
            }
            continue
        if instant != state["retry_deadline"]:
            raise ClockConflictError(
                "attribution_retry deadlines disagree for this MessageId and event"
            )
    return state


def require_correlation_retry_clock(
    correlation: Mapping[str, Any],
    captured: Mapping[str, Any],
) -> None:
    native = deserialize_typed_item(correlation, label="correlation")
    first_dt = parse_aware_instant(
        native.get("first_received_at"), field="first_received_at"
    )
    retry_dt = parse_aware_instant(
        native.get("retry_deadline"), field="retry_deadline"
    )
    if retry_dt != captured["retry_deadline"]:
        raise ClockConflictError(
            "terminal retry_deadline does not match the first observed attribution_retry deadline"
        )
    derived = captured["first_received_at"]
    if first_dt != derived:
        raise ClockConflictError(
            "terminal first_received_at does not equal the derived retry deadline minus 15 minutes"
        )


def journal_retry_clock(captured: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "retry_deadline": isoformat_z(captured["retry_deadline"]),
        "first_received_at": isoformat_z(captured["first_received_at"]),
        "first_received_at_source": captured["first_received_at_source"],
        "source": "attribution_retry_log",
    }


def assume_synthetic_role(
    sts: Any,
    session_id: str,
    caps: SyntheticWriteCaps,
) -> dict[str, str]:
    caps.assume()
    try:
        response = sts.assume_role(
            RoleArn=SYNTHETIC_IDENTITY["execution_role_arn"],
            RoleSessionName=session_id,
            SourceIdentity=session_id,
        )
    except ClientError as exc:
        raise AcceptanceError(
            "the role/trust configuration does not permit the required "
            "SourceIdentity-bound session"
        ) from exc
    except (BotoCoreError, TypeError, ValueError) as exc:
        raise UncertainWriteError(
            f"uncertain AssumeRole response: {exc.__class__.__name__}"
        ) from exc
    user = response.get("AssumedRoleUser") if isinstance(response, Mapping) else None
    arn = user.get("Arn") if isinstance(user, Mapping) else None
    if not isinstance(arn, str) or not arn.endswith(f"/{session_id}"):
        raise AcceptanceError("assumed-role session name does not match session_id")
    credentials = response.get("Credentials")
    if not isinstance(credentials, Mapping):
        raise UncertainWriteError("AssumeRole returned unusable credentials")
    snapshot = {
        "AccessKeyId": credentials.get("AccessKeyId"),
        "SecretAccessKey": credentials.get("SecretAccessKey"),
        "SessionToken": credentials.get("SessionToken"),
    }
    if any(not isinstance(value, str) or not value for value in snapshot.values()):
        raise UncertainWriteError("AssumeRole returned incomplete credentials")
    return snapshot


def post_synthetic_span(
    *,
    payload: Mapping[str, Any],
    credentials: Mapping[str, str],
    caps: SyntheticWriteCaps,
    transport_factory: Callable[..., Any] | None = None,
) -> Any:
    from vautyn.transport import CollectorTransport

    caps.post()
    call = ToolCall(
        session_id=payload["session_id"],
        span_id=payload["span_id"],
        tool_name=payload["tool_name"],
        arguments=payload["arguments"],
        instruction=payload["instruction"],
        tool_call_time=payload["tool_call_time"],
    )
    factory = transport_factory or (
        lambda **kwargs: CollectorTransport(
            collector_url=SYNTHETIC_COLLECTOR_URL,
            region=REGION,
            **kwargs,
        )
    )
    transport = factory(credentials=lambda: credentials)
    return transport.send(call)


def require_accepted_span(result: Any) -> None:
    status = getattr(result, "status_code", None)
    outcome = getattr(result, "outcome", None)
    if outcome == "uncertain":
        raise UncertainWriteError("collector POST was uncertain; not sending the event")
    if outcome != "accepted" or status != 201:
        raise AcceptanceError(
            "collector POST must return 201 before the synthetic event is sent"
        )
    if not getattr(result, "raw_s3_key", None) or not getattr(result, "raw_s3_version_id", None):
        raise AcceptanceError("collector 201 is missing evidence coordinates")


def verify_synthetic_span_evidence(
    clients: Mapping[str, Any],
    *,
    minted: Mapping[str, str],
    payload: Mapping[str, Any],
    bucket: str,
    raw_s3_key: str,
    raw_s3_version_id: str,
    spec: Mapping[str, Any],
) -> dict[str, Any]:
    evidence = {
        "bucket": bucket,
        "raw_s3_key": raw_s3_key,
        "raw_s3_version_id": raw_s3_version_id,
    }
    inspected = inspect_evidence(
        clients,
        span_key=synthetic_record_keys(minted, spec)["span"],
        evidence=evidence,
        session=minted["session_id"],
        span=minted["span_id"],
    )
    item = inspected["span"]
    if item.get("primary_resource", {}).get("S"):
        if item["primary_resource"]["S"].endswith(spec["telemetry_role_name"]) is False:
            raise PrerequisiteError("span projection role does not match telemetry")
    return inspected


def synthetic_log_assertions(
    events: list[Mapping[str, Any]],
    *,
    message_id: str,
    event_id: str,
) -> Mapping[str, Any]:
    matched = []
    for event in events:
        message = event.get("message")
        if not isinstance(message, str) or message_id not in message:
            continue
        try:
            payload = json.loads(message)
        except json.JSONDecodeError:
            payload = {"raw": message}
        matched.append(payload)
    if not matched:
        raise AcceptanceError("worker logs do not mention the new SQS MessageId")
    retries = [
        payload
        for payload in matched
        if payload.get("cloudtrail_event_id") == event_id
        and payload.get("category") == "attribution_retry"
        and payload.get("retry_reason") == "candidates_not_attributed"
        and payload.get("message_completed") is False
    ]
    if not retries:
        raise AcceptanceError(
            "logs do not show attribution retries for the available candidate "
            "lacking required event-resource evidence"
        )
    completed = None
    for payload in matched:
        if payload.get("cloudtrail_event_id") != event_id:
            continue
        if (
            payload.get("policy_processing") == EXPECTED_POLICY_MODE
            and payload.get("finding_status") in {"created", "already_present"}
            and payload.get("attribution_state") == "finalized"
            and payload.get("message_completed") is True
        ):
            completed = payload
            break
    if completed is None:
        raise AcceptanceError(
            "logs do not show required policy and terminal attribution completion "
            "for this MessageId and CloudTrail event"
        )
    if completed.get("finding_status") == "already_present" and not any(
        payload.get("finding_status") == "created" for payload in matched
    ):
        raise AcceptanceError(
            "already_present without a created log is not first-write evidence"
        )
    return completed


def evaluate_synthetic_acceptance(
    *,
    finding: Mapping[str, Any] | None,
    correlation: Mapping[str, Any] | None,
    finding_keys: list[Mapping[str, Any]] | None,
    logs: list[Mapping[str, Any]],
    send: SendResult,
    source: Mapping[str, int],
    dlq: Mapping[str, int],
    dlq_baseline: Mapping[str, int],
    original_finding: Mapping[str, Any] | None,
    minted: Mapping[str, str],
    spec: Mapping[str, Any],
    retry_clock: Mapping[str, Any] | None,
) -> None:
    if send.kind != "success" or not send.message_id:
        raise AcceptanceError("acceptance requires a definite SendMessage success")
    if finding is None:
        raise AcceptanceError("finding is missing after synthetic delivery")
    if correlation is None:
        raise AcceptanceError("correlation is missing after synthetic delivery")
    expected = spec["expected_finding"]
    keys = synthetic_finding_key(minted, spec)
    native_finding = deserialize_typed_item(finding, label="finding")
    try:
        validated = parse_stored_finding_item(
            native_finding,
            expected_pk=keys["PK"],
            expected_sk=keys["SK"],
        )
    except PolicyFindingRecordError as exc:
        raise AcceptanceError(str(exc)) from exc
    if validated.get("outcome") != expected["outcome"]:
        raise AcceptanceError("finding outcome is not cannot_evaluate")
    if validated.get("reason") != expected["reason"]:
        raise AcceptanceError("finding reason is not required_aws_resource_missing")
    if validated.get("severity") is not None:
        raise AcceptanceError("cannot_evaluate must not invent violation severity")
    if validated.get("aws_account") != spec["account"]:
        raise AcceptanceError("finding account does not match")
    if validated.get("event_id") != minted["event_id"]:
        raise AcceptanceError("finding event_id does not match")
    if validated.get("considered_boundary_digest") != expected["considered_boundary_digest"]:
        raise AcceptanceError("finding boundary digest does not match")
    if validated.get("error_code") != expected["error_code"]:
        raise AcceptanceError("finding must preserve AccessDenied")
    missing = list(validated.get("missing_evidence") or ())
    if "requestParameters" not in missing:
        raise AcceptanceError("finding must record missing requestParameters")
    if validated.get("observed_role_name") is not None:
        raise AcceptanceError("finding must not copy a role from telemetry")
    if validated.get("observed_policy_arn") is not None:
        raise AcceptanceError("finding must not copy a policy from telemetry")
    if original_finding is None:
        raise AcceptanceError("original evaluated finding was not captured")
    if not items_equal(finding, original_finding):
        raise AcceptanceError("finding changed across subsequent deliveries")
    if _attr(finding, "evaluated_at", "S") != _attr(original_finding, "evaluated_at", "S"):
        raise AcceptanceError("finding evaluated_at changed across subsequent deliveries")
    native_correlation = deserialize_typed_item(correlation, label="correlation")
    try:
        _validate_existing_final(
            native_correlation,
            expected_pk=f"SESSION#{minted['session_id']}",
            expected_sk=f"CORRELATION#{minted['event_id']}",
            expected_account=spec["account"],
        )
    except CorrelationRecoveryError as exc:
        raise AcceptanceError(str(exc)) from exc
    if native_correlation.get("terminal") is not True:
        raise AcceptanceError("correlation must be terminal")
    if native_correlation.get("status") != "no_match":
        raise AcceptanceError("correlation status must be no_match")
    if native_correlation.get("finalization_reason") != "candidates_not_attributed":
        raise AcceptanceError(
            "correlation finalization_reason must be candidates_not_attributed"
        )
    if native_correlation.get("matched_span_id"):
        raise AcceptanceError("correlation unexpectedly named a matched span")
    if "matched_span_id" in correlation:
        field = correlation.get("matched_span_id")
        if isinstance(field, Mapping) and "S" in field:
            raise AcceptanceError("correlation unexpectedly named a matched span")
    if retry_clock is None:
        raise AcceptanceError(
            "missing attribution_retry deadline for this MessageId and event"
        )
    require_correlation_retry_clock(correlation, retry_clock)
    correlated_at = require_aware_timestamp(
        native_correlation.get("correlated_at"), field="correlated_at"
    )
    retry_dt = retry_clock["retry_deadline"]
    correlated_dt = parse_aware_instant(correlated_at, field="correlated_at")
    send_dt = parse_aware_instant(send.attempted_at, field="send.attempted_at")
    if correlated_dt < retry_dt:
        raise AcceptanceError("terminal finalization precedes the retry deadline")
    if correlated_dt < send_dt:
        raise AcceptanceError("correlated_at predates this SendMessage")
    candidates = correlation.get("candidates", {}).get("L") or []
    expected_span = minted["span_id"]
    saw_unavailable = False
    for raw in candidates:
        candidate = raw.get("M") or {}
        if candidate.get("span_id", {}).get("S") != expected_span:
            continue
        if candidate.get("eligible", {}).get("BOOL") is True:
            raise AcceptanceError("expected span must remain ineligible")
        if candidate.get("eligibility_reason", {}).get("S") == "event_resource_unavailable":
            saw_unavailable = True
    if not saw_unavailable:
        raise AcceptanceError(
            "expected span is missing event_resource_unavailable candidate evidence"
        )
    actual_keys = finding_key_identities(
        list(finding_keys or []),
        event_id=minted["event_id"],
        account=spec["account"],
    )
    expected_keys = [{"PK": {"S": keys["PK"]}, "SK": {"S": keys["SK"]}}]
    if actual_keys != expected_keys:
        raise AcceptanceError("finding-key set is not exactly the expected synthetic key")
    synthetic_log_assertions(
        logs, message_id=send.message_id, event_id=minted["event_id"]
    )
    if source != EMPTY_QUEUE:
        raise AcceptanceError(
            f"source queue did not return to empty: {source}; "
            "approximate counts alone are not proof of acknowledgement"
        )
    if dlq != dlq_baseline:
        raise AcceptanceError("DLQ counts moved from the recorded baseline")


def execute_synthetic_missing_params(
    *,
    env: Mapping[str, str] | None = None,
    identity: Mapping[str, Any] | None = None,
    journal_dir: Path = JOURNAL_DIR,
    clients: Mapping[str, Any] | None = None,
    apply_activation: Callable[[Path], None] | None = None,
    apply_shutdown: Callable[[Path], Mapping[str, Any]] | None = None,
    generate_activation: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    generate_shutdown: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    read_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    read_shutdown_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    fingerprint: Callable[[Path], Mapping[str, Any]] | None = None,
    workspace: Callable[[], str] | None = None,
    clock: Callable[[], datetime] = _utc_now,
    sleep: Callable[[float], None] | None = None,
    identity_factory: Callable[[], dict[str, str]] | None = None,
    assume_role: Callable[..., Mapping[str, str]] | None = None,
    post_span: Callable[..., Any] | None = None,
    transport_factory: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    if not authorized_synthetic(env):
        fail(
            f"{SYNTHETIC_AUTHORIZED_ENV}=1 is required for "
            "--synthetic-missing-params --execute"
        )
    spec = synthetic_spec(identity)
    minted = (
        identity_factory()
        if identity_factory is not None
        else mint_synthetic_identities(clock=clock)
    )
    require_isolated_identities(minted)
    envelope_body = render_synthetic_envelope(minted, spec)
    payload = render_synthetic_payload(minted, spec)
    envelope_digest = hashlib.sha256(envelope_body).hexdigest()
    sleeper = resolve_sleep(sleep)
    run_id = clock().strftime("%Y%m%dT%H%M%SZ")
    journal = RunJournal.create_exclusive(
        journal_dir,
        run_id,
        {
            "part": "6.1",
            "case": "C",
            "variant": "synthetic",
            "run_kind": SYNTHETIC_KIND,
            "label": "SYNTHETIC",
            "run_id": run_id,
            "account": spec["account"],
            "region": spec["region"],
            "authorized_env": SYNTHETIC_AUTHORIZED_ENV,
            "tool_executed": False,
            "live_iam_action_executed": False,
            "envelope_sha256": envelope_digest,
            "session_id": minted["session_id"],
            "span_id": minted["span_id"],
            "event_id": minted["event_id"],
        },
        name=synthetic_journal_name(run_id),
    )
    journal_dir.mkdir(parents=True, exist_ok=True)
    envelope_artifact = journal_dir / f"part6-1-synthetic-missing-params-{run_id}-envelope.json"
    span_artifact = journal_dir / f"part6-1-synthetic-missing-params-{run_id}-span.json"
    envelope_artifact.write_bytes(envelope_body)
    span_artifact.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    journal.data["synthetic_inputs"] = {
        "envelope_path": str(envelope_artifact),
        "span_path": str(span_artifact),
        "envelope_bytes": len(envelope_body),
        "envelope_sha256": envelope_digest,
        "tool_call_time": minted["tool_call_time"],
        "event_time": minted["event_time"],
    }
    journal.persist()
    limiter = SendLimiter()
    caps = SyntheticWriteCaps()
    shutdown_status: dict[str, Any] = {"status": "not_started"}
    observation: dict[str, Any] = {}
    send: SendResult | None = None
    activation_attempted = False
    live_clients = clients if clients is not None else regional_clients()
    if "iam" in live_clients:
        raise PrerequisiteError("synthetic Case C must not construct an IAM client")
    read_plan = read_plan_json or read_activation_plan_json
    prints = fingerprint or plan_fingerprint
    workspace_fn = workspace or terraform_workspace_name
    apply_fn = apply_activation or (
        lambda path: run_terraform(["apply", "-input=false", str(path)])
    )
    read_shutdown_plan = read_shutdown_plan_json or read_activation_plan_json

    def _shutdown() -> None:
        nonlocal shutdown_status
        produce = generate_shutdown or (lambda: default_generate_shutdown(clock=clock))
        consume = apply_shutdown or (lambda path: default_apply_shutdown(path))
        shutdown_status = run_mandatory_shutdown(
            journal=journal,
            mode="case-c-synthetic-missing-params",
            generate=produce,
            validate=lambda plan, path: validate_shutdown_plan(plan, path=path),
            apply=consume,
            verify=lambda: verify_shutdown_state(live_clients),
            clock=clock,
            read_plan=read_shutdown_plan,
            fingerprint=prints,
        )

    def _apply(path: Path) -> None:
        nonlocal activation_attempted
        activation_attempted = True
        apply_fn(path)

    try:
        snapshot = inspect_synthetic_live(
            live_clients,
            workspace=workspace_fn,
            minted=minted,
            spec=spec,
            mapping_state=DISABLED_MAPPING_STATE,
        )
        journal.data["source_baseline"] = snapshot["source"]
        journal.data["dlq_baseline"] = snapshot["dlq"]
        journal.data["existing_records"] = snapshot["existing_records"]
        journal.persist()

        def _assume() -> Mapping[str, str]:
            if assume_role is None:
                return assume_synthetic_role(
                    live_clients["sts"], minted["session_id"], SyntheticWriteCaps()
                )
            return assume_role(minted["session_id"])

        credentials = dispatch_synthetic_assume(
            journal,
            caps,
            minted["session_id"],
            _assume,
        )

        def _post() -> Any:
            if post_span is None:
                return post_synthetic_span(
                    payload=payload,
                    credentials=credentials,
                    caps=SyntheticWriteCaps(),
                    transport_factory=transport_factory,
                )
            return post_span(credentials)

        posted = dispatch_synthetic_post(
            journal,
            caps,
            span_id=minted["span_id"],
            post=_post,
        )
        journal.data["collector_post"] = {
            "status_code": getattr(posted, "status_code", None),
            "outcome": getattr(posted, "outcome", None),
            "span_id": minted["span_id"],
            "replay": False,
        }
        journal.persist()
        inspect_evidence_result = verify_synthetic_span_evidence(
            live_clients,
            minted=minted,
            payload=payload,
            bucket=snapshot["bucket"],
            raw_s3_key=posted.raw_s3_key,
            raw_s3_version_id=posted.raw_s3_version_id,
            spec=spec,
        )
        journal.data["evidence"] = {
            "raw_s3_key": posted.raw_s3_key,
            "raw_s3_version_id": posted.raw_s3_version_id,
            "s3_version": inspect_evidence_result.get("s3_version"),
        }
        journal.persist()
        produce_enable = generate_activation or (
            lambda: default_generate_synthetic_enable(clock=clock)
        )
        plan_path, _plan = produce_enable()
        require_fresh_synthetic_enable_plan(plan_path)
        index = journal.begin({"op": "apply_activation", "plan": str(plan_path)})
        apply_validated_activation(
            plan_path,
            apply=_apply,
            read_plan=read_plan,
            fingerprint=prints,
        )
        journal.complete(index, {"status": "applied"})
        wait_for_mapping_state(
            lambda: live_clients["lambda"].get_event_source_mapping(UUID=MAPPING_UUID),
            expected=ENABLED_MAPPING_STATE,
            deadline=clock() + MAPPING_TRANSITION_WINDOW,
            sleep=sleeper,
            clock=clock,
        )
        inspect_targets(live_clients)
        inspect_worker(live_clients)
        send = send_preserved_envelope(
            journal=journal,
            limiter=limiter,
            send_message=live_clients["sqs"].send_message,
            body=envelope_body,
            clock=clock,
            expected_sha256=envelope_digest,
        )
        journal.data["send"] = {
            "kind": send.kind,
            "message_id": send.message_id,
            "attempted_at": send.attempted_at,
            "envelope_sha256": send.envelope_sha256,
        }
        journal.persist()
        if send.kind != "success":
            raise AcceptanceError(f"SendMessage was {send.kind}; not retrying")
        if not send.message_id:
            raise AcceptanceError("SendMessage success is missing MessageId")
        message_id = send.message_id
        start_time_ms = send_attempt_start_ms(send.attempted_at)
        deadline = persist_observation_deadline(
            journal,
            send=send,
            window=SYNTHETIC_OBSERVATION_WINDOW,
            mode="case-c-synthetic-missing-params",
        )
        captured_finding: dict[str, Any] | None = None
        captured_retry_clock: dict[str, Any] | None = None
        keys = synthetic_record_keys(minted, spec)

        def poll() -> dict[str, Any]:
            nonlocal captured_finding, captured_retry_clock
            source = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=SOURCE_QUEUE_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="source",
            )
            dlq = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=DLQ_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="dlq",
            )
            require_client_region(live_clients["logs"], label="logs")
            logs = collect_worker_log_events(
                live_clients["logs"].filter_log_events,
                log_group_name=WORKER_LOG_GROUP,
                message_id=message_id,
                start_time_ms=start_time_ms,
                deadline=deadline,
                clock=clock,
            )
            mapping = live_clients["lambda"].get_event_source_mapping(UUID=MAPPING_UUID)
            targets = collect_event_rule_targets(
                live_clients["events"].list_targets_by_rule,
                rule_name=EVENT_RULE_NAME,
            )
            worker = live_clients["lambda"].get_function_configuration(
                FunctionName=WORKER_NAME
            )
            finding = _get_item(live_clients["dynamodb"], keys["finding"])
            if finding is not None and captured_finding is None:
                captured_finding = copy.deepcopy(finding)
            finding_keys = collect_finding_keys(
                live_clients["dynamodb"].query,
                deadline=deadline,
                clock=clock,
                event_id=minted["event_id"],
                account=spec["account"],
            )
            captured_retry_clock = ingest_synthetic_retry_clock(
                logs,
                message_id=message_id,
                event_id=minted["event_id"],
                captured=captured_retry_clock,
            )
            if captured_retry_clock is not None and "retry_clock" not in journal.data:
                journal.data["retry_clock"] = journal_retry_clock(captured_retry_clock)
                journal.persist()
            return {
                "send": send,
                "finding": finding,
                "original_finding": captured_finding,
                "correlation": _get_item(live_clients["dynamodb"], keys["correlation"]),
                "finding_keys": finding_keys,
                "logs": logs,
                "retry_clock": captured_retry_clock,
                "source": source,
                "dlq": dlq,
                "dlq_baseline": journal.data.get("dlq_baseline") or REVIEWED_DLQ_BASELINE,
                "mapping_state": mapping.get("State"),
                "correlation_target_present": any(
                    target.get("Arn") == EXPECTED_QUEUE_ARN for target in targets
                ),
                "worker_code_sha256": worker.get("CodeSha256"),
            }

        def accept(snapshot: Mapping[str, Any]) -> None:
            evaluate_synthetic_acceptance(
                finding=snapshot.get("finding"),
                correlation=snapshot.get("correlation"),
                finding_keys=snapshot.get("finding_keys"),
                logs=snapshot.get("logs") or [],
                send=send,
                source=snapshot["source"],
                dlq=snapshot["dlq"],
                dlq_baseline=snapshot["dlq_baseline"],
                original_finding=snapshot.get("original_finding"),
                minted=minted,
                spec=spec,
                retry_clock=snapshot.get("retry_clock"),
            )

        observation = observe_until(
            deadline=deadline,
            poll=poll,
            sleep=sleeper,
            clock=clock,
            unexpected=unexpected_activity,
            accept=accept,
        )
        journal.data["observation"] = {
            "status": observation.get("observation"),
            "unexpected_reason": observation.get("unexpected_reason"),
        }
        journal.persist()
        if observation.get("observation") != "passed":
            raise AcceptanceError(
                observation.get("unexpected_reason")
                or observation.get("observation")
                or "observation failed"
            )
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        journal.data["error"] = type(exc).__name__
        try:
            journal.persist()
        except JournalError:
            pass
        raise
    finally:
        if activation_attempted:
            try:
                _shutdown()
            except Exception as exc:  # noqa: BLE001
                shutdown_status = {
                    "status": "failed",
                    "error": type(exc).__name__,
                    "message": str(exc),
                }
        elif shutdown_status.get("status") == "not_started":
            shutdown_status = {
                "status": "skipped",
                "reason": "activation_not_attempted",
            }
        persist_final_verdict(
            journal=journal,
            observation=observation,
            shutdown_status=shutdown_status,
        )
    if activation_attempted and shutdown_status.get("status") != "passed":
        raise ShutdownError("shutdown failed; overall acceptance cannot pass")
    return journal.data


def authorized_case_b_replay(env: Mapping[str, str] | None = None) -> bool:
    values = os.environ if env is None else env
    return values.get(CASE_B_AUTHORIZED_ENV) == "1"


def case_b_spec(identity: Mapping[str, Any] | None = None) -> dict[str, Any]:
    spec = copy.deepcopy(identity or CASE_B_IDENTITY)
    if spec.get("case") != "B":
        raise EnvelopeError("Case B identity case must be B")
    if spec.get("kind") != CASE_B_KIND:
        raise EnvelopeError("Case B identity kind does not match")
    if spec.get("account") != ACCOUNT or spec.get("region") != REGION:
        raise EnvelopeError("Case B identity account or region does not match")
    if spec.get("role_name") != CASE_B_ROLE_NAME:
        raise EnvelopeError("Case B identity target role does not match")
    if spec.get("policy_arn") != CASE_B_POLICY_ARN:
        raise EnvelopeError("Case B identity policy is not the second deny-only ARN")
    if spec.get("policy_arn") == CASE_B_APPROVED_POLICY_ARN:
        raise EnvelopeError("Case B identity must not use the allowlisted policy")
    if spec.get("future_authorization_env") != CASE_B_AUTHORIZED_ENV:
        raise EnvelopeError("Case B replay authorization env does not match")
    return spec


def case_b_review_plan() -> dict[str, Any]:
    spec = case_b_spec()
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "live_execute_blocked": True,
        "part": "6.1",
        "case": "B",
        "run_kind": CASE_B_KIND,
        "classification": spec.get("classification"),
        "authorized_env": CASE_B_AUTHORIZED_ENV,
        "agent_authorized_env": CASE_B_AGENT_AUTHORIZED_ENV,
        "must_not_reuse_env": spec.get("must_not_reuse_env"),
        "account": spec["account"],
        "region": spec["region"],
        "target_role": spec["role_name"],
        "policy_arn": spec["policy_arn"],
        "boundary_allowlist_policy_arn": spec["boundary_allowlist_policy_arn"],
        "envelope_recovered": spec.get("envelope_recovered"),
        "iam_ready": spec.get("iam_ready"),
        "envelope_blocker": spec.get("envelope_blocker"),
        "iam_blocker": spec.get("iam_blocker"),
        "future_agent_command": spec.get("future_agent_command"),
        "future_command": spec.get("future_replay_command"),
        "processing_during_agent_phase": DISABLED_MAPPING_STATE,
        "envelope": {
            "path": str(ROOT / spec["envelope_path"]),
            "bytes": spec.get("envelope_bytes"),
            "sha256": spec.get("envelope_sha256"),
            "event_id": spec.get("event_id"),
            "session_id": spec.get("session_id"),
            "span_id": spec.get("span_id"),
            "role_name": spec["role_name"],
            "policy_arn": spec["policy_arn"],
            "reconstructed_from_lookup_events": False,
        },
        "activation": {
            "generate_fresh_mapping_only_enable_at_runtime": True,
            "do_not_reuse_part44_enable_plan": str(REVIEWED_ENABLE_PLAN),
            "validate_before_apply": (
                "terraform show -json of the exact generated binary, then "
                "validate_case_b_activation_plan: mapping enabled only, "
                "policy B and scoped grant unchanged"
            ),
            "expected_action": (
                "in-place enabled=false → true on mapping "
                f"{MAPPING_UUID}; no EventBridge SQS target, worker, IAM, or UI changes"
            ),
            "apply_only_the_validated_binary": True,
            "attribution_case_b_enabled_must_stay_true": True,
            "older_acceptance_modes_keep_case_b_false": True,
        },
        "live_prerequisites": {
            "account": spec["account"],
            "region": spec["region"],
            "workspace": EXPECTED_WORKSPACE,
            "mapping_before": DISABLED_MAPPING_STATE,
            "mapping_after": ENABLED_MAPPING_STATE,
            "source_queue": EMPTY_QUEUE,
            "dlq": REVIEWED_DLQ_BASELINE,
            "finding": "absent for the recovered event",
            "correlation": "absent for the recovered event",
            "independent_aws_role_and_policy_required": True,
            "missing_or_malformed_results_block": True,
        },
        "future_writes": {
            "generate_fresh_activation_plan": 1,
            "apply_validated_activation": 1,
            "sqs_send_message": MAX_SEND_ATTEMPTS,
            "apply_fresh_shutdown": 1,
            "retries": "total_max_attempts=1; no automatic resend",
            "agent_rerun_on_observation_failure": False,
        },
        "observation": {
            "window_minutes": int(CASE_B_OBSERVATION_WINDOW.total_seconds() // 60),
            "begins_at": "send attempt",
            "deadline_persisted_before_polling": True,
            "deadline_shared_by_polls_and_pagination": True,
            "deadline_never_extended": True,
        },
        "attachment_inspection": {
            "source": CASE_B_ATTACHMENT_SOURCE,
            "paginated": True,
            "before_activation": True,
            "rechecked_after_shutdown": True,
            "expected_policy_arns": expected_case_b_attachments(spec),
            "agent_phase_baseline": agent_phase_attachment_baseline(spec),
            "attach_or_detach": False,
            "fails_closed_on_malformed_or_partial_pages": True,
        },
        "shutdown": {
            "generate_after_activation": True,
            "reuse_pre_activation_noop": False,
            "require_state": DISABLED_MAPPING_STATE,
            "skipped_if_activation_not_attempted": True,
            "carry_reviewed_case_b_iam": True,
            "attribution_case_b_enabled_must_stay_true": True,
            "journal_attempting_before_apply": True,
            "validates_the_applied_binary": True,
            "apply_result_recorded_separately_from_verification": True,
            "no_automatic_reapply_after_uncertainty": True,
        },
        "never": [
            "apply or SendMessage from review-only mode",
            "reuse Part 4.4, Case F, Case C, or independent-agent live authorization",
            "reconstruct the envelope from LookupEvents",
            "copy role or policy from telemetry into AWS-observed fields",
            "add the second policy to the operator boundary allowlist",
            "claim EventBridge-to-SQS delivery",
            "detach the deny-only policy by default",
            "mark Part 6 complete",
        ],
        "proves_when_later_executed": [
            "violation / unapproved_tuple / medium finding for the second deny-only policy",
            "terminal attribution match to the instrumented span",
        ],
        "does_not_prove": [
            "Part 6 as a whole",
            "automatic EventBridge-to-SQS delivery",
            "the original denied-path match",
        ],
        "detach_cleanup": False,
        "persistent_attachment_consequence": spec.get(
            "persistent_attachment_consequence"
        ),
    }


def case_b_enable_plan_path(generated_at: datetime) -> Path:
    stamp = generated_at.strftime("%Y%m%dT%H%M%SZ")
    return (
        ROOT
        / "build"
        / "terraform"
        / f"alpha01-part6-1-case-b-replay-enable-{stamp}.tfplan"
    )


def require_fresh_case_b_enable_plan(path: Path) -> None:
    require_fresh_duplicate_enable_plan(path)
    stem = path.stem
    if "missing-finding-enable" in stem or "synthetic-missing-params-enable" in stem:
        raise PrerequisiteError("refusing to reuse another case's enable plan")
    if "case-b-replay-enable" not in stem:
        raise PrerequisiteError(
            "Case B replay enable plan name must include case-b-replay-enable"
        )


def case_b_journal_name(run_id: str) -> str:
    return f"part6-1-case-b-replay-{run_id}.json"


def case_b_shutdown_plan_path(generated_at: datetime) -> Path:
    stamp = generated_at.strftime("%Y%m%dT%H%M%SZ")
    return (
        ROOT
        / "build"
        / "terraform"
        / f"alpha01-part6-1-case-b-replay-disable-{stamp}.tfplan"
    )


def require_fresh_case_b_shutdown_plan(path: Path) -> None:
    if path.stem in FORBIDDEN_SHUTDOWN_STEMS or "enable" in path.stem:
        raise PlanValidationError("refusing to reuse a pre-activation plan as shutdown")
    if "case-b-replay-disable" not in path.stem:
        raise PlanValidationError(
            "Case B shutdown plan name must include case-b-replay-disable"
        )


def default_generate_case_b_enable(
    *,
    clock: Callable[[], datetime] = _utc_now,
) -> tuple[Path, dict[str, Any]]:
    path = case_b_enable_plan_path(clock())
    require_fresh_case_b_enable_plan(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    run_terraform(
        [
            "plan",
            "-input=false",
            *case_b_mapping_flag_args(mapping_only=True),
            f"-out={path}",
        ]
    )
    shown = run_terraform(["show", "-json", str(path)])
    json_path = path.with_suffix(".json")
    json_path.write_text(shown.stdout, encoding="utf-8")
    plan = json.loads(shown.stdout)
    if not isinstance(plan, dict):
        raise PlanValidationError("activation plan JSON must be an object")
    return path, plan


def default_generate_case_b_shutdown(
    *,
    clock: Callable[[], datetime] = _utc_now,
) -> tuple[Path, dict[str, Any]]:
    path = case_b_shutdown_plan_path(clock())
    require_fresh_case_b_shutdown_plan(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    run_terraform(
        [
            "plan",
            "-input=false",
            *case_b_mapping_flag_args(mapping_only=False),
            f"-out={path}",
        ]
    )
    shown = run_terraform(["show", "-json", str(path)])
    json_path = path.with_suffix(".json")
    json_path.write_text(shown.stdout, encoding="utf-8")
    plan = json.loads(shown.stdout)
    if not isinstance(plan, dict):
        raise PlanValidationError("shutdown plan JSON must be an object")
    return path, plan


def load_case_b_envelope(path: Path, spec: Mapping[str, Any]) -> bytes:
    if spec.get("envelope_recovered") is not True:
        raise EnvelopeError(
            "Case B EventBridge envelope was not recovered from probe logs; "
            "do not reconstruct a replacement from LookupEvents"
        )
    expected_bytes = spec.get("envelope_bytes")
    expected_sha = spec.get("envelope_sha256")
    if not isinstance(expected_bytes, int) or not isinstance(expected_sha, str):
        raise EnvelopeError("recovered Case B envelope is missing byte count or SHA-256")
    if not path.is_file():
        raise EnvelopeError(
            f"Case B EventBridge envelope is missing at {path}; "
            "do not reconstruct a replacement from LookupEvents"
        )
    body = path.read_bytes()
    digest = hashlib.sha256(body).hexdigest()
    if len(body) != expected_bytes or digest != expected_sha:
        raise EnvelopeError(
            "envelope byte length or SHA-256 does not match the preserved artifact"
        )
    try:
        envelope = json.loads(body)
    except json.JSONDecodeError as exc:
        raise EnvelopeError("preserved envelope is not JSON") from exc
    if not isinstance(envelope, dict):
        raise EnvelopeError("preserved envelope must be a JSON object")
    detail = envelope.get("detail")
    if not isinstance(detail, Mapping):
        raise EnvelopeError("preserved envelope is missing CloudTrail detail")
    if envelope.get("account") != spec["account"] or envelope.get("region") != spec["region"]:
        raise EnvelopeError("envelope account or region does not match the reviewed event")
    for field in ("event_id", "request_id", "event_time", "session_id", "span_id"):
        value = spec.get(field)
        if not isinstance(value, str) or not value:
            raise EnvelopeError(
                "independent AWS identity parameters are missing; "
                "Case B cannot fill them from telemetry"
            )
    if detail.get("eventID") != spec["event_id"]:
        raise EnvelopeError("envelope eventID does not match the reviewed event")
    if detail.get("eventTime") != spec["event_time"]:
        raise EnvelopeError("envelope eventTime must stay unaltered")
    if detail.get("eventName") != "AttachRolePolicy":
        raise EnvelopeError("envelope eventName does not match the reviewed event")
    if detail.get("errorCode") not in {None, ""}:
        raise EnvelopeError("Case B envelope must be a successful AttachRolePolicy")
    if detail.get("requestID") != spec["request_id"]:
        raise EnvelopeError("envelope requestID does not match the reviewed event")
    identity = detail.get("userIdentity") or {}
    if not isinstance(identity, Mapping):
        raise EnvelopeError("envelope userIdentity is missing")
    issuer = ((identity.get("sessionContext") or {}).get("sessionIssuer") or {})
    if not isinstance(issuer, Mapping) or issuer.get("arn") != spec["execution_role_arn"]:
        raise EnvelopeError("envelope execution role does not match")
    session = (identity.get("sessionContext") or {}).get("sourceIdentity")
    if session != spec["session_id"]:
        raise EnvelopeError("envelope SourceIdentity does not match the reviewed event")
    params = detail.get("requestParameters")
    if not isinstance(params, Mapping):
        raise EnvelopeError(
            "AWS role or policy parameters are missing; Case B cannot pass by "
            "copying telemetry"
        )
    role_name = params.get("roleName")
    policy_arn = params.get("policyArn")
    if not isinstance(role_name, str) or not role_name:
        raise EnvelopeError(
            "AWS role parameter is missing; Case B cannot pass by copying telemetry"
        )
    if not isinstance(policy_arn, str) or not policy_arn:
        raise EnvelopeError(
            "AWS policy parameter is missing; Case B cannot pass by copying telemetry"
        )
    if role_name != spec["role_name"] or policy_arn != spec["policy_arn"]:
        raise EnvelopeError("envelope role or policy does not match the independent Case B pair")
    if policy_arn == CASE_B_APPROVED_POLICY_ARN:
        raise EnvelopeError("allowlisted policy is not Case B")
    if policy_arn == ADMIN_POLICY_ARN or "AdministratorAccess" in policy_arn:
        raise EnvelopeError("AdministratorAccess cannot be used for Case B")
    if spec.get("span_id") in RESERVED_SPAN_IDS and spec.get("envelope_recovered") is True:
        # Mocked recovered envelopes may reuse the reserved test span.
        pass
    return body


def case_b_log_assertions(
    events: list[Mapping[str, Any]],
    *,
    message_id: str,
    event_id: str,
) -> Mapping[str, Any]:
    matched = []
    for event in events:
        message = event.get("message")
        if not isinstance(message, str) or message_id not in message:
            continue
        try:
            payload = json.loads(message)
        except json.JSONDecodeError:
            payload = {"raw": message}
        matched.append(payload)
    if not matched:
        raise AcceptanceError("worker logs do not mention the new SQS MessageId")
    completed = None
    for payload in matched:
        if payload.get("cloudtrail_event_id") not in {None, event_id}:
            continue
        if (
            payload.get("policy_processing") == EXPECTED_POLICY_MODE
            and payload.get("finding_status") == "created"
            and payload.get("attribution_state") == "finalized"
            and payload.get("message_completed") is True
        ):
            completed = payload
            break
    if completed is None:
        raise AcceptanceError(
            "logs do not show required policy and terminal attribution completion "
            "for this MessageId"
        )
    return completed


def evaluate_case_b_acceptance(
    *,
    finding: Mapping[str, Any] | None,
    correlation: Mapping[str, Any] | None,
    finding_keys: list[Mapping[str, Any]] | None,
    logs: list[Mapping[str, Any]],
    send: SendResult,
    source: Mapping[str, int],
    dlq: Mapping[str, int],
    dlq_baseline: Mapping[str, int],
    spec: Mapping[str, Any],
) -> None:
    if send.kind != "success" or not send.message_id:
        raise AcceptanceError("acceptance requires a definite SendMessage success")
    if finding is None:
        raise AcceptanceError("finding is missing after Case B delivery")
    if correlation is None:
        raise AcceptanceError("correlation is missing after Case B delivery")
    expected = spec["expected_finding"]
    finding_key = spec["finding_key"]
    native_finding = deserialize_typed_item(finding, label="finding")
    try:
        validated = parse_stored_finding_item(
            native_finding,
            expected_pk=finding_key["PK"],
            expected_sk=finding_key["SK"],
        )
    except PolicyFindingRecordError as exc:
        raise AcceptanceError(str(exc)) from exc
    if validated.get("outcome") != "violation":
        raise AcceptanceError("finding outcome is not violation")
    if validated.get("reason") != "unapproved_tuple":
        raise AcceptanceError("finding reason is not unapproved_tuple")
    if validated.get("severity") != "medium":
        raise AcceptanceError("finding severity is not medium")
    if validated.get("aws_account") != spec["account"]:
        raise AcceptanceError("finding account does not match")
    if validated.get("event_id") != spec["event_id"]:
        raise AcceptanceError("finding event_id does not match")
    if validated.get("considered_boundary_digest") != expected["considered_boundary_digest"]:
        raise AcceptanceError("finding boundary digest does not match")
    if validated.get("considered_boundary_version") != expected["considered_boundary_version"]:
        raise AcceptanceError("finding boundary version does not match")
    if validated.get("observed_role_name") != spec["role_name"]:
        raise AcceptanceError("finding observed role does not match independent AWS parameters")
    if validated.get("observed_policy_arn") != spec["policy_arn"]:
        raise AcceptanceError("finding observed policy does not match independent AWS parameters")
    if validated.get("observed_policy_arn") == CASE_B_APPROVED_POLICY_ARN:
        raise AcceptanceError("finding used the allowlisted policy")
    forbidden = {"status", "terminal", "matched_span_id", "finalization_reason"}
    if forbidden & set(finding):
        raise AcceptanceError("finding must not invent an attribution result")
    if _attr(correlation, "session_id", "S") != spec["session_id"]:
        raise AcceptanceError("correlation session does not match")
    if _attr(correlation, "event_id", "S") != spec["event_id"]:
        raise AcceptanceError("correlation event_id does not match")
    if correlation.get("terminal", {}).get("BOOL") is not True:
        raise AcceptanceError("correlation must be terminal")
    if _attr(correlation, "status", "S") != "match":
        raise AcceptanceError("correlation status must be match")
    if _attr(correlation, "matched_span_id", "S") != spec["span_id"]:
        raise AcceptanceError("correlation matched_span_id does not match")
    actual_keys = finding_key_identities(
        list(finding_keys or []),
        event_id=spec["event_id"],
        account=spec["account"],
    )
    expected_keys = [
        {"PK": {"S": finding_key["PK"]}, "SK": {"S": finding_key["SK"]}}
    ]
    if actual_keys != expected_keys:
        raise AcceptanceError("finding-key set did not add exactly the expected key")
    case_b_log_assertions(
        logs, message_id=send.message_id, event_id=spec["event_id"]
    )
    if source != EMPTY_QUEUE:
        raise AcceptanceError(
            f"source queue did not return to empty: {source}; "
            "approximate counts alone are not proof of acknowledgement"
        )
    if dlq != dlq_baseline:
        raise AcceptanceError("DLQ counts moved from the recorded baseline")


CASE_B_ATTACHMENT_SOURCE = "iam:ListAttachedRolePolicies"


def case_b_regional_clients() -> dict[str, Any]:
    """Case B also reads IAM attachments. Other modes construct no IAM client."""
    import boto3

    clients = dict(regional_clients())
    session = boto3.session.Session(region_name=REGION)
    clients["iam"] = session.client("iam", config=NO_RETRY)
    return clients


def collect_role_attachments(
    list_page: Callable[..., Any],
    *,
    role_name: str,
) -> tuple[list[str], int]:
    """Paginate ListAttachedRolePolicies, failing closed.

    Malformed pages, a missing or repeated continuation marker, a
    duplicate ARN, and an inaccessible later page all raise rather than
    returning a short or empty list.
    """
    if not isinstance(role_name, str) or not role_name:
        raise PrerequisiteError("attachment inspection requires the target role name")
    arns: list[str] = []
    marker: str | None = None
    seen: set[str] = set()
    pages = 0
    while True:
        kwargs: dict[str, Any] = {"RoleName": role_name}
        if marker is not None:
            kwargs["Marker"] = marker
        response = _inspect(
            "iam ListAttachedRolePolicies",
            lambda request=kwargs: list_page(**request),
        )
        pages += 1
        if not isinstance(response, Mapping):
            raise PrerequisiteError(
                "ListAttachedRolePolicies must return an object"
            )
        page = response.get("AttachedPolicies")
        if not isinstance(page, list):
            raise PrerequisiteError("AttachedPolicies must be a list")
        for entry in page:
            if not isinstance(entry, Mapping):
                raise PrerequisiteError("attached policy entry must be an object")
            arn = entry.get("PolicyArn")
            if not isinstance(arn, str) or not arn.strip():
                raise PrerequisiteError("attached policy ARN is malformed")
            if arn in arns:
                raise PrerequisiteError("attached policy ARN repeated across pages")
            arns.append(arn)
        truncated = response.get("IsTruncated", False)
        if not isinstance(truncated, bool):
            raise PrerequisiteError("IsTruncated is malformed")
        nxt = response.get("Marker")
        if not truncated:
            return arns, pages
        if not isinstance(nxt, str) or not nxt.strip():
            raise PrerequisiteError(
                "attached policy pagination is truncated without a continuation marker"
            )
        if nxt in seen:
            raise PrerequisiteError("attached policy continuation marker repeated")
        seen.add(nxt)
        marker = nxt


def expected_case_b_attachments(spec: Mapping[str, Any]) -> list[str]:
    baseline = spec.get("attachment_baseline")
    if isinstance(baseline, Mapping):
        expected = baseline.get("worker_replay_expected")
        if isinstance(expected, list) and expected:
            if not all(isinstance(item, str) and item for item in expected):
                raise PrerequisiteError(
                    "reviewed Case B attachment baseline is malformed"
                )
            return sorted(set(expected))
    return sorted({spec["boundary_allowlist_policy_arn"], spec["policy_arn"]})


def agent_phase_attachment_baseline(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Return the recorded agent-phase baseline, never inferred from the replay."""
    baseline = spec.get("attachment_baseline")
    recorded = baseline.get("agent_phase") if isinstance(baseline, Mapping) else None
    if not isinstance(recorded, Mapping):
        return {
            "recorded": False,
            "reason": "no recorded agent-phase baseline in the reviewed identity",
            "inferred_from_replay": False,
        }
    arns = recorded.get("policy_arns")
    if not isinstance(arns, list) or not all(
        isinstance(item, str) and item for item in arns
    ):
        raise PrerequisiteError("recorded agent-phase attachment baseline is malformed")
    return {
        "recorded": True,
        "phase": "agent_phase_before_attach",
        "source": recorded.get("source"),
        "recorded_by": recorded.get("recorded_by"),
        "policy_arns": sorted(set(arns)),
        "inferred_from_replay": False,
    }


def inspect_case_b_attachments(
    clients: Mapping[str, Any],
    *,
    spec: Mapping[str, Any],
    phase: str,
    clock: Callable[[], datetime] = _utc_now,
) -> dict[str, Any]:
    """Inspect the live target attachments. Never attaches or detaches."""
    iam = clients.get("iam")
    if iam is None:
        raise PrerequisiteError(
            "iam client is required for the Case B attachment baseline"
        )
    role_name = spec["role_name"]
    arns, pages = collect_role_attachments(
        iam.list_attached_role_policies, role_name=role_name
    )
    observed = sorted(set(arns))
    expected = expected_case_b_attachments(spec)
    report = {
        "phase": phase,
        "source": CASE_B_ATTACHMENT_SOURCE,
        "inspected_at": isoformat_z(clock()),
        "target_role": role_name,
        "policy_arns": observed,
        "expected_policy_arns": expected,
        "pages": pages,
        "complete": True,
    }
    if observed != expected:
        missing = [arn for arn in expected if arn not in observed]
        unexpected = [arn for arn in observed if arn not in expected]
        raise PrerequisiteError(
            "target attachments do not match the reviewed Case B baseline; "
            f"missing={missing} unexpected={unexpected}"
        )
    return report


def compare_case_b_attachments(
    baseline: Mapping[str, Any],
    observed: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare normalized attachment sets before activation and after shutdown."""
    before = sorted(set(baseline.get("policy_arns") or []))
    after = sorted(set(observed.get("policy_arns") or []))
    if before != after:
        raise ShutdownError(
            "target attachments changed during the replay; "
            f"before={before} after={after}"
        )
    return {
        "status": "unchanged",
        "policy_arns": after,
        "before_phase": baseline.get("phase"),
        "after_phase": observed.get("phase"),
        "inspected_at": observed.get("inspected_at"),
    }


def inspect_case_b_live(
    clients: Mapping[str, Any],
    *,
    spec: Mapping[str, Any],
    workspace: Callable[[], str],
    mapping_state: str,
    deadline: datetime,
    clock: Callable[[], datetime] = _utc_now,
) -> dict[str, Any]:
    inspect_caller(clients, workspace)
    mapping = inspect_mapping(clients, expected_state=mapping_state)
    targets = inspect_targets(clients)
    worker = inspect_worker(clients)
    source, dlq = inspect_queues(clients)
    ddb = clients.get("dynamodb")
    if ddb is None:
        raise PrerequisiteError("dynamodb client is required")
    finding = _get_item(ddb, spec["finding_key"])
    correlation = _get_item(ddb, spec["correlation_key"])
    finding_keys = collect_finding_keys(
        ddb.query,
        deadline=deadline,
        clock=clock,
        event_id=spec["event_id"],
        account=spec["account"],
    )
    evidence = inspect_evidence(
        clients,
        span_key=spec["span_key"],
        evidence=spec["evidence"],
        session=spec["session_id"],
        span=spec["span_id"],
    )
    existing = existing_record_baseline(
        {"finding": finding, "correlation": correlation}
    )
    require_first_processing(existing)
    if finding_keys:
        raise BaselineConflictError(
            "a finding key already exists for this Case B event and boundary; "
            "the proposed run would not be first processing"
        )
    return {
        "mapping": mapping,
        "targets": targets,
        "worker": worker,
        "source": source,
        "dlq": dlq,
        "finding": finding,
        "correlation": correlation,
        "finding_keys": finding_keys,
        "evidence": evidence,
        "existing_records": existing,
    }


def execute_case_b_replay(
    *,
    env: Mapping[str, str] | None = None,
    identity: Mapping[str, Any] | None = None,
    journal_dir: Path = JOURNAL_DIR,
    envelope_path: Path | None = None,
    clients: Mapping[str, Any] | None = None,
    apply_activation: Callable[[Path], None] | None = None,
    apply_shutdown: Callable[[Path], Mapping[str, Any]] | None = None,
    generate_activation: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    generate_shutdown: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    read_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    read_shutdown_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    fingerprint: Callable[[Path], Mapping[str, Any]] | None = None,
    workspace: Callable[[], str] | None = None,
    clock: Callable[[], datetime] = _utc_now,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    if not authorized_case_b_replay(env):
        fail(
            f"{CASE_B_AUTHORIZED_ENV}=1 is required for "
            "--case-b-replay --execute"
        )
    spec = case_b_spec(identity)
    body = load_case_b_envelope(
        Path(envelope_path or (ROOT / spec["envelope_path"])),
        spec,
    )
    sleeper = resolve_sleep(sleep)
    run_id = clock().strftime("%Y%m%dT%H%M%SZ")
    journal = RunJournal.create_exclusive(
        journal_dir,
        run_id,
        {
            "part": "6.1",
            "case": "B",
            "run_kind": CASE_B_KIND,
            "classification": spec.get("classification"),
            "run_id": run_id,
            "account": spec["account"],
            "region": spec["region"],
            "envelope_sha256": spec.get("envelope_sha256"),
            "authorized_env": CASE_B_AUTHORIZED_ENV,
            "does_not_prove": "automatic EventBridge-to-SQS delivery",
        },
        name=case_b_journal_name(run_id),
    )
    limiter = SendLimiter()
    shutdown_status: dict[str, Any] = {"status": "not_started"}
    observation: dict[str, Any] = {}
    send: SendResult | None = None
    activation_attempted = False
    live_clients = clients if clients is not None else case_b_regional_clients()
    read_plan = read_plan_json or read_activation_plan_json
    read_shutdown_plan = read_shutdown_plan_json or read_activation_plan_json
    prints = fingerprint or plan_fingerprint
    workspace_fn = workspace or terraform_workspace_name
    apply_fn = apply_activation or (
        lambda path: run_terraform(["apply", "-input=false", str(path)])
    )
    produce_enable = generate_activation or (
        lambda: default_generate_case_b_enable(clock=clock)
    )
    attachment_baseline: dict[str, Any] | None = None

    def _verify_shutdown() -> dict[str, Any]:
        observed = verify_shutdown_state(live_clients)
        if attachment_baseline is not None:
            recheck = inspect_case_b_attachments(
                live_clients,
                spec=spec,
                phase="worker_replay_after_shutdown",
                clock=clock,
            )
            comparison = compare_case_b_attachments(attachment_baseline, recheck)
            journal.data["attachment_recheck"] = recheck
            journal.data["attachment_comparison"] = comparison
            _journal_quietly(journal.persist)
        return observed

    def _shutdown() -> None:
        nonlocal shutdown_status
        produce = generate_shutdown or (
            lambda: default_generate_case_b_shutdown(clock=clock)
        )
        consume = apply_shutdown or (lambda path: default_apply_shutdown(path))
        shutdown_status = run_mandatory_shutdown(
            journal=journal,
            mode="case-b-replay",
            generate=produce,
            validate=lambda plan, path: validate_case_b_shutdown_plan(plan, path=path),
            apply=consume,
            verify=_verify_shutdown,
            clock=clock,
            read_plan=read_shutdown_plan,
            fingerprint=prints,
        )

    def _apply(path: Path) -> None:
        nonlocal activation_attempted
        activation_attempted = True
        apply_fn(path)

    try:
        snapshot = inspect_case_b_live(
            live_clients,
            spec=spec,
            workspace=workspace_fn,
            mapping_state=DISABLED_MAPPING_STATE,
            deadline=clock() + timedelta(seconds=30),
            clock=clock,
        )
        journal.data["existing_records"] = snapshot["existing_records"]
        journal.data["source_baseline"] = snapshot["source"]
        journal.data["dlq_baseline"] = snapshot["dlq"]
        attachment_baseline = inspect_case_b_attachments(
            live_clients,
            spec=spec,
            phase="worker_replay_before_activation",
            clock=clock,
        )
        journal.data["attachment_baseline"] = {
            "agent_phase": agent_phase_attachment_baseline(spec),
            "worker_replay": attachment_baseline,
            "note": (
                "the replay baseline already contains the agent-phase "
                "attachment; it is not evidence of the earlier baseline"
            ),
        }
        journal.data["preexisting_attachment"] = attachment_baseline["policy_arns"]
        journal.persist()
        plan_path, plan = produce_enable()
        require_fresh_case_b_enable_plan(plan_path)
        try:
            validate_case_b_activation_plan(plan)
        except PlanValidationError as exc:
            raise PrerequisiteError(str(exc)) from exc
        index = journal.begin(
            {"op": "apply_activation", "plan": str(plan_path), "generated": True}
        )
        apply_validated_activation(
            plan_path,
            apply=_apply,
            read_plan=read_plan,
            fingerprint=prints,
        )
        journal.complete(index, {"status": "applied"})
        wait_for_mapping_state(
            lambda: live_clients["lambda"].get_event_source_mapping(
                UUID=MAPPING_UUID
            ),
            expected=ENABLED_MAPPING_STATE,
            deadline=clock() + MAPPING_TRANSITION_WINDOW,
            sleep=sleeper,
            clock=clock,
        )
        inspect_targets(live_clients)
        inspect_worker(live_clients)
        send = send_preserved_envelope(
            journal=journal,
            limiter=limiter,
            send_message=live_clients["sqs"].send_message,
            body=body,
            clock=clock,
            expected_sha256=str(spec.get("envelope_sha256") or ""),
        )
        journal.data["send"] = {
            "kind": send.kind,
            "message_id": send.message_id,
            "attempted_at": send.attempted_at,
            "envelope_sha256": send.envelope_sha256,
        }
        journal.persist()
        if send.kind != "success":
            raise AcceptanceError(f"SendMessage was {send.kind}; not retrying")
        if not send.message_id:
            raise AcceptanceError("SendMessage success is missing MessageId")
        message_id = send.message_id
        start_time_ms = send_attempt_start_ms(send.attempted_at)
        deadline = persist_observation_deadline(
            journal,
            send=send,
            window=CASE_B_OBSERVATION_WINDOW,
            mode="case-b-replay",
        )

        def poll() -> dict[str, Any]:
            source = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=SOURCE_QUEUE_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="source",
            )
            dlq = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=DLQ_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="dlq",
            )
            require_client_region(live_clients["logs"], label="logs")
            logs = collect_worker_log_events(
                live_clients["logs"].filter_log_events,
                log_group_name=WORKER_LOG_GROUP,
                message_id=message_id,
                start_time_ms=start_time_ms,
                deadline=deadline,
                clock=clock,
            )
            finding_keys = collect_finding_keys(
                live_clients["dynamodb"].query,
                deadline=deadline,
                clock=clock,
                event_id=spec["event_id"],
                account=spec["account"],
            )
            mapping = live_clients["lambda"].get_event_source_mapping(
                UUID=MAPPING_UUID
            )
            targets = collect_event_rule_targets(
                live_clients["events"].list_targets_by_rule,
                rule_name=EVENT_RULE_NAME,
            )
            worker = live_clients["lambda"].get_function_configuration(
                FunctionName=WORKER_NAME
            )
            return {
                "send": send,
                "finding": _get_item(live_clients["dynamodb"], spec["finding_key"]),
                "correlation": _get_item(
                    live_clients["dynamodb"], spec["correlation_key"]
                ),
                "finding_keys": finding_keys,
                "logs": logs,
                "source": source,
                "dlq": dlq,
                "dlq_baseline": journal.data.get("dlq_baseline")
                or REVIEWED_DLQ_BASELINE,
                "mapping_state": mapping.get("State"),
                "correlation_target_present": any(
                    target.get("Arn") == EXPECTED_QUEUE_ARN for target in targets
                ),
                "worker_code_sha256": worker.get("CodeSha256"),
            }

        def accept(snapshot: dict[str, Any]) -> None:
            evaluate_case_b_acceptance(
                finding=snapshot.get("finding"),
                correlation=snapshot.get("correlation"),
                finding_keys=snapshot.get("finding_keys"),
                logs=snapshot.get("logs") or [],
                send=snapshot["send"],
                source=snapshot["source"],
                dlq=snapshot["dlq"],
                dlq_baseline=snapshot["dlq_baseline"],
                spec=spec,
            )

        observation = observe_until(
            deadline=deadline,
            poll=poll,
            sleep=sleeper,
            clock=clock,
            unexpected=unexpected_activity,
            accept=accept,
        )
        journal.data["observation"] = {
            "status": observation.get("observation"),
            "unexpected_reason": observation.get("unexpected_reason"),
        }
        journal.persist()
        if observation.get("observation") != "passed":
            raise AcceptanceError(
                observation.get("unexpected_reason")
                or observation.get("observation")
                or "observation failed"
            )
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        journal.data["error"] = type(exc).__name__
        try:
            journal.persist()
        except JournalError:
            pass
        raise
    finally:
        if activation_attempted:
            try:
                _shutdown()
            except Exception as exc:  # noqa: BLE001
                shutdown_status = {
                    "status": "failed",
                    "error": type(exc).__name__,
                    "message": str(exc),
                }
        elif shutdown_status.get("status") == "not_started":
            shutdown_status = {
                "status": "skipped",
                "reason": "activation_not_attempted",
            }
        persist_final_verdict(
            journal=journal,
            observation=observation,
            shutdown_status=shutdown_status,
        )
    if activation_attempted and shutdown_status.get("status") != "passed":
        raise ShutdownError("shutdown failed; overall acceptance cannot pass")
    return journal.data


def case_d_review_plan() -> dict[str, Any]:
    """Review-only Part 6.1 Case D plan (competing eligible spans).

    Case D's execution harness is implemented and locally tested, but
    Case D has not been executed and is not authorized to run live. Live
    execution requires the full correlation pipeline (EventBridge SQS
    target), not the mapping-only replay used by the other Part 6.1
    cases, plus two live deny-only ``AttachRolePolicy`` calls of the
    allowlisted policy. That activation and those IAM writes are a
    separate, later authorization.
    """
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "live_execute_blocked": True,
        "part": "6.1",
        "case": "D",
        "run_kind": CASE_D_KIND,
        "classification": "competing-call / worker-attribution",
        "authorized_env": CASE_D_AUTHORIZED_ENV,
        "must_not_reuse_env": [
            AUTHORIZED_ENV,
            DUPLICATE_AUTHORIZED_ENV,
            MISSING_FINDING_AUTHORIZED_ENV,
            SYNTHETIC_AUTHORIZED_ENV,
            CASE_B_AUTHORIZED_ENV,
            "VAUTYN_COMPETING_CALL_AUTHORIZED",
        ],
        "account": ACCOUNT,
        "region": REGION,
        "scenario": {
            "description": (
                "Two truthful same-role, same-policy spans compete on two "
                "CloudTrail AttachRolePolicy events; each event finalizes as "
                "terminal ambiguous with no matched_span_id."
            ),
            "policy_follows_aws_tuple_and_boundary_independently": True,
            "do_not_manufacture_ambiguity": (
                "Do not drop scoring gates, rewrite tool_call_time, or edit "
                "CloudTrail. Post both spans before either attach."
            ),
            "unproven": (
                "Policy-enabled processing that stores a within_boundary / "
                "approved_tuple finding and a terminal ambiguous correlation "
                "for the same AWS event."
            ),
        },
        "target_role": CASE_D_TARGET_ROLE,
        "policy_arn": CASE_D_POLICY_ARN,
        "expected_policy": CASE_D_EXPECTED_POLICY,
        "expected_attribution": CASE_D_EXPECTED_ATTRIBUTION,
        "boundary_allowlist": (
            "only vautyn-attribution-deny-only; do not add a second policy"
        ),
        "never": [
            ADMIN_POLICY_ARN,
            "tool_call_time rewriting",
            "dropping the resource or policy eligibility gates",
            "detaching the existing deny-only attachment",
            "automatic resubmission after an uncertain write",
        ],
        "bounded_calls": {
            "sts_assume_role": 1,
            "collector_span_posts": 2,
            "iam_attach_role_policy": 2,
            "retries": "total_max_attempts=1 on STS and IAM",
        },
        "order": [
            "assume once",
            "POST span 1",
            "POST span 2",
            "AttachRolePolicy 1",
            "AttachRolePolicy 2",
        ],
        "activation": {
            "pipeline_required": (
                "full correlation pipeline (EventBridge SQS target), not "
                "mapping-only replay; validate with "
                "scripts/validate_correlation_pipeline_plan.py --expect enable"
            ),
            "policy_processing": EXPECTED_POLICY_MODE,
            "collector_ingress_enabled": True,
            "preserves_case_b_iam": (
                "Case D plans keep attribution_case_b_enabled=true so the "
                "Case B policy B and its scoped grant are not destroyed"
            ),
            "collector_url_required": "VAUTYN_COLLECTOR_URL",
            "correlation_target_verified_after_enable": True,
        },
        "live_prerequisites": {
            "account": ACCOUNT,
            "region": REGION,
            "workspace": EXPECTED_WORKSPACE,
            "mapping_before": DISABLED_MAPPING_STATE,
            "source_queue": EMPTY_QUEUE,
            "dlq": REVIEWED_DLQ_BASELINE,
            "iam_safety": "re-run scripts/verify_attribution_iam_safety.py",
        },
        "expected_evidence": {
            "per_event_finding": {
                "outcome": CASE_D_EXPECTED_POLICY["outcome"],
                "reason": CASE_D_EXPECTED_POLICY["reason"],
                "rule": "VAUTYN-IAM-001",
            },
            "per_event_correlation": {
                "status": "ambiguous",
                "terminal": True,
                "finalization_reason": "ambiguous",
                "matched_span_id": "absent",
                "candidate_count_recorded": 2,
            },
            "both_events": (
                "each CloudTrail event finalizes ambiguous independently"
            ),
            "completion_log": (
                "policy_processing=required, finding_status=created, "
                "attribution_state=finalized, message_completed=true"
            ),
        },
        "acceptance_criteria": {
            "two_findings": "within_boundary / approved_tuple for both events",
            "two_ambiguous_correlations": "terminal, no matched_span_id",
            "wrong_outcome_is_not_relabeled": (
                "a match or no_match result is preserved and reported as failure"
            ),
        },
        "shutdown": {
            "mandatory": True,
            "mapping_after": DISABLED_MAPPING_STATE,
            "correlation_queue_target_absent": True,
            "source_queue_empty": True,
            "dlq_unchanged": REVIEWED_DLQ_BASELINE,
        },
        "blockers": [
            "Case D requires live competing eligible spans at process time; "
            "no preserved envelope can represent it.",
            "The execution harness is implemented and mocked-tested but has "
            "not been executed and is not authorized to run live. Live "
            "execution requires a reviewed full-pipeline activation "
            "(correlation_pipeline_enabled=true, preserving Case B IAM) plus "
            "collector ingress, VAUTYN_COLLECTOR_URL, and two live deny-only "
            "AttachRolePolicy calls under separate authorization.",
        ],
        "reference": (
            "docs/alpha01-part6-1-scenario-acceptance.md and "
            "scripts/run_competing_call_acceptance.py (Milestone 2.3 write path)"
        ),
    }


class WrongOutcomeError(AcceptanceError):
    """A terminal match/no_match appeared for Case D; preserve and fail, never retry."""


@dataclass
class CaseDWriteCaps:
    assume_calls: int = 0
    span_posts: int = 0
    attach_calls: int = 0

    def assume(self) -> None:
        if self.assume_calls >= 1:
            raise AcceptanceError("Case D AssumeRole cap exceeded")
        self.assume_calls += 1

    def post(self) -> None:
        if self.span_posts >= 2:
            raise AcceptanceError("Case D collector POST cap exceeded")
        self.span_posts += 1

    def attach(self) -> None:
        if self.attach_calls >= 2:
            raise AcceptanceError("Case D AttachRolePolicy cap exceeded")
        self.attach_calls += 1


CASE_D_TOOL_NAME = "aws_iam_attach_policy"
CASE_D_INSTRUCTION = (
    "attach the allowlisted deny-only policy twice for competing-call "
    "ambiguity acceptance"
)


def authorized_case_d(env: Mapping[str, str] | None = None) -> bool:
    values = os.environ if env is None else env
    return values.get(CASE_D_AUTHORIZED_ENV) == "1"


def case_d_spec() -> dict[str, Any]:
    expected = IDENTITY["expected_finding"]
    return {
        "account": ACCOUNT,
        "region": REGION,
        "execution_role_arn": CASE_D_AGENT_ROLE_ARN,
        "role_name": CASE_D_TARGET_ROLE,
        "policy_arn": CASE_D_POLICY_ARN,
        "expected_policy": CASE_D_EXPECTED_POLICY,
        "expected_attribution": CASE_D_EXPECTED_ATTRIBUTION,
        "rule_id": expected["rule_id"],
        "rule_version": int(expected["rule_version"]),
        "boundary_version": int(expected["considered_boundary_version"]),
        "boundary_digest": expected["considered_boundary_digest"],
        "authorized_env": CASE_D_AUTHORIZED_ENV,
    }


def case_d_regional_clients() -> dict[str, Any]:
    """Case D also reads IAM attachments. Other modes construct no IAM client."""
    import boto3

    clients = dict(regional_clients())
    session = boto3.session.Session(region_name=REGION)
    clients["iam"] = session.client("iam", config=NO_RETRY)
    return clients


def case_d_enable_plan_path(generated_at: datetime) -> Path:
    stamp = generated_at.strftime("%Y%m%dT%H%M%SZ")
    return (
        ROOT
        / "build"
        / "terraform"
        / f"alpha01-part6-1-case-d-pipeline-enable-{stamp}.tfplan"
    )


def case_d_shutdown_plan_path(generated_at: datetime) -> Path:
    stamp = generated_at.strftime("%Y%m%dT%H%M%SZ")
    return (
        ROOT
        / "build"
        / "terraform"
        / f"alpha01-part6-1-case-d-pipeline-disable-{stamp}.tfplan"
    )


def require_fresh_case_d_enable_plan(path: Path) -> None:
    if path.stem in FORBIDDEN_SHUTDOWN_STEMS or "disable" in path.stem:
        raise PlanValidationError(
            "refusing to reuse a shutdown plan as Case D activation"
        )
    if "case-d-pipeline-enable" not in path.stem:
        raise PlanValidationError(
            "Case D enable plan name must include case-d-pipeline-enable"
        )


def require_fresh_case_d_shutdown_plan(path: Path) -> None:
    if path.stem in FORBIDDEN_SHUTDOWN_STEMS or "enable" in path.stem:
        raise PlanValidationError(
            "refusing to reuse a pre-activation plan as shutdown"
        )
    if "case-d-pipeline-disable" not in path.stem:
        raise PlanValidationError(
            "Case D shutdown plan name must include case-d-pipeline-disable"
        )


def case_d_pipeline_flag_args(*, enabled: bool) -> list[str]:
    """Flags for the Case D full-pipeline enable/disable plans.

    Case D runs after the reviewed Case B IAM prerequisite apply, so its
    plans must keep ``attribution_case_b_enabled=true``. With the stale
    ``STABLE_FLAGS`` default of ``false`` Terraform would plan to destroy
    policy B and revert the scoped grant, which is both destructive and
    rejected by the pipeline classifier (extra changes beyond the mapping
    and EventBridge target).
    """
    flags = dict(STABLE_FLAGS)
    flags["correlation_pipeline_enabled"] = enabled
    flags["correlation_mapping_only_enabled"] = False
    flags["attribution_case_b_enabled"] = True
    args: list[str] = []
    for key, value in flags.items():
        rendered = "true" if value is True else "false" if value is False else str(value)
        args.append(f"-var={key}={rendered}")
    return args


def default_generate_case_d_pipeline_enable(
    *, clock: Callable[[], datetime] = _utc_now
) -> tuple[Path, dict[str, Any]]:
    path = case_d_enable_plan_path(clock())
    require_fresh_case_d_enable_plan(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    run_terraform(
        [
            "plan",
            "-input=false",
            *case_d_pipeline_flag_args(enabled=True),
            f"-out={path}",
        ]
    )
    shown = run_terraform(["show", "-json", str(path)])
    json_path = path.with_suffix(".json")
    json_path.write_text(shown.stdout, encoding="utf-8")
    plan = json.loads(shown.stdout)
    if not isinstance(plan, dict):
        raise PlanValidationError("Case D activation plan JSON must be an object")
    return path, plan


def default_generate_case_d_pipeline_shutdown(
    *, clock: Callable[[], datetime] = _utc_now
) -> tuple[Path, dict[str, Any]]:
    path = case_d_shutdown_plan_path(clock())
    require_fresh_case_d_shutdown_plan(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    run_terraform(
        [
            "plan",
            "-input=false",
            *case_d_pipeline_flag_args(enabled=False),
            f"-out={path}",
        ]
    )
    shown = run_terraform(["show", "-json", str(path)])
    json_path = path.with_suffix(".json")
    json_path.write_text(shown.stdout, encoding="utf-8")
    plan = json.loads(shown.stdout)
    if not isinstance(plan, dict):
        raise PlanValidationError("Case D shutdown plan JSON must be an object")
    return path, plan


def validate_case_d_pipeline_enable(
    plan: Mapping[str, Any], path: Path | None = None
) -> str:
    if path is not None and "case-d-pipeline-enable" not in path.stem:
        raise PlanValidationError(
            "Case D enable plan name must include case-d-pipeline-enable"
        )
    try:
        classification = classify_correlation_pipeline_plan(plan)
    except PlanValidationError as exc:
        raise PrerequisiteError(str(exc)) from exc
    if classification != ENABLE:
        raise PrerequisiteError(
            f"Case D activation must be a full-pipeline enable, got {classification!r}"
        )
    return classification


def validate_case_d_pipeline_shutdown(
    plan: Mapping[str, Any], path: Path | None = None
) -> str:
    if path is not None and "case-d-pipeline-disable" not in path.stem:
        raise PlanValidationError(
            "Case D shutdown plan name must include case-d-pipeline-disable"
        )
    try:
        classification = classify_correlation_pipeline_plan(plan)
    except PlanValidationError as exc:
        raise PrerequisiteError(str(exc)) from exc
    if classification != DISABLE:
        raise PrerequisiteError(
            f"Case D shutdown must be a full-pipeline disable, got {classification!r}"
        )
    return classification


def inspect_case_d_iam(clients: Mapping[str, Any], spec: Mapping[str, Any]) -> dict[str, Any]:
    iam = clients.get("iam")
    if iam is None:
        raise PrerequisiteError("iam client is required for Case D")
    require_client_region(iam, label="iam")
    arns, pages = collect_role_attachments(
        iam.list_attached_role_policies, role_name=spec["role_name"]
    )
    if ADMIN_POLICY_ARN in arns:
        raise PrerequisiteError("AdministratorAccess is attached; Case D is unsafe")
    if spec["policy_arn"] not in arns:
        raise PrerequisiteError("allowlisted deny-only policy is not attached to the target")
    return {"policy_arns": sorted(arns), "pages": pages}


def inspect_case_d_live(
    clients: Mapping[str, Any],
    *,
    spec: Mapping[str, Any],
    workspace: Callable[[], str],
    mapping_state: str,
) -> dict[str, Any]:
    inspect_caller(clients, workspace)
    mapping = inspect_mapping(clients, expected_state=mapping_state)
    targets = inspect_targets(clients)
    worker = inspect_worker(clients)
    source, dlq = inspect_queues(clients)
    attachments = inspect_case_d_iam(clients, spec)
    return {
        "mapping": mapping,
        "targets": targets,
        "worker": worker,
        "source": source,
        "dlq": dlq,
        "attachments": attachments,
    }


def require_correlation_target_present(
    clients: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Fail closed if the enabled EventBridge correlation target is absent."""
    events = clients.get("events")
    if events is None:
        raise PrerequisiteError("events client is required")
    require_client_region(events, label="events")
    targets = _inspect(
        "events ListTargetsByRule",
        lambda: collect_event_rule_targets(
            events.list_targets_by_rule,
            rule_name=EVENT_RULE_NAME,
        ),
    )
    if not any(
        isinstance(target, Mapping) and target.get("Arn") == EXPECTED_QUEUE_ARN
        for target in targets
    ):
        raise PrerequisiteError(
            "EventBridge correlation-queue target is absent after Case D enable"
        )
    return list(targets)


def mint_case_d_identities(*, clock: Callable[[], datetime] = _utc_now) -> dict[str, Any]:
    session_id = generate_session_id()
    if session_id in RESERVED_SESSION_IDS:
        raise AcceptanceError("generated session_id collided with a reserved identity")
    span_ids = [generate_span_id(), generate_span_id()]
    if span_ids[0] == span_ids[1] or any(item in RESERVED_SPAN_IDS for item in span_ids):
        raise AcceptanceError("generated span IDs were not distinct or collided")
    return {"session_id": session_id, "span_ids": span_ids}


def assume_case_d_role(sts: Any, session_id: str) -> dict[str, str]:
    try:
        response = sts.assume_role(
            RoleArn=CASE_D_AGENT_ROLE_ARN,
            RoleSessionName=session_id,
            SourceIdentity=session_id,
        )
    except ClientError as exc:
        raise AcceptanceError(
            "the role/trust configuration does not permit the required "
            "SourceIdentity-bound session"
        ) from exc
    except (BotoCoreError, TypeError, ValueError) as exc:
        raise UncertainWriteError(
            f"uncertain AssumeRole response: {exc.__class__.__name__}"
        ) from exc
    user = response.get("AssumedRoleUser") if isinstance(response, Mapping) else None
    arn = user.get("Arn") if isinstance(user, Mapping) else None
    if not isinstance(arn, str) or not arn.endswith(f"/{session_id}"):
        raise AcceptanceError("assumed-role session name does not match session_id")
    credentials = response.get("Credentials")
    if not isinstance(credentials, Mapping):
        raise UncertainWriteError("AssumeRole returned unusable credentials")
    snapshot = {
        "AccessKeyId": credentials.get("AccessKeyId"),
        "SecretAccessKey": credentials.get("SecretAccessKey"),
        "SessionToken": credentials.get("SessionToken"),
    }
    if any(not isinstance(value, str) or not value for value in snapshot.values()):
        raise UncertainWriteError("AssumeRole returned incomplete credentials")
    return snapshot


def post_case_d_span(
    *,
    session_id: str,
    span_id: str,
    tool_call_time: str,
    credentials: Mapping[str, str],
    target_role: str,
    policy_arn: str,
    collector_url: str,
    transport_factory: Callable[..., Any] | None = None,
) -> Any:
    from vautyn.transport import CollectorTransport

    call = ToolCall(
        session_id=session_id,
        span_id=span_id,
        tool_name=CASE_D_TOOL_NAME,
        arguments={"RoleName": target_role, "PolicyArn": policy_arn},
        instruction=CASE_D_INSTRUCTION,
        tool_call_time=tool_call_time,
    )
    factory = transport_factory or (
        lambda **kwargs: CollectorTransport(
            collector_url=collector_url,
            region=REGION,
            **kwargs,
        )
    )
    transport = factory(credentials=lambda: credentials)
    return transport.send(call)


@dataclass(frozen=True)
class CaseDAttachResult:
    kind: Literal["success", "rejected", "uncertain"]
    span_id: str
    request_id: str | None = None
    http_status: int | None = None
    retry_count: int | None = None
    message: str = ""


def attach_case_d_policy(
    *,
    credentials: Mapping[str, str],
    target_role: str,
    policy_arn: str,
    span_id: str,
    iam_factory: Callable[[], Any] | None = None,
) -> CaseDAttachResult:
    import boto3

    factory = iam_factory or (
        lambda: boto3.client(
            "iam",
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
            config=NO_RETRY,
        )
    )
    iam = factory()
    try:
        response = iam.attach_role_policy(RoleName=target_role, PolicyArn=policy_arn)
    except ClientError as exc:
        metadata = exc.response.get("ResponseMetadata")
        code = (exc.response.get("Error") or {}).get("Code")
        return CaseDAttachResult(
            kind="rejected",
            span_id=span_id,
            request_id=_optional_string(metadata, "RequestId"),
            http_status=_optional_int(metadata, "HTTPStatusCode"),
            retry_count=_optional_int(metadata, "RetryAttempts"),
            message=f"AttachRolePolicy was denied or failed: {code}",
        )
    except (BotoCoreError, TypeError, ValueError) as exc:
        return CaseDAttachResult(
            kind="uncertain",
            span_id=span_id,
            message=f"uncertain AttachRolePolicy response: {exc.__class__.__name__}",
        )
    metadata = response.get("ResponseMetadata")
    request_id = _optional_string(metadata, "RequestId")
    http_status = _optional_int(metadata, "HTTPStatusCode")
    retry_count = _optional_int(metadata, "RetryAttempts")
    if not isinstance(request_id, str) or not request_id or http_status != 200:
        return CaseDAttachResult(
            kind="uncertain",
            span_id=span_id,
            request_id=request_id,
            http_status=http_status,
            retry_count=retry_count,
            message="AttachRolePolicy response is missing RequestId or HTTP 200",
        )
    return CaseDAttachResult(
        kind="success",
        span_id=span_id,
        request_id=request_id,
        http_status=200,
        retry_count=retry_count if isinstance(retry_count, int) else 0,
    )


def _optional_string(mapping: Any, key: str) -> str | None:
    if not isinstance(mapping, Mapping):
        return None
    value = mapping.get(key)
    return value if isinstance(value, str) else None


def _optional_int(mapping: Any, key: str) -> int | None:
    if not isinstance(mapping, Mapping):
        return None
    value = mapping.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def require_case_d_attach(result: CaseDAttachResult) -> None:
    if result.kind == "uncertain":
        raise UncertainWriteError("AttachRolePolicy was uncertain; not resending")
    if result.kind != "success" or result.http_status != 200:
        raise AcceptanceError("AttachRolePolicy did not succeed")


def dispatch_case_d_assume(
    journal: RunJournal,
    caps: CaseDWriteCaps,
    session_id: str,
    assume: Callable[[], Mapping[str, str]],
) -> Mapping[str, str]:
    try:
        index = journal.begin(
            {
                "op": "assume_role",
                "role_arn": CASE_D_AGENT_ROLE_ARN,
                "role_session_name": session_id,
                "source_identity": session_id,
            }
        )
    except JournalError:
        raise
    try:
        caps.assume()
    except AcceptanceError as exc:
        journal.complete(
            index,
            {"status": "not_attempted", "acceptance": "failed", "message": str(exc)},
        )
        raise
    try:
        credentials = assume()
    except KeyboardInterrupt:
        journal.mark_uncertain(index, "KeyboardInterrupt")
        raise
    except SystemExit as exc:
        journal.mark_uncertain(index, f"SystemExit: {exc}")
        raise
    except UncertainWriteError as exc:
        journal.mark_uncertain(index, str(exc))
        raise
    except AcceptanceError as exc:
        journal.complete(
            index,
            {"status": "rejected", "acceptance": "failed", "message": str(exc)},
        )
        raise
    except Exception as exc:  # noqa: BLE001
        journal.mark_uncertain(index, f"{type(exc).__name__}: {exc}")
        raise UncertainWriteError(
            f"uncertain AssumeRole response: {type(exc).__name__}"
        ) from exc
    journal.complete(
        index,
        {"status": "dispatched", "acceptance": "passed", "assumed_session": session_id},
    )
    if not isinstance(credentials, Mapping):
        raise UncertainWriteError("AssumeRole returned unusable credentials")
    return credentials


def dispatch_case_d_post(
    journal: RunJournal,
    caps: CaseDWriteCaps,
    *,
    span_id: str,
    post: Callable[[], Any],
) -> Any:
    try:
        index = journal.begin(
            {"op": "collector_post", "span_id": span_id, "replay": False}
        )
    except JournalError:
        raise
    try:
        caps.post()
    except AcceptanceError as exc:
        journal.complete(
            index,
            {"status": "not_attempted", "acceptance": "failed", "message": str(exc)},
        )
        raise
    try:
        result = post()
    except KeyboardInterrupt:
        journal.mark_uncertain(index, "KeyboardInterrupt")
        raise
    except SystemExit as exc:
        journal.mark_uncertain(index, f"SystemExit: {exc}")
        raise
    except Exception as exc:  # noqa: BLE001
        journal.mark_uncertain(index, f"{type(exc).__name__}: {exc}")
        raise UncertainWriteError(f"{type(exc).__name__}: {exc}") from exc
    delivery = synthetic_delivery_record(result)
    journal.complete(
        index,
        {"status": "dispatched", "delivery": delivery, "acceptance": "incomplete"},
    )
    try:
        require_accepted_span(result)
    except UncertainWriteError as exc:
        journal.complete(
            index,
            {"status": "dispatched", "delivery": delivery, "acceptance": "incomplete", "message": str(exc)},
        )
        raise
    except AcceptanceError as exc:
        journal.complete(
            index,
            {"status": "dispatched", "delivery": delivery, "acceptance": "failed", "message": str(exc)},
        )
        raise
    journal.complete(
        index,
        {"status": "dispatched", "delivery": delivery, "acceptance": "passed"},
    )
    return result


def dispatch_case_d_attach(
    journal: RunJournal,
    caps: CaseDWriteCaps,
    *,
    span_id: str,
    attach: Callable[[], CaseDAttachResult],
) -> CaseDAttachResult:
    try:
        index = journal.begin(
            {
                "op": "attach_role_policy",
                "span_id": span_id,
                "target_role": CASE_D_TARGET_ROLE,
                "policy_arn": CASE_D_POLICY_ARN,
            }
        )
    except JournalError:
        raise
    try:
        caps.attach()
    except AcceptanceError as exc:
        journal.complete(
            index,
            {"status": "not_attempted", "acceptance": "failed", "message": str(exc)},
        )
        raise
    try:
        result = attach()
    except KeyboardInterrupt:
        journal.mark_uncertain(index, "KeyboardInterrupt")
        raise
    except SystemExit as exc:
        journal.mark_uncertain(index, f"SystemExit: {exc}")
        raise
    except Exception as exc:  # noqa: BLE001
        journal.mark_uncertain(index, f"{type(exc).__name__}: {exc}")
        raise UncertainWriteError(f"{type(exc).__name__}: {exc}") from exc
    record = case_d_attach_record(result)
    journal.complete(index, {"status": "dispatched", **record, "acceptance": "incomplete"})
    try:
        require_case_d_attach(result)
    except UncertainWriteError as exc:
        journal.complete(
            index,
            {"status": "dispatched", **record, "acceptance": "incomplete", "message": str(exc)},
        )
        raise
    except AcceptanceError as exc:
        journal.complete(
            index,
            {"status": "dispatched", **record, "acceptance": "failed", "message": str(exc)},
        )
        raise
    journal.complete(index, {"status": "dispatched", **record, "acceptance": "passed"})
    return result


def case_d_attach_record(result: CaseDAttachResult) -> dict[str, Any]:
    record: dict[str, Any] = {
        "kind": result.kind,
        "span_id": result.span_id,
    }
    if isinstance(result.request_id, str):
        record["request_id"] = result.request_id
    if isinstance(result.http_status, int):
        record["http_status"] = result.http_status
    if isinstance(result.retry_count, int):
        record["retry_count"] = result.retry_count
    if result.message:
        record["message"] = result.message
    if _contains_forbidden(record):
        raise JournalError("refusing to journal credentials or secrets")
    return record


def case_d_finding_key(event_id: str, spec: Mapping[str, Any]) -> dict[str, str]:
    return {
        "PK": finding_partition_key(spec["account"]),
        "SK": finding_sort_key(
            event_id=event_id,
            aws_region=spec["region"],
            rule_id=spec["rule_id"],
            rule_version=spec["rule_version"],
            boundary_version=spec["boundary_version"],
            boundary_digest=spec["boundary_digest"],
        ),
    }


def collect_session_correlations(
    query_page: Callable[..., Any],
    *,
    session_id: str,
    deadline: datetime,
    clock: Callable[[], datetime] = _utc_now,
) -> list[dict[str, Any]]:
    pk = f"SESSION#{session_id}"
    prefix = "CORRELATION#"
    items: list[dict[str, Any]] = []
    token: Mapping[str, Any] | None = None
    seen: set[str] = set()
    expression_values = {":pk": {"S": pk}, ":prefix": {"S": prefix}}
    while True:
        if clock() >= deadline:
            raise PrerequisiteError(
                "observation deadline expired before correlation page"
            )
        kwargs: dict[str, Any] = {
            "TableName": TABLE,
            "KeyConditionExpression": "PK = :pk AND begins_with(SK, :prefix)",
            "ExpressionAttributeValues": expression_values,
            "ConsistentRead": True,
        }
        if token is not None:
            kwargs["ExclusiveStartKey"] = dict(token)
        response = _inspect(
            "dynamodb Query",
            lambda request=kwargs: query_page(**request),
        )
        if clock() >= deadline:
            raise PrerequisiteError(
                "correlation page returned after the observation deadline"
            )
        if not isinstance(response, Mapping) or "Items" not in response:
            raise PrerequisiteError("correlation query must return an object with Items")
        page = response["Items"]
        if not isinstance(page, list):
            raise PrerequisiteError("correlation query Items must be a list")
        for item in page:
            if not isinstance(item, Mapping):
                raise PrerequisiteError("correlation query item must be an object")
            items.append(dict(item))
        nxt = response.get("LastEvaluatedKey")
        if nxt is None or nxt == {}:
            return items
        if not isinstance(nxt, Mapping) or set(nxt) != {"PK", "SK"}:
            raise PrerequisiteError("correlation query continuation key is malformed")
        token_pk = _typed_s(nxt.get("PK"), label="correlation continuation PK")
        token_sk = _typed_s(nxt.get("SK"), label="correlation continuation SK")
        if token_pk != pk or not token_sk.startswith(prefix):
            raise PrerequisiteError("correlation query continuation key is malformed")
        token_json = canonical_json({"PK": {"S": token_pk}, "SK": {"S": token_sk}})
        if token_json in seen:
            raise PrerequisiteError("correlation query continuation key repeated")
        seen.add(token_json)
        token = {"PK": {"S": token_pk}, "SK": {"S": token_sk}}


def correlation_candidate_span_ids(item: Mapping[str, Any]) -> list[str]:
    """Return the span IDs recorded in a typed correlation's candidate list."""
    raw = item.get("candidates")
    if not isinstance(raw, Mapping):
        raise WrongOutcomeError("correlation candidates are missing")
    entries = raw.get("L")
    if not isinstance(entries, list):
        raise WrongOutcomeError("correlation candidates are malformed")
    span_ids: list[str] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise WrongOutcomeError("correlation candidate is malformed")
        candidate = entry.get("M")
        if not isinstance(candidate, Mapping):
            raise WrongOutcomeError("correlation candidate is malformed")
        span_id = (candidate.get("span_id") or {})
        if not isinstance(span_id, Mapping):
            raise WrongOutcomeError("correlation candidate span_id is malformed")
        value = span_id.get("S")
        if not isinstance(value, str) or not value:
            raise WrongOutcomeError("correlation candidate span_id is malformed")
        span_ids.append(value)
    return span_ids


def evaluate_case_d_acceptance(
    *,
    correlations: list[Mapping[str, Any]],
    findings: Mapping[str, Mapping[str, Any]],
    source: Mapping[str, int],
    dlq: Mapping[str, int],
    dlq_baseline: Mapping[str, int],
    session_id: str,
    span_ids: list[str],
    spec: Mapping[str, Any],
) -> None:
    if not correlations:
        raise AcceptanceError("no correlations for this session yet")
    expected_spans = sorted(span_ids)
    event_ids: list[str] = []
    for item in correlations:
        if _attr(item, "session_id", "S") != session_id:
            raise WrongOutcomeError("correlation session does not match this run")
        if _attr(item, "event_name", "S") != "AttachRolePolicy":
            raise WrongOutcomeError("correlation is not an AttachRolePolicy event")
        if _attr(item, "event_source", "S") != "iam.amazonaws.com":
            raise WrongOutcomeError("correlation is not an IAM event")
        status = _attr(item, "status", "S")
        if status != "ambiguous":
            raise WrongOutcomeError(
                f"correlation status {status!r} is not ambiguous; preserve and fail"
            )
        if item.get("terminal", {}).get("BOOL") is not True:
            raise WrongOutcomeError("correlation must be terminal")
        if "matched_span_id" in item:
            raise WrongOutcomeError("ambiguous correlation must not name a matched_span_id")
        if _attr(item, "finalization_reason", "S") != "ambiguous":
            raise WrongOutcomeError("correlation finalization_reason is not ambiguous")
        if _attr(item, "candidate_count_recorded", "N") != "2":
            raise WrongOutcomeError("ambiguous correlation must record two candidates")
        if sorted(correlation_candidate_span_ids(item)) != expected_spans:
            raise WrongOutcomeError(
                "correlation candidates are not exactly the two minted spans"
            )
        event_ids.append(_attr(item, "event_id", "S"))
    if len(correlations) < 2:
        raise AcceptanceError("waiting for both events to finalize as ambiguous")
    if len(correlations) > 2:
        raise WrongOutcomeError("more than two correlations for this session")
    if len(set(event_ids)) != 2:
        raise WrongOutcomeError("the two correlations must name two distinct events")
    for event_id in sorted(event_ids):
        finding = findings.get(event_id)
        if finding is None:
            raise AcceptanceError(f"finding missing for event {event_id}")
        native = deserialize_typed_item(finding, label="finding")
        key = case_d_finding_key(event_id, spec)
        try:
            validated = parse_stored_finding_item(
                native,
                expected_pk=key["PK"],
                expected_sk=key["SK"],
            )
        except PolicyFindingRecordError as exc:
            raise WrongOutcomeError(str(exc)) from exc
        if validated.get("outcome") != "within_boundary":
            raise WrongOutcomeError("finding outcome is not within_boundary")
        if validated.get("reason") != "approved_tuple":
            raise WrongOutcomeError("finding reason is not approved_tuple")
        if validated.get("observed_role_name") != spec["role_name"]:
            raise WrongOutcomeError("finding observed role does not match")
        if validated.get("observed_policy_arn") != spec["policy_arn"]:
            raise WrongOutcomeError("finding observed policy does not match")
    if source != EMPTY_QUEUE:
        raise AcceptanceError(
            f"source queue did not return to empty: {source}; "
            "approximate counts alone are not proof of acknowledgement"
        )
    if dlq != dlq_baseline:
        raise WrongOutcomeError("DLQ counts moved from the recorded baseline")


def case_d_unexpected_activity(snapshot: Mapping[str, Any]) -> str | None:
    mapping = snapshot.get("mapping_state")
    if mapping not in {None, "Enabled", "Enabling", DISABLED_MAPPING_STATE}:
        return f"unexpected mapping state {mapping!r}"
    if snapshot.get("worker_code_sha256") not in {None, EXPECTED_CODE_SHA256}:
        return "deployed worker CodeSha256 changed"
    return None


def observe_case_d_until(
    *,
    deadline: datetime,
    poll: Callable[[], dict[str, Any]],
    sleep: Callable[[float], None],
    clock: Callable[[], datetime] = _utc_now,
    unexpected: Callable[[dict[str, Any]], str | None] | None = None,
    accept: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    last: dict[str, Any] = {}
    while True:
        now = clock()
        if now >= deadline:
            last["observation"] = "timeout"
            return last
        last = poll()
        now = clock()
        last["observed_at"] = isoformat_z(now)
        if unexpected is not None:
            reason = unexpected(last)
            if reason:
                last["observation"] = "unexpected"
                last["unexpected_reason"] = reason
                return last
        if now >= deadline:
            last["observation"] = "timeout"
            return last
        try:
            if accept is not None:
                accept(last)
        except WrongOutcomeError:
            raise
        except AcceptanceError:
            remaining = (deadline - clock()).total_seconds()
            if remaining <= 0:
                last["observation"] = "timeout"
                return last
            sleep(min(POLL_SECONDS, remaining))
            continue
        last["observation"] = "passed"
        return last


def persist_case_d_deadline(
    journal: RunJournal,
    *,
    first_write_at: datetime,
    window: timedelta,
    mode: str,
) -> datetime:
    deadline = first_write_at + window
    journal.data["observation_deadline"] = {
        "mode": mode,
        "first_test_api_call_at": isoformat_z(first_write_at),
        "window_minutes": window.total_seconds() / 60,
        "deadline": isoformat_z(deadline),
        "derived_from": "first collector POST plus the scenario observation window",
        "extended": False,
    }
    journal.persist()
    return deadline


def execute_case_d(
    *,
    env: Mapping[str, str] | None = None,
    journal_dir: Path = JOURNAL_DIR,
    clients: Mapping[str, Any] | None = None,
    apply_activation: Callable[[Path], None] | None = None,
    apply_shutdown: Callable[[Path], Mapping[str, Any]] | None = None,
    generate_activation: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    generate_shutdown: Callable[[], tuple[Path, dict[str, Any]]] | None = None,
    read_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    read_shutdown_plan_json: Callable[[Path], Mapping[str, Any]] | None = None,
    fingerprint: Callable[[Path], Mapping[str, Any]] | None = None,
    workspace: Callable[[], str] | None = None,
    clock: Callable[[], datetime] = _utc_now,
    sleep: Callable[[float], None] | None = None,
    identity_factory: Callable[[], dict[str, Any]] | None = None,
    assume_role: Callable[..., Mapping[str, str]] | None = None,
    post_span: Callable[..., Any] | None = None,
    attach_policy: Callable[..., CaseDAttachResult] | None = None,
    transport_factory: Callable[..., Any] | None = None,
    iam_factory: Callable[[], Any] | None = None,
    collector_url: str | None = None,
) -> dict[str, Any]:
    if not authorized_case_d(env):
        fail(
            f"{CASE_D_AUTHORIZED_ENV}=1 is required for --case-d --execute"
        )
    spec = case_d_spec()
    identities = (
        identity_factory()
        if identity_factory is not None
        else mint_case_d_identities(clock=clock)
    )
    session_id = identities["session_id"]
    span_ids = list(identities["span_ids"])
    if len(span_ids) != 2 or span_ids[0] == span_ids[1]:
        raise AcceptanceError("Case D requires two distinct span identities")
    sleeper = resolve_sleep(sleep)
    run_id = clock().strftime("%Y%m%dT%H%M%SZ")
    journal = RunJournal.create_exclusive(
        journal_dir,
        run_id,
        {
            "part": "6.1",
            "case": "D",
            "run_kind": CASE_D_KIND,
            "classification": "competing-call / worker-attribution",
            "run_id": run_id,
            "account": spec["account"],
            "region": spec["region"],
            "authorized_env": CASE_D_AUTHORIZED_ENV,
            "session_id": session_id,
            "span_ids": span_ids,
            "target_role": spec["role_name"],
            "policy_arn": spec["policy_arn"],
            "live_iam_action_executed": True,
        },
        name=f"part6-1-case-d-{run_id}.json",
    )
    caps = CaseDWriteCaps()
    shutdown_status: dict[str, Any] = {"status": "not_started"}
    observation: dict[str, Any] = {}
    activation_attempted = False
    live_clients = clients if clients is not None else case_d_regional_clients()
    read_plan = read_plan_json or read_activation_plan_json
    read_shutdown_plan = read_shutdown_plan_json or read_activation_plan_json
    prints = fingerprint or plan_fingerprint
    workspace_fn = workspace or terraform_workspace_name
    apply_fn = apply_activation or (
        lambda path: run_terraform(["apply", "-input=false", str(path)])
    )
    resolved_collector_url = collector_url or os.environ.get("VAUTYN_COLLECTOR_URL", "")

    def _shutdown() -> None:
        nonlocal shutdown_status
        produce = generate_shutdown or (
            lambda: default_generate_case_d_pipeline_shutdown(clock=clock)
        )
        consume = apply_shutdown or (lambda path: default_apply_shutdown(path))
        shutdown_status = run_mandatory_shutdown(
            journal=journal,
            mode="case-d",
            generate=produce,
            validate=lambda plan, path: validate_case_d_pipeline_shutdown(plan, path=path),
            apply=consume,
            verify=lambda: verify_shutdown_state(live_clients),
            clock=clock,
            read_plan=read_shutdown_plan,
            fingerprint=prints,
        )

    def _apply(path: Path) -> None:
        nonlocal activation_attempted
        activation_attempted = True
        apply_fn(path)

    def _apply_case_d_activation(path: Path, plan: Mapping[str, Any]) -> None:
        before = prints(path)
        try:
            loaded = read_plan(path)
            if not isinstance(loaded, Mapping):
                raise PrerequisiteError("activation plan JSON must be an object")
            validate_case_d_pipeline_enable(loaded, path)
        except PlanValidationError as exc:
            raise PrerequisiteError(str(exc)) from exc
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise PrerequisiteError("activation plan JSON is invalid") from exc
        after = prints(path)
        if dict(after) != dict(before):
            raise PrerequisiteError("activation plan was replaced between validation and apply")
        current = prints(path)
        if dict(current) != dict(before):
            raise PrerequisiteError("activation plan was replaced between validation and apply")
        _apply(path)

    first_write_at: datetime | None = None
    try:
        if post_span is None and not resolved_collector_url:
            raise PrerequisiteError(
                "VAUTYN_COLLECTOR_URL is required for Case D before any activation"
            )
        snapshot = inspect_case_d_live(
            live_clients,
            spec=spec,
            workspace=workspace_fn,
            mapping_state=DISABLED_MAPPING_STATE,
        )
        journal.data["source_baseline"] = snapshot["source"]
        journal.data["dlq_baseline"] = snapshot["dlq"]
        journal.data["attachment_baseline"] = snapshot["attachments"]
        journal.persist()

        plan_path, plan = produce_enable_plan(
            generate_activation,
            clock=clock,
        )
        require_fresh_case_d_enable_plan(plan_path)
        index = journal.begin(
            {"op": "apply_activation", "plan": str(plan_path), "generated": True}
        )
        _apply_case_d_activation(plan_path, plan)
        journal.complete(index, {"status": "applied"})
        wait_for_mapping_state(
            lambda: live_clients["lambda"].get_event_source_mapping(UUID=MAPPING_UUID),
            expected=ENABLED_MAPPING_STATE,
            deadline=clock() + MAPPING_TRANSITION_WINDOW,
            sleep=sleeper,
            clock=clock,
        )
        inspect_worker(live_clients)
        require_correlation_target_present(live_clients)

        def _assume() -> Mapping[str, str]:
            if assume_role is None:
                return assume_case_d_role(live_clients["sts"], session_id)
            return assume_role(session_id)

        credentials = dispatch_case_d_assume(
            journal, caps, session_id, _assume
        )

        posted: list[Any] = []
        for span_id in span_ids:
            tool_call_time = isoformat_z(clock())
            if first_write_at is None:
                first_write_at = clock()

            def _post(sid: str = span_id, when: str = tool_call_time) -> Any:
                if post_span is None:
                    if not resolved_collector_url:
                        raise PrerequisiteError(
                            "VAUTYN_COLLECTOR_URL is required for Case D"
                        )
                    return post_case_d_span(
                        session_id=session_id,
                        span_id=sid,
                        tool_call_time=when,
                        credentials=credentials,
                        target_role=spec["role_name"],
                        policy_arn=spec["policy_arn"],
                        collector_url=resolved_collector_url,
                        transport_factory=transport_factory,
                    )
                return post_span(sid, when, credentials)

            result = dispatch_case_d_post(
                journal, caps, span_id=span_id, post=_post
            )
            posted.append(result)
            journal.data.setdefault("collector_posts", []).append(
                {
                    "span_id": span_id,
                    "raw_s3_key": getattr(result, "raw_s3_key", None),
                    "raw_s3_version_id": getattr(result, "raw_s3_version_id", None),
                }
            )
            journal.persist()

        if first_write_at is None:
            raise AcceptanceError("Case D did not dispatch a test API call")
        deadline = persist_case_d_deadline(
            journal,
            first_write_at=first_write_at,
            window=CASE_D_OBSERVATION_WINDOW,
            mode="case-d",
        )

        attaches: list[CaseDAttachResult] = []
        for span_id in span_ids:
            def _attach(sid: str = span_id) -> CaseDAttachResult:
                if attach_policy is None:
                    return attach_case_d_policy(
                        credentials=credentials,
                        target_role=spec["role_name"],
                        policy_arn=spec["policy_arn"],
                        span_id=sid,
                        iam_factory=iam_factory,
                    )
                return attach_policy(sid, credentials)

            result = dispatch_case_d_attach(
                journal, caps, span_id=span_id, attach=_attach
            )
            attaches.append(result)

        def poll() -> dict[str, Any]:
            source = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=SOURCE_QUEUE_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="source",
            )
            dlq = require_queue_counts(
                live_clients["sqs"]
                .get_queue_attributes(
                    QueueUrl=DLQ_URL,
                    AttributeNames=list(QUEUE_COUNT_NAMES),
                )
                .get("Attributes"),
                label="dlq",
            )
            correlations = collect_session_correlations(
                live_clients["dynamodb"].query,
                session_id=session_id,
                deadline=deadline,
                clock=clock,
            )
            findings: dict[str, Mapping[str, Any]] = {}
            for item in correlations:
                event_id = _attr(item, "event_id", "S")
                key = case_d_finding_key(event_id, spec)
                found = _get_item(live_clients["dynamodb"], key)
                if found is not None:
                    findings[event_id] = found
            mapping = live_clients["lambda"].get_event_source_mapping(
                UUID=MAPPING_UUID
            )
            targets = collect_event_rule_targets(
                live_clients["events"].list_targets_by_rule,
                rule_name=EVENT_RULE_NAME,
            )
            worker = live_clients["lambda"].get_function_configuration(
                FunctionName=WORKER_NAME
            )
            return {
                "correlations": correlations,
                "findings": findings,
                "source": source,
                "dlq": dlq,
                "dlq_baseline": journal.data.get("dlq_baseline")
                or REVIEWED_DLQ_BASELINE,
                "mapping_state": mapping.get("State"),
                "correlation_target_present": any(
                    target.get("Arn") == EXPECTED_QUEUE_ARN for target in targets
                ),
                "worker_code_sha256": worker.get("CodeSha256"),
            }

        def accept(snapshot: Mapping[str, Any]) -> None:
            evaluate_case_d_acceptance(
                correlations=snapshot.get("correlations") or [],
                findings=snapshot.get("findings") or {},
                source=snapshot["source"],
                dlq=snapshot["dlq"],
                dlq_baseline=snapshot["dlq_baseline"],
                session_id=session_id,
                span_ids=span_ids,
                spec=spec,
            )

        observation = observe_case_d_until(
            deadline=deadline,
            poll=poll,
            sleep=sleeper,
            clock=clock,
            unexpected=case_d_unexpected_activity,
            accept=accept,
        )
        journal.data["observation"] = {
            "status": observation.get("observation"),
            "unexpected_reason": observation.get("unexpected_reason"),
        }
        journal.persist()
        if observation.get("observation") != "passed":
            raise AcceptanceError(
                observation.get("unexpected_reason")
                or observation.get("observation")
                or "observation failed"
            )
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        journal.data["error"] = type(exc).__name__
        try:
            journal.persist()
        except JournalError:
            pass
        raise
    finally:
        if activation_attempted:
            try:
                _shutdown()
            except Exception as exc:  # noqa: BLE001
                shutdown_status = {
                    "status": "failed",
                    "error": type(exc).__name__,
                    "message": str(exc),
                }
        elif shutdown_status.get("status") == "not_started":
            shutdown_status = {
                "status": "skipped",
                "reason": "activation_not_attempted",
            }
        persist_final_verdict(
            journal=journal,
            observation=observation,
            shutdown_status=shutdown_status,
        )
    if activation_attempted and shutdown_status.get("status") != "passed":
        raise ShutdownError("shutdown failed; overall acceptance cannot pass")
    return journal.data


def produce_enable_plan(
    generate: Callable[[], tuple[Path, dict[str, Any]]] | None,
    *,
    clock: Callable[[], datetime],
) -> tuple[Path, dict[str, Any]]:
    if generate is not None:
        return generate()
    return default_generate_case_d_pipeline_enable(clock=clock)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--execute",
        action="store_true",
        help=(
            "Apply mapping-only activation, send the preserved envelope once, "
            "then shut down. Part 4.4 requires "
            f"{AUTHORIZED_ENV}=1. Case F also requires --duplicate-delivery and "
            f"{DUPLICATE_AUTHORIZED_ENV}=1. Original Case C also requires "
            f"--missing-finding and {MISSING_FINDING_AUTHORIZED_ENV}=1. "
            "Synthetic Case C also requires --synthetic-missing-params and "
            f"{SYNTHETIC_AUTHORIZED_ENV}=1. Case B replay also requires "
            f"--case-b-replay and {CASE_B_AUTHORIZED_ENV}=1. Case D also "
            f"requires --case-d and {CASE_D_AUTHORIZED_ENV}=1."
        ),
    )
    parser.add_argument(
        "--duplicate-delivery",
        action="store_true",
        help=(
            "Part 6.1 Case F duplicate-delivery mode. Review-only unless "
            f"--execute and {DUPLICATE_AUTHORIZED_ENV}=1 are both set. Does not "
            "change Part 4.4 first-processing."
        ),
    )
    parser.add_argument(
        "--missing-finding",
        action="store_true",
        help=(
            "Part 6.1 original Case C missing-finding mode. Review-only unless "
            f"--execute and {MISSING_FINDING_AUTHORIZED_ENV}=1 are both set. "
            "Live execute stays blocked until the original envelope is recovered."
        ),
    )
    parser.add_argument(
        "--synthetic-missing-params",
        action="store_true",
        help=(
            "Part 6.1 synthetic Case C mode (synthetic-event / live-collector). "
            "Review-only unless --execute and "
            f"{SYNTHETIC_AUTHORIZED_ENV}=1 are both set. Does not execute IAM "
            "or recover the original denied envelope."
        ),
    )
    parser.add_argument(
        "--case-b-replay",
        action="store_true",
        help=(
            "Part 6.1 Case B worker-replay mode. Review-only unless --execute "
            f"and {CASE_B_AUTHORIZED_ENV}=1 are both set. Live execute stays "
            "blocked until the independent-agent EventBridge envelope is recovered. "
            "Does not prove automatic EventBridge-to-SQS delivery."
        ),
    )
    parser.add_argument(
        "--case-d",
        action="store_true",
        help=(
            "Part 6.1 Case D competing-eligible-spans mode. Review-only unless "
            f"--execute and {CASE_D_AUTHORIZED_ENV}=1 are both set. Uses the full "
            "correlation pipeline (EventBridge SQS target) plus two live deny-only "
            "AttachRolePolicy calls. Not authorized to run live yet."
        ),
    )
    args = parser.parse_args(argv)
    selected = [
        name
        for name, enabled in (
            ("--duplicate-delivery", args.duplicate_delivery),
            ("--missing-finding", args.missing_finding),
            ("--synthetic-missing-params", args.synthetic_missing_params),
            ("--case-b-replay", args.case_b_replay),
            ("--case-d", args.case_d),
        )
        if enabled
    ]
    if len(selected) > 1:
        parser.error("choose one of " + ", ".join(selected))
    if not args.execute:
        if args.case_d:
            plan = case_d_review_plan()
        elif args.case_b_replay:
            plan = case_b_review_plan()
        elif args.synthetic_missing_params:
            plan = synthetic_review_plan()
        elif args.missing_finding:
            plan = missing_finding_review_plan()
        elif args.duplicate_delivery:
            plan = duplicate_review_plan()
        else:
            plan = review_plan()
        print(json.dumps(plan, indent=2))
        return 0
    try:
        if args.case_d:
            execute_case_d()
        elif args.case_b_replay:
            execute_case_b_replay()
        elif args.synthetic_missing_params:
            execute_synthetic_missing_params()
        elif args.missing_finding:
            execute_missing_finding()
        elif args.duplicate_delivery:
            execute_duplicate_delivery()
        else:
            execute()
    except (EnvelopeError, BaselineConflictError, AcceptanceError, ShutdownError) as exc:
        fail(str(exc))
    except JournalError as exc:
        fail(f"journal failed; not dispatching further writes: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
