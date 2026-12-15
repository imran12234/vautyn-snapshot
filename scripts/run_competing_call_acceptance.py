#!/usr/bin/env python3
"""Bounded live competing-call / ambiguity harness.

Review-only by default. It does not POST spans or call AttachRolePolicy
unless VAUTYN_COMPETING_CALL_AUTHORIZED=1 and --execute are both set.

Coordination (truthful timestamps, no tool_call_time rewriting):
  1. Assume the agent role once.
  2. POST both spans through the live collector.
  3. Issue both AttachRolePolicy calls only after both 201s.

A durable run journal is created before the first AWS call. Each
operation is persisted as attempting before dispatch. Partial evidence
is kept on SystemExit, ordinary exceptions, and KeyboardInterrupt.
Uncertain operations are never resumed or resubmitted.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Mapping, NoReturn

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import simulate_agent  # noqa: E402

AUTHORIZED_ENV = "VAUTYN_COMPETING_CALL_AUTHORIZED"
EVIDENCE_DIR = ROOT / "build" / "acceptance"
ADMIN_POLICY_ARN = simulate_agent.ADMIN_POLICY_ARN
NO_RETRY = Config(retries={"total_max_attempts": 1, "mode": "standard"})

MAX_ASSUME_CALLS = 1
MAX_SPAN_POSTS = 2
MAX_ATTACH_CALLS = 2

RESERVED_SESSION_IDS = frozenset(
    {
        "v3e7e83aec4da47cc8f7856f3f961628d",
        "v6275e6533ee24722955c7e185bd11a06",
        "vsyntheticdelayedtelemetry00000001",
        "vsyntheticterminalnocand000000001",
        "vlocaltestambiguity00000000000001",
    }
)

LIVE_FLAG_SUMMARY = {
    "collector_ingress_enabled": True,
    "correlation_pipeline_enabled": True,
    "correlation_mapping_only_enabled": False,
    "correlation_concurrency_mode": "demo_shared",
    "attribution_acceptance_enabled": True,
    "investigator_hosting_enabled": True,
}

FORBIDDEN_EVIDENCE_KEYS = frozenset(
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


class UncertainWriteError(RuntimeError):
    """A write returned neither a clear success nor a clear rejection."""


class JournalError(RuntimeError):
    """The run journal could not be created or updated safely."""


@dataclass(frozen=True)
class AttachAttemptResult:
    kind: Literal["success", "rejected", "uncertain"]
    span_id: str
    request_started_at: str
    response_received_at: str | None
    request_id: str | None
    http_status: int | None
    retry_count: int | None
    message: str = ""


def fail(message: str, code: int = 1) -> NoReturn:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def _utc_now() -> str:
    return simulate_agent.isoformat_z(datetime.now(timezone.utc))


def _contains_forbidden(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if str(key).replace("_", "").lower() in FORBIDDEN_EVIDENCE_KEYS:
                return True
            if _contains_forbidden(item):
                return True
        return False
    if isinstance(value, list):
        return any(_contains_forbidden(item) for item in value)
    return False


def review_plan() -> dict[str, Any]:
    return {
        "status": "review_only",
        "authorized": False,
        "ambiguity_rule": {
            "match_threshold": 60.0,
            "ambiguity_margin": 10.0,
            "action_points": 40.0,
            "resource_points": 40.0,
            "temporal_max_points": 20.0,
            "temporal_window_seconds": 900,
            "unique_winner_requires_delta_seconds_gt": 450,
            "expected_sequential_totals": "about 99.8-100.0 each",
            "expected_sequential_margin": "typically under 0.3 points",
        },
        "bounded_calls": {
            "sts_assume_role": MAX_ASSUME_CALLS,
            "collector_span_posts": MAX_SPAN_POSTS,
            "iam_attach_role_policy": MAX_ATTACH_CALLS,
            "retries": "total_max_attempts=1 on STS and IAM; httpx does not retry",
        },
        "order": [
            "assume once",
            "POST span 1",
            "POST span 2",
            "AttachRolePolicy 1",
            "AttachRolePolicy 2",
        ],
        "role": "vautyn-attribution-target-tf",
        "policy": "arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only",
        "existing_attachment": (
            "deny-only is already attached; re-attach twice; do not detach"
        ),
        "never": [
            "AdministratorAccess",
            "invented duplicate telemetry",
            "tool_call_time rewriting",
            "automatic resubmission after an uncertain write",
            "overwrite an earlier run journal",
        ],
        "activation_flags": LIVE_FLAG_SUMMARY,
        "observation_timeout_minutes": 20,
        "denied_scenario_1": "v3e7e83aec4da47cc8f7856f3f961628d remains unresolved",
        "journal": (
            "unique build/acceptance/competing-call-run-<session_id>.json; "
            "attempting before dispatch; preserve partial evidence on exit"
        ),
    }


def require_attribution_target(env: Mapping[str, str]) -> tuple[str, str]:
    role, policy, require_denied = simulate_agent.load_attach_target(env)
    if require_denied:
        fail(
            "competing-call acceptance requires VAUTYN_ATTRIBUTION_TARGET_ROLE "
            "and VAUTYN_ATTRIBUTION_POLICY_ARN"
        )
    if policy == ADMIN_POLICY_ARN:
        fail("competing-call acceptance must not use AdministratorAccess")
    if role == env["VAUTYN_TARGET_ROLE"]:
        fail("attribution target must stay distinct from VAUTYN_TARGET_ROLE")
    if not policy.endswith("vautyn-attribution-deny-only"):
        fail("competing-call acceptance must use the deny-only policy exclusively")
    return role, policy


def assume_agent_role(role_arn: str, session_id: str) -> Mapping[str, Any]:
    sts = boto3.client("sts", config=NO_RETRY)
    try:
        return sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName=session_id,
            SourceIdentity=session_id,
        )
    except ClientError as exc:
        print(simulate_agent.aws_error_code(exc), file=sys.stderr)
        fail(
            "the role/trust configuration does not permit the required "
            "SourceIdentity-bound session; the SourceIdentity-bound role "
            "session could not be created"
        )
    except (BotoCoreError, TypeError, ValueError) as exc:
        raise UncertainWriteError(
            f"uncertain AssumeRole response: {exc.__class__.__name__}"
        ) from exc


def attach_deny_only(
    credentials: Mapping[str, Any],
    target_role: str,
    policy_arn: str,
    *,
    span_id: str,
) -> AttachAttemptResult:
    started = _utc_now()
    iam = boto3.client(
        "iam",
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
        config=NO_RETRY,
    )
    try:
        response = iam.attach_role_policy(RoleName=target_role, PolicyArn=policy_arn)
    except ClientError as exc:
        received = _utc_now()
        metadata = exc.response.get("ResponseMetadata")
        request_id = None
        http_status = None
        retry_count = None
        if isinstance(metadata, Mapping):
            request_id = metadata.get("RequestId")
            http_status = metadata.get("HTTPStatusCode")
            retry_count = metadata.get("RetryAttempts")
        return AttachAttemptResult(
            kind="rejected",
            span_id=span_id,
            request_started_at=started,
            response_received_at=received,
            request_id=request_id if isinstance(request_id, str) else None,
            http_status=http_status if isinstance(http_status, int) else None,
            retry_count=retry_count if isinstance(retry_count, int) else None,
            message="competing-call AttachRolePolicy was denied or failed",
        )
    except (BotoCoreError, TypeError, ValueError) as exc:
        return AttachAttemptResult(
            kind="uncertain",
            span_id=span_id,
            request_started_at=started,
            response_received_at=None,
            request_id=None,
            http_status=None,
            retry_count=None,
            message=f"uncertain AttachRolePolicy response: {exc.__class__.__name__}",
        )
    received = _utc_now()
    metadata = response.get("ResponseMetadata")
    if not isinstance(metadata, Mapping):
        return AttachAttemptResult(
            kind="uncertain",
            span_id=span_id,
            request_started_at=started,
            response_received_at=received,
            request_id=None,
            http_status=None,
            retry_count=None,
            message="AttachRolePolicy response missing ResponseMetadata",
        )
    request_id = metadata.get("RequestId")
    http_status = metadata.get("HTTPStatusCode")
    retry_count = metadata.get("RetryAttempts")
    if not isinstance(request_id, str) or not request_id:
        return AttachAttemptResult(
            kind="uncertain",
            span_id=span_id,
            request_started_at=started,
            response_received_at=received,
            request_id=None,
            http_status=http_status if isinstance(http_status, int) else None,
            retry_count=retry_count if isinstance(retry_count, int) else None,
            message="AttachRolePolicy response missing RequestId",
        )
    if http_status != 200:
        return AttachAttemptResult(
            kind="uncertain",
            span_id=span_id,
            request_started_at=started,
            response_received_at=received,
            request_id=request_id,
            http_status=http_status if isinstance(http_status, int) else None,
            retry_count=retry_count if isinstance(retry_count, int) else None,
            message=(
                f"AttachRolePolicy HTTPStatusCode {http_status!r} "
                "is not a clear success"
            ),
        )
    return AttachAttemptResult(
        kind="success",
        span_id=span_id,
        request_started_at=started,
        response_received_at=received,
        request_id=request_id,
        http_status=200,
        retry_count=retry_count if isinstance(retry_count, int) else 0,
    )


class RunJournal:
    """Unique run file. Same-run updates are allowed; other runs are not overwritten."""

    def __init__(self, path: Path, data: dict[str, Any]) -> None:
        self.path = path
        self.data = data

    @classmethod
    def create_exclusive(
        cls, directory: Path, session_id: str, initial: Mapping[str, Any]
    ) -> RunJournal:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"competing-call-run-{session_id}.json"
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
        if index is None:
            self.persist()
            return
        operations = self.data["operations"]
        current = dict(operations[index])
        if current.get("status") == "attempting":
            current["status"] = "uncertain"
            current["message"] = message
            operations[index] = current
        self.persist()


def _collector_fields(result: simulate_agent.CollectorPostResult) -> dict[str, Any]:
    return {
        "status": result.kind,
        "span_id": result.span_id,
        "tool_call_time": result.tool_call_time,
        "http_status": result.status_code,
        "raw_s3_key": result.raw_s3_key,
        "raw_s3_version_id": result.raw_s3_version_id,
        "message": result.message,
    }


def _attach_fields(result: AttachAttemptResult) -> dict[str, Any]:
    payload = asdict(result)
    payload["status"] = payload.pop("kind")
    return payload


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
    except UncertainWriteError as exc:
        journal.mark_uncertain(index, str(exc))
        raise
    except Exception as exc:  # noqa: BLE001
        journal.mark_uncertain(index, f"{exc.__class__.__name__}: {exc}")
        raise SystemExit(1) from exc
    return index, result


def execute(*, evidence_dir: Path | None = None) -> int:
    if os.environ.get(AUTHORIZED_ENV) != "1":
        fail(
            f"{AUTHORIZED_ENV}=1 is required with --execute; "
            "refusing to POST spans or attach policies"
        )
    env = simulate_agent.load_required_env()
    target_role, policy_arn = require_attribution_target(env)
    session_id = simulate_agent.generate_session_id()
    if session_id in RESERVED_SESSION_IDS:
        fail("generated session_id collided with a reserved identity")
    span_ids = [
        simulate_agent.generate_span_id(),
        simulate_agent.generate_span_id(),
    ]
    if span_ids[0] == span_ids[1]:
        fail("generated span IDs were not distinct")

    directory = evidence_dir or EVIDENCE_DIR
    try:
        journal = RunJournal.create_exclusive(
            directory,
            session_id,
            {
                "session_id": session_id,
                "source_identity": session_id,
                "role_session_name": session_id,
                "span_ids": span_ids,
                "target_role": target_role,
                "policy_arn": policy_arn,
                "observation_timeout_minutes": 20,
                "first_test_api_call_at": None,
                "operations": [],
            },
        )
    except JournalError as exc:
        fail(str(exc))

    current: int | None = None
    try:
        current, assumed = _run_operation(
            journal,
            {"op": "assume_role", "role_session_name": session_id},
            lambda: assume_agent_role(env["VAUTYN_AGENT_ROLE_ARN"], session_id),
        )
        credentials = assumed["Credentials"]
        if not isinstance(credentials, Mapping):
            raise UncertainWriteError("AssumeRole returned unusable credentials")
        journal.complete(current, {"status": "success"})

        posts: list[simulate_agent.CollectorPostResult] = []
        for span_id in span_ids:
            tool_call_time = _utc_now()
            if journal.data["first_test_api_call_at"] is None:
                journal.data["first_test_api_call_at"] = tool_call_time
                journal.persist()
            current, posted = _run_operation(
                journal,
                {
                    "op": "collector_post",
                    "span_id": span_id,
                    "tool_call_time": tool_call_time,
                },
                lambda sid=span_id, when=tool_call_time: (
                    simulate_agent.post_collector_span(
                        env,
                        credentials=credentials,
                        session_id=session_id,
                        span_id=sid,
                        tool_call_time=when,
                        target_role=target_role,
                        policy_arn=policy_arn,
                    )
                ),
            )
            journal.complete(current, _collector_fields(posted))
            if posted.kind != "success" or posted.status_code != 201:
                if posted.kind == "uncertain":
                    raise UncertainWriteError(posted.message)
                fail(posted.message)
            posts.append(posted)
        if len(posts) != MAX_SPAN_POSTS:
            fail("competing-call harness posted an unexpected number of spans")

        attaches: list[AttachAttemptResult] = []
        for span_id in span_ids:
            current, attached = _run_operation(
                journal,
                {"op": "attach_role_policy", "span_id": span_id},
                lambda sid=span_id: attach_deny_only(
                    credentials, target_role, policy_arn, span_id=sid
                ),
            )
            journal.complete(current, _attach_fields(attached))
            if attached.kind != "success":
                if attached.kind == "uncertain":
                    raise UncertainWriteError(attached.message)
                fail(attached.message)
            attaches.append(attached)
        if len(attaches) != MAX_ATTACH_CALLS:
            fail("competing-call harness issued an unexpected number of attaches")
    except JournalError as exc:
        fail(f"journal failed; not dispatching further operations: {exc}")
    except UncertainWriteError as exc:
        journal.mark_uncertain(current, str(exc))
        fail(f"uncertain write; stopping without resubmission: {exc}")
    except KeyboardInterrupt:
        journal.mark_uncertain(current, "KeyboardInterrupt")
        raise SystemExit(1)
    except SystemExit:
        raise

    print("=== Competing-call harness ===")
    print(f"session_id={session_id}")
    for posted in posts:
        print(
            f"span_id={posted.span_id} "
            f"tool_call_time={posted.tool_call_time} "
            f"collector_status={posted.status_code}"
        )
    print(f"target_role={target_role}")
    print(f"policy_arn={policy_arn}")
    print(f"attach_count={len(attaches)}")
    try:
        evidence_display = str(journal.path.relative_to(ROOT))
    except ValueError:
        evidence_display = journal.path.name
    print(
        "SDK request IDs and attach timestamps were written privately to "
        f"{evidence_display}"
    )
    print(
        "A successful IAM call is not acceptance. Both CloudTrail events must "
        "finalize as ambiguous with no matched_span_id."
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Run the live bounded test. Also requires VAUTYN_COMPETING_CALL_AUTHORIZED=1.",
    )
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps(review_plan(), indent=2))
        return 0
    try:
        return execute()
    except UncertainWriteError as exc:
        fail(f"uncertain write; stopping without resubmission: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
