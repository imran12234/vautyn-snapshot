"""Live independent-agent orchestration. Injected clients only in tests.

One AssumeRole, one 201 POST, persist receipt, then one AttachRolePolicy.
No replay, retry, or resume.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from importlib.metadata import version as distribution_version
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError
from vautyn.sdk import Session
from vautyn.transport import CollectorTransport, DeliveryResult, TransportError

from independent_agent.aws_adapter import IamAttachAdapter
from independent_agent.caps import LiveCapError, LiveCaps
from independent_agent.journal import JournalError, RunJournal
from independent_agent.live_scope import (
    ACCOUNT,
    AGENT_ROLE,
    LIVE_RUN_KIND,
    expected_assumed_role_arn,
    live_task,
    validate_live_task,
)
from independent_agent.models import AgentRunResult, AttachPolicyTask, TOOL_NAME
from independent_agent.session_adapter import SessionAdapterError, freeze_credential_snapshot
from independent_agent.tool import _safe_delivery
from independent_agent.validation import snapshot_task

TransportFactory = Callable[[Callable[[], Mapping[str, str]]], CollectorTransport]
AwsFactory = Callable[[Mapping[str, str]], IamAttachAdapter]
SessionFactory = Callable[[], Session]


class LiveAcceptanceError(RuntimeError):
    """A live gate or acceptance rule failed."""


class UncertainLiveError(RuntimeError):
    """A live write returned neither success nor an explicit rejection."""


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sdk_version() -> str:
    try:
        return distribution_version("vautyn")
    except Exception:
        return "unknown"


def _safe_delivery_record(result: DeliveryResult) -> dict[str, Any]:
    return dict(_safe_delivery(result))


def _result(
    *,
    session: Session,
    span_id: str | None,
    tool_call_time: str | None,
    instruction: str,
    arguments: Mapping[str, str],
    telemetry: Mapping[str, Any],
    aws_execution: Mapping[str, Any],
    events: tuple[str, ...],
    live_aws_executed: bool,
    run_kind: str = LIVE_RUN_KIND,
) -> AgentRunResult:
    return AgentRunResult(
        session_id=session.session_id,
        span_id=span_id,
        tool_name=TOOL_NAME,
        tool_call_time=tool_call_time,
        instruction=instruction,
        arguments=arguments,
        telemetry=telemetry,
        aws_execution=aws_execution,
        run_kind=run_kind,
        live_aws_executed=live_aws_executed,
        events=events,
    )


def assume_live_role(
    sts: Any,
    *,
    session_id: str,
    role_arn: str,
    caps: LiveCaps,
) -> dict[str, str]:
    caps.assume()
    try:
        response = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName=session_id,
            SourceIdentity=session_id,
        )
    except ClientError as exc:
        raise LiveAcceptanceError("AssumeRole was denied or rejected") from exc
    except (BotoCoreError, TypeError, ValueError) as exc:
        raise UncertainLiveError("AssumeRole response is uncertain") from exc
    if not isinstance(response, Mapping):
        raise UncertainLiveError("AssumeRole response is uncertain")
    user = response.get("AssumedRoleUser")
    arn = user.get("Arn") if isinstance(user, Mapping) else None
    expected = expected_assumed_role_arn(session_id)
    if not isinstance(arn, str) or arn != expected:
        raise LiveAcceptanceError("assumed-role identity does not match the expected session")
    if ACCOUNT not in arn or f"assumed-role/{AGENT_ROLE}/" not in arn:
        raise LiveAcceptanceError("assumed-role identity does not match the expected session")
    credentials = response.get("Credentials")
    if not isinstance(credentials, Mapping):
        raise UncertainLiveError("AssumeRole returned unusable credentials")
    try:
        return freeze_credential_snapshot(credentials)
    except SessionAdapterError as exc:
        raise UncertainLiveError("AssumeRole returned incomplete credentials") from exc


def evaluate_create(result: DeliveryResult, *, span_id: str, expected_key: str) -> None:
    if result.outcome == "uncertain":
        raise UncertainLiveError("collector result is uncertain")
    if result.outcome == "rejected":
        raise LiveAcceptanceError("collector rejected delivery")
    if result.outcome != "accepted":
        raise LiveAcceptanceError("collector result was not accepted")
    if result.status_code == 200 or result.reason == "replayed":
        raise LiveAcceptanceError("initial delivery was a replay; a fresh run requires 201")
    if result.reason != "accepted" or result.status_code != 201:
        raise LiveAcceptanceError("initial delivery was not a validated 201 creation")
    if result.span_id != span_id or result.raw_s3_key != expected_key:
        raise LiveAcceptanceError("201 receipt identity or key does not match")
    if not result.raw_s3_version_id:
        raise LiveAcceptanceError("accepted receipt is missing evidence version")


def run_live_attach(
    task: AttachPolicyTask | None = None,
    *,
    sts: Any,
    transport_factory: TransportFactory,
    aws_factory: AwsFactory,
    journal_dir: Path,
    wheel_sha256: str,
    import_info: Mapping[str, str] | None = None,
    baseline_attachment: list[str] | None = None,
    operator_run_id: str | None = None,
    context_path: str | None = None,
    session_factory: SessionFactory | None = None,
    caps: LiveCaps | None = None,
    task_validator: Callable[[AttachPolicyTask], AttachPolicyTask] = validate_live_task,
    default_task: Callable[[], AttachPolicyTask] = live_task,
    run_kind: str = LIVE_RUN_KIND,
    journal_prefix: str = "independent-agent-live",
) -> AgentRunResult:
    task = task_validator(task or default_task())
    instruction, arguments = snapshot_task(task)
    session = (session_factory or Session)()
    caps = caps or LiveCaps()
    baseline = list(baseline_attachment or [])
    journal = RunJournal.create_exclusive(
        journal_dir,
        session.session_id,
        {
            "run_kind": run_kind,
            "test_kind": LIVE_RUN_KIND,
            "account": ACCOUNT,
            "region": task.region,
            "collector_url": task.collector_url,
            "sdk_version": _sdk_version(),
            "wheel_sha256": wheel_sha256,
            "imports": dict(import_info or {}),
            "session_id": session.session_id,
            "source_identity": session.session_id,
            "role_session_name": session.session_id,
            "target_role": task.role_name,
            "policy_arn": task.policy_arn,
            "agent_role_arn": task.agent_role_arn,
            "baseline_attachment": baseline,
            "existing_attachment": task.policy_arn in baseline,
            "operator_run_id": operator_run_id,
            "context_path": context_path,
            "live_aws_executed": False,
            "operations": [],
        },
        name=f"{journal_prefix}-{session.session_id}.json",
    )
    iam_attempted = False
    current: int | None = None
    span_id: str | None = None
    tool_call_time: str | None = None
    telemetry: dict[str, Any] = {"outcome": "not_attempted", "reason": "not_started"}
    aws_execution: dict[str, Any] = {"outcome": "not_attempted", "reason": "telemetry_not_accepted"}
    events = ["create_session"]
    try:
        current = journal.begin({"op": "assume_role", "at": _utc_stamp()})
        try:
            snapshot = assume_live_role(
                sts,
                session_id=session.session_id,
                role_arn=task.agent_role_arn,
                caps=caps,
            )
        except LiveCapError as exc:
            journal.complete(
                current,
                {"acceptance": "failed", "message": str(exc)},
            )
            raise LiveAcceptanceError(str(exc)) from exc
        journal.complete(current, {"status": "dispatched", "acceptance": "passed"})
        events.append("assume_role")

        def credentials() -> Mapping[str, str]:
            return snapshot

        transport = transport_factory(credentials)
        aws = aws_factory(snapshot)

        call = session.start_tool_call(
            tool_name=TOOL_NAME,
            arguments=arguments,
            instruction=instruction,
        )
        span_id = call.span_id
        tool_call_time = call.tool_call_time
        events.append("start_tool_call")
        journal.data["span_id"] = call.span_id
        journal.data["tool_call_time"] = call.tool_call_time
        journal.data["tool_name"] = call.tool_name
        journal.data["instruction"] = instruction
        journal.data["arguments"] = dict(arguments)
        journal.persist()
        expected_key = f"spans/{call.session_id}/{call.span_id}.json"

        current = journal.begin(
            {
                "op": "collector_post",
                "phase": "create",
                "span_id": call.span_id,
                "at": _utc_stamp(),
            }
        )
        try:
            caps.post()
        except LiveCapError as exc:
            journal.complete(
                current,
                {
                    "delivery": {"outcome": "not_attempted"},
                    "acceptance": "failed",
                    "message": str(exc),
                },
            )
            raise LiveAcceptanceError(str(exc)) from exc
        events.append("telemetry_send")
        try:
            delivery = transport.send(call)
        except TransportError:
            telemetry = {
                "outcome": "not_attempted",
                "reason": "transport_preparation_failed",
            }
            journal.complete(
                current,
                {"delivery": telemetry, "acceptance": "failed"},
            )
            journal.data["acceptance"] = "failed"
            journal.persist()
            raise
        except KeyboardInterrupt:
            journal.mark_uncertain(current, "KeyboardInterrupt")
            raise
        except Exception:
            journal.mark_uncertain(current, "collector_post failed")
            raise UncertainLiveError("collector_post failed") from None
        record = _safe_delivery_record(delivery)
        telemetry = record
        journal.complete(
            current,
            {"status": "dispatched", "delivery": record, "acceptance": "incomplete"},
        )
        try:
            evaluate_create(delivery, span_id=call.span_id, expected_key=expected_key)
        except UncertainLiveError as exc:
            journal.complete(
                current,
                {
                    "status": "dispatched",
                    "delivery": record,
                    "acceptance": "incomplete",
                    "message": str(exc),
                },
            )
            journal.data["acceptance"] = "incomplete"
            journal.persist()
            raise
        except LiveAcceptanceError as exc:
            journal.complete(
                current,
                {
                    "status": "dispatched",
                    "delivery": record,
                    "acceptance": "failed",
                    "message": str(exc),
                },
            )
            journal.data["acceptance"] = "failed"
            journal.persist()
            raise
        try:
            journal.complete(
                current,
                {"status": "dispatched", "delivery": record, "acceptance": "passed"},
            )
        except JournalError:
            journal.data["acceptance"] = "incomplete"
            journal.data["stop_reason"] = "confirmed receipt could not be persisted"
            raise
        events.append("receipt_persisted")

        current = journal.begin({"op": "iam_attach_role_policy", "at": _utc_stamp()})
        try:
            caps.iam()
        except LiveCapError as exc:
            journal.complete(
                current,
                {
                    "execution": {"outcome": "not_attempted"},
                    "acceptance": "failed",
                    "message": str(exc),
                },
            )
            raise LiveAcceptanceError(str(exc)) from exc
        iam_attempted = True
        events.append("aws_attach_role_policy")
        aws_result = aws.attach_role_policy(
            role_name=arguments["RoleName"], policy_arn=arguments["PolicyArn"]
        )
        execution = aws_result.to_dict()
        aws_execution = execution
        if aws_result.outcome == "success":
            acceptance = "passed"
        elif aws_result.outcome == "denied":
            acceptance = "failed"
        else:
            acceptance = "incomplete"
        journal.complete(
            current,
            {
                "status": "dispatched",
                "execution": execution,
                "acceptance": acceptance,
            },
        )
        journal.data["acceptance"] = acceptance
        journal.data["live_aws_executed"] = True
        journal.persist()
        if aws_result.outcome == "uncertain":
            raise UncertainLiveError("AttachRolePolicy result is uncertain")
        if aws_result.outcome != "success":
            raise LiveAcceptanceError("AttachRolePolicy was not a confirmed success")
        events.append("aws_completed")
        return _result(
            session=session,
            span_id=span_id,
            tool_call_time=tool_call_time,
            instruction=instruction,
            arguments=arguments,
            telemetry=telemetry,
            aws_execution=aws_execution,
            events=tuple(events),
            live_aws_executed=True,
            run_kind=run_kind,
        )
    except JournalError:
        journal.data["live_aws_executed"] = iam_attempted
        journal.data.setdefault("acceptance", "incomplete")
        try:
            journal.persist()
        except JournalError:
            pass
        raise
    except UncertainLiveError as exc:
        journal.data["live_aws_executed"] = iam_attempted
        journal.data["acceptance"] = "incomplete"
        journal.mark_uncertain(current, str(exc))
        raise
    except KeyboardInterrupt:
        journal.data["live_aws_executed"] = iam_attempted
        journal.data["acceptance"] = "incomplete"
        journal.mark_uncertain(current, "KeyboardInterrupt")
        raise
    except LiveCapError as exc:
        journal.data["live_aws_executed"] = iam_attempted
        journal.data.setdefault("acceptance", "failed")
        journal.data["stop_reason"] = str(exc)
        try:
            journal.persist()
        except JournalError:
            pass
        raise LiveAcceptanceError(str(exc)) from exc
    except LiveAcceptanceError as exc:
        journal.data["live_aws_executed"] = iam_attempted
        journal.data.setdefault("acceptance", "failed")
        journal.data["stop_reason"] = str(exc)
        try:
            journal.persist()
        except JournalError:
            pass
        raise
    except TransportError:
        journal.data["live_aws_executed"] = iam_attempted
        journal.data.setdefault("acceptance", "failed")
        try:
            journal.persist()
        except JournalError:
            pass
        raise
    finally:
        journal.data["live_aws_executed"] = iam_attempted
        try:
            journal.persist()
        except JournalError:
            pass
