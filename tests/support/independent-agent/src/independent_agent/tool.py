"""Instrumented aws_iam_attach_policy wrapper.

Timestamp capture happens immediately on wrapper entry via
Session.start_tool_call, after local type checks and before telemetry
delivery or AWS execution. The wrapper does not retry or resume.
"""

from __future__ import annotations

from vautyn.sdk import Session
from vautyn.transport import CollectorTransport, DeliveryResult, TransportError

from independent_agent.aws_adapter import IamAttachAdapter
from independent_agent.models import AgentRunResult, AwsExecutionResult, TOOL_NAME
from independent_agent.validation import snapshot_tool_inputs


def _safe_delivery(result: DeliveryResult) -> dict[str, object]:
    record: dict[str, object] = {
        "outcome": result.outcome,
        "reason": result.reason,
    }
    if result.status_code is not None:
        record["status_code"] = result.status_code
    if result.request_id:
        record["request_id"] = result.request_id
    if result.raw_s3_key:
        record["raw_s3_key"] = result.raw_s3_key
    if result.raw_s3_version_id:
        record["raw_s3_version_id"] = result.raw_s3_version_id
    return record


def run_instrumented_attach(
    session: Session,
    *,
    instruction: object,
    arguments: object,
    transport: CollectorTransport,
    aws: IamAttachAdapter,
    events: list[str] | None = None,
) -> AgentRunResult:
    """Capture, optionally deliver, then attempt AWS execution at most once."""

    log = events if events is not None else []
    log.append("enter_tool_wrapper")
    captured_instruction, captured_arguments = snapshot_tool_inputs(
        instruction=instruction,
        arguments=arguments,
    )
    role_name = captured_arguments["RoleName"]
    policy_arn = captured_arguments["PolicyArn"]

    log.append("start_tool_call")
    call = session.start_tool_call(
        tool_name=TOOL_NAME,
        arguments=captured_arguments,
        instruction=captured_instruction,
    )

    telemetry: dict[str, object]
    aws_result: AwsExecutionResult
    try:
        log.append("telemetry_send")
        delivery = transport.send(call)
    except TransportError:
        telemetry = {
            "outcome": "not_attempted",
            "reason": "transport_preparation_failed",
        }
        aws_result = AwsExecutionResult(
            outcome="not_attempted",
            reason="telemetry_not_accepted",
        )
        log.append("aws_skipped")
        return _result(
            session, call, captured_instruction, captured_arguments, telemetry, aws_result, log
        )

    telemetry = _safe_delivery(delivery)
    if delivery.outcome != "accepted":
        aws_result = AwsExecutionResult(
            outcome="not_attempted",
            reason="telemetry_not_accepted",
        )
        log.append("aws_skipped")
        return _result(
            session, call, captured_instruction, captured_arguments, telemetry, aws_result, log
        )

    log.append("aws_attach_role_policy")
    aws_result = aws.attach_role_policy(role_name=role_name, policy_arn=policy_arn)
    log.append("aws_completed")
    return _result(
        session, call, captured_instruction, captured_arguments, telemetry, aws_result, log
    )


def _result(
    session: Session,
    call,
    instruction: str,
    arguments: dict[str, str],
    telemetry: dict[str, object],
    aws_result: AwsExecutionResult,
    events: list[str],
) -> AgentRunResult:
    return AgentRunResult(
        session_id=session.session_id,
        span_id=call.span_id,
        tool_name=call.tool_name,
        tool_call_time=call.tool_call_time,
        instruction=instruction,
        arguments=arguments,
        telemetry=telemetry,
        aws_execution=aws_result.to_dict(),
        events=tuple(events),
    )
