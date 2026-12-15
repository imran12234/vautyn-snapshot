"""One-task orchestration: session, assumed-role snapshot, capture, POST, AWS.

No automatic retry or resume. Live STS/IAM clients are not constructed here.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from vautyn.sdk import Session
from vautyn.transport import CollectorTransport, TransportError

from independent_agent.aws_adapter import IamAttachAdapter
from independent_agent.models import AgentRunResult, AttachPolicyTask, AwsExecutionResult
from independent_agent.session_adapter import SessionAdapterError, StsSessionAdapter, freeze_credential_snapshot
from independent_agent.tool import run_instrumented_attach
from independent_agent.validation import snapshot_task

TransportFactory = Callable[[Callable[[], Mapping[str, str]]], CollectorTransport]
AwsFactory = Callable[[Mapping[str, str]], IamAttachAdapter]
SessionFactory = Callable[[], Session]


def run_attach_task(
    task: AttachPolicyTask,
    *,
    session_adapter: StsSessionAdapter,
    transport_factory: TransportFactory,
    aws_factory: AwsFactory,
    session_factory: SessionFactory | None = None,
) -> AgentRunResult:
    instruction, arguments = snapshot_task(task)
    events = ["create_session"]
    session = (session_factory or Session)()
    try:
        events.append("assume_role")
        raw_snapshot = session_adapter.assume_role(
            role_arn=task.agent_role_arn,
            role_session_name=session.session_id,
            source_identity=session.session_id,
        )
        snapshot = freeze_credential_snapshot(raw_snapshot)
    except SessionAdapterError:
        return AgentRunResult(
            session_id=session.session_id,
            span_id=None,
            tool_name="aws_iam_attach_policy",
            tool_call_time=None,
            instruction=instruction,
            arguments=arguments,
            telemetry={
                "outcome": "not_attempted",
                "reason": "session_adapter_failed",
            },
            aws_execution=AwsExecutionResult(
                outcome="not_attempted",
                reason="telemetry_not_accepted",
            ).to_dict(),
            events=tuple(events + ["aws_skipped"]),
        )

    def credentials() -> Mapping[str, str]:
        return snapshot

    try:
        transport = transport_factory(credentials)
    except TransportError:
        return AgentRunResult(
            session_id=session.session_id,
            span_id=None,
            tool_name="aws_iam_attach_policy",
            tool_call_time=None,
            instruction=instruction,
            arguments=arguments,
            telemetry={
                "outcome": "not_attempted",
                "reason": "transport_preparation_failed",
            },
            aws_execution=AwsExecutionResult(
                outcome="not_attempted",
                reason="telemetry_not_accepted",
            ).to_dict(),
            events=tuple(events + ["aws_skipped"]),
        )

    aws = aws_factory(snapshot)
    result = run_instrumented_attach(
        session,
        instruction=instruction,
        arguments=arguments,
        transport=transport,
        aws=aws,
        events=events,
    )
    return result
