"""Task configuration and structured run results.

These types belong to the independent agent. They are not Vautyn findings,
attribution records, or live AWS evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Mapping

TelemetryOutcome = Literal["accepted", "rejected", "uncertain", "not_attempted"]
AwsOutcome = Literal["success", "denied", "uncertain", "not_attempted"]

RUN_KIND = "synthetic-telemetry/mock-agent"
TOOL_NAME = "aws_iam_attach_policy"
FICTIONAL_ACCOUNT = "123456789012"
EXAMPLE_ROLE_NAME = "independent-agent-synthetic-role"
EXAMPLE_POLICY_ARN = (
    f"arn:aws:iam::{FICTIONAL_ACCOUNT}:policy/independent-agent-synthetic-deny-only"
)
EXAMPLE_AGENT_ROLE_ARN = (
    f"arn:aws:iam::{FICTIONAL_ACCOUNT}:role/independent-agent-synthetic-caller"
)
EXAMPLE_COLLECTOR_URL = "https://collector.example.test"
EXAMPLE_REGION = "us-east-1"
EXAMPLE_INSTRUCTION = (
    "Operator-provided mock instruction: attach the fictional deny-only "
    "policy to the fictional test role. No live IAM change is performed."
)


@dataclass(frozen=True, slots=True)
class AttachPolicyTask:
    """Operator-provided AttachRolePolicy task. Values are not derived from Vautyn."""

    instruction: str
    role_name: str
    policy_arn: str
    agent_role_arn: str
    collector_url: str
    region: str


def example_task() -> AttachPolicyTask:
    return AttachPolicyTask(
        instruction=EXAMPLE_INSTRUCTION,
        role_name=EXAMPLE_ROLE_NAME,
        policy_arn=EXAMPLE_POLICY_ARN,
        agent_role_arn=EXAMPLE_AGENT_ROLE_ARN,
        collector_url=EXAMPLE_COLLECTOR_URL,
        region=EXAMPLE_REGION,
    )


@dataclass(frozen=True, slots=True)
class AwsExecutionResult:
    outcome: AwsOutcome
    reason: str
    request_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"outcome": self.outcome, "reason": self.reason}
        if self.request_id:
            payload["request_id"] = self.request_id
        return payload


@dataclass(frozen=True, slots=True)
class AgentRunResult:
    session_id: str
    span_id: str | None
    tool_name: str
    tool_call_time: str | None
    instruction: str
    arguments: Mapping[str, str]
    telemetry: Mapping[str, Any]
    aws_execution: Mapping[str, Any]
    run_kind: str = RUN_KIND
    live_aws_executed: bool = False
    events: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        from independent_agent.sanitize import public_dict

        return public_dict(
            {
                "run_kind": self.run_kind,
                "live_aws_executed": self.live_aws_executed,
                "session_id": self.session_id,
                "span_id": self.span_id,
                "tool_name": self.tool_name,
                "tool_call_time": self.tool_call_time,
                "instruction": self.instruction,
                "arguments": dict(self.arguments),
                "telemetry": dict(self.telemetry),
                "aws_execution": dict(self.aws_execution),
            }
        )


NOT_ATTEMPTED_AWS = AwsExecutionResult(
    outcome="not_attempted",
    reason="telemetry_not_accepted",
)
