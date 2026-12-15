"""Independent test agent for Alpha 0.1 Parts 3.1 and 3.2.

This package owns task configuration, assumed-role session setup, and
the AttachRolePolicy execution adapter. It talks to Vautyn only through
`vautyn.sdk` and `vautyn.transport`. Live AWS is review-only unless both
execution gates are set; Part 3.2 is prepared, not executed.
"""

from independent_agent.models import AgentRunResult, AttachPolicyTask, AwsExecutionResult
from independent_agent.orchestrate import run_attach_task
from independent_agent.validation import AgentValidationError

__all__ = [
    "AgentRunResult",
    "AgentValidationError",
    "AttachPolicyTask",
    "AwsExecutionResult",
    "run_attach_task",
]
