"""Hard caps for one authorized live independent-agent run."""

from __future__ import annotations

from independent_agent.live_scope import MAX_ASSUME_CALLS, MAX_IAM_CALLS, MAX_SPAN_POSTS


class LiveCapError(RuntimeError):
    """A live operation cap would be exceeded."""


class LiveCaps:
    def __init__(self) -> None:
        self.assume_calls = 0
        self.span_posts = 0
        self.iam_calls = 0

    def assume(self) -> None:
        if self.assume_calls >= MAX_ASSUME_CALLS:
            raise LiveCapError("AssumeRole cap exceeded")
        self.assume_calls += 1

    def post(self) -> None:
        if self.span_posts >= MAX_SPAN_POSTS:
            raise LiveCapError("collector POST cap exceeded")
        self.span_posts += 1

    def iam(self) -> None:
        if self.iam_calls >= MAX_IAM_CALLS:
            raise LiveCapError("AttachRolePolicy cap exceeded")
        self.iam_calls += 1
