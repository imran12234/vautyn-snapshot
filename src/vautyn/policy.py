"""Pure validation shared by collection and attribution of IAM policies."""

from __future__ import annotations

import re

# IAM policy ARNs have no region and identify either an AWS-managed policy
# or a policy owned by a 12-digit account. Preserve partition, path and case.
# This validates the identifier's shape, not its existence or permissions.
# https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachRolePolicy.html
# https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
_POLICY_ARN = re.compile(
    r"arn:aws(?:-[a-z0-9]+)*:iam::(?:aws|[0-9]{12}):policy/"
    r"(?:[\x21-\x7e]+/)?[A-Za-z0-9_+=,.@-]+"
)


def iam_policy_arn(value: object) -> str | None:
    """Return a bounded IAM policy ARN unchanged, or None if unusable."""
    if (
        isinstance(value, str)
        and 20 <= len(value) <= 2048
        and _POLICY_ARN.fullmatch(value) is not None
    ):
        return value
    return None
