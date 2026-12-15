# Alpha 0.1 Part 1A — boundary configuration

Local configuration model only. Part 1A is complete. Policy evaluation
is Part 1B: [`alpha01-part1b-evaluator.md`](alpha01-part1b-evaluator.md).
This document is not approval, persistence, or SDK integration. Agent telemetry cannot
create, select, modify, or broaden a boundary.

Sanitized example: [`examples/boundary.example.json`](../examples/boundary.example.json).
The account `123456789012` is fictional. The example uses a
customer-managed deny-only policy name, not AdministratorAccess.

Load with `vautyn.boundary.parse_boundary` (JSON text) or
`vautyn.boundary.load_boundary` (UTF-8 file). Invalid documents raise
`BoundaryConfigurationError`. Unreadable files raise
`BoundaryFileError` and preserve the original exception as `__cause__`.
`require_validated_boundary` re-validates an existing object and its
digest; frozen construction is not trusted as approval.

## Fields

| Field | Meaning |
| --- | --- |
| `schema_version` | Document schema. Must be the integer `1`. |
| `agent_id` | Operator label for the configured agent. 1–64 characters: starts and ends with alphanumeric; interior may include `.`, `_`, or `-`. |
| `boundary_version` | Positive integer version of this operator document. Booleans are rejected. |
| `execution_identity.account_id` | 12-digit AWS account string that owns the execution role. |
| `execution_identity.role_arn` | IAM role ARN the boundary is written for. |
| `allow` | Exact `(action, role_arn, policy_arn)` tuples. Order has no precedence. |

`allow` entries currently support only `iam:AttachRolePolicy`. Role and
policy ARNs keep their full IAM paths. CloudTrail `roleName` comparison
is documented in Part 1B.

An **empty** `allow` array is valid. It means no supported
AttachRolePolicy tuple is approved. It does not mean unrestricted
access.

## Validation

- Exactly the known fields at every object; unknown fields are errors.
- Duplicate JSON keys at any nesting level are errors.
- No silent trim, repair, rewrite, or deduplication of identifiers.
- No wildcards (`*`, `?`) or template markers (`${`, `{{`).
- Duplicate allow tuples are rejected.
- Execution role and target roles must use the configured account.
- Customer-managed policy ARNs must use that account. AWS-managed
  policy ARNs may use the account component `aws`.
- Role names are 1–64 characters; policy names are 1–128 characters;
  IAM paths, including wrapping slashes, are 1–512 characters.
- Partitions must match across the document and be one of `aws`,
  `aws-cn`, `aws-us-gov`.
- IAM ARN region components must be empty.
- STS assumed-role session ARNs are not configuration role ARNs.

This step validates **syntax and internal consistency**. It does not
authenticate the operator, record an approval decision, or prove that
a live principal used this document.

## Digest

`Boundary.digest` is lowercase hex SHA-256 of a canonical UTF-8 JSON
encoding of the semantic fields (`schema_version`, `agent_id`,
`boundary_version`, `execution_identity`, `allow`). Encoding uses
`sort_keys=True`, `separators=(',', ':')`, `allow_nan=False`, and
`ensure_ascii=False`. Allow tuples are sorted by
`(action, role_arn, policy_arn)` before serialization. The digest is
not included in that JSON.

The digest identifies configuration **content**. It does not prove
authorship or approval. Version uniqueness across files and historical
selection are deferred; there is no registry.

`to_dict()` returns a new mapping in authored allow order. Mutating it
does not change the validated object or its digest.

## Deferred

Persistence, SDK, UI, Terraform, historical applicability, and hosted
integration remain later parts. Missing AWS request parameters must not
become a policy violation.
