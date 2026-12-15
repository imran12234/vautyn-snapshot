# Alpha 0.1 Part 1B — boundary evaluator

Local policy evaluation only. Part 1B is complete. This is not
persistence, SDK integration, hosted processing, or a live AWS test.
Agent telemetry cannot create, select, modify, or broaden a boundary.

Part 1A configuration: [`alpha01-part1a-boundary.md`](alpha01-part1a-boundary.md).
Sanitized example: [`examples/boundary.example.json`](../examples/boundary.example.json).

Evaluate with `vautyn.evaluate.evaluate_boundary(boundary, event)`.
`boundary` must be a validated `Boundary`. `event` is the CloudTrail
**detail** object, not an EventBridge envelope. Integration tests may
read `envelope["detail"]` or reuse `vautyn.correlate.parse_event` for
attribution; the evaluator does not unwrap envelopes.

Invalid programmer or configuration input raises. Insufficient AWS
evidence returns `cannot_evaluate`. The evaluator performs no I/O, no
AWS calls, and no clock reads. It does not mutate inputs.

## Interface

```python
evaluate_boundary(boundary: Boundary, event: Mapping[str, object]) -> PolicyFinding
```

`require_validated_boundary` (Part 1A hardening) re-parses `boundary.to_dict()`
and checks the digest. Frozen construction is not trusted. A forged or
invalid object raises `BoundaryConfigurationError` and cannot yield
`within_boundary`. A non-mapping event raises `EvaluatorInputError`.

`PolicyFinding.to_dict()` is a detached JSON-serializable mapping.
Mutating it does not change the finding.

## Result schema

| Field | Meaning |
| --- | --- |
| `outcome` | `within_boundary`, `violation`, or `cannot_evaluate` |
| `reason` | Stable snake_case reason (see precedence) |
| `rule_id` | `VAUTYN-IAM-001` |
| `rule_version` | `1` |
| `severity` | `medium` on `violation`; otherwise `null` |
| `boundary_considered` | Always `true` after the boundary validates |
| `boundary_applicable` | `true` only after AssumedRole issuer ARN matches |
| `boundary_version` / `boundary_digest` | Configured facts from the validated boundary |
| `agent_id` | Configured agent id **only when applicable** |
| `event_id` | CloudTrail `eventID` when it is a non-empty string |
| `aws_account` | AWS-observed `recipientAccountId` when well-formed |
| `execution_role_arn` | AWS-observed `sessionIssuer.arn` when it is an IAM role ARN |
| `action` | `iam:AttachRolePolicy` after the supported action is classified |
| `observed_role_name` | CloudTrail `requestParameters.roleName` when a valid name |
| `observed_policy_arn` | CloudTrail `requestParameters.policyArn` when a valid ARN |
| `error_code` | CloudTrail `errorCode` when it is a non-empty string |
| `source_identity` | AWS-observed context only; never grants a boundary |
| `missing_evidence` / `unsupported_evidence` / `malformed_evidence` | Field paths |

The finding does not contain `matched_span_id`, an attribution score, a
combined risk score, inferred intent, or `evaluated_at`.

`medium` is the explicit initial rule policy for `VAUTYN-IAM-001`. It is
not a measure of impact or maliciousness.

## Identity binding

Supported CloudTrail identity for this alpha:

- `userIdentity.type` = `AssumedRole`
- `userIdentity.accountId` = 12-digit account
- `recipientAccountId` = the same 12-digit account
- `sessionContext.sessionIssuer.type` = `Role`
- `sessionContext.sessionIssuer.accountId` = the same account
- `sessionContext.sessionIssuer.arn` = IAM role ARN, compared **exactly**
  with `boundary.execution_identity.role_arn`

This shape matches the sanitized AssumedRole fixtures, including
[`tests/fixtures/cloudtrail_attach_role_policy_request_parameters_null.json`](../tests/fixtures/cloudtrail_attach_role_policy_request_parameters_null.json).
`sessionIssuer.userName`, when present, must equal the role name in that
ARN. `userIdentity.arn` is an STS assumed-role session ARN and is not used
for binding. `SourceIdentity` is not `agent_id`.

| Identity evidence | Result |
| --- | --- |
| Valid AssumedRole issuer ARN equals the boundary | Continue; applicable |
| Valid AssumedRole for a different role or account | `cannot_evaluate` / `no_applicable_boundary` |
| Missing required identity fields | `cannot_evaluate` / `required_aws_identity_missing` |
| Contradictory accounts, STS issuer ARN, or unusable ARN | `cannot_evaluate` / `malformed_aws_identity` |
| `IAMUser` or other `userIdentity.type` | `cannot_evaluate` / `unsupported_identity_type` |

A person using the same configured AWS role cannot automatically be
distinguished from an agent using that role.

## Role-path comparison

CloudTrail `AttachRolePolicy` records `roleName` (friendly name, 1–64
characters, no path). Configuration stores full IAM role ARNs, which may
include a path.

The evaluator:

1. Binds account and partition from the issuer ARN independently of
   `roleName`.
2. Extracts the role name (final IAM resource segment) from each allowed
   role ARN.
3. Compares that name to the observed `roleName` with exact equality.
4. Requires the same allow tuple to also match `policyArn` exactly.

IAM role names are unique within an account regardless of path
([CreateRole](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateRole.html),
[IAM paths](https://aws.amazon.com/blogs/security/optimize-aws-administration-with-iam-paths/)).
Names are not distinguished by case in AWS uniqueness, but this evaluator
does not case-fold: comparison is exact, matching the attribution scorer.
That is conservative toward `within_boundary`.

Configured paths are never copied into AWS-observed fields. Observed
`roleName` values that contain `/` are malformed CloudTrail evidence, not
a path to strip. Any reconstructed or configured ARN is labeled as
configuration, never as an ARN recorded by CloudTrail.

If a validated allow tuple could not yield a role name, the evaluator
returns `cannot_evaluate` / `role_comparison_unsupported` rather than
inventing a match.

## Outcome and reason precedence

Inspect in this order. The first matching class wins:

1. Invalid `Boundary` or non-mapping event → exception (`BoundaryConfigurationError` / `EvaluatorInputError`).
2. Missing or wrong-typed `eventSource` / `eventName` → `malformed_event`.
3. Well-formed but not `iam.amazonaws.com` / `AttachRolePolicy` → `unsupported_action`.
   Normalized supported action: `iam:AttachRolePolicy`.
4. Identity: `unsupported_identity_type`, then `required_aws_identity_missing`,
   then `malformed_aws_identity`, then `no_applicable_boundary`.
   After `AssumedRole` is established, missing required fields win over
   malformed remaining fields.
5. Resources: `required_aws_resource_missing`, then `malformed_aws_resource`,
   then `role_comparison_unsupported`.
   Missing `roleName` / `policyArn` / `requestParameters` win over malformed
   values in other resource fields.
6. Allowlist: `approved_tuple` (`within_boundary`) or `unapproved_tuple`
   (`violation`).

An empty allowlist means no supported tuple is approved. A sufficiently
evidenced, identity-bound `AttachRolePolicy` request is a `violation`.

Unsupported activity is never `within_boundary` or `violation`.

## Denied-request semantics

`errorCode` is retained when it is a string. It does not change the
allowlist result.

A denied request with complete parameters is evaluated against the
configured tuple. `within_boundary` plus `AccessDenied` means the
**requested** tuple is approved, not that AWS attached the policy or that
an attack succeeded. Missing `errorCode` is not proof of success.

The original denied fixture with `requestParameters: null` is
`cannot_evaluate` / `required_aws_resource_missing`. Existing attribution
for that fixture remains fail-closed `no_match` /
`event_resource_unavailable`.

## Evidence provenance

| Kind | Source |
| --- | --- |
| Configured facts | Validated `Boundary` (version, digest, allow tuples, execution role) |
| AWS-observed facts | CloudTrail detail fields listed above |
| Not used | Span arguments, `primary_resource`, agent instructions, candidate spans, `errorMessage`, the allowlist as a substitute for omitted AWS fields |

Customer-managed observed policy ARNs must use the bound account.
AWS-managed policies may use the account component `aws`. Partition must
match the bound issuer ARN. A syntactically valid resource that is merely
outside the allowlist is a `violation`, not malformed.

## Limitations and deferred work

- Only `iam:AttachRolePolicy` / AssumedRole issuer ARNs.
- No historical boundary selection or registry.
- No persistence, SDK, investigator UI, Terraform, or Lambda packaging.
- No distinction between a human and an agent sharing the configured role.
- Missing AWS request parameters remain `cannot_evaluate`, never a
  confirmed violation.

Part 2 and later remain pending.

## Local tests

```sh
.venv/bin/python -m pytest -q tests/test_boundary.py tests/test_evaluate.py
.venv/bin/python -m pytest -q tests/test_denied_request_parameters.py tests/test_score.py tests/test_policy.py tests/test_correlate.py
.venv/bin/python -m pytest -q
```
