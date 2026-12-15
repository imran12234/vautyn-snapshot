# Alpha 0.1 Part 4.1 — local policy-finding record and persistence

Part 4.1 is **complete** for the local record contract and mocked
conditional persistence. It does not load deployed boundaries, select
historical versions, wire the worker, or change attribution. Part 4
remains pending.

This subpart reuses `vautyn.evaluate.evaluate_boundary` and
`vautyn.evaluate.PolicyFinding`. It does not implement another
evaluator.

Fictional account `123456789012` is used in examples. This document is
not live AWS evidence.

## Result

A validated `StoredPolicyFinding` can be built from one operator
`Boundary` and one CloudTrail **detail** object, then written through an
injected table adapter. First write is a conditional create. An
identical semantic duplicate returns `already_present` and preserves the
original evaluation timestamp. The same identity with different content
is an explicit conflict; the original remains. A different rule version
or boundary revision/digest is a separate finding.

Importing the modules and constructing local records does not resolve
AWS credentials or create live clients.

Frozen fields do not make a record valid. Construction and persistence
share one validator. A supplied `semantic_digest` is compared, never
silently recomputed to approve altered content.

## Separation from attribution

Policy outcomes remain `within_boundary`, `violation`, and
`cannot_evaluate`. Attribution outcomes remain `match`, `ambiguous`, and
`no_match`. A policy finding never stores an attribution status, score,
or `matched_span_id`. `no_match` is not used to mean “attribution has
not run.”

A policy violation does not require a matched span. A matched span does
not establish a policy violation or intent.

Existing correlation records are unchanged:

- `PK = SESSION#{source_identity}`
- `SK = CORRELATION#{event_id}`
- `record_type = correlation`

Later join is through the **same AWS event identity**, primarily
`aws_account` + `event_id`. `source_identity` is an optional session
link when both records have it. This subpart does not implement worker
or UI join.

The original denied Scenario 1 fixture remains:

- Policy: `cannot_evaluate` / `required_aws_resource_missing`
- Attribution: `no_match` / `event_resource_unavailable`

## Identity and keys

Attribution keys on session because Stage 1 cannot bind without
SourceIdentity. Policy evaluation is AWS-event-primary. A missing
SourceIdentity must not prevent persistence of an otherwise identifiable
event.

**Mandatory for a write** (fail before write; do not manufacture values):

- `eventID`: non-empty CloudTrail string. `#` is rejected so the sort
  key stays parseable. Whitespace is not trimmed.
- `recipientAccountId`: 12-digit account string.

**Optional observed fields** (stored when they are non-empty strings;
never invented):

- `awsRegion` → `aws_region`
- `eventTime` → `event_time` (preserved as observed; not canonicalized)
- `eventSource` → `event_source`
- `sessionContext.sourceIdentity` → `source_identity`

If `awsRegion` is absent or not a non-empty string, the key uses the
explicit placeholder `unspecified`. That token is not an AWS region.

Keys:

```
PK = ACCOUNT#{aws_account}
SK = FINDING#{event_id}#{aws_region_or_unspecified}#{rule_id}#{rule_version}#{boundary_version}#{boundary_digest}
```

Components after `FINDING#` isolate:

- AWS account (partition key)
- CloudTrail event
- Region slot (observed or `unspecified`)
- Rule id and version (`VAUTYN-IAM-001` / `1`)
- Boundary revision and content digest

Re-evaluating the same event under a different `boundary_version`,
digest, or `rule_version` produces a different `SK` and does not
overwrite the original item.

`finding_id` is the stable string `PK` + `\n` + `SK`.

## Record fields

`record_type` is `policy_finding`. `schema_version` is `1`.

| Field | Source |
| --- | --- |
| `PK` / `SK` / `finding_id` | Identity above |
| `schema_version` / `record_type` | Record contract |
| `aws_account` / `event_id` | Mandatory event identity |
| `aws_region` / `event_time` / `event_source` | Observed when present |
| `source_identity` | Observed session context; optional |
| `execution_role_arn` | Evaluator: AWS-observed issuer ARN when available |
| `action` | Evaluator: `iam:AttachRolePolicy` after classification |
| `observed_role_name` / `observed_policy_arn` | Evaluator AWS-observed facts only |
| `error_code` | Evaluator / CloudTrail `errorCode` when a non-empty string |
| `outcome` / `reason` / `severity` | Evaluator |
| `rule_id` / `rule_version` | Evaluator (`VAUTYN-IAM-001`, `1`) |
| `boundary_considered` / `boundary_applicable` | Evaluator |
| `considered_agent_id` / `considered_boundary_version` / `considered_boundary_digest` | The operator boundary that was evaluated |
| `agent_id` | Evaluator agent id **only when** `boundary_applicable` |
| `missing_evidence` / `unsupported_evidence` / `malformed_evidence` | Evaluator field paths |
| `evaluated_at` | Caller-supplied timezone-aware evaluation timestamp |
| `semantic_digest` | Canonical digest of semantic fields |

The record does not store the raw CloudTrail event, agent instructions,
or arguments. It does not invent an S3 evidence reference.

Configured IAM paths are not copied into observed role/policy facts.
`considered_agent_id` is configuration provenance. It is never labeled
as the observed caller when the boundary does not apply; `agent_id` is
null in that case.

Optional AWS evidence is not required when `cannot_evaluate` legitimately
records its absence (for example missing `requestParameters`). Stored
processing metadata such as `evaluated_at` is validated strictly and is
not repaired.

## Construction and persistence validation

`StoredPolicyFinding` construction and `DynamoPolicyFindingStore.write`
use the same validator.

Rejected:

- Unsupported `schema_version` or `record_type`
- Invalid account / event identity or key-unsafe region
- Invalid `outcome`, `reason`, `severity`, applicability, or agent-id
  relationships against the evaluator contract. `outcome` and `reason`
  must be strings before any membership check; a list, dict, or other
  non-string is `PolicyFindingRecordError`, including on collision
  recovery. Values are not coerced or repaired.
- Malformed rule/boundary provenance
- Inconsistent `PK`, `SK`, or `finding_id` versus identity fields
- Incorrect `semantic_digest` (compared, never rewritten to match)
- Booleans where a positive integer version is required
- Missing, naive, or non-timezone-aware `evaluated_at`

Nested evidence collections are defensively copied. Mutating
`to_dict()` / `to_item()` does not change the record.

`dataclasses.replace()` and `object.__setattr__` bypasses are not trusted.
An invalid proposed record fails before any `put_item`.

The digest algorithm lives in one function. There is no second policy
evaluator.

**Structural validation and hashing do not independently prove that
`evaluate_boundary` ran.** They only prove the record is internally
consistent. The builder is the path that evaluates an event: it always
calls `require_validated_boundary` and `evaluate_boundary`, then checks
any caller-supplied `PolicyFinding` against that result and the boundary.

## Provenance checks

`build_policy_finding_record(boundary, event, evaluated_at=...)` always
calls `require_validated_boundary` and `evaluate_boundary`. Frozen
construction is not trusted. Caller-supplied `agent_id`, digest, or a
precomputed `PolicyFinding` is accepted only when it matches that
evaluation exactly.

A non-applicable boundary still records which configuration was
considered and keeps the evaluator’s `cannot_evaluate` reason.

This step takes one explicit operator boundary. There is no registry,
automatic selection, or agent-controlled boundary input.

## Semantic digest and timestamps

`semantic_digest` is lowercase hex SHA-256 of UTF-8 JSON with
`sort_keys=True`, `separators=(',', ':')`, `allow_nan=False`, and
`ensure_ascii=False`.

Included: identity, observed facts, outcome, reason, severity, rule
and boundary provenance, evidence path tuples, and `finding_id`.

Excluded: `evaluated_at` (and DynamoDB `PK`/`SK` as duplicate encoding
of `finding_id`).

A new evaluation timestamp alone is not a conflict. `evaluated_at` is
still a required, timezone-aware field on both proposed and stored
records. A stored `"not-a-timestamp"` value is not a duplicate; it is a
recovery failure.

A duplicate delivery with the same semantic content returns
`already_present` and keeps the **original stored** `evaluated_at`.
Changes to outcome, reason, severity, observed evidence, or provenance
are conflicts.

## Persistence

`DynamoPolicyFindingStore(table)` accepts an injected DynamoDB table
resource. It does not create a session or client.

- Validate the proposed record locally. Invalid records make no database
  call (`PolicyFindingRecordError`).
- First write: `put_item` with `attribute_not_exists(SK)`.
- Conditional collision: consistent `get_item`. Fully validate the
  stored item **before** duplicate/conflict classification (same schema
  rules as the proposed-record validator; DynamoDB `Decimal` integral
  versions are allowed). Recompute `PK`, `SK`, and `finding_id` from
  identity fields. Require timezone-aware `evaluated_at`. Compare the
  returned item’s identity with the requested key; an unexpected record
  is `PolicyFindingRecoveryError`.
- Same digest → `already_present` with the stored item. Different valid
  digest → `PolicyFindingConflictError`; original preserved. Never
  overwrite during collision handling.
- Missing, malformed, or internally inconsistent stored data →
  `PolicyFindingRecoveryError`. That is not a successful duplicate and
  not a write-outcome claim. No repair write is issued.

A read-before-write check is not used as the uniqueness mechanism.

No Terraform or live table schema change is included. The item is a
new `record_type` on the existing spans table key schema (`PK`/`SK`)
and is out of the sparse GSI used for tool-call candidates.

## Write-outcome errors

`PolicyFindingPersistenceError` is the base type callers may catch. It
does not mean the write was prevented.

| Type | `outcome` | Meaning |
| --- | --- | --- |
| `PolicyFindingRecordError` | (not a write error) | Local validation failed; no request |
| `PolicyFindingWriteRejected` | `confirmed_rejected` | Service explicitly refused (for example `AccessDenied` / `AccessDeniedException`) |
| `PolicyFindingWriteUncertain` | `uncertain` | Request may have committed (read timeout after dispatch, transport failure, 5xx, unknown service code) |
| `PolicyFindingRecoveryError` | (not a write-outcome error) | Collision occurred; stored item could not be classified |
| `PolicyFindingConflictError` | (not a write-outcome error) | Same identity, different valid semantic content |

Confirmed rejections are classified conservatively from known
authorization/authentication service codes. Unknown failures after
dispatch default to uncertainty. Safe `error_code` and `request_id` are
preserved when available. Messages do not include item contents or
unrestricted exception text.

The adapter does not retry or reconcile. Each failed `write()` issues at
most one `put_item()`.

### Future recovery after uncertainty

A later worker retry may attempt the same conditional write. If the
earlier uncertain request committed, normal collision handling can
resolve it as `already_present` without changing the original record.
The adapter itself must not issue a second write after uncertainty.

## Public interfaces

```python
build_policy_finding_record(boundary, event, *, evaluated_at, finding=None) -> StoredPolicyFinding
StoredPolicyFinding.to_dict() -> dict
StoredPolicyFinding.to_item() -> dict
DynamoPolicyFindingStore(table).write(record) -> PolicyFindingWriteResult
```

## Out of scope

Worker/Lambda wiring, attribution changes, investigator APIs/UI,
collector/SDK changes, LLM detection, deployment, and live replay.
Part 3 worker-attribution integration remains pending.

## Status

Part 4.1 is complete for this local contract. Part 4 remains pending
worker integration and acceptance.
