# Alpha 0.1 Part 4.2 — local worker policy-finding integration

Part 4.2 is **complete** for local worker integration with mocked AWS
dependencies. It does not deploy, activate processing, change queues, or
claim historical policy-at-event-time evaluation. Part 4 remains pending
end-to-end acceptance. Part 4.3 is deployed and inactive. Part 4.4 is
executed and passed for one worker-replay. Part 3 worker-attribution
acceptance remains pending.

The [19 September Part 4 audit](alpha01-part4-closeout-audit.md) subsequently
verified the written local finish condition with current regression tests.
Formal broader closeout remains separate; the historical subpart scope above
does not claim a fresh automatically delivered unique-match run.

This subpart reuses `evaluate_boundary` through
`build_policy_finding_record` and `DynamoPolicyFindingStore`. It does not
add a second worker pipeline or a second evaluator.

Fictional account `123456789012` is used in examples. This document is
not live AWS evidence.

## Result

The existing correlation Lambda remains the only consumer. When policy
processing is explicitly required, each valid AWS event independently:

1. Evaluates the operator-owned boundary and persists a policy finding.
2. Runs attribution when the event has a usable SourceIdentity.
3. Acknowledges the SQS message only when the finding is durable
   (`created` or `already_present`) **and** attribution has reached its
   existing completion condition (`finalized` or `already_final`), or
   attribution is explicitly skipped because SourceIdentity is absent
   from an otherwise usable assumed-role event.

Default deployments stay attribution-only. A policy finding is not an
attribution result. A match is not a policy violation or intent.

## Configuration contract

Trusted operator/deployment configuration only:

| Variable | Meaning |
| --- | --- |
| `VAUTYN_POLICY_PROCESSING` | `disabled` (default when unset) or `required`. Any other value, including an empty string, fails configuration. |
| `VAUTYN_BOUNDARY_PATH` | Filesystem path to one UTF-8 JSON boundary. Required when mode is `required`. Ignored when disabled. |

The worker never reads a boundary, boundary path, digest, agent id, or
mode from an SQS body or agent telemetry. Extra envelope or detail
fields of those names are ignored.

`load_boundary` / `parse_boundary` validate the file before any
policy-enabled record is processed. Importing modules does not resolve
AWS credentials or read the boundary file.

Enabled mode with a missing, unreadable, or invalid boundary fails
closed (`ConfigurationError`) before the batch loop. The worker does not
acknowledge the batch and does not fall back to attribution-only.

This alpha supports **one** explicitly configured boundary per worker
deployment. There is no registry or per-agent lookup.

## Boundary revision

A finding records the `boundary_version` and digest **actually used**
for that evaluation. Changing the deployed file may create a separate
revision-specific finding under the Part 4.1 identity contract. Older
revision items are not deleted or overwritten.

This worker uses the currently configured boundary. It does not select a
historical version that was in force at `eventTime`. Do not describe the
result as policy-at-event-time unless a later selection mechanism
actually provides that version.

## Processing mode and order

Policy processing is opt-in (`required`). Disabled mode calls
`process_correlation` exactly as today.

Required mode, for each identifiable record:

1. Build the finding from the CloudTrail **detail** via
   `build_policy_finding_record` (always `evaluate_boundary`).
2. Persist with `DynamoPolicyFindingStore.write` (conditional create).
3. Only then run `process_correlation`.

Order minimizes new partial states: a finding failure does not start
attribution on that delivery. Legitimate partial states from earlier
deliveries are still handled:

| Finding | Attribution | This delivery |
| --- | --- | --- |
| Missing | Missing | Create finding, then attribute |
| Present (same semantics) | Retrying | `already_present`; continue existing retries |
| Missing | Terminal | Create finding; do not modify the terminal correlation |
| Present | Terminal | `already_present` + `already_final`; acknowledge |
| Uncertain write | Not started | Fail the SQS record; do not claim completion |
| Later retry after uncertain commit | As existing rules | Finding may resolve `already_present` |
| Conflict or unusable collision | Unchanged | Fail the SQS record; no repair write |
| Different boundary revision | Unchanged | Separate finding identity; keep prior revision |

A normal evaluator `cannot_evaluate` is a legitimate finding and is
persisted with its reason. It is not an infrastructure failure.

Missing SourceIdentity does not prevent policy evaluation or
persistence. Stage 1 cannot build its account plus SourceIdentity key
without the field. Redelivery of the same immutable CloudTrail event
cannot supply it, so delayed telemetry cannot resolve this absence.
After a durable finding for a supported action and structurally usable
assumed-role identity, the worker logs `attribution_skipped` with
`attribution_state=skipped` and
`attribution_reason=source_identity_absent`. It creates no session,
correlation, or terminal `no_match`, and does not claim an authorized
action. Malformed or contradictory identity and unsupported actions
continue to fail the record. Blank or non-string SourceIdentity is
malformed, not absent.

Missing `eventID` or `recipientAccountId` is the existing malformed
path. Account and event ids are never invented. The record is not
acknowledged as successfully evaluated.

Denied API calls keep CloudTrail `errorCode` and the evaluator’s
existing outcome. Missing `requestParameters` stays
`cannot_evaluate` / `required_aws_resource_missing`, not `violation`.

## Acknowledgement

`ReportBatchItemFailures` is unchanged. A record is omitted from
`batchItemFailures` only when work is complete.

Required mode completion:

- Finding write status is `created` or `already_present`, and
- Attribution state is `finalized` or `already_final`, **or** the
  supported event's usable assumed-role identity lacks SourceIdentity
  and attribution is explicitly `skipped` / `source_identity_absent`.

If attribution still needs delayed-telemetry retry, the SQS record
fails even when the finding is already stored. Finding permission
rejection, uncertain write, semantic conflict, and collision-recovery
failure fail that record only. They do not become terminal `no_match`.

Attribution-only (`VAUTYN_POLICY_PROCESSING=disabled`) retains its
existing missing-SourceIdentity failure behavior. It has no policy
finding gate with which to justify completed processing. This local
correction is scoped to required-policy mode.

One failed record does not acknowledge itself or retry successful
peers. A deployment-wide configuration failure raises before the loop
and does not silently acknowledge the batch.

Production policy-finding writes use one SDK attempt
(`total_max_attempts=1`). The finding-store adapter performs no
automatic retry or reconciliation. A later SQS delivery may repeat the
same conditional write; if an earlier uncertain request committed,
collision handling can return `already_present`. This does not change
existing attribution client retries, retry deadlines, or SQS redrive
settings (`visibility timeout`, `maxReceiveCount`, queue policies,
concurrency).

## Diagnostics

Structured extras only. No raw event bodies, agent instructions,
arguments, credentials, or unrestricted exception text.

Distinguish at least:

- `policy_processing`: `disabled` or `required`
- `finding_status`: `created` or `already_present`
- `policy_outcome`, `policy_reason`, boundary version/digest
- Confirmed write rejection (`confirmed_rejected`, safe `error_code` /
  `request_id`)
- Uncertain write
- Conflict / recovery failure
- Attribution retry versus terminal result
- Attribution skipped for absent SourceIdentity, distinct from a
  finalized or already-final correlation
- `message_completed`

Do not log “success” when only one branch finished.

## Packaging (not deployment)

The worker ZIP must include `boundary.py`, `evaluate.py`,
`policy_finding.py`, `policy_finding_store.py`, and `policy_process.py`.
Collector and investigator packages stay unchanged. SDK modules are not
added.

Future deployment (out of this subpart) still needs:

- DynamoDB `PutItem` / consistent `GetItem` on policy-finding keys in
  the existing spans table (same `PK`/`SK` schema; not the tool-call GSI).
- A worker-readable operator boundary artifact and
  `VAUTYN_POLICY_PROCESSING=required` plus `VAUTYN_BOUNDARY_PATH`.
- Explicit review before processing activation.

Local packaging does not make the worker deployment-ready.
The subsequent Case E SourceIdentity correction changes `worker.py`
and `correlate.py` locally. A boundary-aware worker ZIP and an inactive
package-only plan are now prepared for review (see
[Case E inactive worker preparation](alpha01-part6-case-e-inactive-worker-preparation.md)).
The deployed worker still has the older code hash. Deployment and live
acceptance remain pending.

## Out of scope

Terraform/IAM edits, queue changes, API/UI, collector/SDK changes,
boundary registry, live replay, and independent-agent rerun.

## Status

Part 4.2 is complete for this local contract. Part 4 remains pending
end-to-end acceptance. Part 4.4 is executed and passed for one
worker-replay.
