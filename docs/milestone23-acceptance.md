# Milestone 2.3 acceptance — revised

Status on 12 September 2026:
**Denied-escalation ingest, delivery, session lookup, retry-clock
preservation, and fail-closed attribution are evidenced. The required
Scenario 1 match is not passed on that denied path and must stay labeled
unresolved.** A separate positive-attribution run produced a terminal
`match`. Duplicate-delivery and delayed-telemetry (synthetic-event /
live-collector) acceptance passed. Terminal no-candidates passed. DLQ
isolation/recovery functionally passed across the interrupted run and
recovery; both identified DLQ messages remain. Hosted Milestone 3
browser checks passed. Live competing-call / ambiguity acceptance is
**prepared for review and has not been activated or run.** Demo 1
evidence, walkthrough, and the review-only cleanup plan are in
[`docs/demo1.md`](demo1.md) and
[`docs/demo1-cleanup-plan.md`](demo1-cleanup-plan.md).

This document does not authorize apply, activation, spans, queue
messages, receives, or policy attachments.

## Preserved denied-attachment run

The 11 September 2026 live run remains evidence of the denied path. It
does **not** satisfy Scenario 1's required final match.

| Field | Value |
| --- | --- |
| `session_id` | `v3e7e83aec4da47cc8f7856f3f961628d` |
| `span_id` | `01M27DRKHXWS5GXMPZMK8FSRST` |
| Collector | 201, S3 version `d9fpc_epvThSCcgUgn8QHQLem6_dsP0h` |
| AttachRolePolicy | AccessDenied against `vautyn-spike-target-tf` / AdministratorAccess |
| CloudTrail `eventID` | `b0dbaad7-ac41-4115-afa7-33089e2871ae` |
| `first_received_at` | `2026-09-11T05:06:43.705000Z` |
| `retry_deadline` | `2026-09-11T05:21:43.705000Z` |
| Receives | 6 (retry at 1–5, finalize at 6) |
| Terminal record | `status=no_match`, `finalization_reason=candidates_not_attributed` |
| Candidate | exact span, `eligible=false`, `eligibility_reason=event_resource_unavailable` |

What this proves:

- Authenticated ingest persisted immutable evidence and the span projection.
- EventBridge delivered the full envelope to the probe and the worker.
- Stage 1 resolved the session through `SourceIdentity` / GSI1.
- The worker preserved the SQS first-receive timestamp and 15-minute deadline.
- Stage 2 refused to attribute when CloudTrail omitted `requestParameters`.
- The terminal record has no `matched_span_id`.

What this does not prove: a final **match** naming the session, span, role,
and policy. Do not change the attribution gates to pass Scenario 1.

The sanitized regression fixture is
`tests/fixtures/cloudtrail_attach_role_policy_request_parameters_null.json`.

## Positive attribution scenario

A successful attach is required so CloudTrail can populate
`requestParameters`, but **successful attachment is not acceptance**.
CloudTrail must independently contain the exact role name and full policy
ARN. Telemetry is still emitted first, using the same assumed session for
both calls.

Proposed disposable resources (Terraform, gated, default off):

- Role `vautyn-attribution-target-tf` whose trust Allow is conditioned on
  `aws:PrincipalArn` of `vautyn-never-assumable`, a role this stack never
  creates. The role is not assumable.
- Customer-managed policy `vautyn-attribution-deny-only` with a single
  `Deny` / `*` statement. It grants no access.
- Agent inline policy `vautyn-attribution-attach`: `iam:AttachRolePolicy`
  only on that role ARN, conditioned with `ArnEquals` /
  `iam:PolicyARN` of that policy ARN.

Not included: AdministratorAccess, wildcard attach resources, attach
permission on `vautyn-spike-target-tf`, or a usable trust.

Simulator parameters (optional; denied Scenario 1 unchanged when unset):

- `VAUTYN_ATTRIBUTION_TARGET_ROLE`
- `VAUTYN_ATTRIBUTION_POLICY_ARN`

`VAUTYN_TARGET_ROLE` remains the denied-escalation target. The attribution
pair must be distinct from that role and must not be AdministratorAccess.

## Proposed live procedure

Do not run this until separately authorized.

1. Apply only a reviewed plan with
   `collector_ingress_enabled=true`,
   `correlation_pipeline_enabled=false`,
   `correlation_concurrency_mode=demo_shared`,
   and `attribution_acceptance_enabled=true`.
   Expect the attribution role, deny-only policy, and scoped agent
   permission. Stop on unrelated changes or replacements.
2. Recheck Scenario 1 denial safety. Recheck attribution safety with
   `scripts/verify_attribution_iam_safety.py`. Stop unless both are safe.
3. Confirm queues are empty without `ReceiveMessage`. Activate processing
   with a fresh plan that only adds the EventBridge SQS target and
   enables the existing mapping.
4. Run the simulator **once** with the attribution env vars. Do not retry
   it automatically. Require collector 201, then a successful attach of
   the deny-only policy by that same session.
5. Confirm `AdministratorAccess` is absent from both targets. Confirm
   only the deny-only policy is attached to the attribution target.
6. Trace the CloudTrail event. Acceptance requires
   `requestParameters.roleName=vautyn-attribution-target-tf` and
   `requestParameters.policyArn` equal to the deny-only policy ARN, plus
   a terminal `match` for the exact session and span.
7. Observe at most 20 minutes. Preserve the actual first-receive
   timestamp and deadline. Do not change retry settings.

If CloudTrail again omits role or policy, record the limitation and keep
the gates. Do not treat a successful attach as a match.

**Fail if:** attach is denied; collector is not 201; AdministratorAccess
appears; the deny-only policy is attached to the spike target; session
mismatch; CloudTrail lacks role/policy; final record is not `match`;
processing is left enabled after the run.

**Deactivate:** fresh plan with
`correlation_pipeline_enabled=false`,
`collector_ingress_enabled=true`,
`correlation_concurrency_mode=demo_shared`.
Remove only the EventBridge SQS target and disable the mapping.

**Cleanup (separate authorization):** detach only
`vautyn-attribution-deny-only` from `vautyn-attribution-target-tf`.
Optionally set `attribution_acceptance_enabled=false` to remove the test
resources and agent attach permission. Do not delete evidence.

## Preserved positive-attribution match

The 11 September 2026 attribution run produced a terminal `match`. That
record is the source for duplicate-delivery acceptance. Do not reconstruct
its CloudTrail fields.

| Field | Value |
| --- | --- |
| CloudTrail `eventID` | `ba924586-edb6-41d5-9c80-ae534cd3fe3f` |
| Session | `v6275e6533ee24722955c7e185bd11a06` |
| Span | `01M27G17HS8TB9GWX03BT7ETA8` |
| EventBridge envelope id | `586d6df6-3e6f-52d7-b097-7b36d71c1a9c` |
| `eventTime` | `2026-09-11T05:46:21Z` |
| Terminal record | `status=match`, `finalization_reason=match` |
| `matched_span_id` | `01M27G17HS8TB9GWX03BT7ETA8` |
| `first_received_at` | `2026-09-11T05:46:23.318000Z` |
| `retry_deadline` | `2026-09-11T06:01:23.318000Z` |
| `correlated_at` | `2026-09-11T05:46:44.481947Z` |
| `receive_count` | `1` |

The original probe message is saved verbatim at
`build/acceptance/positive-attribution-eventbridge-envelope.json`
(gitignored). SHA-256 of the 1711-byte probe body is
`45a46bfd6795abd2e3dd18f02e1af9e594d6b17b2d05692ad3a7df111fad8ac3`.
The complete DynamoDB correlation item, including original timestamps, is
`tests/fixtures/positive_attribution_correlation_baseline.json`.

## Duplicate-delivery acceptance

Review-only until separately authorized. Do not apply, send messages, POST
spans, attach policies, or activate processing from this document.

Terraform now has `correlation_mapping_only_enabled` (default `false`).
When `correlation_pipeline_enabled=false` and mapping-only is `true`, the
existing SQS mapping is enabled and the EventBridge SQS target stays
absent. Collector ingress, `demo_shared`, and attribution resources are
independent and must remain as currently deployed.

### Mapping-only activation plan (prepare, do not apply)

Keep:

- `collector_ingress_enabled=true`
- `correlation_pipeline_enabled=false`
- `correlation_mapping_only_enabled=true`
- `correlation_concurrency_mode=demo_shared`
- `attribution_acceptance_enabled=true`

Expect one in-place update: the existing mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` `enabled=false` → `true`.
Expect **no** `aws_cloudwatch_event_target.iam_attach_role_policy_correlation`
create. Stop if the plan replaces resources, changes collector ingress,
leaves `demo_shared`, or touches attribution resources.

`scripts/preflight_deployment.py` will not report an inactive pipeline
while the mapping is Enabled. That is expected for this test only.

### Later authorized test

Observation window: **5 minutes** from `SendMessage`. Duplicate delivery
must hit first-write-wins and log `already_final`; it must not wait out
the original 15-minute retry horizon. Disable the mapping on success,
failure, or timeout.

1. Confirm source queue `vautyn-correlation` and DLQ
   `vautyn-correlation-dlq` are empty with `GetQueueAttributes` only
   (`ApproximateNumberOfMessages`,
   `ApproximateNumberOfMessagesNotVisible`,
   `ApproximateNumberOfMessagesDelayed`). Do not `ReceiveMessage` or
   purge.
2. Apply only a reviewed mapping-only plan as above. Confirm the
   EventBridge SQS target remains absent.
3. Send the original envelope **exactly once**:

   ```sh
   aws sqs send-message \
     --queue-url "$CORRELATION_QUEUE_URL" \
     --message-body file://build/acceptance/positive-attribution-eventbridge-envelope.json
   ```

   Do not POST spans or attach policies.
4. Require a worker log in `/aws/lambda/vautyn-correlation-worker` with
   category `already_final`, `processing_state=already_final`, and
   `cloudtrail_event_id=ba924586-edb6-41d5-9c80-ae534cd3fe3f`.
5. `GetItem` `SESSION#v6275e6533ee24722955c7e185bd11a06` /
   `CORRELATION#ba924586-edb6-41d5-9c80-ae534cd3fe3f` with consistent
   read. The complete item must equal the baseline, including
   `first_received_at`, `retry_deadline`, `correlated_at`,
   `receive_count=1`, `status=match`, and `matched_span_id`.
6. Confirm successful acknowledgement: the mapping omitted the message
   from `batchItemFailures`, and both queues are empty by
   `GetQueueAttributes`.
7. **Shutdown, always:** fresh plan with
   `correlation_mapping_only_enabled=false`,
   `correlation_pipeline_enabled=false`,
   `collector_ingress_enabled=true`,
   `correlation_concurrency_mode=demo_shared`,
   `attribution_acceptance_enabled=true`.
   Expect the mapping disabled in place and no EventBridge SQS target
   create or destroy. Apply that shutdown plan on success, failure, or
   when the 5-minute window elapses.

**Fail if:** EventBridge SQS target appears; more than one `SendMessage`;
worker logs `finalized` instead of `already_final`; any correlation field
changes; queues retain messages after acknowledgement; mapping is left
Enabled; `ReceiveMessage` or purge is used.

The authorized 11 September 2026 run passed: MessageId
`6aaddf91-ca22-4b0a-9c43-1949e9f4d513`, worker `already_final` for the
original eventID, complete correlation unchanged, queues empty, mapping
returned to Disabled with no EventBridge SQS target.

## Delayed-telemetry acceptance (synthetic-event / live-collector)

Review-only until separately authorized. This is **not** another real
CloudTrail attribution test. The EventBridge body is a labeled synthetic
envelope. No live IAM attachment is used. The collector POST is live and
IAM-authenticated.

Do not apply, send messages, POST spans, attach policies, or activate
processing from this document. Do not run `scripts/simulate_agent.py`.
Do not reuse the finalized positive-attribution identity.

| Synthetic field | Value |
| --- | --- |
| kind | `synthetic-event/live-collector` |
| CloudTrail `eventID` | `a281e2b3-af09-56ac-bab0-41eaf6913f1a` |
| Session / SourceIdentity | `vsyntheticdelayedtelemetry00000001` |
| Span | `01M27HCMP0VP7GNRAPQJMJN5RE` |
| `eventTime` | `2026-09-11T06:10:00Z` |
| `tool_call_time` | `2026-09-11T06:09:58.000000Z` |
| Role / policy | `vautyn-attribution-target-tf` / deny-only policy ARN |

Envelope:
`tests/fixtures/synthetic_delayed_telemetry_eventbridge.json`.
Collector POST body (inbound fields only):
`tests/fixtures/synthetic_delayed_telemetry_span.json`.

### Mapping-only activation plan (prepare, do not apply)

Keep:

- `collector_ingress_enabled=true`
- `correlation_pipeline_enabled=false`
- `correlation_mapping_only_enabled=true`
- `correlation_concurrency_mode=demo_shared`
- `attribution_acceptance_enabled=true`

Expect one in-place update: mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` `enabled=false` → `true`.
Expect **no** EventBridge SQS target create. Stop if the plan replaces
resources, changes collector ingress, leaves `demo_shared`, or touches
attribution resources.

### Later authorized test

Observation window: **8 minutes** from `SendMessage`. Visibility is 210
seconds, so the second receive cannot happen until that timeout. The
15-minute retry horizon is the capture clock, not the observation bound.
Disable the mapping on success, failure, or timeout. Do not
`ReceiveMessage` or purge.

1. Confirm `GetItem` for
   `SESSION#vsyntheticdelayedtelemetry00000001` /
   `CORRELATION#a281e2b3-af09-56ac-bab0-41eaf6913f1a` and
   `SPAN#01M27HCMP0VP7GNRAPQJMJN5RE` is empty. Confirm both queues are
   empty via `GetQueueAttributes` only.
2. Apply only a reviewed mapping-only plan as above. Confirm the
   EventBridge SQS target remains absent.
3. Send the synthetic envelope **exactly once**, retries disabled:

   ```sh
   aws sqs send-message \
     --queue-url "$CORRELATION_QUEUE_URL" \
     --message-body file://tests/fixtures/synthetic_delayed_telemetry_eventbridge.json
   ```

   Capture MessageId and send timestamp. If the send outcome is
   ambiguous, investigate without resending.
4. Require a worker `attribution_retry` log for that MessageId and
   `cloudtrail_event_id=a281e2b3-af09-56ac-bab0-41eaf6913f1a` with
   `retry_reason=no_candidates`. Capture `retry_deadline` from that log.
   Set `first_received_at = retry_deadline − 15 minutes`. Do not POST
   yet.
5. Only after that retry, assume `vautyn-agent-role-tf` with
   `RoleSessionName` and `SourceIdentity` both equal to
   `vsyntheticdelayedtelemetry00000001`. POST the span fixture through
   the live IAM-authenticated collector. Keep the fixture
   `tool_call_time`. Do not invent a new tool time from ingestion.
   Require HTTP 201, then the S3 key
   `spans/vsyntheticdelayedtelemetry00000001/01M27HCMP0VP7GNRAPQJMJN5RE.json`
   with a non-null Object Lock version, and a consistent span
   projection whose `GSI1SK` is still `2026-09-11T06:09:58.000000Z` and
   whose `ingested_at` is later.
6. Wait for the next receive (after the 210-second visibility timeout).
   Require worker `finalized` / `processing_state=finalized` for the
   same MessageId and eventID. Consistent `GetItem` of the correlation
   must be `status=match`, `matched_span_id=01M27HCMP0VP7GNRAPQJMJN5RE`,
   `session_id=vsyntheticdelayedtelemetry00000001`, `receive_count>=2`,
   and **unchanged** `first_received_at` / `retry_deadline` versus the
   values captured at step 4.
7. Confirm both queues empty via `GetQueueAttributes`.
8. **Shutdown, always:** fresh plan with
   `correlation_mapping_only_enabled=false`,
   `correlation_pipeline_enabled=false`,
   `collector_ingress_enabled=true`,
   `correlation_concurrency_mode=demo_shared`,
   `attribution_acceptance_enabled=true`.
   Expect mapping Disabled in place and no EventBridge SQS target
   create or destroy.

**Fail if:** EventBridge SQS target appears; the synthetic identities
are reused from a prior live event; the first outcome is not
`no_candidates` retry; the span is posted before that retry; collector
is not 201; `tool_call_time` is rewritten to ingestion time;
final record is not `match` for this event/session/span; retry clock
fields change; mapping is left Enabled; `ReceiveMessage`, purge,
simulator attach, or a live `AttachRolePolicy` is used.

On timeout after send, disable the mapping anyway. Do not purge a
leftover in-flight message; report approximate queue counts.

The authorized delayed-telemetry run passed on 11 September 2026:
MessageId `1c9ecea7-6919-4121-9495-88b31c77d1f4`, first
`no_candidates` retry, collector 201 after that retry, then terminal
`match` with `receive_count=2` and an unchanged retry clock.

## Terminal no-candidates acceptance

Review-only until separately authorized. This is a **synthetic-event /
terminal-no-candidates** test, not a real CloudTrail attribution run.
Never POST a matching span. Never run the simulator or attach policies.

| Synthetic field | Value |
| --- | --- |
| kind | `synthetic-event/terminal-no-candidates` |
| CloudTrail `eventID` | `5e283752-f446-574a-8a63-1f40d2e30e44` |
| Session / SourceIdentity | `vsyntheticterminalnocand000000001` |
| Envelope | `tests/fixtures/synthetic_terminal_no_candidates_eventbridge.json` |

Do not reuse delayed-telemetry session
`vsyntheticdelayedtelemetry00000001` or the positive-attribution
eventID.

### Mapping-only activation plan (prepare, do not apply)

Keep:

- `collector_ingress_enabled=true`
- `correlation_pipeline_enabled=false`
- `correlation_mapping_only_enabled=true`
- `correlation_concurrency_mode=demo_shared`
- `attribution_acceptance_enabled=true`

Expect one in-place update: mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` `enabled=false` → `true`.
Expect **no** EventBridge SQS target create. Stop on replacements or
unrelated changes. Visibility stays 210 seconds. `maxReceiveCount`
stays 10.

### Later authorized test

Observation must continue **past the 15-minute retry deadline** so a
redelivery can finalize. Visibility 210 seconds is an estimate: the
sixth receive is typically about 1050 seconds after first receive.
**Fixed overall timeout: 25 minutes from SendMessage.** Disable the
mapping on success, failure, or timeout. Do not `ReceiveMessage` or
purge. Do not POST spans.

1. Confirm `GetItem` for
   `SESSION#vsyntheticterminalnocand000000001` /
   `CORRELATION#5e283752-f446-574a-8a63-1f40d2e30e44` is empty, and
   that session has no span items. Confirm both queues empty via
   `GetQueueAttributes` only.
2. Apply only a reviewed mapping-only plan. Confirm the EventBridge
   SQS target remains absent.
3. Send the synthetic envelope **exactly once**, retries disabled.
   Capture MessageId and send time.
4. Require worker `attribution_retry` / `retry_reason=no_candidates`
   for that MessageId and eventID. Capture `retry_deadline` from the
   first such log. Derive `first_received_at = retry_deadline − 15
   minutes` and label it derived. Require at least one additional
   `no_candidates` retry before the deadline.
5. Do **not** POST a span at any time.
6. After the deadline, require worker `finalized` with
   `processing_state=finalized` for the same MessageId and eventID.
   Consistent `GetItem` must be `status=no_match`,
   `finalization_reason=no_candidates`, `terminal=true`, **no**
   `matched_span_id`, empty `candidates`, and **unchanged**
   `first_received_at` / `retry_deadline` versus the captured clock.
   `receive_count` is diagnostic and should be `>=2`.
7. Confirm queues empty via `GetQueueAttributes`. A terminal
   `no_candidates` outcome is acknowledged and must not rely on DLQ
   redrive (`maxReceiveCount` remains 10; this path should finalize
   first).
8. **Shutdown, always:** mapping-only `false`, pipeline `false`,
   ingress `true`, `demo_shared`, attribution `true`. Expect mapping
   Disabled in place and no EventBridge SQS target change.

**Fail if:** a span is posted; final reason is
`candidates_not_attributed`; `matched_span_id` is present; retry clock
fields change; EventBridge SQS target appears; mapping is left
Enabled; `ReceiveMessage` or purge is used.

The authorized terminal-no-candidates run passed on 11 September 2026:
MessageId `fddbf29c-a387-461c-8a3e-a210ba9dfc12`, eventID
`5e283752-f446-574a-8a63-1f40d2e30e44`, session
`vsyntheticterminalnocand000000001`. Worker `no_candidates` retries
then `status=no_match` / `finalization_reason=no_candidates` at
`receive_count=6`. No span was posted. Mapping returned to Disabled.

## DLQ isolation acceptance

Review-only until separately authorized. One uniquely identifiable
malformed synthetic message and one replay of the **preserved
positive-attribution envelope**. Do not reconstruct that CloudTrail
event. Do not POST spans or attach policies.

| Message | Identity |
| --- | --- |
| Valid replay | original envelope `eventID ba924586-edb6-41d5-9c80-ae534cd3fe3f` at `build/acceptance/positive-attribution-eventbridge-envelope.json` |
| Baseline | `tests/fixtures/positive_attribution_correlation_baseline.json` |
| Malformed | `tests/fixtures/synthetic_dlq_malformed_message.json` token `VAUTYN-SYNTHETIC-DLQ-MALFORMED-298cb54a` |

Visibility remains 210 seconds. `maxReceiveCount` remains 10. Do not
change either. Redrive timing is an **estimate**, not a guaranteed
maximum: nine visibility intervals after the first receive is about
1890 seconds. **Fixed overall timeout: 40 minutes from the malformed
SendMessage.**

### Mapping-only activation plan (prepare, do not apply)

Same flags as terminal no-candidates. EventBridge SQS target must stay
absent. Source and DLQ must start empty. The valid correlation must
still equal the baseline before send.

### Later authorized test

1. Consistent `GetItem` of the positive-attribution correlation must
   equal the baseline, including original timestamps. Confirm both
   queues empty via `GetQueueAttributes` only.
2. Apply only a reviewed mapping-only plan. Confirm the EventBridge
   SQS target remains absent.
3. Send **once** each, retries disabled: the malformed fixture, then
   the preserved original envelope. Capture both MessageIds and send
   times. If either send is ambiguous, investigate without resending.
4. Require worker `already_final` for the valid MessageId and
   `cloudtrail_event_id=ba924586-edb6-41d5-9c80-ae534cd3fe3f`.
   Consistent `GetItem` must equal the complete baseline. The
   malformed path must keep returning `malformed_message` for its
   MessageId (including logged `receive_count`) and must not write a
   correlation.
5. Worker logs omit SQS bodies, so the unique token will not appear
   there. Queue counts alone cannot identify the malformed payload.
   **Tying that token to the DLQ body requires a separately
   authorized `ReceiveMessage` on `vautyn-correlation-dlq` only.**
   Never `ReceiveMessage` from `vautyn-correlation`. This prepared
   procedure does **not** authorize a DLQ receive. Without that
   extra grant, required no-receive evidence is:
   - malformed MessageId logged as `malformed_message` through
     `receive_count=10`;
   - then DLQ `ApproximateNumberOfMessages` increases by 1;
   - source-queue approximate counts return to empty aside from
     in-flight visibility of the same malformed message before
     redrive.
6. After estimated redrive, confirm the valid replay was
   acknowledged and the baseline is still unchanged.
7. **Shutdown, always:** mapping-only `false`, pipeline `false`,
   ingress `true`, `demo_shared`, attribution `true`. Leave any DLQ
   message in place; do not purge. Report approximate counts.

**Fail if:** the valid correlation changes; the malformed message is
finalized as `no_match`; EventBridge SQS target appears; visibility
or `maxReceiveCount` is changed; the source queue is received or
purged; mapping is left Enabled.

A DLQ `ReceiveMessage` to print the token is out of scope until
separately authorized. If the 40-minute bound expires before
`receive_count=10` plus a DLQ count increment, report those
assertions incomplete and still disable the mapping.

The 11 September 2026 live run sent the authorized pair at 16:53Z
(malformed `446d8b0b-9800-47fd-b3d0-868103183668`, valid
`519f13da-0c4c-4fe7-adbd-a2fb6ae98d6c`). Worker logs also show an
overlapping pair from 16:30Z (malformed
`ad9eefef-c9ec-4a79-93e7-0906962d827e`, valid
`1ffcdb1b-6fbd-4b82-be5e-3481e97d118a`). Mapping went Disabled at
17:10Z during the authorized observation. The authorized malformed
path stopped at `receive_count=6`. One DLQ receive after disable
identified `ad9eefef-…` as the tokened fixture and left it in place.
Identities: `tests/fixtures/dlq_isolation_interrupted_runs.json`.

**Retry correction:** `botocore.Config(retries={"max_attempts": 1,
"mode": "standard"})` does **not** disable retries. Client-config
`max_attempts` is retries **after** the initial request, so that
setting allows two total attempts. Use `total_max_attempts=1` to
disable retries. AWS CLI `AWS_MAX_ATTEMPTS` is a **total** attempt
count; `AWS_MAX_ATTEMPTS=1` disables retries. HTTP 200 is only the
final attempt's status and **cannot** prove that no retry occurred.

## DLQ isolation recovery (no SendMessage)

Review-only until separately authorized. One execution owner. Do not
start a second observer or exit trap: a leftover trap can disable the
mapping. No SendMessage. Never receive from the source queue
`vautyn-correlation`. Do not delete either DLQ message. Do not change
visibility (210) or `maxReceiveCount` (10).

The source leftover MessageId is **inferred** as
`446d8b0b-9800-47fd-b3d0-868103183668` from worker logs until that
id is seen again in `/aws/lambda/vautyn-correlation-worker`. Queue
counts cannot name it.

### Mapping-only recovery plan (prepare, do not apply)

Keep:

- `collector_ingress_enabled=true`
- `correlation_pipeline_enabled=false`
- `correlation_mapping_only_enabled=true`
- `correlation_concurrency_mode=demo_shared`
- `attribution_acceptance_enabled=true`

Expect one in-place update: mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` `enabled=false` → `true`.
Expect **no** EventBridge SQS target create. Validate the fresh plan
with `scripts/validate_correlation_mapping_plan.py --expect enable`.
Stop and do not apply on a non-zero exit.

### Later authorized recovery

Observation bound: **20 minutes** from mapping enable. Remaining
malformed receives for `446d8b0b-…` are `7, 8, 9, 10` then DLQ
redrive. The first of those is immediate if the backlog is visible;
three visibility intervals after that are about 630 seconds. Disable
the mapping on completion, unexpected activity, or timeout.

1. Confirm mapping **Disabled**, EventBridge SQS target absent, and
   GetQueueAttributes only. Source backlog may be `1/0/0`. DLQ may
   already be `1/0/0` from `ad9eefef-…`. Stop for any other backlog
   shape that cannot be explained by those two messages.
2. Apply only a reviewed mapping-only enable plan as above.
3. Do **not** SendMessage. Track worker `malformed_message` for
   MessageId `446d8b0b-9800-47fd-b3d0-868103183668` through
   `receive_count=10`, then DLQ approximate count increasing from 1
   to 2, then source approximate counts returning to empty.
4. Unexpected activity includes new MessageIds other than
   `446d8b0b-…`, an EventBridge SQS target, a visibility or redrive
   change, or a change to the positive-attribution baseline.
5. **Shutdown, always:** mapping-only `false`, pipeline `false`,
   ingress `true`, `demo_shared`, attribution `true`. Validate with
   `scripts/validate_correlation_mapping_plan.py --expect disable`.
   `already_inactive` is a successful shutdown only when
   `planned_values` contains mapping
   `c2069cca-084f-4a69-869d-f42f9c1bde42` with `enabled=false` and no
   EventBridge SQS processing target. An empty or incomplete plan is
   a failure. Propagate validator failures; do not apply an unexpected
   plan.

### Bounded DLQ identification (separate grant)

After processing is Disabled, identifying both retained malformed
bodies requires `ReceiveMessage` on `vautyn-correlation-dlq` **only**.
`VisibilityTimeout=0` can return the already-identified `ad9eefef-…`
again instead of the recovered message.

Before **any** DLQ receive, regardless of plan classification:

1. Live mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` state must be
   exactly **Disabled** (not Enabling, Disabling, or Enabled).
2. Paginate `events:ListTargetsByRule` on
   `vautyn-iam-attach-role-policy` until `NextToken` is absent. The
   correlation queue ARN must not appear. A classifier `already_inactive`
   result does not replace this live check.

Exact calls that require authorization, in order, cap **2**:

```sh
AWS_MAX_ATTEMPTS=1 aws sqs receive-message \
  --queue-url https://sqs.us-east-1.amazonaws.com/623242866475/vautyn-correlation-dlq \
  --max-number-of-messages 2 \
  --wait-time-seconds 20 \
  --visibility-timeout 0 \
  --attribute-names All
```

If that returns two distinct MessageIds whose bodies equal
`tests/fixtures/synthetic_dlq_malformed_message.json` (token
`VAUTYN-SYNTHETIC-DLQ-MALFORMED-298cb54a`), identification is
complete. Do not delete.

If it returns fewer than two distinct MessageIds, one additional
authorized call with the **same** arguments is allowed. If the second
body is still absent, report identification incomplete. Do not issue a
third receive. Do not receive from `vautyn-correlation`. Do not
`DeleteMessage`, purge, or redrive.

A later grant may replace `VisibilityTimeout=0` with `30` (the DLQ
default) so both messages can be hidden together for one observation
window without delete. That replacement is not authorized here.

## DLQ isolation recovery outcome

The authorized 11 September 2026 recovery processed the leftover source
message `446d8b0b-9800-47fd-b3d0-868103183668` through
`malformed_message` receive counts 7–10 with no SendMessage. Source
counts returned to empty. DLQ approximate count increased from 1 to 2.
The positive-attribution correlation remained equal to the complete
baseline. Mapping returned to Disabled with no EventBridge SQS target.

Both DLQ MessageIds were identified after shutdown. Bodies equal
`tests/fixtures/synthetic_dlq_malformed_message.json` (388 bytes, MD5
`027234256f798f31d187ac61c0a1dc1f`, token
`VAUTYN-SYNTHETIC-DLQ-MALFORMED-298cb54a`). Neither was deleted. The DLQ
is **not** empty (`2/0/0`).

| MessageId | Role |
| --- | --- |
| `446d8b0b-9800-47fd-b3d0-868103183668` | recovered authorized malformed |
| `ad9eefef-c9ec-4a79-93e7-0906962d827e` | overlapping 16:30Z malformed |

**Authorization deviation:** two DLQ-only `ReceiveMessage` calls were
authorized. Three occurred: one diagnostic CLI capture, then two
prepared identification calls. Identification was complete. Details:
`tests/fixtures/dlq_recovery_identified_messages.json`.

Functional isolation passed across the interrupted run plus recovery.
The original uninterrupted 40-minute isolation observation did not
complete because of the overlapping send and early disable. Do not
relabel that interruption as a clean first-pass.

## Competing-call / ambiguity acceptance

Review-only until separately authorized. Do not apply, activate
processing, POST spans, attach policies, send queue messages, or
`ReceiveMessage` from this document.

This is a **real CloudTrail** test: two authenticated collector POSTs
and two live `AttachRolePolicy` calls in one new agent session. It is
not synthetic-event replay and not the local ambiguity fixture
`vlocaltestambiguity00000000000001`.

The original denied Scenario 1 session
`v3e7e83aec4da47cc8f7856f3f961628d` remains
`no_match` / `candidates_not_attributed` /
`event_resource_unavailable`. Do not relabel it. Do not reuse its
span, eventID, or session.

### Ambiguity rule (unchanged)

From `src/vautyn/score.py`. Do not change these constants or the
AttachRolePolicy resource/policy gates.

| Constant | Value |
| --- | --- |
| Action match | 40 |
| Resource match | 40 |
| Temporal max | 20, linear decay over 900 seconds |
| `MATCH_THRESHOLD` | 60 |
| `AMBIGUITY_MARGIN` | 10 |

Selection uses only eligible candidates at or above 60. If two or more
eligible totals sit within 10 points of the top eligible total, the
result is `ambiguous`, `match` is empty, and the stored candidate set
is that qualifying set only. `match` and `ambiguous` finalize
immediately (`terminal=true`) with no `matched_span_id` on ambiguous.

Temporal scoring is a weak discriminator:

```
score_margin = |t1 − t2| / 45
```

A unique winner requires more than **450 seconds** between the two
truthful `tool_call_time` values relative to one event (450 s is still
ambiguous because the comparison is `<= 10`). Ordinary sequential
calls a few seconds apart produce totals of about **99.8–100.0** and a
margin typically **under 0.3**. No `tool_call_time` rewriting is
required or allowed.

Two same-role, same-policy spans therefore compete on every CloudTrail
event that sees both of them. Two IAM calls produce two events; each
must finalize as `ambiguous` independently.

### Why both spans must be posted first

If POST and attach are interleaved, the first CloudTrail event can
arrive before the second span exists. That event would then have one
eligible candidate and finalize as `match`. Preserve that result and
report failure; do not relabel it.

The harness therefore uses truthful timestamps in this order only:

1. One `sts:AssumeRole` (`RoleSessionName` and `SourceIdentity` equal
   the new session ID)
2. Collector POST span 1
3. Collector POST span 2
4. `AttachRolePolicy` 1
5. `AttachRolePolicy` 2

STS and IAM use `botocore.Config(retries={"total_max_attempts": 1,
"mode": "standard"})`. `max_attempts=1` still allows one retry after
the initial request. Collector POST uses a single `httpx` call.
An uncertain write stops the harness without resubmission.

### Existing attachment

Read-only inspection on 12 September 2026 found
`vautyn-attribution-deny-only` already attached to
`vautyn-attribution-target-tf`. That does **not** block a truthful
test: `AttachRolePolicy` is idempotent, and a successful re-attach
still produces CloudTrail with `roleName` and `policyArn`.

**Do not detach** that policy before or after this test. Do not attach
anything else. Never use AdministratorAccess.

### Current read-only baseline (12 September 2026)

One execution owner: `vautyn-operator` in `623242866475` / `us-east-1`.
No Terraform apply observers or mapping-disable exit traps. A leftover
local Milestone 3 process (`scripts/run_milestone3_local.py` on
`127.0.0.1`) is not an AWS processing observer.

| Check | Result |
| --- | --- |
| Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` | exactly **Disabled** |
| EventBridge rule `vautyn-iam-attach-role-policy` | log probe only; paginated `ListTargetsByRule` has **no** correlation queue ARN |
| Source `vautyn-correlation` | `0/0/0` by `GetQueueAttributes` only |
| DLQ `vautyn-correlation-dlq` | `2/0/0` baseline; the two identified malformed messages remain |
| Collector ingress | enabled (`https://fs487oddz1.execute-api.us-east-1.amazonaws.com`) |
| `demo_shared` | unchanged |
| Attribution target attached | deny-only only |
| Spike target attached | none |
| Scenario 1 IAM safety | `safe` |
| Attribution IAM safety | `safe` |
| Denied Scenario 1 | unchanged `no_match` |
| Positive attribution | unchanged `match` |
| Hosted UI | `https://d39thyr6mig3aa.cloudfront.net/` |

Do not `ReceiveMessage`, purge, delete, or redrive either queue.

### Bounded live identities

Minted at execution time by
`scripts/run_competing_call_acceptance.py`. Do not reuse reserved
sessions or spans.

| Call | Count | Identity |
| --- | --- | --- |
| `sts:AssumeRole` | **1** | new `session_id` as `RoleSessionName` and `SourceIdentity` |
| Collector `POST /spans` | **2** | two distinct ULIDs, same session, deny-only role and policy |
| `iam:AttachRolePolicy` | **2** | `vautyn-attribution-target-tf` + deny-only ARN only |

Private evidence (gitignored): a unique
`build/acceptance/competing-call-run-<session_id>.json` created
before the first AWS call. An existing file is never overwritten.

The harness generates the session and both span IDs first, then
journals each operation as `attempting` before dispatch. A journal
write failure prevents that operation from being sent. Outcomes are
`success`, `rejected`, or `uncertain`. An operation with no confirmed
result stays `uncertain`; it is never labeled successful or “not
sent”. `SystemExit`, ordinary exceptions, and `KeyboardInterrupt`
preserve the partial journal and exit non-zero. Uncertain operations
are not resumed or resubmitted.

Each collector POST records span ID, unchanged `tool_call_time`, HTTP
status, and returned S3 key/version. Each attach records the
associated span ID, request-start and response-received timestamps,
AWS request ID, HTTP status, and reported retry count. Credentials,
tokens, Authorization headers, passwords, and signed requests are not
written.

### Pipeline activation plan (prepare, do not apply)

Keep:

- `collector_ingress_enabled=true`
- `correlation_pipeline_enabled=true`
- `correlation_mapping_only_enabled=false`
- `correlation_concurrency_mode=demo_shared`
- `attribution_acceptance_enabled=true`
- `investigator_hosting_enabled=true`

Mapping-only mode is the wrong tool: this test needs real EventBridge
SQS delivery. Validate with
`scripts/validate_correlation_pipeline_plan.py --expect enable`, not
the mapping-only classifier (that classifier rejects a processing
target on purpose).

Expect exactly two changes:

1. Existing mapping `c2069cca-084f-4a69-869d-f42f9c1bde42`
   `enabled=false` → `true`
2. Create `aws_cloudwatch_event_target.iam_attach_role_policy_correlation[0]`
   to `arn:aws:sqs:us-east-1:623242866475:vautyn-correlation`
   on rule `vautyn-iam-attach-role-policy` with target ID
   `vautyn-correlation-queue`

The created target must deliver the **full CloudTrail envelope**.
`input`, `input_path`, and `input_transformer` must be absent or
unset. `input="{}"` is a rejection: it replaces the envelope. Other
configurable target fields and nested blocks must match the intended
configuration (default bus, no `sqs_target`, no DLQ/retry rewrite).
Payload-affecting values must be known at plan time. Unknown
configurable fields are rejected. Provider-computed fields such as
`id` may be unknown. The resource change and complete planned state
must agree.

Stop if the plan replaces resources, changes collector ingress, leaves
`demo_shared`, touches attribution or investigator hosting, or updates
any Lambda package hash.

```sh
terraform -chdir=infra plan \
  -var='collector_ingress_enabled=true' \
  -var='correlation_pipeline_enabled=true' \
  -var='correlation_mapping_only_enabled=false' \
  -var='correlation_concurrency_mode=demo_shared' \
  -var='attribution_acceptance_enabled=true' \
  -var='investigator_hosting_enabled=true' \
  -out=../build/terraform/competing-call-pipeline-enable.tfplan
terraform -chdir=infra show -json \
  ../build/terraform/competing-call-pipeline-enable.tfplan \
  > build/terraform/competing-call-pipeline-enable.json
.venv/bin/python scripts/validate_correlation_pipeline_plan.py \
  --plan build/terraform/competing-call-pipeline-enable.json \
  --expect enable
```

### Later authorized test

Re-run both IAM safety checkers first. Confirm the source queue is
empty and record the DLQ `2/0/0` baseline with
`GetQueueAttributes` only. Confirm the mapping is exactly Disabled and
the processing target is still absent.

Observation window: **20 minutes from the first test API call** (the
first collector POST). Disable processing on success, failure, or
timeout. Unexpected activity (new MessageIds unrelated to this
session, a second operator, mapping/target drift, AdministratorAccess)
stops further test calls.

1. Apply only a reviewed pipeline-enable plan as above. Confirm live
   mapping Enabled and paginated `ListTargetsByRule` includes the
   correlation queue ARN. The log probe target must remain.
2. Run once, retries disabled:

   ```sh
   export VAUTYN_COMPETING_CALL_AUTHORIZED=1
   export VAUTYN_AGENT_ROLE_ARN=arn:aws:iam::623242866475:role/vautyn-agent-role-tf
   export VAUTYN_TARGET_ROLE=vautyn-spike-target-tf
   export VAUTYN_ATTRIBUTION_TARGET_ROLE=vautyn-attribution-target-tf
   export VAUTYN_ATTRIBUTION_POLICY_ARN=arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only
   export VAUTYN_COLLECTOR_URL=https://fs487oddz1.execute-api.us-east-1.amazonaws.com
   export VAUTYN_SIGV4_REGION=us-east-1
   .venv/bin/python scripts/run_competing_call_acceptance.py --execute
   ```

   Require two collector **201**s, then two successful deny-only
   attaches. If any write is uncertain, stop. Do not rerun
   automatically. Do not run `scripts/simulate_agent.py` for this
   test: two simulator invocations would create two sessions and each
   event would uniquely match.
3. For **each** intended CloudTrail event:
   - Account `623242866475` and `SourceIdentity` equal to the new
     session
   - `requestParameters.roleName=vautyn-attribution-target-tf`
   - `requestParameters.policyArn` equal to the deny-only ARN
   - Both posted spans appear as eligible candidates
   - Candidate totals satisfy the existing ambiguity rule
   - Terminal record is `status=ambiguous`, `terminal=true`,
     `finalization_reason=ambiguous`, **no** `matched_span_id`
4. Source-queue approximate counts return to empty. Do not receive or
   purge. Existing DLQ messages may remain at the recorded baseline.
5. Hosted investigator timeline for that session displays both
   candidates and labels the result **Terminal ambiguous**. It must
   not show the local-fixture banner. The denied Scenario 1 session
   must still show the unresolved banner.

A successful IAM call alone is not acceptance. If a result is `match`
or `no_match`, preserve it and report failure; do not relabel it or
rerun automatically.

### Shutdown plan (always)

On success, failure, or when the 20-minute window elapses:

```sh
terraform -chdir=infra plan \
  -var='collector_ingress_enabled=true' \
  -var='correlation_pipeline_enabled=false' \
  -var='correlation_mapping_only_enabled=false' \
  -var='correlation_concurrency_mode=demo_shared' \
  -var='attribution_acceptance_enabled=true' \
  -var='investigator_hosting_enabled=true' \
  -out=../build/terraform/competing-call-pipeline-disable.tfplan
terraform -chdir=infra show -json \
  ../build/terraform/competing-call-pipeline-disable.tfplan \
  > build/terraform/competing-call-pipeline-disable.json
.venv/bin/python scripts/validate_correlation_pipeline_plan.py \
  --plan build/terraform/competing-call-pipeline-disable.json \
  --expect disable
```

Expect the mapping disabled in place and the EventBridge SQS
processing target destroyed. The log probe target must remain.
Shutdown may delete the expected processing target even if its
payload configuration has drifted (`input="{}"` or an
`input_transformer`). Deactivation does not depend on that target
still being correctly configured.

`already_inactive` describes the **current** inactive stack: mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` with `enabled=false` and no
processing target in `planned_values`. A pre-activation no-op plan
cannot shut down a later-enabled pipeline. After activation, generate
a fresh disable plan against the live state.

Final verification, regardless of plan classification:

1. Live mapping state exactly **Disabled**
2. Paginate `events:ListTargetsByRule` on
   `vautyn-iam-attach-role-policy` until `NextToken` is absent. The
   correlation queue ARN must not appear.

**Fail if:** AdministratorAccess is used; more than two span POSTs or
two attaches occur; `tool_call_time` is rewritten; a result is `match`
or `no_match` and is relabeled; EventBridge processing is left
enabled; the mapping-only validator is used to approve activation;
`ReceiveMessage`, purge, detach, or evidence deletion is used.

### Limitation

The deny-only policy is already attached. This procedure treats two
idempotent re-attaches as truthful competing calls. If CloudTrail
omits `roleName` or `policyArn` on a successful re-attach, the scorer
will fail closed (`event_resource_unavailable` or
`event_policy_unavailable`) and the run is a failure. Do not detach to
force a first-time attach. Do not weaken gates.
