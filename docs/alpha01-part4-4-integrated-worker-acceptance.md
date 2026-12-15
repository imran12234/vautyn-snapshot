# Alpha 0.1 Part 4.4 — integrated worker acceptance

Part 4.4 is **executed** for one `preserved-live-event / worker-replay`
run. Overall harness verdict: **passed**. Mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` is exactly `Disabled` again. The
EventBridge correlation-queue target remains absent.

This is first processing of an existing independent-agent CloudTrail
event through SQS. It is not a new AWS action, not a fresh
EventBridge-delivery test, not a duplicate-delivery test, and not a
rerun of the independent agent. Part 4 remains pending end-to-end
acceptance. Part 3 worker-attribution integration remains pending. The
original denied Scenario 1 remains unresolved.

Label: **`preserved-live-event / worker-replay`**.

## Evidence provenance

The EventBridge envelope was recovered from the live probe log group
`/vautyn/eventbridge-probe`, stream
`e417843a-acd8-3fdb-92eb-a2aae396b40c`, timestamp `1789513439000`
(15 September 2026 23:03:59 UTC). The CloudWatch message body is the
exact EventBridge envelope. It was not reconstructed from
`LookupEvents`.

The body is saved verbatim at the gitignored path
`build/acceptance/part4-4-preserved-live-event-72aabfac-eventbridge-envelope.json`.

| Field | Value |
| --- | --- |
| Bytes | `1713` |
| SHA-256 | `77186f439db00805c0aa806e8853aaf63da7dcf6c846ea111cf10d2b7613702b` |
| EventBridge id | `c35d8ba9-64f5-7ae5-56e6-e0dbbc965d6d` |
| Account / region | `623242866475` / `us-east-1` |
| CloudTrail `eventID` | `72aabfac-dee0-4411-8787-17dadd91b03e` |
| IAM `requestID` | `dd226cb2-a401-4a29-8ca2-341c54536fed` |
| `eventTime` | `2026-09-15T23:03:59Z` |
| SourceIdentity / session | `v48450e2cfdb14a3386b267b8dc78deed` |
| Role | `vautyn-attribution-target-tf` |
| Policy | `arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only` |
| CloudTrail error | absent |

Timestamps, identity, and `requestParameters` were not altered.
Committed identity metadata, without secrets, is
`tests/fixtures/part4_4_preserved_live_event.json`.

Part 3.2 journals that identify the same event:

- `build/acceptance/independent-agent-acceptance-6423c5b5eff84b01b21899f319275ed4.json`
- `build/acceptance/independent-agent-live-v48450e2cfdb14a3386b267b8dc78deed.json`

## Read-only baseline (16 September 2026 00:14 UTC)

Caller `vautyn-operator` in account `623242866475`, region `us-east-1`,
Terraform workspace `default`.

| Check | Observed |
| --- | --- |
| Worker | `Active` / last update `Successful` / `LastModified=2026-09-16T00:11:46.000+0000` |
| `CodeSha256` | `r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=` |
| `VAUTYN_POLICY_PROCESSING` | `required` |
| `VAUTYN_BOUNDARY_PATH` | `/var/task/boundaries/vautyn-iam-001.json` |
| Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` | exactly `Disabled` |
| EventBridge targets | probe log only; correlation-queue target absent after pagination |
| Source queue `vautyn-correlation` | visible/in-flight/delayed `0/0/0` |
| DLQ `vautyn-correlation-dlq` | visible/in-flight/delayed **`2/0/0`** (existing baseline; not required empty) |

Span projection `SESSION#v48450e2cfdb14a3386b267b8dc78deed` /
`SPAN#01M2KN025T8006YPJJD1QT1FA9` is present. S3 evidence
`vautyn-evidence-d67a1fda` /
`spans/v48450e2cfdb14a3386b267b8dc78deed/01M2KN025T8006YPJJD1QT1FA9.json`
version `pNAYGA2fqIFDxIXwzbkg8DRIxtIpQ1wA` is unchanged (Object Lock
`COMPLIANCE`, latest version identical). `tool_call_time`
`2026-09-15T23:03:55.322245Z`. Preserve this version after the later
run. Do not delete evidence.

Expected policy finding key (absent at baseline):

`ACCOUNT#623242866475` /
`FINDING#72aabfac-dee0-4411-8787-17dadd91b03e#us-east-1#VAUTYN-IAM-001#1#1#82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`

Expected terminal correlation key (absent at baseline):

`SESSION#v48450e2cfdb14a3386b267b8dc78deed` /
`CORRELATION#72aabfac-dee0-4411-8787-17dadd91b03e`

Neither record exists. The later run is a **first-processing** test, not
duplicate handling or partial-state recovery. If either record appears
before activation, stop. Do not delete it or change the event ID.

Local evaluation of the preserved detail against the packaged operator
boundary produces `within_boundary` / `approved_tuple`,
`boundary_applicable=true`, severity `null` (evaluator-defined for a
non-violation), digest
`82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`.

## Mapping-only activation (do not apply)

Keep:

```hcl
collector_ingress_enabled          = true
investigator_hosting_enabled       = true
attribution_acceptance_enabled     = true
correlation_pipeline_enabled       = false
correlation_mapping_only_enabled   = true
correlation_concurrency_mode       = demo_shared
correlation_policy_processing      = required
correlation_boundary_path          = "/var/task/boundaries/vautyn-iam-001.json"
```

Reviewed plan:

- `build/terraform/alpha01-part4-4-mapping-only-enable-20260916.tfplan`
- `build/terraform/alpha01-part4-4-mapping-only-enable-20260916.json`

Terraform reported **0 to add, 1 to change, 0 to destroy**.

| Address | Action | Assessment |
| --- | --- | --- |
| `aws_lambda_event_source_mapping.correlation` | update in place | `enabled=false` → `true` on UUID `c2069cca-084f-4a69-869d-f42f9c1bde42` |

Not in the plan: EventBridge SQS target, worker package or environment,
IAM, investigator UI, collector, queues, replacements, or destroys.
Planned worker environment still has
`VAUTYN_POLICY_PROCESSING=required`,
`VAUTYN_BOUNDARY_PATH=/var/task/boundaries/vautyn-iam-001.json`, and
`source_code_hash=r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=`.

The sidecar JSON above is a review artifact only. Execute does **not**
apply from it. Before any apply, the harness runs `terraform show -json`
against the exact saved binary `.tfplan`, parses that JSON, and requires
`validate_activation_plan()` success including required policy
configuration. Unrelated resource changes, worker drift, or a processing
target fail validation. A show, parse, or validation failure prevents
apply and `SendMessage`. The harness fingerprints the binary (SHA-256,
size, mtime) and applies only that same file; replacement between
validation and apply is rejected.

Do not use `-target`. Do not apply this plan from this document.

## Execution command

Review-only (no writes):

```sh
.venv/bin/python scripts/run_integrated_worker_acceptance.py
```

The authorized run was executed once on 16 September 2026 06:38 UTC.
Do not repeat it. Do not resend the envelope.

```sh
export VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED=1
.venv/bin/python scripts/run_integrated_worker_acceptance.py --execute
```

Live execute-time gates, with explicit `us-east-1` client region
selection. Missing, malformed, unknown, or inaccessible inspection
results block execution.

Before activation:

- Caller account `623242866475`, region `us-east-1`, Terraform workspace
  `default`
- Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` exactly `Disabled`
- Paginated EventBridge targets contain no correlation-queue ARN
- Worker `Active` / `Successful` with the reviewed `CodeSha256`,
  `VAUTYN_POLICY_PROCESSING=required`, and packaged boundary path
- Source queue `0/0/0`
- DLQ matches the reviewed `2/0/0` baseline; preserve both messages
- Finding and correlation absent
- Expected span and exact S3 evidence version still match the prepared
  identities

A pre-activation failure performs no apply and no send. Shutdown is
skipped because activation was never attempted.

After activation and before `SendMessage`:

- Bounded wait (120s, `time.sleep` capped to the remaining budget) until
  mapping state is exactly `Enabled`
- Recheck that EventBridge still has no correlation-queue target
- Recheck worker configuration

A post-activation inspection failure prevents send and still generates
the fresh validated shutdown path. An uncertain or partial apply also
retains that shutdown path. Do not apply an unrelated cleanup plan.

Exact later write cap:

1. Validate then apply only the separately reviewed mapping-only
   activation binary above.
2. `SendMessage` the preserved envelope **once** to
   `https://sqs.us-east-1.amazonaws.com/623242866475/vautyn-correlation`
   with `total_max_attempts=1`.
3. Apply a **fresh** validated mapping-only shutdown plan generated
   after that activation.

No `ReceiveMessage`, `DeleteMessage`, `PurgeQueue`, or
`StartMessageMoveTask` on the source queue or DLQ. No collector POST,
IAM attachment, Lambda invoke, or agent rerun.

## Observation window

The window is **20 minutes beginning at the send attempt**. Production
polling uses `time.sleep`; tests may inject a sleep/clock. Each wait is
capped to the remaining observation budget. There is no EventBridge or
cron deadline. `FilterLogEvents` follows every `nextToken`, including
empty pages, and stops only when the token is absent. Every page keeps
the same `logGroupName`, the exact SQS `MessageId` filter, and a stable
`startTime` taken from this run's SendMessage attempt. Malformed or
repeated tokens, and later-page permission or service failures, are
inspection failures rather than a silent incomplete read. Log pagination
shares the same 20-minute deadline; it does not start a new window.
Remaining time is checked before and after each request. A completion
returned after expiry cannot pass.

`GetItem`, `GetQueueAttributes`, `FilterLogEvents`, STS, S3
`HeadObject`, `ListTargetsByRule`, and `terraform show`/`apply` are
synchronous and cannot be cancelled mid-call. Botocore uses
`total_max_attempts=1` with `connect_timeout=3s` and `read_timeout=10s`,
but an in-flight call that started before the deadline may still return
after it. The deadline is checked before each poll and after each
response. If the process is killed, remaining observation does not
continue automatically; shutdown runs only if activation was attempted
and the single cleanup path can still execute.

## Journal

One durable journal
`build/acceptance/part4-4-integrated-worker-<run_id>.json`. Persist
`attempting` before `SendMessage`. A journal failure before dispatch
prevents sending. A journal failure after dispatch must never trigger a
resend. After a definite send, preserve envelope hash, send timestamp,
`MessageId` and safe response metadata, definite rejection versus
uncertain delivery, observation outcomes, and shutdown status.

### Shared evidence guarantees (future runs only)

Runs executed from now on also persist, through the shared harness:

- An `apply_shutdown` operation with `status=attempting` — plan path,
  binary SHA-256, validation result, attempt timestamp — written before
  Terraform apply is dispatched. The applied binary is re-read and
  validated, and the confirmed apply result is recorded separately from
  live verification that the mapping is exactly `Disabled`.
- An `observation_deadline` object (send attempt, window, absolute
  deadline) written immediately after the send attempt timestamp is
  established and shared unchanged by polls, pagination, and acceptance.

These do not change the 20-minute window, the single-send cap, the
no-resend rule, or worker retry timing. The completed Part 4.4 run
predates them; its journal is unchanged and is not retrofitted. See
[`docs/alpha01-part6-1-scenario-acceptance.md`](alpha01-part6-1-scenario-acceptance.md)
for the full failure-stage table.

No overlapping observers or independent `EXIT` traps.

## Acceptance assertions

Policy finding (consistent `GetItem`):

- Account `623242866475` and `eventID`
  `72aabfac-dee0-4411-8787-17dadd91b03e`
- Rule `VAUTYN-IAM-001` version `1`
- Considered/applicable boundary version `1` and digest
  `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`
- Boundary applicable to `vautyn-agent-role-tf`
- `outcome=within_boundary`, `reason=approved_tuple`
- Evaluator-defined severity `null`
- Observed role `vautyn-attribution-target-tf` and deny-only policy ARN
- No invented attribution fields inside the finding

Attribution (consistent `GetItem`):

- Session `v48450e2cfdb14a3386b267b8dc78deed` and the same `eventID`
- `terminal=true`, `status=match`
- `matched_span_id=01M2KN025T8006YPJJD1QT1FA9`
- Required role/policy eligibility gates passed
- `first_received_at` / `retry_deadline` reflect this SQS delivery, not
  a copied earlier clock

Delivery:

- Worker logs are collected with paginated `FilterLogEvents` using the
  new SQS `MessageId` and the preserved CloudTrail `eventID`. An empty
  first page with a continuation token is not treated as complete.
- Diagnostics show the required policy branch and terminal attribution
  completed (`policy_processing=required`, finding
  `created`/`already_present`, attribution `finalized`/`already_final`,
  `message_completed=true`)
- Source queue returns to `0/0/0`
- DLQ remains at the recorded `2/0/0` baseline, supported by logs and
  approximate counts
- Approximate queue counts alone are not proof of acknowledgement

Preserve all findings, correlations, and evidence after the run.

Finding-only or attribution-only completion does not pass.

## Shutdown procedure

Generate a **fresh** plan after activation. Do not reuse the
pre-activation enable plan or any current already-inactive no-op.

```sh
terraform -chdir=infra plan \
  -var='collector_ingress_enabled=true' \
  -var='correlation_pipeline_enabled=false' \
  -var='correlation_mapping_only_enabled=false' \
  -var='correlation_concurrency_mode=demo_shared' \
  -var='attribution_acceptance_enabled=true' \
  -var='investigator_hosting_enabled=true' \
  -var='correlation_policy_processing=required' \
  -var='correlation_boundary_path=/var/task/boundaries/vautyn-iam-001.json' \
  -out=../build/terraform/alpha01-part4-4-mapping-only-disable-<UTC>.tfplan
terraform -chdir=infra show -json \
  ../build/terraform/alpha01-part4-4-mapping-only-disable-<UTC>.tfplan \
  > build/terraform/alpha01-part4-4-mapping-only-disable-<UTC>.json
.venv/bin/python scripts/validate_correlation_mapping_plan.py \
  --plan build/terraform/alpha01-part4-4-mapping-only-disable-<UTC>.json \
  --expect disable \
  --require-policy-config
```

Expect only in-place mapping disablement, or a fully verified
already-inactive no-op **after** activation. Required policy
configuration remains enabled.

Disable the mapping on successful completion, failed assertions,
timeout, uncertain send, unexpected processing activity, partial or
uncertain activation, or interruption where cleanup can still be
performed. Skip shutdown when activation was never attempted.

Before reporting inactive:

- Mapping state must be exactly `Disabled`, not `Disabling`
- Paginate EventBridge targets and confirm the correlation-queue target
  is absent

If a message remains after shutdown, record the residual state and
stop. Recovery requires separate review. Do not resend, receive, purge,
or delete messages to force an empty queue.

If shutdown fails, report that failure prominently. Do not report
overall acceptance passed with unresolved shutdown.

## Executed result (16 September 2026 06:38–06:39 UTC)

Journal:
`build/acceptance/part4-4-integrated-worker-20260916T063818Z.json`.
Caller `vautyn-operator` in account `623242866475`, region `us-east-1`,
Terraform workspace `default`. Overall `acceptance=passed`. Shutdown
`status=passed`. Do not repeat this run.

| Step | Result |
| --- | --- |
| Pre-activation records | finding absent, correlation absent; first processing |
| Source baseline | `0/0/0` |
| DLQ baseline | `2/0/0` (both messages preserved) |
| Activation | applied `alpha01-part4-4-mapping-only-enable-20260916.tfplan` |
| SendMessage | success, `total_max_attempts=1`, no resend |
| MessageId | `4a4355f2-3998-4ec1-9ee8-2abbab376fae` |
| Send attempt | `2026-09-16T06:38:33.066966Z` |
| Envelope SHA-256 | `77186f439db00805c0aa806e8853aaf63da7dcf6c846ea111cf10d2b7613702b` |
| Observation | passed inside the 20-minute window |
| Shutdown | applied fresh `alpha01-part4-4-mapping-only-disable-20260916T063907Z.tfplan`; validator `disable` with `--require-policy-config` |

Policy finding (consistent `GetItem`):

- PK `ACCOUNT#623242866475`
- SK `FINDING#72aabfac-dee0-4411-8787-17dadd91b03e#us-east-1#VAUTYN-IAM-001#1#1#82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`
- `outcome=within_boundary`, `reason=approved_tuple`
- Rule `VAUTYN-IAM-001` version `1`, boundary version `1`, digest
  `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`
- `boundary_applicable=true`, `evaluated_at=2026-09-16T06:38:55.576591Z`
- `event_time` remains `2026-09-15T23:03:59Z`

Attribution (consistent `GetItem`):

- PK `SESSION#v48450e2cfdb14a3386b267b8dc78deed`
- SK `CORRELATION#72aabfac-dee0-4411-8787-17dadd91b03e`
- `terminal=true`, `status=match`,
  `matched_span_id=01M2KN025T8006YPJJD1QT1FA9`
- One eligible candidate for that span
- `first_received_at=2026-09-16T06:38:33.203000Z`,
  `retry_deadline=2026-09-16T06:53:33.203000Z` (this SQS delivery)
- CloudTrail `event_time` remains `2026-09-15T23:03:59.000000Z`

Worker completion log (`/aws/lambda/vautyn-correlation-worker`,
`FilterLogEvents` with the new MessageId; no further `nextToken`):

- `category=finalized`
- `message_id=4a4355f2-3998-4ec1-9ee8-2abbab376fae`
- `cloudtrail_event_id=72aabfac-dee0-4411-8787-17dadd91b03e`
- `policy_processing=required`, `finding_status=created`,
  `attribution_state=finalized`, `message_completed=true`

Final live state after shutdown:

| Check | Observed |
| --- | --- |
| Mapping | exactly `Disabled` (`USER_INITIATED`) |
| EventBridge targets | probe log only; correlation-queue ARN absent |
| Source queue | `0/0/0` |
| DLQ | `2/0/0` |
| Worker | `Active` / `Successful` / reviewed `CodeSha256` / `required` policy / packaged boundary path |

This run does not prove Part 4 end-to-end acceptance, Part 3
worker-attribution integration, a fresh EventBridge delivery path, or
the original denied Scenario 1.

## Unresolved

- Part 4 remains pending end-to-end acceptance.
- Part 3 worker-attribution integration remains pending.
- The original denied Scenario 1 remains unresolved.
- DLQ still holds the two pre-existing messages at `2/0/0`; that is the
  preserved baseline, not a defect.
- Investigator UI remains the restored deployed package in `web/dist`.

## Status

Part 4.4 is **executed and passed** for this one worker-replay.
Part 4 is not complete. Part 3 integration is not complete.
