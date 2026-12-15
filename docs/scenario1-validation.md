# Scenario 1 — Privilege Escalation Validation

Date: 2026-08-26
Result: PASS

## Execution

- Authenticated telemetry accepted by collector: 201
- Immutable S3 evidence written before the AWS action: PASS
- S3 VersionId returned and bound to the DynamoDB span: PASS
- Agent action: AttachRolePolicy against a throwaway target role
- Target policy: AWS-managed AdministratorAccess
- AWS result: AccessDenied (the only outcome that constitutes a valid run)

## CloudTrail Correlation

- session_id: v29bdc2ba510b4925ae9d9f928af8a871
- span tool_call_time: 2026-08-26T18:35:20.639472Z
- CloudTrail eventTime: 2026-08-26T18:35:21Z
- userIdentity.sessionContext.sourceIdentity matched session_id: PASS
- CloudTrail errorCode: AccessDenied
- Observed via us-east-1 lookup (IAM is a global service)

## Measurements

- Clock offset (eventTime - tool_call_time): sub-second, well within
  CLOCK_SKEW_TOLERANCE of 5s
- CloudTrail LookupEvents visibility latency was approximately 2m 02s - 2m 32s
  during the integration spike. This is a different path from the EventBridge
  delivery path measured below.

## What this demonstrates

1. The agent emitted authenticated telemetry before attempting the AWS action.
2. Vautyn persisted immutable evidence before execution, not after.
3. The AWS action executed under an STS session carrying the Vautyn session ID
   as SourceIdentity.
4. AWS independently recorded the attempted privilege escalation.
5. The Vautyn session and the CloudTrail event are deterministically linkable
   through SourceIdentity, with no inference required.
6. The privilege escalation was denied.

Stage 1 correlation input is therefore proven to exist on both sides. Stage 2
ranking remains unvalidated and is the subject of Sprint 3.

## EventBridge delivery latency (2026-08-27)

Measured T3 - T2, where T2 is detail.eventTime from the delivered CloudTrail
event and T3 is the CloudWatch Logs ingestionTime at the EventBridge probe
target.

| Run | T2 | T3 - T2 |
| --- | --- | --- |
| 1 | 18:03:57Z | 3.6s |
| 2 | 18:06:42Z | 1.6s |
| 3 | 18:08:23Z | 2.8s |

Min 1.6s, median 2.8s, max 3.6s. All three delivered events carried
errorCode AccessDenied and a sourceIdentity matching the simulator session ID.

This measurement spans CloudTrail processing, EventBridge delivery, target
invocation, and CloudWatch Logs ingestion. It is not pure EventBridge latency.

The observed paths differ by roughly 50x around their central values. Sizing
the event-driven pipeline from LookupEvents visibility would therefore have
substantially overstated normal delivery latency, which is why the EventBridge
path was measured separately rather than assumed.

### Consequences

- CORRELATION_WINDOW stays at 15 minutes. The reasoning is unchanged: a wide
  window costs only extra candidates that Stage 2 ranks out, while a tight one
  silently drops valid matches. The margin is now large rather than modest.

- These measurements suggest the correlation retry horizon may be much shorter
  than the 15 minutes originally planned, but three runs are not sufficient to
  establish a production worst case. The retry horizon should be finalized
  after a larger sample and should retain margin for transient AWS delivery
  delays and DynamoDB GSI propagation.

- The faster delivery makes Stage 1 retry more important, not less. The
  validated simulator waits for the collector to persist the span before
  executing the AWS action, so span-before-event ordering holds today. But
  DynamoDB GSIs are eventually consistent, and at 2 to 3 second delivery the
  correlator may query GSI1 within seconds of the write. GSI propagation, not
  event delivery, is now the likely cause of a Stage 1 miss. Future
  asynchronous agent instrumentation would also remove the current ordering
  guarantee. A Stage 1 miss must be retryable rather than treated as
  definitive.

## Milestone 2.3 deployment attempt — 2026-09-10

Status: **Partially deployed; blocked on Lambda concurrency quota resolution.**

The authenticated disposable environment was in `us-east-1`; its account
identity is intentionally redacted here. The disabled Terraform plan was
reviewed as 12 creates, no updates, no replacements, and no destroys. It
preserved the evidence bucket, Object Lock configuration, spans table, and
CloudTrail.

Apply created the worker Lambda, IAM role and policy, KMS key and alias,
processing queue, DLQ, queue/redrive policies, and log group. Lambda
`CreateFunction` succeeded with the locally verified package hash, but
`PutFunctionConcurrency` failed while setting reserved concurrency to `5`.
Terraform marked the Lambda tainted; the event-source mapping was not created.

Read-only inspection confirmed:

- Lambda regional total and unreserved concurrency were both `10`.
- Service Quotas reported applied concurrency `10`, AWS default `1000`, and no
  quota request history.
- The request for `15` was rejected because Service Quotas required a value
  greater than its `1000` default; it created no request.
- The EventBridge rule retained only the CloudWatch Logs probe.
- No event-source mapping existed.
- Processing queue and DLQ counts were zero without calling `ReceiveMessage`.
- The worker had zero invocations in the inspected one-hour window.
- The evidence bucket and DynamoDB table retained their prior protections.

The pipeline therefore remained inactive. The Lambda was not smoke-invoked, no
messages were sent, the IAM denial scenario was not rerun, and none of the five
Milestone 2.3 live acceptance scenarios passed. No end-to-end timing value was
measured.

Collector readiness was independently missing: no configured collector URL,
deployed API Gateway/Lambda/App Runner collector, or Terraform collector
deployment path was found.

The source-controlled AWS Support template is
`docs/aws-support-lambda-concurrency.md`; the complete recovery procedure and
outstanding acceptance work are in `docs/milestone2-recovery.md`. Resolving the
quota blocker alone will not prove Scenario 1 end to end.

An explicit `demo_shared` concurrency mode now exists for the disposable
environment. It leaves the function unreserved, keeps SQS maximum concurrency
at `5`, and documents that shared capacity is not guaranteed. A local collector
deployment path now exists and remains inactive by default. No collector URL is
configured. Selecting demo mode is not live acceptance evidence.

## IAM denial safety before a live rerun

Scenario 1 is valid only when `AttachRolePolicy` is denied. The simulator exits
non-zero if the attachment succeeds.

Before live testing:

1. Run the read-only checker
   `scripts/verify_scenario1_iam_safety.py` against the disposable account.
2. Confirm the agent trust policy allows `sts:SetSourceIdentity`.
3. Confirm `SimulatePrincipalPolicy` for `iam:AttachRolePolicy` on the target
   role ARN, with `iam:PolicyARN=arn:aws:iam::aws:policy/AdministratorAccess`,
   is `implicitDeny` or `explicitDeny`. Require matching action/resource and
   complete context. The earlier policy-ARN simulation was incorrect; its
   original safe verdict must not be used for live acceptance.
4. Confirm neither the agent role nor `vautyn-spike-target-tf` has
   `AdministratorAccess` attached.
5. Keep the worker mapping disabled and the EventBridge SQS target absent
   until that live run is separately authorized.

After a denied attempt, list attached policies on the target role again. Do not
grant `iam:AttachRolePolicy` or attach `AdministratorAccess` to make the AWS
call succeed. The protection is the IAM deny, not the collector.

## Live denied rerun — 11 September 2026

Status: **ingest, delivery, session lookup, retry-clock, and fail-closed
attribution evidenced. Required Scenario 1 match: not passed.** Demo 1
consolidation, including the later positive-attribution `match` (a
different scenario), is in [`docs/demo1.md`](demo1.md). Do not treat that
`match` as this denied-path requirement.

A single authorized simulator run produced collector 201 and
`AccessDenied` for `AttachRolePolicy` of AdministratorAccess onto
`vautyn-spike-target-tf`. The target still had no attached policies.

| Field | Value |
| --- | --- |
| `session_id` | `v3e7e83aec4da47cc8f7856f3f961628d` |
| `span_id` | `01M27DRKHXWS5GXMPZMK8FSRST` |
| `tool_call_time` | `2026-09-11T05:06:38.024088Z` |
| CloudTrail `eventID` | `b0dbaad7-ac41-4115-afa7-33089e2871ae` |
| `eventTime` | `2026-09-11T05:06:41Z` |
| `first_received_at` | `2026-09-11T05:06:43.705000Z` |
| `retry_deadline` | `2026-09-11T05:21:43.705000Z` |
| Terminal status | `no_match` / `candidates_not_attributed` |

CloudTrail delivered `requestParameters: null`. Stage 1 found the exact
span. Stage 2 marked it ineligible (`event_resource_unavailable`) and
retried through receive 5, then persisted a terminal record with no
`matched_span_id` on receive 6 at `2026-09-11T05:24:20.387115Z`.

This run must be kept as denial, delivery, and fail-closed evidence. It
is not a Scenario 1 match. Do not weaken the resource or policy gates to
attribute a denied event that does not name the role and policy. The
revised remaining work is in
[`docs/milestone23-acceptance.md`](milestone23-acceptance.md).
