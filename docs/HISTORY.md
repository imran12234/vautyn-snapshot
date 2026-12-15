# Historical README and status record

This file preserves the README content that preceded the current concise product overview. Its Alpha, deployment, milestone, and acceptance status statements are historical snapshots, not current release status. The detailed implementation notes are carried over from that README and have not been revalidated as current reference material; use the [source](../src/vautyn/), [quickstart](quickstart.md), [operations guide](operations.md), and [release plan](release-plan.md) for current behavior and instructions. Historical acceptance records under `alpha01-*` remain unchanged.

---

# vautyn
Forensic attribution for autonomous AI agents. Correlates agent execution telemetry with AWS CloudTrail activity.

Vautyn attributes observed activity. It does not prevent attacks, sit
in the IAM deny path, guarantee a unique match, or independently
validate everything an agent submits. Missing evidence and ambiguity
stay visible.

For an agent integration, install the base package and create a telemetry
session with `Session()`. Call `session.assume_role(role_arn)` when the agent
needs AWS credentials: it sends the session ID as both STS `RoleSessionName`
and `SourceIdentity`, and returns a boto3 session with temporary credentials.
The caller and target role need `sts:AssumeRole` and `sts:SetSourceIdentity`.
The returned session uses one set of temporary credentials and does not
refresh them after expiry.
Creating a Vautyn session alone makes no AWS call or identity claim. Install
`vautyn[server]` for the FastAPI/Mangum/uvicorn server dependencies; a base
SDK install does not include them. AWS defines the [AssumeRole identity fields](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html).
Follow the [agent integration quickstart](quickstart.md) for the current
SDK, deployment prerequisites, one supported action, and investigator check.
See the [release plan](release-plan.md) for the Phase 2 clean-install gate.

Design-partner preparation (local only; no outreach from this
repository): [`docs/customer-discovery.md`](customer-discovery.md),
[`docs/design-partner-pilot.md`](design-partner-pilot.md),
[`docs/denied-path-investigation.md`](denied-path-investigation.md).
The 9 September master plan is **not complete**. The original
denied-path Scenario 1 match remains unresolved.

## Historical status recorded in the prior README

Alpha 0.1 Part 1 (local boundary configuration and evaluator complete;
SDK transport, persistence, and hosted integration are not):
[`docs/alpha01-part1a-boundary.md`](alpha01-part1a-boundary.md),
[`docs/alpha01-part1b-evaluator.md`](alpha01-part1b-evaluator.md),
example [`examples/boundary.example.json`](../examples/boundary.example.json).

Alpha 0.1 Part 2 (SDK capture, transport, independent install, and
bounded live collector acceptance complete):
[`docs/alpha01-part2a-sdk-contract.md`](alpha01-part2a-sdk-contract.md),
[`docs/alpha01-part2b-collector-transport.md`](alpha01-part2b-collector-transport.md),
[`docs/alpha01-part2c-independent-install.md`](alpha01-part2c-independent-install.md),
[`docs/alpha01-part2d-live-sdk-acceptance.md`](alpha01-part2d-live-sdk-acceptance.md).

Alpha 0.1 Part 3.1 (independent test-agent scaffold, mock-only) and
Part 3.2 (bounded live independent-agent acceptance complete);
Part 3 remains formally pending in its plan: its agent/collector run
passed, and later attribution and policy findings for that event came
from preserved-event worker replay. Its remaining closeout scope is
not stated consistently with its listed finish condition:
[`docs/alpha01-part3-1-independent-agent.md`](alpha01-part3-1-independent-agent.md),
[`docs/alpha01-part3-2-independent-agent-live.md`](alpha01-part3-2-independent-agent-live.md),
sibling project `vautyn-independent-agent`.

Alpha 0.1 Part 4.1 (local policy-finding record and persistence complete),
Part 4.2 (local worker policy integration complete, mocked), and
Part 4.3 (inactive policy-worker deployment applied; mapping remains
Disabled), and Part 4.4 (integrated worker-replay acceptance executed
and passed for one preserved-live-event / worker-replay); Part 4 remains
pending end-to-end acceptance:
[`docs/alpha01-part4-1-policy-finding-storage.md`](alpha01-part4-1-policy-finding-storage.md),
[`docs/alpha01-part4-2-worker-policy-integration.md`](alpha01-part4-2-worker-policy-integration.md),
[`docs/alpha01-part4-3-disabled-deployment.md`](alpha01-part4-3-disabled-deployment.md),
[`docs/alpha01-part4-4-integrated-worker-acceptance.md`](alpha01-part4-4-integrated-worker-acceptance.md).

Alpha 0.1 Part 5.1 (investigator API exposure of persisted policy
findings, local mocked integration complete), Part 5.2 (timeline
display of those findings, local UI complete), and Part 5.3 (reviewed
investigator ZIP and UI applied; user-confirmed signed-in CloudFront
acceptance recorded). Part 5 is complete for its API/UI deployment and
hosted acceptance. Part 4 remains pending end-to-end acceptance. The
original denied Scenario 1 remains unresolved:
[`docs/alpha01-part5-1-investigator-findings.md`](alpha01-part5-1-investigator-findings.md),
[`docs/alpha01-part5-2-investigator-timeline.md`](alpha01-part5-2-investigator-timeline.md),
[`docs/alpha01-part5-3-investigator-rollout.md`](alpha01-part5-3-investigator-rollout.md).

Alpha 0.1 Part 6 is **complete under the 18 September approved scope
amendment**: A and B demonstrated paired policy and attribution through
preserved-event worker replay (B also had a fresh agent/IAM action);
D and E passed in separate fresh EventBridge-to-SQS runs; F passed
duplicate handling by replay; synthetic C demonstrated missing-evidence
evaluation and retry behavior through live collector/worker processing
without a live IAM action. Recovery beside the original denied event's
terminal correlation remains deferred and untested. The blocked D/E
attempts and E's earlier `failed_shutdown` verdict remain historical
evidence. The denied-path final match is a separate unresolved broader
Alpha/master-plan gate. The Alpha remains incomplete. See the
[`case matrix`](alpha01-part6-1-scenario-acceptance.md) and
[`evidence reconciliation`](alpha01-acceptance-reconciliation.md),
including the [approved Case C amendment](alpha01-case-c-decision-memo.md#approved-amendment--18-september-2026).

The [Part 3 local closeout audit](alpha01-part3-closeout-audit.md)
verified the original live journal chain and current mocked behavior.
Formal closeout remains open for the recorded scope questions and missing
separate setup measurement; no new AWS run was made.
The [Part 4 audit](alpha01-part4-closeout-audit.md) verified all six
local requirements with 272 passing tests. Its written local finish condition
is met; formal closeout retains the Part 3 dependency and broader scope
qualification. Historical replay and fresh-pipeline evidence remain distinct.

Alpha 0.1 Part 7's owner-approved AI-investigator offline pilot is executed
and scored: both workflows reached the same policy conclusions; Vautyn
provided recorded span attribution and evidence references. Investigation
speed and effort benefits remain unproven. See the [frozen protocol](alpha01-part7-ai-investigator-protocol.md)
and [results/walkthrough](alpha01-part7-ai-investigator-results.md).
The subsequent [equal-evidence retrieval experiment](alpha01-part7-retrieval-results.md)
also completed: both arms answered all tasks correctly, while the indexed
arm used 21 versus 18 requests per run and 44.4% more response bytes.
This small synthetic test demonstrated no retrieval saving.
The manual procedure is retained; no human attempts were scored. Alpha
remains incomplete under the separate denied-match and Part 3/4 gates.

Public landing page (static Vite; not FastAPI):
[`docs/landing-page.md`](landing-page.md), HTML entry
[`web/landing.html`](../web/landing.html). Local preview:

```sh
npm --prefix web ci
npm --prefix web run landing
```

Open http://127.0.0.1:4175/landing.html. A Vercel host should use the
repository-root `vercel.json` (`npm --prefix web run build:vercel`) so
`/` is the landing page. Do not deploy the collector or investigator
APIs to Vercel.

## Carried-over implementation notes

The following sections retain the prior README’s technical notes as a snapshot. Check the current source and linked operating docs before relying on version-specific details.

## AttachRolePolicy attribution

The collector requires a structurally valid IAM policy ARN in
`arguments.PolicyArn`. It preserves the exact value as collector-owned
`policy_arn` in the DynamoDB span and S3 normalization metadata, even when the
stored arguments are truncated. Callers cannot supply the top-level field.
Invalid or missing policy ARNs are rejected before storage. Validation checks
identifier shape and length; it does not verify that the policy exists.

Stage 2 requires both the role and full policy ARN to agree. Policy comparison
preserves case, path, account, and partition. The 40/40/20 numeric scoring is
unchanged, but an ineligible candidate cannot win or contribute to ambiguity.
Consumers must use `eligible` and `status`, not the score alone.

Policy rejection reasons are `event_policy_unavailable`,
`span_policy_unavailable`, and `policy_identity` (an explicit mismatch).
Existing role rejection reasons remain unchanged and take precedence.

New spans use schema version 3 and normalizer version 2; correlation records snapshot
scorer policy version 2. Legacy normalizer-v1 spans (including records without
a version) can use intact `arguments.PolicyArn`. Legacy truncated arguments,
unusable policy values, and v2 spans missing `policy_arn` fail closed. No
automatic evidence backfill or rewriting of existing correlations occurs.

Run local regression tests with `.venv/bin/python -m pytest -q`.

## Validation before evidence storage

`RoleName` must contain 1–64 ASCII letters, digits, or `_+=,.@-`, following
the [AWS AttachRolePolicy contract](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachRolePolicy.html).
The collector builds the complete DynamoDB projection and checks SDK
serialization, numeric precision/range, valid UTF-8, nesting depth, and a
conservative 400 KiB item-size budget before writing S3 evidence. Size checks
include attribute names, nested container overhead, and space for the future
S3 version ID. Numeric sizes use a conservative upper bound; an item very
close to the limit can be rejected rather than risk an oversize write.

These checks follow DynamoDB's [data constraints](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html)
and [item-size accounting](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/CapacityUnitCalculations.html).
Invalid requests return 400 without storage writes. Valid requests still write
S3 first and then the preflighted DynamoDB item with its actual S3 version ID.
Transient DynamoDB failures retain the S3 evidence. Large instructions and
arguments continue to use the existing capped database projection, while S3
retains the full payload.

## Ingestion retries

Span identity is `(session_id, span_id)`. DynamoDB stores it at
`SESSION#<session_id>` / `SPAN#<span_id>`; `GSI1SK` still orders spans by
`tool_call_time`. A changed timestamp cannot create a second record for the
same identity.

- First successful ingestion returns **201** with the immutable S3 key and version.
- An identical retry returns **200** with the original evidence reference and no
  new storage writes.
- Different content under the same identity returns **409**. Clients must treat
  this as a conflict, not an accepted retry.

The collector stores `request_sha256`, a versioned SHA-256 fingerprint of the
full parsed request plus the collector's AWS account. It includes content beyond
the database field caps. JSON object-key ordering and equivalent timezone
representations are ignored; other values, including numeric types, matter.
Clients must retain the same span ID, timestamp, and payload across retries.

S3 creation uses [conditional writes with `If-None-Match: *`](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html).
If evidence already exists, the collector compares its full payload and reuses
its version and ingestion time. The derived DynamoDB record is then created
conditionally. This handles concurrent requests and retries after a storage
response is lost. If S3 succeeds but DynamoDB fails, evidence is retained and an
identical retry finishes ingestion. S3 conditional-operation races and other
storage failures return 500; retry the unchanged request with backoff. Evidence
from an orphaned write with different normalization metadata requires explicit
recovery with its original normalizer.

Rollout requires stopping old collector writers before starting this version.
Legacy timestamp-keyed records remain readable: a strongly consistent,
paginated base-table query locates them, and their pinned S3 version supplies the
full payload for comparison. Multiple legacy records for one identity return
409 for manual reconciliation. No evidence or legacy rows are rewritten.
This compatibility query reads the session's span partition on a stable-key
miss; account for its read cost for long sessions.

The collector needs `dynamodb:GetItem` and `dynamodb:Query`, plus
`s3:GetObject` and `s3:GetObjectVersion`, in addition to its existing write
permissions. Keep bucket versioning and retention enabled. All writers for
these evidence keys must use conditional creation; prohibit external overwrites
and delete markers, which could defeat the S3 identity claim. Object Lock alone
does not enforce that restriction. Telemetry idempotency does not make execution
of the agent's AWS action exactly once.

## Correlation finalization and retries

Correlation processing uses a trusted `first_received_at` and a default
15-minute retry horizon. The deadline is derived once from that context and
must remain unchanged across redeliveries; CloudTrail `event_time` and queue
receive count do not start or extend the retry clock. `receive_count` is stored
only as diagnostic metadata. Before the deadline (`now < deadline`), both an
empty candidate lookup and a scored `no_match` return an explicit retry outcome
without writing `CORRELATION#<event_id>`. At the boundary (`now >= deadline`),
the current lookup and scoring attempt can persist one terminal `no_match`,
distinguishing `no_candidates` from `candidates_not_attributed`.

Under the v1 policy, `match` and `ambiguous` finalize immediately, including
after the deadline. An ambiguous result retains its qualifying candidate
evidence and never selects an arbitrary winner. Immediate finalization does not
guarantee that every potentially delayed candidate has arrived; this is an
explicit v1 trade-off.

The final writer accepts validated finalization context rather than a caller
controlled terminal flag. Correlation schema version 2 adds
`first_received_at`, `retry_deadline`, and `finalization_reason`; every record at
the final key is terminal. Creation remains conditional and first-write-wins.
On a race or duplicate delivery, the worker strongly reads and returns the
original valid final record. A missing or malformed winner, including a
historical `terminal=false` provisional record, raises an explicit recovery
error and is never overwritten automatically. DynamoDB and transport failures
remain infrastructure failures rather than attribution outcomes.

Milestone 2's SQS/Lambda worker must create and preserve a trusted retry context
across redelivery, pass the diagnostic receive count, reschedule explicit retry
outcomes, acknowledge `finalized` and `already_final`, and route malformed
events, missing `SourceIdentity`, recovery conditions, and infrastructure
failures appropriately.

## Milestone 2.1 correlation worker infrastructure

Terraform now defines the deployment path
`EventBridge AttachRolePolicy rule → encrypted SQS processing queue → Lambda`,
while retaining the existing CloudWatch Logs probe target. The Lambda handler
is now a standard-queue SQS adapter: it validates each record, parses the
complete EventBridge envelope from the body, and invokes `process_correlation`
without transforming CloudTrail detail.

EventBridge SQS ingress and the Lambda mapping both default off.
`correlation_pipeline_enabled` still creates the EventBridge queue target and
enables the mapping together. `correlation_mapping_only_enabled` is a separate
opt-in, also default `false`, that enables the existing mapping without
creating that target. Use it only for duplicate-delivery and delayed-telemetry
acceptance so a captured or synthetic envelope can be sent once to SQS. Normal
pipeline activation is
unchanged: `correlation_pipeline_enabled=true` still creates the target and
enables the mapping even if mapping-only is also true. Keep both disabled
until an explicit deployment and live validation.

The processing queue uses a customer-managed KMS key, 20-second long polling,
four-day retention, and a 210-second visibility timeout. The Lambda timeout is
30 seconds, its batch size is 5, and its batching window is 1 second. The
visibility timeout exceeds AWS's current recommendation of
`6 × function timeout + batching window` (181 seconds). Reserved concurrency
and event-source maximum concurrency are both 5. Partial batch failure reporting
is enabled.

After 10 receives, SQS moves a message to the processing DLQ. The DLQ retains
messages for 14 days and its redrive allow policy accepts only the processing
queue. This DLQ handles messages exhausted by the processing queue's redrive
policy; it is not an EventBridge delivery DLQ. Neither `maxReceiveCount`, queue
visibility, nor SQS receive count enforces the application's 15-minute
attribution horizon.

For every record, the worker uses SQS
`ApproximateFirstReceiveTimestamp`—strictly parsed epoch milliseconds—as the
trusted `RetryContext.first_received_at`. That stable system attribute starts
the fixed 15-minute attribution clock across redelivery.
`ApproximateReceiveCount` is parsed separately and passed only as diagnostic
metadata; it never defines or extends the deadline. A clock value before the
first receive timestamp fails the message rather than rewriting its history.

`FINALIZED` and `ALREADY_FINAL` outcomes are omitted from
`batchItemFailures`, allowing Lambda's event-source mapping to acknowledge
them. `RETRY`, malformed/poison messages, correlation recovery conditions,
AWS infrastructure failures, and unexpected failures return their original
SQS `messageId` through `batchItemFailures`. Processing continues after an
ordinary record failure. Repeated failures eventually reach the processing
DLQ through SQS redrive; they are never converted to terminal `no_match`.

Before each record, the worker requires at least five seconds of Lambda
execution time. If less remains, that record and every subsequent record are
deferred through the partial-batch response without starting correlation work.
Operational logs contain categories, message IDs, receive counts, states,
retry reasons/deadlines, and safely parsed CloudTrail event IDs. Raw SQS bodies,
CloudTrail payloads, arguments, instructions, receipt handles, credentials,
and untrusted exception text are deliberately omitted.

### Reproducible Lambda package

Prerequisites are Python with `pip` and network access to the pinned packages.
The build explicitly resolves Python 3.12 `manylinux2014_x86_64` wheels and
never copies the local virtual environment. Every direct and transitive runtime
dependency is pinned in `lambda/requirements.lock`. Build from the repository
root:

```sh
.venv/bin/python scripts/build_lambda.py \
  --boundary deploy/boundaries/vautyn-iam-001.json
.venv/bin/python scripts/build_lambda.py --verify \
  --boundary deploy/boundaries/vautyn-iam-001.json
```

The deterministic artifact is written to
`build/lambda/vautyn-correlation-worker.zip`, an already ignored build
directory. It contains only the worker, required correlation modules, and
locked runtime dependencies—no tests, credentials, environment files,
Terraform state, delivery plans, or collector HTTP code. Terraform references
this exact path and uses its SHA-256 hash, so rebuild after application or lock
file changes. The build removes pip-generated command launchers such as
`bin/ulid` and repairs their `.dist-info/RECORD` metadata; Lambda does not use
those launchers, and their local-interpreter shebangs are not portable.

The ZIP contains a deterministic `vautyn-build-manifest.json` with its format
version, runtime, platform, architecture, normalized dependency pins, lock-file
SHA-256, and SHA-256 for every packaged Vautyn module. `--verify` does not
rebuild: it checks ZIP integrity and proves the existing artifact still matches
the current source and dependency lock. Run it before every Terraform plan or
apply so Terraform's `filebase64sha256` cannot deploy a stale but valid ZIP.
Dependency installation occurs only during the explicit ordinary build, never
during `terraform apply`.

Validate locally after building:

```sh
.venv/bin/python scripts/build_lambda.py --verify \
  --boundary deploy/boundaries/vautyn-iam-001.json
.venv/bin/python -m pytest -q
terraform -chdir=infra init -backend=false
terraform -chdir=infra fmt -check
terraform -chdir=infra validate
git diff --check
```

Future deployment work can run `terraform plan` with the default-disabled
configuration only after building and verifying the ZIP. Enabling
`correlation_pipeline_enabled` remains a deliberate post-deployment step after
the queue ARN environment, event delivery, IAM permissions, retry behavior,
partial-batch responses, logs, and DLQ movement are validated in live AWS.

### Deployment preflight and current status

Run the read-only concurrency and inactive-pipeline preflight before creating a
deployment plan:

```sh
.venv/bin/python scripts/preflight_deployment.py \
  --expected-account-id '<ACCOUNT_ID>' \
  --expected-region '<REGION>'
.venv/bin/python scripts/preflight_deployment.py \
  --expected-account-id '<ACCOUNT_ID>' \
  --expected-region '<REGION>' \
  --concurrency-mode demo_shared
```

The default concurrency mode is `reserved`: it keeps a five-unit function
reservation and still requires AWS confirmation when the applied quota is below
the published default. `demo_shared` is an explicit opt-in that leaves the
function unreserved. It does not set reserved concurrency to `0`, which AWS
treats as disabling execution. SQS `maximum_concurrency` remains `5` in both
modes.

`demo_shared` is not equivalent to reserved capacity. Other functions in the
account can consume unreserved concurrency and throttle the worker. The SQS
event-source cap limits only this mapping; it does not impose a function-wide
limit on console tests, direct invokes, or any other caller.

The preflight validates the selected mode, inspects every page of Lambda
event-source mappings and EventBridge rule targets, and never requests quota
changes. No mapping is acceptable. Every existing mapping must have State
exactly `Disabled`; Enabled, Enabling, Disabling, Updating, Creating, Deleting,
and any other non-Disabled state blocks readiness. An SQS target on any page
blocks readiness. Quota request history is diagnostic only and is marked
incomplete if it cannot be fully read.

As of 11 September 2026, the disposable `us-east-1` worker is deployed in
**demo_shared mode with its mapping Disabled and no EventBridge SQS target**.
Collector ingress is deployed. Live positive attribution, duplicate
delivery, delayed telemetry (synthetic-event / live-collector), and
terminal no-candidates passed. DLQ isolation/recovery functionally
passed; the DLQ still holds two identified malformed messages and is
not empty. The denied-escalation run evidenced ingest, delivery,
session lookup, and fail-closed attribution; the required Scenario 1
match is not passed. See [`docs/demo1.md`](demo1.md) and
[`docs/milestone23-acceptance.md`](milestone23-acceptance.md).
A review-only cleanup plan is in
[`docs/demo1-cleanup-plan.md`](demo1-cleanup-plan.md).
Milestone 3 session reads, the investigation timeline, and investigator
hosting are applied in the disposable account. The hosted demo can
show live positive attribution, live competing-call ambiguity, and
the denied fail-closed `no_match`. See
[`docs/milestone3.md`](milestone3.md) and
[`docs/demo1.md`](demo1.md). Processing remains Disabled. The
original denied-path Scenario 1 match remains unresolved.

The applied Lambda and Service Quotas values were `10`, while Service Quotas
reported the AWS default as `1000`. A request for `15` was rejected by default
quota validation and created no request; no request for `1001` was made.
Reserved mode still needs quota resolution; this is no longer a blocker for
the shared-capacity demo. For the historical quota investigation, see
[`docs/aws-support-lambda-concurrency.md`](aws-support-lambda-concurrency.md)
and [`docs/milestone2-recovery.md`](milestone2-recovery.md).

Collector readiness is a separate concern from Lambda concurrency. The
repository has a reproducible collector package. Ingress is currently
deployed in the disposable account (`collector_ingress_enabled=true`);
the default in Terraform remains `false`. See
[`docs/collector-deployment.md`](collector-deployment.md). Resolving
Lambda reserved-mode quota does not by itself complete the original
Scenario 1 match.

The worker execution role can consume only the processing queue, decrypt its
KMS key through SQS, query `GSI1`, read/write the spans table, and write the
worker log group. It cannot write S3 evidence or execute IAM actions. Worker
logs are retained for 14 days in `/aws/lambda/vautyn-correlation-worker`;
exhausted processing messages appear in the `vautyn-correlation-dlq` queue
(resource names follow a changed `project` prefix).

### Collector package and inactive ingress

The collector runs FastAPI in a separate Python 3.12 Lambda. Deployed ingress
uses API Gateway `AWS_IAM` authentication on `POST /spans` and `GET /health`.
The inactive default creates the function, role, and log group only.
`collector_ingress_enabled` defaults to `false`, so the public API, routes, and
invoke permission are absent. The EventBridge SQS target and worker mapping stay
under `correlation_pipeline_enabled`, which remains `false`.

Build and verify the collector ZIP independently of the worker:

```sh
.venv/bin/python scripts/build_collector.py
.venv/bin/python scripts/build_collector.py --verify
```

The artifact is `build/lambda/vautyn-collector.zip`. It includes the HTTP
ingest path and pinned FastAPI/Mangum dependencies. It excludes the correlation
worker. Collector reserved concurrency is omitted so this function does not
repeat the worker reservation failure. No shared signing credentials are stored
in the collector or Terraform configuration. The simulator signs with the
temporary agent-role credentials and session token it already uses for AWS.
The collector uses the deployment account as `VAUTYN_AWS_ACCOUNT`, checks the
gateway IAM context and configured agent role, and binds the submitted session
to the authenticated role session. The legacy signature verifier is available
only through explicit `VAUTYN_AUTH_MODE=local_shared` for local HTTP development.

Authenticated `GET /health` writes no evidence. The inactive function has no
API ID and rejects requests until ingress is separately deployed. Before a
live Scenario 1 run, use the read-only IAM denial check in
`scripts/verify_scenario1_iam_safety.py` and the procedure in
[`docs/collector-deployment.md`](collector-deployment.md).

The IAM checker must simulate `iam:AttachRolePolicy` against the target **role
ARN**, with the AdministratorAccess policy ARN supplied as `iam:PolicyARN`
context. Earlier checks against the policy ARN did not establish denial safety.


---

## Phase 1 and Phase 2 operational record (1 October 2026)

The following deployment and acceptance narratives are dated records. Current procedures are in [operations.md](operations.md).

## Phase 1 deployment and closeout

On 25 September 2026, the deployment apply added the account-scoped event
findings route and Lambda permission, updated investigator caller permissions,
updated collector/worker/investigator packages, and deployed the hosted UI.
The saved deployment plan is
`build/terraform/phase1-live-deploy-20260925.{tfplan,json}` (planned at
05:35:48 UTC). CloudTrail confirms the IAM, Lambda and API changes between
05:39:36 and 05:40:15 UTC; the selected records are committed in
[deployment evidence](evidence/phase1-deployment-20260925.json).

The separate enablement apply used
`build/terraform/phase1-live-enable-20260925.{tfplan,json}` (planned at
05:42:11 UTC). CloudTrail records both changes at 05:43:40 UTC: enabling
mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` and adding target
`vautyn-correlation-queue` to rule `vautyn-iam-attach-role-policy`.
Processing was still Enabled during the 29 September acceptance run and
closeout preflight, with policy processing `required`. These observations do
not establish continuous availability between the two dates.

The 29 September fresh action produced event
`2468ca79-ce2b-486e-a52e-f61c98b9793e`, linked to session
`v07dddce70dd349ce8d109ef21791e47a` and span
`01M3QN35T4JC7TQHPB2TEK5AJT`: terminal `match`, independently
`within_boundary / approved_tuple`. The committed [live-run evidence](evidence/phase1-live-20260929.json)
contains later read-only captures of both investigator API responses and
selected CloudTrail fields, including IAM request ID
`3a56d700-b9ea-4891-bd4e-5d3fa1c22029`. It contains no credentials or signed
URLs. The original agent journal remains local at
`build/acceptance/independent-agent-live-v07dddce70dd349ce8d109ef21791e47a.json`.
The deny-only policy was already attached; the successful call left the
attachment set unchanged. No replay or queue injection was used.

Codex performed the browser checks after the owner entered investigator
credentials: event lookup, linked session, sign-in selection restoration,
reload, and back/forward. These are agent-observed checks, not an owner-timed
usability study or a recorded browser trace. The independent agent used the
preserved `vautyn-0.1.0` wheel, SHA-256
`bca1b84a7ea86e4c4490b2dade9c3ee5f61caab9b55304d5877841554ff3ddfd`.
This verified the deployed pipeline, not a newly built wheel from `main`.
Case E and negative authorization cases retain automated-test evidence;
they were not freshly exercised against AWS in this run.

At Phase 1 closeout, processing was Disabled, verified on 29 September
at 22:57:20 UTC after the owner-approved shutdown. The reviewed
targeted plan changed only the SQS/Lambda mapping to disabled and removed the
EventBridge correlation-queue target (0 add, 1 change, 1 destroy). The log
probe target remains. See [shutdown verification](evidence/phase1-shutdown-20260929.json).
The applied plan is `build/terraform/phase1-closeout-disable-20260929.tfplan`,
SHA-256 `00599b559891a3caae53313e0ba817f58a602da6f207e851f8db31db4584e568`;
its variables and JSON rendering are beside it. No queue messages were
received, purged or redriven. Collector ingress, investigator hosting, policy
mode `required`, stored evidence and IAM attachments were retained. Keep
processing off until a separately authorized live run. Phase 2.4 was the next
planned clean-install live acceptance.

The targeted apply initially left three cached Terraform enablement outputs
stale. A reviewed refresh-only plan
(`build/terraform/phase1-closeout-refresh-20260929.tfplan`) was applied and reconciled
`correlation_pipeline_enabled`, `correlation_mapping_enabled` and
`correlation_eventbridge_target_enabled` to false, with no resource changes
or detected drift. This is state/output reconciliation, not a full deployment
plan or an assessment of pending configuration changes outside the shutdown.

## Phase 2.4 clean-install and closeout

On 1 October 2026, the release harness ran the quickstart once against live
AWS and passed. The committed [live evidence](evidence/phase2-clean-install-20261001.json)
summarizes the local harness journal and contains sanitized read-only
investigator API captures plus selected CloudTrail fields. The owner separately
checked the hosted event and linked session views in the built-in browser.

The enablement full plan was reviewed but not applied:
`build/terraform/phase2-clean-install-enable-20260930.tfplan`, SHA-256
`5200b611d2e1ca89cc9af0a86a9df750033f3034ac835ddfac6273f65304f613`.
The applied enablement targeted plan was
`build/terraform/phase2-clean-install-enable-targeted-20260930.tfplan`, SHA-256
`19aa79747a06d95daff1e5fc4edb44f46cb2c4ef2745df52c26f8fde62e5317a`.
After the run, the owner-approved targeted shutdown plan removed only the
correlation-queue EventBridge target and disabled the worker mapping (0 add,
1 change, 1 destroy):
`build/terraform/phase2-clean-install-disable-targeted-20261001.tfplan`,
SHA-256 `4483e2b3235ac6d182255918747b5e82c0d249adaeea0dcf7f27c444139a2459`.
The subsequent refresh-only plan showed no resource changes, output changes,
or drift and was applied with 0 add, 0 change, 0 destroy:
`build/terraform/phase2-clean-install-refresh-20261001.tfplan`, SHA-256
`935d6dd19fcd164f8da1ec68edb023a9d2c25f82979afbfaf70a0f77157573ac`.
The plan JSON files and shutdown tfvars are saved beside the plans locally.

**Current operational state:** processing Disabled, verified at 00:47:55 UTC
on 1 October 2026. Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` is
Disabled and rule `vautyn-iam-attach-role-policy` has only the log probe
target; see [shutdown verification](evidence/phase2-shutdown-20261001.json).
Collector ingress, investigator hosting, policy mode `required`, stored
evidence and IAM attachments were retained. Keep processing off until a
separately authorized live run.

---

## Phase 1 and Phase 2 plan record (1 October 2026)

These are dated implementation and acceptance notes. Current scope and remaining gates are in [release-plan.md](release-plan.md).

## Phase 1 — Investigation workflow (Sep 28–Oct 2)

**1.1a Harden session reads** (starts immediately).
- `session_read.py:309` — replace `response.get("Items") or []` with
  validation of the response, item list, item shape, and continuation key.
- Bind continuation keys to the requested session, reject repeats, cap
  pages and elapsed time.
- Add a server-inspection error distinct from `SessionReadError` (currently
  mapped to 400). Malformed inspection must never become 404.

Complete (PR #50): bounded, validated reads; inspection failures return 500.

**1.1b Harden candidate retrieval** (after the stage-1 freeze).
`correlate.find_candidates` (`correlate.py:133`) decides which candidates
reach attribution, so changing it changes attribution behavior even though
`score.py` is untouched. Apply the same validation and bounds. Exhausted or
malformed pagination becomes an infrastructure failure (retry), never
`CandidatesNotFound` and never a partial candidate set.

Complete (PR #50), after the stage-1 freeze: incomplete candidate retrieval
raises an infrastructure failure and retries; partial candidates are never scored.

**1.2 Event lookup.** `GET /events/{event_id}/findings`, account-scoped.
- Reuse `lookup_event_findings` (`session_findings.py:268`).
- Correlations live at `SESSION#{sourceIdentity}` / `CORRELATION#{event_id}`
  (`record.py:230`). When a finding has a valid `source_identity`, fetch the
  correlation with one strongly consistent `GetItem`. Validate the returned
  account, event ID, session, and record type before displaying it. No scans,
  no new index.
- Where no `source_identity` is recorded, show “no session identity
  recorded”, not “attribution skipped”.
- **Coverage limit:** lookup starts from policy findings. Policy processing
  is a deploy-time mode (`correlation_policy_processing`, default `disabled`
  in `infra/variables.tf`). Events processed while it was disabled, including
  earlier runs, have no finding and cannot be discovered by event ID. See D1.
- Wire the route deliberately (after 0.5):
  - `auth.py` currently allows exactly one investigator route
    (`INVESTIGATOR_ROUTE_KEY`, line 356); make it a small explicit
    allowlist.
  - Add the route and Lambda permission in `infra/investigator.tf`
    (line 172).
  - Update the investigator caller IAM policy.

Complete (PR #51): deployed on 25 September; fresh event lookup and validated
session linking passed hosted acceptance on 29 September.

**1.3 Resumable UI.**
- `App.tsx` keeps the selection only in `useState`. Put `?session=` or
  `?event=` in the URL and restore it after reload and Cognito sign-in.
- Support back/forward. Put no tokens in URLs.

Complete (PR #52): deployed on 25 September; Codex verified sign-in restoration,
reload and browser back/forward on 29 September after the owner signed in.

**1.4 Finding view.** Render a Case E-shaped record
(`cannot_evaluate / no_applicable_boundary`) with no invented agent or
session. Keep all revisions visible.

Complete (PR #53): deployed on 25 September; revisions and absent identities
pass automated tests. The 29 September live run did not exercise Case E.

**Done when:** starting from a CloudTrail event ID processed with policy
processing on, you can inspect its findings and open the linked session
without querying DynamoDB by hand. Malformed reads, foreign keys, mismatched
correlation records, and exhausted budgets have tested outcomes.
Foreign-account and agent-credential access fails. The UI states the coverage
limit.

Phase 1 acceptance is complete within its stated scope. Deployment history,
live evidence and operational state are in [operations.md](operations.md#phase-1-deployment-and-closeout).
S6 remains the Phase 3 unsupported-attribution gap, not a passing result.

## Phase 2 — Integration (Oct 5–9)

**2.1 Identity helper.**
- Add an SDK helper that assumes a role with `SourceIdentity` and
  `RoleSessionName` set to the Vautyn session ID. It returns a boto3 session.
- Validate the ID against AWS `SourceIdentity` rules.
- This deliberately changes the SDK contract (`sdk.py` currently says it
  does not assume roles). Document it.

**2.2 Packaging.**
- Base dependencies: `boto3`, `httpx`, `python-ulid`, `typing_extensions`.
- Move `fastapi`, `mangum`, `uvicorn` to a `server` extra.
- Confirm that `vautyn.sdk` and `vautyn.transport` import without server
  packages. The Lambda builds use their own lock files; verify with
  `--verify`.

**2.3 Quickstart** (`docs/quickstart.md`). Cover:
- IAM prerequisites: trust policy allowing `sts:AssumeRole` **and**
  `sts:SetSourceIdentity`, plus collector `execute-api:Invoke`.
- Configuration, including policy processing `required` (see D1).
- One real code example using the actual API.
- Expected outcomes, including uncertain delivery.

**2.4 Clean-install test** (owner runs the live action).
- `.venv/bin/python scripts/release_harness.py live-quickstart
  --confirm-live-aws-action` executes the fenced quickstart blocks, builds a
  fresh wheel in a new venv, and checks the persisted result. The owner runs it
  only after a separate review of live processing state.
- The harness measures execution of the documented steps, not human setup
  time or friction. Record any setup friction separately; fix the docs or
  code and repeat if needed.
- The investigator browser check remains a separate manual step.

Complete (1 October; [live evidence](evidence/phase2-clean-install-20261001.json)): the automated harness passed with label `live`; section 2 used a warm pip cache, and human setup time was not measured. The owner checked the event view after sign-in in the built-in browser (selection restored), then the linked session showing a terminal `match` to span `01M3TDX4SBJ0YJ0PXBZXYJ6FV2` and `within_boundary`; reload and back/forward were not re-checked in this run (they passed in Phase 1).
Stored timing for this one sample: CloudTrail event 00:30:26Z, first SQS receipt 00:30:29.269Z, correlated 00:30:39.128Z. Processing was disabled after the run; see [shutdown evidence](evidence/phase2-shutdown-20261001.json).

**Done when:** a clean install produces an inspectable attribution with no
undocumented steps. The live part (processing enabled) is owner-run.