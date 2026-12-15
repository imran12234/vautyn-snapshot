# Alpha 0.1 Part 3.2 — independent-agent live wiring

Part 3.2 is **complete** for one authorized bounded live independent-agent
acceptance run. It does not complete Part 3, demonstrate worker
attribution, or integrate policy findings. Processing remained
`Disabled` throughout.

Independent project:
[`../../vautyn-independent-agent`](../../vautyn-independent-agent).

Part 3.1 (mock-only scaffold) remains complete:
[`alpha01-part3-1-independent-agent.md`](alpha01-part3-1-independent-agent.md).

## Result

On 15 September 2026 one authorized operator run used the reviewed
harness and the preserved SDK wheel. Acceptance is `passed`.

The independent agent assumed `vautyn-agent-role-tf` once, posted one
validated 201 collector span, persisted that receipt, then attempted
one deny-only `AttachRolePolicy`. The deny-only policy was already
attached at inspection; the run re-attached it once and did not detach
it or record a newly created attachment.

The Vautyn operator harness coordinated read-only gates and later
evidence checks. It did not import the agent as a library and did not
enable or disable processing.

This run tests independent-agent SDK integration and AWS observation.
It does not claim worker attribution or policy-evaluator acceptance
while processing is off.

## Live evidence (authorized run)

Operator journal:

`build/acceptance/independent-agent-acceptance-6423c5b5eff84b01b21899f319275ed4.json`

Agent journal:

`build/acceptance/independent-agent-live-v48450e2cfdb14a3386b267b8dc78deed.json`

Acceptance context:

`build/acceptance/independent-agent-acceptance-6423c5b5eff84b01b21899f319275ed4.context.json`

| Field | Value |
| --- | --- |
| Operator run ID | `6423c5b5eff84b01b21899f319275ed4` |
| Session ID / SourceIdentity / RoleSessionName | `v48450e2cfdb14a3386b267b8dc78deed` |
| Span ID | `01M2KN025T8006YPJJD1QT1FA9` |
| `tool_call_time` | `2026-09-15T23:03:55.322245Z` |
| Account / region | `623242866475` / `us-east-1` |
| Wheel SHA-256 | `bca1b84a7ea86e4c4490b2dade9c3ee5f61caab9b55304d5877841554ff3ddfd` |
| `vautyn.sdk` | `/Users/imran/vautyn-independent-agent/.venv/lib/python3.13/site-packages/vautyn/sdk.py` |
| `vautyn.transport` | `/Users/imran/vautyn-independent-agent/.venv/lib/python3.13/site-packages/vautyn/transport.py` |
| Agent invocations | 1 |
| AssumeRole | 1 |
| Collector POST | 1, HTTP 201, delivery `accepted` |
| AttachRolePolicy | 1 |
| Replay POST | 0 |
| `live_aws_executed` | true |
| Existing attachment at inspection | true |
| Created new attachment | false |

Collector receipt and evidence:

- S3 key `spans/v48450e2cfdb14a3386b267b8dc78deed/01M2KN025T8006YPJJD1QT1FA9.json`
- S3 version `pNAYGA2fqIFDxIXwzbkg8DRIxtIpQ1wA`
- Object Lock mode `COMPLIANCE`
- DynamoDB table `vautyn-spans`, bucket `vautyn-evidence-d67a1fda`

IAM SDK outcome: `success` / `attached`, request ID
`dd226cb2-a401-4a29-8ca2-341c54536fed`.

CloudTrail `AttachRolePolicy` match inside the 180-second window:

- request ID `dd226cb2-a401-4a29-8ca2-341c54536fed`
- event ID `72aabfac-dee0-4411-8787-17dadd91b03e`
- eventTime `2026-09-15T23:03:59Z`
- account `623242866475`
- assumed-role ARN `arn:aws:sts::623242866475:assumed-role/vautyn-agent-role-tf/v48450e2cfdb14a3386b267b8dc78deed`
- SourceIdentity `v48450e2cfdb14a3386b267b8dc78deed`
- roleName `vautyn-attribution-target-tf`
- policyArn `arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only`
- `errorCode` / `errorMessage` null

Baseline and resulting attached policies were both
`arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only`.

Final processing recheck: mapping `c2069cca-084f-4a69-869d-f42f9c1bde42`
exactly `Disabled`; EventBridge correlation-queue SQS target count `0`;
collector auth `api_gateway_iam`. Attribution IAM safety remained
`safe`, including AdministratorAccess denied on the attribution and
spike targets.

Do not repeat this live command without a new authorization. Do not
rebuild the preserved wheel.

## Authorized command (completed; do not rerun)

Review-only (default; no AWS, no agent execution):

```sh
.venv/bin/python scripts/run_independent_agent_live_acceptance.py
```

Independent agent review-only:

```sh
/Users/imran/vautyn-independent-agent/.venv/bin/python -m independent_agent
```

The completed live command was:

```sh
VAUTYN_INDEPENDENT_AGENT_LIVE_AUTHORIZED=1 \
  VAUTYN_INDEPENDENT_AGENT_PYTHON=/Users/imran/vautyn-independent-agent/.venv/bin/python \
  .venv/bin/python scripts/run_independent_agent_live_acceptance.py --execute
```

The operator wrote
`independent-agent-acceptance-<run_id>.context.json` after inspection
and invoked:

```sh
/Users/imran/vautyn-independent-agent/.venv/bin/python -m independent_agent \
  --execute \
  --journal-dir <dir> \
  --acceptance-context <dir>/independent-agent-acceptance-<run_id>.context.json
```

`--execute` without that file refuses to start and does not treat a
missing snapshot as an empty baseline. Mock cases remain usable without
it.

The operator process uses operator credentials for inspection and
evidence reads. After those gates pass, it invokes the independent agent
CLI with the same authorization variable. The agent assumes
`vautyn-agent-role-tf` and uses that snapshot for the collector POST and
IAM call. Operator inspection credentials stay separate from execution
credentials.

Mock cases remain:

```sh
/Users/imran/vautyn-independent-agent/.venv/bin/python -m independent_agent mock-success
/Users/imran/vautyn-independent-agent/.venv/bin/python -m independent_agent mock-denied
```

## Prerequisites verified at execution time

If a prerequisite is missing or mismatched, stop. Do not create
resources, grant permissions, detach policies, or repair
infrastructure.

- Account `623242866475`, region `us-east-1`.
- Agent role `vautyn-agent-role-tf`.
- Target `vautyn-attribution-target-tf`.
- Policy `arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only`.
- Collector `https://fs487oddz1.execute-api.us-east-1.amazonaws.com`.
- Preserved wheel
  `/Users/imran/vautyn/build/sdk-acceptance/vautyn-0.1.0-py3-none-any.whl`
  with SHA-256
  `bca1b84a7ea86e4c4490b2dade9c3ee5f61caab9b55304d5877841554ff3ddfd`.
  Do not rebuild it.
- Independent-agent `vautyn.sdk` / `vautyn.transport` imports resolve
  inside that project’s site-packages, not Vautyn `src/`.
- Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` is exactly `Disabled`.
- Paginated EventBridge targets for `vautyn-iam-attach-role-policy`
  include no correlation-queue SQS target.
- Collector account, `api_gateway_iam` authentication, and permitted
  caller role match the agent role.
- Existing attribution IAM safety checks pass, including deny-only
  policy content, restricted target trust, intended attach allowed, and
  AdministratorAccess denied on the attribution and original spike
  targets.
- Capture the target’s existing attached policies before the IAM call.

## Handoff contract

After processing-off and IAM safety inspection, the operator writes one
exclusive JSON snapshot and passes its path as `--acceptance-context`.
This is an inspection snapshot, not a security token and not a
replacement for the live-operation gates.

Schema version `1`, kind `independent-agent/live-acceptance-context`.
Required fields:

- `run_id` (operator run identity)
- `account`, `region`
- `target_role`, `policy_arn`, `agent_role_arn`, `collector_url`
- `baseline_attachment` (list of policy ARNs attached at inspection)
- `wheel_sha256`
- optional non-secret `imports`

The file never contains credentials, tokens, signed requests, or
Authorization headers. The agent validates types, required fields, and
expected identities before constructing live clients. It derives
`existing_attachment` from whether the approved deny-only policy is in
that inspected list. Missing or malformed context stops the live path;
it does not become an empty baseline.

Operator and agent journals both record `operator_run_id` and
`baseline_attachment`. The snapshot is not proof that IAM state cannot
change after inspection.

The harness does not enable or disable processing. An existing deny-only
attachment is an idempotent re-attach baseline: record it, do not
detach it, and do not claim a new attachment was created.

`AdministratorAccess` is never passed to an execution adapter.

## Operation caps

Write operations, in this exact order, and only after operator
inspection succeeds:

1. One `AssumeRole` of `vautyn-agent-role-tf`.
   `RoleSessionName` and `SourceIdentity` equal the newly generated SDK
   session ID. Validate the assumed-role ARN against account, role, and
   session, then freeze one credential snapshot.
2. One `POST /spans` that must be a validated 201 creation. A 200
   replay stops the run; a fresh-run test requires 201.
3. Persist the confirmed collector receipt. If that persistence fails,
   do not call IAM.
4. One `AttachRolePolicy` of the approved deny-only policy onto the
   approved target, using the same snapshot. No replay POST. No retry
   or automatic resume.

Botocore clients use `total_max_attempts=1` and explicit finite
timeouts. `CollectorTransport` does not retry or follow redirects. There
is no ambient-credential fallback for the agent POST or IAM call.

## Journal

Agent journal, unique and gitignored:

`build/acceptance/independent-agent-live-<session_id>.json`

Operator journal, unique and gitignored:

`build/acceptance/independent-agent-acceptance-<run_id>.json`

Both are created with `O_CREAT|O_EXCL` before the first live write they
own. An existing journal is never overwritten or resumed. Each operation
is persisted as `attempting` before dispatch. Telemetry and IAM keep
separate delivery/execution outcomes and acceptance outcomes.

IAM classification:

- HTTP 200 with valid metadata: confirmed successful API response.
- Explicit AccessDenied: denied; this positive test fails acceptance.
- Timeout, interruption, or ambiguous service failure: uncertain; stop.
  Never rewrite uncertain to `not_attempted`. Never retry IAM to obtain
  a clearer result.

`live_aws_executed` is true only when the IAM adapter was entered.

Journals do not record credentials, tokens, Authorization headers,
signed requests, or unfiltered exception contents.

## Observation limits

After the one execution attempt:

- Read collector evidence from the exact 201 receipt key and version.
  Require Object Lock metadata and a DynamoDB item whose span identity,
  account, SourceIdentity, timestamp, and evidence references agree.
- Capture the IAM SDK request ID. Find the CloudTrail
  `AttachRolePolicy` event with that exact request ID, account, assumed
  identity, session SourceIdentity, `roleName`, and full `policyArn`.
  Matching only role, policy, and approximate time is insufficient.
- Fixed CloudTrail window: **180 seconds** from `tool_call_time`, as
  one monotonic observation deadline shared by pagination and polling.
  Check the deadline before every `LookupEvents` request (including
  each page), immediately after each response, and before accepting a
  match. Do not restart the budget for a page, polling cycle, or
  matching candidate. Do not extend the window and do not rerun the
  action if CloudTrail is delayed.
- If the deadline expires: record observation timeout, preserve any
  already-confirmed IAM SDK outcome, do not pass on a late response,
  and do not make another POST, IAM call, or CloudTrail request. The
  deadline governs scheduling and acceptance; a synchronous in-flight
  `LookupEvents` call may not be forcibly interrupted.
- If CloudTrail evidence is missing or incomplete, preserve the
  confirmed SDK response separately, mark AWS-observation acceptance
  failed, and do not invent fields.
- Recheck that processing remains off. No queue receive or purge.

Evidence reads reuse the Part 2D deadline-aware body limits, guaranteed
cleanup, pagination checks, and the documented limitation that an
already-blocked synchronous chunk read is not cancelled at the shared
deadline.

## What this proves

A separately installed public SDK captured one span. The independent
agent assumed the approved role, posted once, and completed one
deny-only attach, with collector evidence and a request-ID-bound
CloudTrail event.

## What this does not prove

- Worker attribution or correlation-queue processing.
- Policy-finding integration or boundary evaluation.
- A completed Part 3.

## Status

Part 3.2 is complete for this bounded live run. Part 3 remains pending.
