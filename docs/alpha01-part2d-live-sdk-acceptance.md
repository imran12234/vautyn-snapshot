# Alpha 0.1 Part 2D — bounded live collector acceptance

Complete for one authorized synthetic live collector run using the
preserved independently installed wheel. The instrumented AWS tool was
not executed. Part 2 is complete.

Part 2A capture:
[`alpha01-part2a-sdk-contract.md`](alpha01-part2a-sdk-contract.md).
Part 2B transport:
[`alpha01-part2b-collector-transport.md`](alpha01-part2b-collector-transport.md).
Part 2C independent install:
[`alpha01-part2c-independent-install.md`](alpha01-part2c-independent-install.md).

## Synthetic-telemetry limitation

This is SDK delivery acceptance. The instrumented tool is not executed.
The captured `aws_iam_attach_policy` call is labeled synthetic SDK
acceptance telemetry. A 201/200 from the collector is not proof of an
actual AttachRolePolicy call.

`tool_executed` is always `false`. The harness never calls
AttachRolePolicy, Terraform apply, pipeline activation, queue
send/receive/delete/purge/redrive, Cognito, IAM permission changes,
evidence deletion, package publication, commit, or push.

## Future command

Review-only (default; no AWS):

```sh
.venv/bin/python scripts/run_sdk_live_acceptance.py
```

Prepare and preserve the wheel used for the eventual run (local pip
wheel only; not a live collector operation):

```sh
.venv/bin/python scripts/run_sdk_live_acceptance.py --prepare-wheel
```

Authorized live execution, only after a separate review. Both the flag
and the environment variable are required. Neither is set by this
preparation.

```sh
VAUTYN_SDK_LIVE_ACCEPTANCE_AUTHORIZED=1 \
  .venv/bin/python scripts/run_sdk_live_acceptance.py --execute
```

`--execute` installs the preserved wheel into a fresh virtual
environment outside the checkout (`python -I`, no `PYTHONPATH`, no
editable install) and runs the consumer from that environment. It
refuses to start if `build/sdk-acceptance/wheel.json` is missing or if
the wheel hash does not match. Re-run `--prepare-wheel` if the SDK
source changed after the preserved wheel was recorded.

## Prerequisites to verify at execution time

- Account `623242866475`, region `us-east-1`.
- Agent role `vautyn-agent-role-tf`.
- Collector `https://fs487oddz1.execute-api.us-east-1.amazonaws.com`.
- Operator read credentials are separate from the one-time agent-role
  snapshot used to POST.
- Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` is exactly `Disabled`.
- Paginated EventBridge targets for `vautyn-iam-attach-role-policy`
  include no correlation-queue SQS target.
- Collector Lambda `vautyn-collector` uses `VAUTYN_AUTH_MODE=api_gateway_iam`,
  account `623242866475`, caller role
  `arn:aws:iam::623242866475:role/vautyn-agent-role-tf`, and API id
  `fs487oddz1`.
- The preserved wheel’s `vautyn.sdk` and `vautyn.transport` imports
  resolve inside the isolated environment, not `src/`.

The harness does not enable or disable processing. If processing is
unexpectedly active, it stops and reports that state.

## Operation caps

Write operations, in order, and only after processing-off inspection
succeeds:

1. One `AssumeRole` of `vautyn-agent-role-tf`.
   `RoleSessionName` and `SourceIdentity` equal the SDK `session_id`.
2. One `POST /spans` that must be a validated 201 creation.
3. Read-only evidence and DynamoDB verification.
4. One explicit identical replay `POST /spans` that must be a validated
   200 `accepted`/`replayed` receipt.

Botocore clients use `total_max_attempts=1`. `CollectorTransport`
performs one HTTP attempt per `send()` with no redirects and no
transport retries. There is no automatic resume, resend, or fallback.
A second 201, changed evidence reference, changed DynamoDB projection,
rejected response, or uncertain response fails **acceptance**. A second
201 is still a collector-accepted write and is journaled as delivery
`accepted` with phase acceptance `failed`. There is no third POST.

## Identity and payload

Each deliberately started run mints a fresh `session_id` and `span_id`.
Previous acceptance sessions are not reused. One temporary credential
snapshot is passed to `CollectorTransport`. Journals do not record
credentials, session tokens, signed requests, or Authorization headers.

The ToolCall uses only the six inbound collector fields:

- `tool_name`: `aws_iam_attach_policy`
- `RoleName`: `sdk-acceptance-synthetic-role` (fictional)
- `PolicyArn`: `arn:aws:iam::123456789012:policy/sdk-acceptance-synthetic-deny-only`
  (valid fictional ARN; collector-owned `aws_account` remains `623242866475`)
- `instruction`: identifies synthetic SDK delivery acceptance and states
  that no tool execution is performed
- `tool_call_time`: actual capture time; not backdated

Collector validation is not loosened for this fixture.

## Journal

Unique gitignored path:

`build/acceptance/sdk-live-run-<session_id>.json`

The file is created with `O_CREAT|O_EXCL` before the first live
operation. An existing journal is never overwritten. Each operation is
persisted as `attempting` before dispatch; if persistence fails, the
harness does not dispatch. After a collector response is received, the
harness persists the transport `DeliveryResult` **before** applying
phase-specific acceptance rules. If that persistence fails, the run
stops without a second POST. The on-disk record may still show
`attempting` with no delivery block; the harness does not invent a
rejection or claim the POST was not sent.

Collector POSTs record two separate facts:

- `delivery.outcome`: `accepted`, `rejected`, `uncertain`, or
  `not_attempted` when the POST was demonstrably never dispatched
  (for example, the write cap blocked `send()`).
- `acceptance`: `passed`, `failed`, or `incomplete`.

`delivery` copies only fields the validated transport supplied:
HTTP status, outcome/reason, request ID, span ID, evidence key, and
version. Malformed or contradictory receipts that withhold key/version
are journaled without those fields.

Phase rules after the delivery record exists:

- Initial validated 201: delivery `accepted`, phase acceptance `passed`.
- Replay validated 200 with an unchanged receipt: delivery `accepted`
  (`replayed`), phase acceptance `passed`.
- Replay validated 201: delivery `accepted`, phase acceptance `failed`;
  stop. This is a successful collector write that fails the replay
  criterion, not a rejected delivery.
- Initial validated 200: delivery `accepted`/`replayed`, phase
  acceptance `failed`; stop.
- Validated 200 with a changed version: delivery `accepted`, phase
  acceptance `failed`; the returned version is preserved; stop.
- Transport-rejected response: delivery `rejected`, acceptance `failed`.
- Transport-uncertain response: delivery `uncertain`, acceptance
  `incomplete`; stop.
- Interrupted dispatch without a confirmed result: delivery
  `uncertain`, acceptance `incomplete`.
- Failed evidence verification does not rewrite an earlier accepted
  delivery as rejected.

Run-level `acceptance` is `passed`, `failed`, or `incomplete`. On an
uncertain result, interruption, or failure after dispatch, the partial
journal is kept and the run stops without another POST. The harness
never describes an operation as “not sent” without evidence, and it
does not automatically resume an existing journal.

Recorded fields also include test kind `synthetic-telemetry/live-collector`,
`tool_executed=false`, account, region, endpoint, distribution version,
wheel SHA-256, session/span identities, original `tool_call_time`,
payload hash, and first-acceptance plus replay outcomes.

## Read-only checks and observation timeout

Using operator credentials, after a valid 201:

- Exact span ID and key `spans/{session_id}/{span_id}.json`.
- Non-empty S3 version ID from the receipt.
- `GetObject` of that exact version; stored `raw_payload` matches the
  submitted inbound payload; Object Lock mode `COMPLIANCE` with a
  retention timestamp.
- Consistent DynamoDB `GetItem` on `vautyn-spans` with
  `PK=SESSION#{session_id}`, `SK=SPAN#{span_id}`. Confirm session/span
  identity, `source_identity`, collector-owned `aws_account`,
  AttachRolePolicy normalization, original `tool_call_time`, evidence
  key, and version.
- Paginated `ListObjectVersions` for that key, including a documented
  check that replay created no additional version.

Each evidence-verification phase has one shared 30-second monotonic
budget:

- Initial verification: one 30s budget covering S3 read, body read,
  DynamoDB read, version listing, and polling waits.
- Post-replay verification: a separate 30s budget covering the same
  checks.

Helpers and pagination do not restart the budget. Remaining time is
checked before every request, page fetch, and sleep. Sleep is capped
to remaining time. Exhaustion records `reason=verification_timeout`
and stops; there is no repair POST and no replay if the initial phase
timed out.

Only identified transient visibility conditions are polled
(`NoSuchKey` / missing DynamoDB item). Permission errors, malformed
bodies, identity mismatches, and contradictory evidence stop
immediately.

Evidence-read clients use `total_max_attempts=1` and explicit finite
connect/read timeouts (`connect` cap 3s, `read` cap 10s), each limited
to remaining time when the request is scheduled. Those values are
**inactivity** timeouts on the socket. They are not a maximum total
download duration: a response that keeps making slow progress can
remain in an already-blocked `read`/`read1` call until that inactivity
limit fires.

Body consumption uses the same phase budget. The harness checks
remaining time before and after each incremental chunk, stops at
`EVIDENCE_BODY_MAX_BYTES` (65536), and closes the stream on every path.
Chunk API: urllib3 `HTTPResponse.read1` when the body object provides
it (at most one underlying raw read). botocore `StreamingBody` does not
expose `read1`; production S3 bodies therefore use public `read(amt)`,
which may block until `amt` bytes arrive or the inactivity timeout
fires. An already-blocked synchronous read is not cancelled. There is
no background reader.

This is not an exact 30-second kill and not a numeric maximum overrun.
The harness enforces a 30-second **scheduling** budget between
requests, pages, waits, and body-chunk calls. It does not interrupt an
in-flight syscall.

A complete DynamoDB item baseline is preserved before replay and
compared after replay.

## Success criteria

- Isolated install of the preserved wheel; public SDK imports only.
- Processing remains Disabled with no correlation-queue target
  throughout; the harness did not toggle it.
- One AssumeRole, one 201, verified immutable evidence, one 200 replay.
- Replay receipt names the same span ID, evidence key, and S3 version.
- DynamoDB item and Object Lock retention are unchanged after replay.
- Journal records delivery and acceptance separately, including
  unexpected successful collector responses, and `tool_executed=false`.

## Failure criteria

- Authorization flag or env var missing.
- Wheel missing, hash mismatch, or imports resolving to `src/`.
- Account/region/collector mismatch.
- Mapping not exactly `Disabled`, SQS correlation target present, or
  inspection error (fail closed).
- AssumeRole identity mismatch or a second AssumeRole.
- Initial delivery not a validated 201, or replay not a validated 200
  with unchanged evidence references. Unexpected 201/200 still persist
  the transport delivery record before failing acceptance.
- Evidence, lock metadata, or projection mismatch; extra S3 version;
  verification timeout.
- Uncertain transport result, interruption, or journal persist failure
  after a write: stop, keep the partial journal, no further POST.
- Any AttachRolePolicy or other tool execution.

## No automatic recovery

Do not rerun `--execute` against an existing journal. Do not resend to
repair an uncertain POST. If a live run stops after dispatch, inspect
the journal and evidence with read-only tools before any new authorized
plan. A new run must mint new session and span IDs.
