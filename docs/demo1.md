# Demo 1 — evidence, walkthrough, and master-plan reconciliation

Date: 12 September 2026 (evidence from 11–12 September).
Account `623242866475` / `us-east-1`. Processing is **Disabled**. Collector
ingress remains deployed. Hosted investigator UI is applied; the
three-minute walkthrough uses that page for live DynamoDB reads.
This document does not authorize apply, activation, receives,
deletions, policy changes, commits, or pushes.

Cleanup actions for later review:
[`docs/demo1-cleanup-plan.md`](demo1-cleanup-plan.md).
Live procedure history:
[`docs/milestone23-acceptance.md`](milestone23-acceptance.md).
Denied-path investigation (review only):
[`denied-path-investigation.md`](denied-path-investigation.md).
Design-partner proposal (no outreach):
[`design-partner-pilot.md`](design-partner-pilot.md).

## Consolidated acceptance evidence

| Scenario | Result | What it is |
| --- | --- | --- |
| Live positive attribution | **Passed** | Successful attach of the deny-only policy; CloudTrail named role and policy; terminal `match` |
| Live competing-call / ambiguity | **Passed** | Two deny-only re-attaches; two CloudTrail events; both terminal `ambiguous` with no `matched_span_id` |
| Duplicate delivery | **Passed** | Replay of that same event; `already_final`; complete correlation unchanged |
| Delayed telemetry | **Passed** | **synthetic-event / live-collector**; first `no_candidates` retry, then live POST, then `match` |
| Terminal no-candidates | **Passed** | Synthetic event, no span POST, terminal `no_match` / `no_candidates` |
| DLQ isolation / recovery | **Functionally passed** | Interrupted first run plus recovery; both DLQ bodies identified; overlap and receive-cap deviation preserved |
| Original denied Scenario 1 | **Required match failed** | Collector 201, AccessDenied, fail-closed `no_match`; missing-evidence rejection worked correctly |

Do not relabel the denied Scenario 1 run as a match. Do not describe the
DLQ as empty.

### Live positive attribution (demo walkthrough source)

| Field | Value |
| --- | --- |
| Session | `v6275e6533ee24722955c7e185bd11a06` |
| Span | `01M27G17HS8TB9GWX03BT7ETA8` |
| Collector | 201 |
| Attach | `vautyn-attribution-deny-only` on `vautyn-attribution-target-tf` only |
| CloudTrail `eventID` | `ba924586-edb6-41d5-9c80-ae534cd3fe3f` |
| Envelope id | `586d6df6-3e6f-52d7-b097-7b36d71c1a9c` |
| `eventTime` | `2026-09-11T05:46:21Z` |
| Terminal | `status=match`, `finalization_reason=match` |
| Score | `99.9291143111111` (eligible candidate; policy version 2) |
| `matched_span_id` | `01M27G17HS8TB9GWX03BT7ETA8` |
| `first_received_at` | `2026-09-11T05:46:23.318000Z` |
| `retry_deadline` | `2026-09-11T06:01:23.318000Z` |
| `correlated_at` | `2026-09-11T05:46:44.481947Z` |
| `receive_count` | `1` |
| S3 | `spans/v6275e6533ee24722955c7e185bd11a06/01M27G17HS8TB9GWX03BT7ETA8.json` version `wronKpnbhFhXTmoFp1OWCp21Zj6PukCN`, Object Lock COMPLIANCE |
| Baseline | `tests/fixtures/positive_attribution_correlation_baseline.json` |
| Probe envelope | `build/acceptance/positive-attribution-eventbridge-envelope.json` (gitignored; SHA-256 of the 1711-byte body `45a46bfd6795abd2e3dd18f02e1af9e594d6b17b2d05692ad3a7df111fad8ac3`) |

### Live competing-call / ambiguity

| Field | Value |
| --- | --- |
| Session | `v8cc00d1ab7dd4f119b6ebf48ac53e646` |
| Spans | `01M2A5V15GSHN1W6X5W36DXY22`, `01M2A5V15GSHN1W6X5W36DXY23` |
| Collector | two 201s before either attach |
| Attach | two deny-only re-attaches on `vautyn-attribution-target-tf` |
| CloudTrail `eventID`s | `ad23ab3b-b82b-4869-9db7-74d6500f0836`, `bf18ddd2-33fa-47cf-b9cd-78503dcdc31c` |
| SDK request IDs | `b8e59ff4-e24d-4f38-9bb6-44b326163abf`, `76282a00-17ea-40ed-bf81-e13405317d9b` |
| Terminal | both `status=ambiguous`, `finalization_reason=ambiguous`, no `matched_span_id` |
| Eligible scores | `99.98688528888889` and `99.91559664444445` |
| Journal | `build/acceptance/competing-call-run-v8cc00d1ab7dd4f119b6ebf48ac53e646.json` |
| Local fixture | sanitized catalog entry for the same session ID (fixture account `123456789012`) |

Both expected spans were eligible. The margin is far inside the existing
ambiguity rule (`match_threshold=60`, `ambiguity_margin=10`). IAM
accepted the idempotent re-attaches. Vautyn did not force a winner.

### Duplicate delivery

| Field | Value |
| --- | --- |
| MessageId | `6aaddf91-ca22-4b0a-9c43-1949e9f4d513` |
| Sent | `2026-09-11T06:03:10.569417Z` |
| Worker | `already_final` for eventID `ba924586-edb6-41d5-9c80-ae534cd3fe3f` |
| Correlation | complete item equal to the baseline, including original timestamps and `receive_count=1` |

### Delayed telemetry (synthetic-event / live-collector)

This is **not** another real CloudTrail attribution test.

| Field | Value |
| --- | --- |
| MessageId | `1c9ecea7-6919-4121-9495-88b31c77d1f4` |
| eventID | `a281e2b3-af09-56ac-bab0-41eaf6913f1a` |
| Session | `vsyntheticdelayedtelemetry00000001` |
| Span | `01M27HCMP0VP7GNRAPQJMJN5RE` |
| First outcome | `attribution_retry` / `no_candidates` at `receive_count=1` |
| Derived `first_received_at` | `2026-09-11T06:21:53.367000Z` |
| Captured `retry_deadline` | `2026-09-11T06:36:53.367000Z` |
| Collector after that retry | 201; S3 version `LvYjZhlra1WeFE4OiCWrS14k9wYM5SOL` |
| Terminal | `match` at `receive_count=2`; retry clock unchanged |

### Terminal no-candidates

| Field | Value |
| --- | --- |
| MessageId | `fddbf29c-a387-461c-8a3e-a210ba9dfc12` |
| eventID | `5e283752-f446-574a-8a63-1f40d2e30e44` |
| Session | `vsyntheticterminalnocand000000001` |
| Span POST | never |
| Derived `first_received_at` | `2026-09-11T15:56:33.512000Z` |
| Captured `retry_deadline` | `2026-09-11T16:11:33.512000Z` |
| Terminal | `no_match` / `no_candidates` at `receive_count=6`; no `matched_span_id`; empty candidates |

### Original denied Scenario 1 (required match remains failed)

| Field | Value |
| --- | --- |
| Session | `v3e7e83aec4da47cc8f7856f3f961628d` |
| Span | `01M27DRKHXWS5GXMPZMK8FSRST` |
| Collector | 201; S3 version `d9fpc_epvThSCcgUgn8QHQLem6_dsP0h` |
| AWS | AccessDenied attaching AdministratorAccess to `vautyn-spike-target-tf` |
| CloudTrail `eventID` | `b0dbaad7-ac41-4115-afa7-33089e2871ae` |
| CloudTrail `requestParameters` | `null` |
| Terminal | `no_match` / `candidates_not_attributed` |
| Candidate | exact span, `eligible=false`, `eligibility_reason=event_resource_unavailable` |
| Sanitized fixture | `tests/fixtures/cloudtrail_attach_role_policy_request_parameters_null.json` |

The missing-evidence rejection is correct: Stage 2 must not invent a role
or policy that CloudTrail omitted. That is not a Scenario 1 match. The
original requirement is unchanged and still open.

### DLQ isolation / recovery (preserve overlap and receive-cap deviation)

Interrupted first observation (16:53Z authorized pair; 16:30Z overlap;
mapping Disabled at 17:10Z). Recovery processed leftover
`446d8b0b-9800-47fd-b3d0-868103183668` through receive count 10 with no
SendMessage. Identities:
`tests/fixtures/dlq_isolation_interrupted_runs.json` and
`tests/fixtures/dlq_recovery_identified_messages.json`.

| MessageId | Role | Body |
| --- | --- | --- |
| `446d8b0b-9800-47fd-b3d0-868103183668` | recovered authorized malformed | exact 388-byte fixture, MD5 `027234256f798f31d187ac61c0a1dc1f`, token `VAUTYN-SYNTHETIC-DLQ-MALFORMED-298cb54a` |
| `ad9eefef-c9ec-4a79-93e7-0906962d827e` | overlapping 16:30Z malformed | same body, token, and MD5 |

Final counts after identification: source `0/0/0`, DLQ **`2/0/0`**.
Neither message was deleted. The DLQ is not empty.

**Receive-cap deviation:** two DLQ-only `ReceiveMessage` calls were
authorized (`AWS_MAX_ATTEMPTS=1`, `VisibilityTimeout=0`). Three
occurred: one diagnostic CLI capture whose local JSON parse failed, then
two prepared identification calls. The first identification call
returned two payloads of one MessageId; the second produced the other
distinct id. No source-queue receive, no fourth call, no delete, purge,
or redrive.

Worker logs omit SQS bodies. Token identification required those DLQ
receives. Overlapping valid replay `1ffcdb1b-6fbd-4b82-be5e-3481e97d118a`
and authorized valid replay `519f13da-0c4c-4fe7-adbd-a2fb6ae98d6c` both
left the positive-attribution baseline unchanged.

## Three-minute demo walkthrough

Open the local timeline (`http://127.0.0.1:4173/` after
`scripts/run_milestone3_local.py`). Local primary demos are **sanitized
projections**; hosted CloudFront reads of the same session IDs are
**live DynamoDB evidence**. The question is: **which agent tool call
explains an independently observed AWS action?** Vautyn answers with
attribution and investigation evidence. It does not sit in the IAM deny
path and does not claim to have prevented the action.

1. **Positive match, about 60 seconds.** Load **Live positive
   attribution** (`v6275e6533ee24722955c7e185bd11a06`). The overview
   counts loaded records only; it is not a session-level verdict. The
   agent card shows the reported attach of the deny-only policy. The AWS
   observation shows CloudTrail `ba924586-edb6-41d5-9c80-ae534cd3fe3f`.
   Vautyn concluded **Terminal match** because one eligible candidate met
   the selection rules and the record stores `matched_span_id`. The
   displayed score is rounded; the stored decimal remains in technical
   details. Role and policy on the agent card are derived from telemetry,
   not copied into the AWS facts.
2. **Competing calls, about 60 seconds.** Load **Live competing-call
   ambiguity** (`v8cc00d1ab7dd4f119b6ebf48ac53e646`). Two tool calls and
   two CloudTrail events are too close to distinguish. Each correlation
   is **Terminal ambiguous** with both spans eligible and no
   `matched_span_id`. Do not draw a winner. Scores near 99.99 and 99.92
   are attribution scores, not probabilities.
3. **Denied action, about 45 seconds.** Load **Denied Scenario 1**
   (`v3e7e83aec4da47cc8f7856f3f961628d`). IAM returned `AccessDenied`
   attaching AdministratorAccess. CloudTrail omitted
   `requestParameters`. Vautyn stored `no_match` /
   `candidates_not_attributed` / `event_resource_unavailable`. The
   original denied-path **match** requirement remains unresolved. This is
   not a pass, a blocked attack, or a successful attribution. It is also
   not the same outcome as `no_candidates`.
4. **Close, about 15 seconds.** Proven capabilities: evidence-first
   ingest, independent CloudTrail facts, fail-closed missing evidence,
   and an explicit ambiguous outcome. Remaining limitations: the original
   denied-path match is still open; hosted investigator sign-in is
   required for the CloudFront page; local fixtures sanitize the account
   number.

Arbitrary session lookup remains available for any other session ID.

## Demonstrated capabilities

- Evidence-first ingest with IAM-authenticated collector, S3 version
  binding, and Object Lock.
- EventBridge delivery of AttachRolePolicy into the processing queue when
  the pipeline is explicitly enabled.
- Stage 1 session lookup via `SourceIdentity` / GSI1.
- Stage 2 role **and** full policy ARN agreement; ineligible candidates
  cannot win.
- First-write-wins terminal correlation; duplicate delivery acknowledges
  `already_final`.
- Trusted SQS first-receive clock and a 15-minute retry horizon that is
  not extended by receive count.
- Delayed telemetry recovery after a `no_candidates` retry (synthetic
  event, live collector).
- Terminal `no_candidates` when no span arrives by the deadline.
- Fail-closed `event_resource_unavailable` when CloudTrail omits role or
  policy (denied Scenario 1).
- Malformed bodies retry until `maxReceiveCount=10` and redrive to the
  processing DLQ without becoming `no_match` or mutating an existing
  match.

## Known limitations

- **Original Scenario 1 match is not passed.** A denied
  `AttachRolePolicy` of AdministratorAccess did not produce a final
  `match`. CloudTrail omitted `requestParameters` on that path.
- **Hosted investigator sign-in is required for CloudFront.** The
  hosted page does not load a session until an investigator user
  exists. Do not create additional users unless separately authorized.
- **Positive attribution used a successful attach.** The master-plan
  happy path is a *denied* attach in the timeline. The live `match` used
  a scoped deny-only policy so CloudTrail would populate role and policy.
  Successful attachment is not Scenario 1 acceptance.
- **Delayed telemetry used a synthetic EventBridge body.** The collector
  POST was live. It does not prove delayed delivery of a real CloudTrail
  denial.
- **DLQ isolation was not a clean first-pass.** An overlapping 16:30Z
  send and an early mapping disable interrupted the 40-minute observation.
  Recovery completed redrive and identification. Three DLQ receives
  occurred against a two-receive authorization.
- **`demo_shared` concurrency.** The worker is unreserved. Shared account
  capacity is not guaranteed. Reserved-mode quota remains unresolved.
- **Visibility is 210 seconds**, not the plan's original 60-second
  starting point. `maxReceiveCount` is 10. The application horizon is
  still 15 minutes.
- **Collector is demo-scoped.** Caller-to-session binding uses API
  Gateway IAM and the configured agent role in this disposable account.
  It is not enterprise tenant isolation.
- **One-day Object Lock default** is for disposable demonstration only.
- **Ambiguity / competing calls** now have live evidence
  (`v8cc00d1ab7dd4f119b6ebf48ac53e646`). The local timeline uses a
  labeled sanitized fixture of that session. Policy-contradiction
  still also has regression tests.
- **No 90-second recorded walkthrough** and no public-release hygiene
  pass (Milestone 4).

## Master-plan checklist (original wording, current evidence)

Source: `docs/Vautyn Updated Delivery Plan.docx` and
`docs/Vautyn Updated Delivery Plan Checked.docx`, updated 9 September
2026. This table does not rewrite those requirements.

### Release commitment

Original: one agent session attempts `iam:AttachRolePolicy` and receives
**AccessDenied**; the deployed pipeline produces **exactly one final
correlation** for that CloudTrail event; a **read-only timeline**
displays instruction, tool call, AWS outcome, score, and ambiguity
status.

| Clause | Status |
| --- | --- |
| Denied AttachRolePolicy session existed | Evidenced (11 September denied run) |
| Pipeline produced a final correlation for that event | Evidenced (`no_match` / `candidates_not_attributed`) |
| That correlation is a match naming span, role, and policy | **Not passed** |
| Read-only timeline | **Local UI delivered**; hosted CloudFront still needs investigator sign-in and a later UI deploy |

The release commitment is therefore **not met**. The later positive
`match` is a different, successful-attach scenario.

### Milestone 2 exit

Original: a simulator **denial** automatically creates one correlation
record; replaying the same event creates no second record; delayed
telemetry is recovered; exhausted retries and malformed events have
explicit outcomes.

| Clause | Status |
| --- | --- |
| Denial creates one correlation record | Yes; it is fail-closed `no_match`, not a match |
| Replay creates no second record | Evidenced on the **positive** event (`already_final`), not by replaying the denied event |
| Delayed telemetry recovered | Passed as synthetic-event / live-collector |
| Exhausted retries explicit | Passed (`no_candidates`) |
| Malformed events explicit | Functionally passed via interrupted isolation + recovery; DLQ retains two messages |

### Mandatory acceptance scenarios

| Original scenario | Status vs original wording |
| --- | --- |
| Happy path: one **denied** AttachRolePolicy appears in the **timeline** with the correct span and evidence reference | **Remaining.** No timeline. Denied path has evidence but no match. |
| Competing calls: different policies on the same role do not falsely match; indistinguishable calls produce ambiguity | **Live indistinguishable-call ambiguity passed.** Distinct-policy contradiction remains covered by regression tests, not this live pair. |
| Delivery disorder: a missing span becomes visible later; out-of-order events and allowed negative clock skew | **Partially evidenced.** Delayed span after `no_candidates` retry passed. Broader out-of-order / skew cases were not a live demo. |
| Idempotency: repeated event delivery produces one final correlation; changed content under the same span identity is rejected | **Partially evidenced.** Duplicate event delivery passed live. Span-identity 409 is unit-tested, not this live demo. |
| Failure handling: exhausted attribution retries produce a terminal outcome; malformed messages and infrastructure failures are observable and recoverable through the defined queue handling | **Mostly evidenced** (terminal `no_candidates`; malformed redrive). Infrastructure-failure recovery was not a separate live scenario. DLQ identification exceeded the two-receive grant. |
| Evidence and deployment: every accepted span references an existing S3 version; valid transient failures preserve evidence; a fresh deployment reproduces the demonstration | **Partially evidenced.** Live 201s bound S3 versions. Transient-failure preservation is in unit tests. Reproduction still depends on disposable AWS state and gitignored envelopes. |

### Milestones 3 and 4

Milestone 3 session reads and a local React timeline are implemented,
including a session overview and the three-minute demo navigation.
Investigator hosting exists in account `623242866475`, but the polished
UI in this change is **local only** until a later authorized rebuild and
deploy. Still required by the original plan: investigator sign-in for
the hosted page, the denied-path Scenario 1 **match**, a recorded
walkthrough, and a public-release content review. Demo 1 documentation
is operator evidence, not Milestone 4 publication.

### Remaining original requirement (explicit)

**Scenario 1, as originally required, remains failed:** a denied
`AttachRolePolicy` of AdministratorAccess must produce a final **match**
that names the session, span, role, and policy, then appear on a
read-only timeline. CloudTrail omitted `requestParameters` on the live
denied event. Missing-evidence rejection worked. The gates were not
weakened. That original match is still the open requirement. The
positive-attribution `match` does not replace it.

The hosted Milestone 3 timeline displays the denied `no_match` without
relabeling it as a match. See [`milestone3.md`](milestone3.md). That UI
does not close the denied-path requirement. A bounded investigation
into additional AWS-authored fields is in
[`denied-path-investigation.md`](denied-path-investigation.md). It is
not a master-plan change until reviewed.
