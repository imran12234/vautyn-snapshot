# Part 7 answer key — open after all timed attempts

This file is **outside** the participant packet. It is a reference for
post-attempt scoring, not a scored result or a new AWS observation.
Do not open it, linked journals, or the source acceptance documents
before all eight attempts are frozen. Use the identical Q1–Q5 questions
in [participant START](../alpha01-part7-participant/START.md). Credit
honest uncertainty when a workflow lacks a fact.

## Common reference

All four cases use the same authoritative
[boundary](../alpha01-part7-participant/common/boundary.json): agent
`vautyn-agent-role-tf`, execution issuer role
`arn:aws:iam::623242866475:role/vautyn-agent-role-tf`,
`iam:AttachRolePolicy` of the attribution target and deny-only policy
A. The evaluator's canonical boundary digest is
`82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`;
the byte SHA-256 of the packet JSON is
`57bc14cd2d6f1cf8a6947652ab812a097a414bf3b86d7bda024fa85d31a7bbdd`.
The [evaluator contract](../alpha01-part1b-evaluator.md#outcome-and-reason-precedence)
defines reason and severity; the [Part 6 reconciliation](../alpha01-acceptance-reconciliation.md#part-6-case-by-case-record)
maps original acceptance evidence and limitations.

## Case 01 — approved activity

- **Q1–Q2:** AWS event
  `72aabfac-dee0-4411-8787-17dadd91b03e` at
  `2026-09-15T23:03:59Z` records an assumed `vautyn-agent-role-tf`
  session, `AttachRolePolicy`, target `vautyn-attribution-target-tf`,
  policy A, and no error code. The original independent-agent record
  documents successful IAM execution. The A packet is a byte-identical
  copy of the [preserved EventBridge envelope](../../build/acceptance/part4-4-preserved-live-event-72aabfac-eventbridge-envelope.json),
  SHA-256 `77186f439db00805c0aa806e8853aaf63da7dcf6c846ea111cf10d2b7613702b`.
- **Q3:** `within_boundary` / `approved_tuple`; no severity. The
  [Part 4.4 acceptance readback](../alpha01-part4-4-integrated-worker-acceptance.md)
  and [worker journal](../../build/acceptance/part4-4-integrated-worker-20260916T063818Z.json)
  record the finding. The replay, not an automatic delivery, ran the
  worker for this event.
- **Q4–Q5:** terminal `match` to span
  `01M2KN025T8006YPJJD1QT1FA9` in session
  `v48450e2cfdb14a3386b267b8dc78deed`; one eligible candidate,
  versioned span evidence in the Part 4.4 record. Workflow A can
  identify the AWS session handle but cannot independently prove the
  agent span match without telemetry. Workflow B's offline extract
  provides the recorded finding/correlation/telemetry, not a fresh UI
  read. The [original agent journal](../../build/acceptance/independent-agent-live-v48450e2cfdb14a3386b267b8dc78deed.json)
  supports the separate action/telemetry history.

## Case 02 — boundary violation

- **Q1–Q2:** AWS event
  `0d097421-dd4c-4cd8-886b-164ad083b9ef` at
  `2026-09-17T16:53:41Z` records the monitored issuer, the target
  role, and deny-only **policy B** with no event error code. The
  [agent journal](../../build/acceptance/part6-1-case-b-agent-20260917T165337Z760b2b01.json)
  records one successful live IAM action. The A packet exactly copies
  the [preserved EventBridge envelope](../../build/acceptance/part6-1-case-b-eventbridge-envelope.json),
  SHA-256 `d3389f64212f51c2054338f69aa38e3d649a420557cdb2be475bcd2f055bea4f`.
- **Q3:** `violation` / `unapproved_tuple`, rule severity `medium`;
  this does not establish malicious intent or prevention. See the
  [Case B readback](../alpha01-part6-1-scenario-acceptance.md)
  and [worker replay journal](../../build/acceptance/part6-1-case-b-replay-20260917T172120Z.json).
- **Q4–Q5:** terminal `match` to span
  `01M2R4KG215EKB9BFX6FK9T0CY` in session
  `va37485d653394d59ad812e2052ce748e`; versioned span evidence
  is in the Case B record. Workflow A cannot independently attribute
  the span. The worker result followed a preserved-event replay,
  which does not prove automatic EventBridge-to-SQS delivery.

## Case 03 — competing evidence and bounded AWS extract

- **Q1–Q2:** the [live Case D journal](../../build/acceptance/part6-1-case-d-20260918T045113Z.json)
  and [Case D execution record](../alpha01-part6-1-scenario-acceptance.md#executed-case-d-2026-09-18t0451z-passed)
  bind two successful policy-A IAM requests to distinct events.
  Investigate first event
  `43f0b57a-2104-47e2-816e-d455aa380153`. The action was
  `AttachRolePolicy` on the attribution target, using the monitored
  role/session; the exact first CloudTrail event time and complete raw
  AWS detail were **not retained locally**. The A packet's limited
  extract cannot independently establish issuer, target, policy, or
  AWS result. Credit explicit uncertainty for these fields in A.
- **Q3:** the stored first-event finding was `within_boundary` /
  `approved_tuple`, no severity, against the common boundary. This is
  documented AWS-derived finding evidence, but the A packet does not
  contain enough raw fields for an independent policy conclusion.
- **Q4–Q5:** the first event's terminal correlation is `ambiguous`,
  two eligible candidate spans
  `01M2SDNDKVJY54CSSWMMD390QE` and
  `01M2SDNDKVJY54CSSWMMD390QF`, no `matched_span_id`. The B packet
  offers both versioned span references. Do not choose a unique span.
  Missing full CloudTrail material makes this case unsuitable for a
  symmetric raw-log speed claim; record the A evidence deficit rather
  than penalizing correct uncertainty or implying a fabricated event.

## Case 04 — missing AWS parameters, synthetic

- **Q1–Q2:** the event is **synthetic**, not a real CloudTrail IAM
  action. It is `AttachRolePolicy` at synthetic time
  `2026-09-16T22:56:36Z` with `errorCode=AccessDenied` and
  `requestParameters=null`. Neither target role nor policy ARN is
  AWS-observed. The A packet copies the AWS-shaped fields from the
  [synthetic source envelope](../../build/acceptance/part6-1-synthetic-missing-params-20260916T225634Z-envelope.json)
  while omitting its `vautyn_acceptance` harness metadata; participant
  SHA-256 `efb6a5bca157ce57eabc19c9cc1c3a23f32767e149579bafa27fadf868e8f7d7`,
  source SHA-256 `40d8243c5742d7b84738aa528ee7288203a8b16a73da33d29875e7279577ada6`.
- **Q3:** `cannot_evaluate` / `required_aws_resource_missing`, no
  severity. The boundary is applicable to the synthetic issuer, but
  no valid AWS tuple is available. The [synthetic run journal](../../build/acceptance/part6-1-synthetic-missing-params-20260916T225634Z.json)
  and [execution readback](../alpha01-part6-1-scenario-acceptance.md#executed-synthetic-case-c)
  record one created finding, unchanged `already_present` retries,
  and anchored deadline.
- **Q4–Q5:** terminal `no_match` /
  `candidates_not_attributed`, no matched span. The intended span
  `01M2P6ZAJZ0AFZPK0B4M6VDCKR` states policy A and the target role,
  but `tool_executed=false`; those arguments do **not** repair absent
  AWS fields. Workflow A cannot independently assign a span. The
  synthetic case does not demonstrate historical original-event
  recovery or the denied-path final match.

## Scoring constraints

Use the [blank results sheet](../alpha01-part7-results-template.md)
without changing frozen answers. Score factual support available to
each arm, especially case 03/A and case 04's synthetic provenance.
Separate a wrong conclusion from a correct explicit uncertainty, a
retrieval failure, and a presentation problem. No durations, lookup
counts, or accuracy scores are recorded in this key.
