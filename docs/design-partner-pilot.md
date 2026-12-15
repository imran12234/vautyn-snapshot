# Design-partner pilot (proposed)

Date: 12 September 2026.
Status: **proposal only.** No partner is qualified. No external
account, user, or integration exists. This document does not
authorize outreach, spending, deployment, processing, AWS mutations,
or a public release.

Processing in the operator disposable account remains **Disabled**.
Keep it Disabled. Do not reuse account `623242866475` for partner
data.

Vautyn attributes observed activity. It does not prevent attacks,
guarantee a unique match, or independently validate agent telemetry.

Discovery guide: [`customer-discovery.md`](customer-discovery.md).
Denied-path honesty: [`denied-path-investigation.md`](denied-path-investigation.md).
Demonstrated evidence: [`demo1.md`](demo1.md).

## One bounded pilot

Propose **one** external team, **one** controlled non-production AWS
account that is not the current disposable demo account, **one**
real agent integration, and **one** supported action.

| Item | Proposed value | Status |
| --- | --- | --- |
| Partner | One team qualified from discovery (hypothesis A or B) | Unknown; no conversations yet |
| Account | Partner-owned or Vautyn-owned **non-production** account, dedicated stack | Unknown |
| Agent | One existing agent or runner the partner already operates | Unknown |
| Action | `iam:AttachRolePolicy` only | Fixed for v1 |
| Attach target | One pre-created, non-assumable role | Proposed |
| Attachable policy | One customer-managed **deny-only** policy; no extra access | Proposed |
| Duration | **14 calendar days** of enabled processing, then **7 days** of review and shutdown | Proposed |
| Destructive demo | None | Required |
| Privilege-escalating demo | None. No AdministratorAccess. No wildcard attach. | Required |

The partner’s agent may attach only that deny-only policy to that
target role. Successful attachment is allowed so CloudTrail can
populate `requestParameters`. That is the demonstrated `match` path.
It is not the original denied Scenario 1 match.

If the partner cannot emit `AttachRolePolicy` from a real agent,
they are not qualified. Do not invent a second action to win the
pilot.

### Synthetic tests versus real activity

Label every session before anyone reads a score.

- **Synthetic:** operator or partner harness, simulator, or replay
  envelopes. Useful for setup checks. Not pilot success evidence.
- **Real:** the partner’s actual agent session in the pilot account,
  emitting telemetry before the AWS call, using the agreed role and
  policy only.

Do not mix unlabeled synthetic events into “investigator usefulness”
counts. Delayed-telemetry and terminal `no_candidates` fixtures in
the current demo account are synthetic and stay there.

## Investigator access

Proposed access model for this single-account pilot:

1. Operator creates investigator users with Cognito
   `admin-create-user` only. Self-signup stays disabled.
2. Partner names at most **three** investigators. Unknown until
   they name them.
3. Users sign in through the hosted CloudFront page in **that**
   account. Temporary STS credentials assume the investigator role
   and call `GET /sessions/{session_id}/events` only.
4. Agent credentials cannot read sessions. Investigator credentials
   cannot `POST /spans`.
5. Knowledge of a session ID is not a grant today; any
   investigator in the pool can read any session in that account.
   That is acceptable only because the account contains solely
   that partner’s pilot data.

Do not share the operator’s existing Cognito user, CloudFront URL,
or disposable-account sessions with a partner.

MFA is currently **off** in Terraform. Treat that as a must-fix
before external access (see readiness).

## Tenant isolation

v1 is one AWS account, one collector caller role, one spans table,
one evidence bucket. `VAUTYN_AWS_ACCOUNT` is the deployment
account. Session reads drop foreign-account items and then look
empty.

There is no productized multi-tenant boundary. Isolation for this
pilot is **account isolation**: a dedicated non-production account
and a dedicated stack. Do not write partner spans into
`623242866475`.

EventBridge, if later enabled in the pilot account, delivers every
matching `AttachRolePolicy` in that account. Keep the account free
of unrelated attaches.

## Evidence retention

Evidence uses S3 Object Lock **COMPLIANCE**. Retention can be
increased and cannot be decreased. The Terraform default is **1
day** (`evidence_retention_days`), which is a disposable-demo
value.

Before the first partner span is written, agree a retention period
and set it in that account’s stack. Proposed target: **30 days**
from first ingest, covering the 14-day run plus review.
**Unknown** until the partner’s policy is stated.

DynamoDB has point-in-time recovery; it is not Object Lock.
Worker, collector, and investigator logs retain **14 days**. The
processing queue retains 4 days; the DLQ retains 14 days. Those
windows are shorter than a 30-day evidence hold and must be
disclosed.

Offboarding does not delete COMPLIANCE-locked objects. They remain
until the lock expires. Plan for that cost and visibility.

## Costs

No AWS Budget or billing alarm is defined in this repository. The
9 September delivery plan mentions a historical $5 alert; that
state was not verified here and must not be assumed in a partner
account.

Proposed (all **unknown** until measured in an idle dedicated
account):

- Idle investigator hosting: low dollars per month (Cognito,
  CloudFront PriceClass_100, Lambda, HTTP API).
- Processing on: EventBridge, SQS, worker Lambda, DynamoDB
  pay-per-request, S3 evidence, CloudWatch logs.
- Pilot spend cap: **USD 50** for the 21-day window, with a
  human-reviewed billing alarm in the pilot account before enable.
- Stop rule: disable processing if the alarm fires or if volume
  exceeds the labeled test rate.

Do not enable reserved concurrency in a partner account without a
separate quota review. `demo_shared` is the current disposable
mode; it does not guarantee capacity. Disclose that.

## Support and shutdown

| Responsibility | Owner (proposed) |
| --- | --- |
| Terraform, package verify, processing enable/disable | Vautyn operator |
| Agent code, credentials, and which sessions are real | Partner |
| Investigator user lifecycle in the pilot pool | Vautyn operator, at partner request |
| Classifying synthetic vs real sessions | Partner, recorded in notes |
| Next-business-day response during the 14 days | Proposed; unknown until agreed |
| 24×7 support | Out of scope |

Shutdown (order matters; later authorization required):

1. Disable the correlation mapping and remove the EventBridge SQS
   target. Confirm with read-only preflight.
2. Disable collector ingress so new spans are rejected.
3. Disable or delete investigator users. Do not leave a shared
   password.
4. Leave evidence and terminal correlations in place. Do not
   purge queues, delete locked objects, or rewrite records.
5. Record continue / revise / stop from the partner.

Offboarding: partner retains their own CloudTrail. Vautyn stops
reading and ingesting. After Object Lock expires, a later reviewed
cleanup may remove the stack. That cleanup is not this proposal.

## Measurable success criteria

Agree numbers with the partner before enable. Values below are
**proposed targets**, not measured results.

| Question | How it is measured | Proposed target | Status |
| --- | --- | --- | --- |
| Can the investigator answer a concrete attribution question? | After the run, they answer: “Which tool call in session S explains CloudTrail event E?” using only the timeline | Correct span id on **every labeled real `match`** they review; they refuse to name a winner on `ambiguous` and `no_match` | Unknown |
| Are match, ambiguity, and missing evidence distinguishable? | Review of all terminal correlations in the 14 days | 100% of terminals are exactly one of `match`, `ambiguous`, `no_match`; `no_candidates` vs `candidates_not_attributed` remain distinct; no silent winner | Proposed |
| Zero confidently wrong unique matches on labeled real activity | Partner-labeled sessions vs stored `matched_span_id` | **0** false unique matches | Proposed |
| Setup effort | Hours from dedicated-account access to first real span 201 | **< 8 hours** of partner engineering | Proposed; unknown |
| Investigation usefulness | Partner compares reconstruction of one agreed question with vs without Vautyn | They state whether it reduced effort; no numeric default | Unknown |
| Continue? | Written decision at day 21 | Continue, revise, or stop | Unknown |

A useful pilot can stop. A stop is a successful measurement.

Out of scope for “success”:

- The original denied-AdministratorAccess **match**.
- Prevention or “blocked attack” language.
- Latency percentiles, events-per-second, or reserved concurrency.
- Actions beyond `AttachRolePolicy`.

## Qualification

A team is a design partner only after a real discovery conversation
and all of the following:

- They have a non-production AWS account they will dedicate or
  tightly control.
- They operate one agent that can emit telemetry and then call the
  agreed attach.
- They accept read-only investigation, not prevention.
- They accept that agent instructions may be stored and that
  CloudTrail events for `AttachRolePolicy` in that account will be
  processed if the pipeline is on.
- A named owner can decide continue / stop at day 21.

Five discovery conversations come first. Do not pick a partner from
this document.

## Readiness audit (code and deployment model)

Inspected: collector IAM auth (`src/vautyn/auth.py`), ingest and
evidence (`ingest.py`, `evidence.py`, `infra/s3.tf`), correlation
and scoring (`correlate.py`, `score.py`), session reads
(`session_read.py`, `infra/investigator.tf`), worker/queue
(`infra/correlation_worker.tf`), and the current disposable-account
docs. No speculative features were implemented for this audit.

### Must fix before external data or access

1. **Dedicated account.** Do not ingest partner telemetry into
   `623242866475`. That account already holds operator sessions, a
   non-empty DLQ (`2/0/0`), and demo investigator access.
2. **Retention set before first write.** Object Lock COMPLIANCE
   default of 1 day is unsafe for a partner and cannot be shortened
   later. Agree days, then apply only in the pilot account.
3. **Investigator MFA or an equivalent control.** The pool has
   `mfa_configuration = "OFF"`. Password-only Cognito on a public
   CloudFront URL is not acceptable for external access.
4. **Partner-specific users and URL.** Do not reuse the operator
   investigator account or the disposable CloudFront distribution.
5. **Written data handling.** Spans store instruction text and
   arguments. Those can contain secrets. The API does not issue
   presigned evidence URLs, but S3 still holds the full payload.
   The partner must accept what is stored, for how long, and who
   can read it.
6. **Billing alarm in the pilot account.** Not in Terraform today.
   Create and verify it before enable. Proposed cap: USD 50.
7. **Processing blast radius.** Enabling the pipeline processes
   every `AttachRolePolicy` CloudTrail event in that account. The
   account must not be a shared sandbox.
8. **Enable/disable runbook reviewed** for that account (preflight,
   mapping UUID, absent-by-default EventBridge target, shutdown).
   Do not enable in this change.
9. **Offboarding that does not require deletes.** Document lock
   expiry. Do not promise “we will wipe evidence on request.”

### Documented pilot limitations (may remain)

- One action: `AttachRolePolicy`. One account. One configured
  agent role on the collector.
- Any investigator user in that account can read any session ID.
- No SSO / SAML / customer IdP.
- Cognito hosted UI; CloudFront default certificate; public HTTPS
  URL protected by sign-in, not by network isolation.
- Evidence bucket uses SSE-S3, not a customer-managed KMS key.
  Queue encryption is CMK. Investigator UI bucket has
  `force_destroy = true` (UI assets, not evidence).
- `demo_shared` worker concurrency; reserved-mode quota unresolved.
- Immediate finalization of `match` and `ambiguous` (v1 trade-off:
  a later delayed span will not reopen a terminal record).
- 15-minute attribution horizon; visibility timeout 210 seconds;
  `maxReceiveCount` 10.
- Telemetry is untrusted. Collector checks shape, policy-ARN
  syntax, and caller-to-session binding. It does not verify that
  the agent told the truth.
- Session-read scan cap (1000 items) can truncate long sessions
  (`truncated_scan`).
- Hosted UI shows live DynamoDB evidence in a deployed account;
  local fixtures are sanitized projections. Keep that label.
- Original denied-path **match** is unresolved. The pilot may show
  the fail-closed `no_match` as a limitation, not as a blocked
  attack.
- Milestone 4 recording and public-release hygiene are not done.
- Deployment reproducibility still depends on verified Lambda ZIPs
  plus account-local Terraform state. Gitignored envelopes are not
  a partner artifact.

### Defer until customer evidence justifies it

- Other actions (`secretsmanager:GetSecretValue` first if they ask).
- Multi-account and productized tenant isolation.
- Per-session ACLs, audit of investigator reads, SSO.
- Reserved concurrency and scale tests.
- Customer-managed evidence KMS, private API, VPC-only collector.
- Search, dashboards, alerting, remediation.
- Changing or closing the original Scenario 1 match requirement
  without the review in
  [`denied-path-investigation.md`](denied-path-investigation.md).
- Public launch, marketplace, or paid contracts.

Do not implement these for the first pilot.

## Actionable sequence

1. **Five discovery conversations.** Use
   [`customer-discovery.md`](customer-discovery.md). No demo until
   the interview ends. Do not invent notes.
2. **One qualified design partner.** Apply the qualification list
   above. If nobody qualifies, stop. That is a valid result.
3. **One scoped pilot.** Dedicated non-production account; one
   agent; deny-only attach only; 14 days processing after the
   must-fix list is closed; synthetic vs real labeled.
4. **Review on actual results.** Compare the table above to what
   happened. Continue, revise, or stop. Do not expand actions or
   tenants to “save” a weak result.

The master plan is not complete. Processing stays off until a later,
reviewed enable in a **different** account.
