# Denied-path investigation (review, not a plan change)

Date: 12 September 2026.
Status: **the original denied-path match requirement remains
unresolved.** This document records the failed result and proposes a
bounded investigation. It does not authorize AWS calls, gate changes,
evidence rewrites, or a silent replacement of the master-plan
acceptance clause.

Any change to the 9 September delivery-plan wording must be presented
for explicit review. Until that review, Scenario 1 still requires a
denied `AttachRolePolicy` of AdministratorAccess to produce a final
**match** that names the session, span, role, and policy.

## Existing failed-match result

Live denied run, 11 September 2026, account `623242866475`:

| Field | Value |
| --- | --- |
| Session | `v3e7e83aec4da47cc8f7856f3f961628d` |
| Span | `01M27DRKHXWS5GXMPZMK8FSRST` |
| Collector | 201; S3 version `d9fpc_epvThSCcgUgn8QHQLem6_dsP0h` |
| AWS | `AccessDenied` attaching AdministratorAccess to `vautyn-spike-target-tf` |
| CloudTrail `eventID` | `b0dbaad7-ac41-4115-afa7-33089e2871ae` |
| CloudTrail `requestParameters` | `null` |
| Terminal | `no_match` / `candidates_not_attributed` |
| Candidate | exact span, `eligible=false`, `eligibility_reason=event_resource_unavailable` |

What this proves:

- Ingest, EventBridge delivery, Stage 1 `SourceIdentity` lookup, and
  the 15-minute retry clock worked.
- Stage 2 refused to invent a role or policy that CloudTrail omitted.
- The timeline can display that fail-closed `no_match`. It is
  distinguishable from `no_candidates`.

What this does **not** prove:

- A Scenario 1 **match**.
- That Vautyn blocked the attach. IAM denied it.
- That the agent’s claimed role and policy are AWS facts.

Sanitized regression fixture:
`tests/fixtures/cloudtrail_attach_role_policy_request_parameters_null.json`.
That fixture’s `errorMessage` states only that the caller is not
authorized to perform `iam:AttachRolePolicy` on “the target role.” It
does not name the role or the policy. EventBridge `resources` is
empty. `additionalEventData` is absent. Treat the fixture as a
sanitized projection; do not assume every omitted live field is
listed here.

Do not relabel this run as a pass.

## Why the gates stayed closed

Stage 2 eligibility for `AttachRolePolicy` requires CloudTrail
`requestParameters.roleName` and a usable `policyArn`
(`src/vautyn/score.py`). Missing event-side resource evidence is
`event_resource_unavailable`, not a low score.

Forbidden “fixes” (do not implement):

- Copy `RoleName` / `PolicyArn` from the span into the CloudTrail
  observation.
- Treat agent telemetry as a substitute when `requestParameters` is
  null.
- Drop the resource or policy gate so a time-aligned span can win.
- Parse the agent instruction into an AWS fact.

Those changes would make Vautyn narrate the agent rather than
attribute an independent AWS event.

## Bounded investigation (proposed, not started)

Goal: determine whether AWS already emits another field, on this
denial class, that independently names the target role and the
policy. If it does not, the original match cannot be completed by
application scoring alone. That conclusion would be a **proposed
master-plan change for review**, not an automatic requirement
rewrite.

Work locally first. Prefer already-stored envelopes and AWS
documentation. Do not enable processing, attach policies, or call
live AWS unless a later instruction authorizes a specific read.

### Step 1 — inventory the stored denied event

Compare, without mutation:

- The stored CloudTrail / EventBridge envelope for
  `b0dbaad7-ac41-4115-afa7-33089e2871ae`.
- The collector span `01M27DRKHXWS5GXMPZMK8FSRST` and its S3
  evidence version `d9fpc_epvThSCcgUgn8QHQLem6_dsP0h`.

List every AWS-authored field that mentions a role name, role ARN,
or policy ARN. Record fields that are absent. Do not backfill.

### Step 2 — candidate sources (investigate only)

| Candidate | Why it might help | Independence risk |
| --- | --- | --- |
| CloudTrail `requestParameters` | Current Stage 2 contract | Already null on this event |
| CloudTrail / EventBridge `resources` | Sometimes lists the target ARN on other services | Empty on the sanitized fixture; unknown on the live envelope until Step 1 |
| `additionalEventData` | AWS-owned extras | Absent on the fixture |
| `errorMessage` text | AWS sometimes embeds user, action, and resource ARNs | Live sanitized text does **not** name role or policy; free-text parse is not an identifier contract |
| Same `eventID` via `LookupEvents` | Re-read, not a new author | Same omission if CloudTrail stored null |
| IAM Access Troubleshooter / `GetRequestAuthorizationDetails` (preview) | AWS authorization evaluation for some denials | Preview, not guaranteed, 24-hour retention, new API and IAM surface; unknown whether it names **both** role and policy for this call |
| Agent HTTP error body or span arguments | Often contains the intended attach | **Not independent.** Agent-controlled. Rejected. |

`secretsmanager:GetSecretValue` and other actions are out of scope
for this investigation.

### Step 3 — independence criteria (must all hold)

A field may be considered for a **later, reviewed** Stage 2 change
only if:

1. **AWS authored it** as part of recording the API call or the
   authorization decision. Vautyn did not compute it from the span.
2. **The agent cannot choose the value** by changing telemetry,
   instruction text, or span identity.
3. **It names the target role and, separately, the policy** with the
   same identifier semantics already used for successful attaches
   (role name as CloudTrail `roleName`; full policy ARN, case and
   path preserved).
4. **It is bound to this `eventID` / `requestID`**, not to “the
   only span we found.”
5. **A second denied attach** of a *different* role and policy pair
   would change those fields the same way. A constant message such
   as “the target role” fails this test.
6. **Documentation or repeated observation** supports the field.
   One lab event is not a contract.
7. **Using it does not require treating missing
   `requestParameters` as equivalent to span arguments.**

If no candidate meets all seven, the honest result is: CloudTrail
did not supply Stage 2 facts on this denial class. Fail-closed
`no_match` remains correct. The original match requirement is then
unsatisfied because of missing AWS evidence, not because the scorer
was too strict.

### Step 4 — what to present for review

After Step 1–3, bring one of these options to review. Do not apply
it first.

- **Keep the original requirement** and, if a later authorized test
  is approved, collect a second denial only to confirm AWS still
  omits role and policy. No gate change.
- **Propose a wording change** that accepts fail-closed `no_match` /
  `event_resource_unavailable` as the denied-path exit, and treats
  the successful deny-only attach as the demonstrated `match`. This
  is a master-plan change. It must be accepted in writing. It must
  not be described as “Scenario 1 passed.”
- **Propose a new AWS-authored field** that met the independence
  criteria, with a concrete parse contract and regression fixtures.
  Implementation stays blocked until that review.

The positive-attribution `match` and the hosted denied `no_match`
demo do not close this item.

## Pilot implication

A design-partner pilot may use the **successful, scoped deny-only
attach** and the explicit `no_match` / `ambiguous` outcomes. It must
not promise a denied-AdministratorAccess **match**. See
[`design-partner-pilot.md`](design-partner-pilot.md).
