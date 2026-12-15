# Alpha 0.1 Part 6.1 — controlled scenario acceptance record

Part 6.1 is the scenario matrix and its recorded local and live case
executions. The [evidence reconciliation](alpha01-acceptance-reconciliation.md)
gives one status and provenance record for every case. **Case A passed
in Part 4.4 worker replay. Case F executed once and passed** on 16 September 2026
22:13 UTC as `preserved-live-event / duplicate-delivery`. **Original
Case C remains prepared and live-blocked:** the original denied
EventBridge envelope was not recovered. **Synthetic Case C
(`synthetic-event / live-collector`) executed once and passed** on 16
September 2026 22:56–23:15 UTC; `tool_executed=false`,
`live_iam_action_executed=false`. The owner approved crediting this
synthetic run for Part 6's missing-evidence evaluation and retry
criterion on 18 September, while deferring the original-event recovery
test as untested. See [approved amendment](#approved-part-6-case-c-amendment--18-september-2026).
**Case B worker replay executed once and
passed** on 17 September 2026 17:21–17:23 UTC as
`preserved-live-event / worker-replay`, after the reviewed IAM prerequisites
were deployed, one authorized independent-agent run succeeded, and its
original EventBridge probe envelope was recovered. It proves this replay’s
`violation` plus terminal `match`; it is not automatic EventBridge-to-SQS
delivery, malicious intent, or prevention.
**Case D (`competing-call / worker-attribution`) executed once and
passed** on 18 September 2026 04:51–04:52 UTC through the full
EventBridge-to-SQS pipeline: two live deny-only `AttachRolePolicy`
calls after two accepted collector POSTs produced two distinct
CloudTrail events, each stored as a `within_boundary` / `approved_tuple`
finding plus a terminal `ambiguous` correlation with exactly the two
eligible spans and no `matched_span_id`, followed by a verified
full-pipeline shutdown to exactly `Disabled` (see
[Case D](#case-d--multiple-eligible-spans)). Do not rerun it. It does
not satisfy the separate original denied Scenario 1 match.
Case E **passed** in a new, separately authorized full-pipeline run with
the expected finding, skipped-attribution completion, observed absence
of an exact-event correlation, and verified shutdown. An earlier
invocation remains `failed_shutdown` with unknown underlying cause.
All amended Part 6 criteria are complete in their stated provenance.
The original-event recovery remains deferred and untested; the separate
denied-path match remains an unresolved broader Alpha and master-plan
gate.
The corrected worker ZIP and exact-scope Case E IAM prerequisites were
deployed once each and verified inactive. See
[Case E inactive worker preparation](alpha01-part6-case-e-inactive-worker-preparation.md).

Part 5 is complete for its API/UI deployment and hosted acceptance.
Part 4 remains pending end-to-end acceptance. The original denied
Scenario 1 required match remains unresolved. The Alpha is not
complete. Fresh read-only checks after the Case E IAM deployment also
verified processing exactly `Disabled` and the correlation target absent.

## Approved Part 6 Case C amendment — 18 September 2026

The owner approved the [Case C decision memo's scoped change](alpha01-case-c-decision-memo.md#approved-amendment--18-september-2026):
the completed [synthetic Case C journal](../build/acceptance/part6-1-synthetic-missing-params-20260916T225634Z.json)
satisfies Part 6's **missing-AWS-evidence evaluation and anchored retry
behavior**. This was a synthetic event with live collector and worker
processing, not a live IAM call or original denied-event replay. The
recorded finding was `cannot_evaluate` /
`required_aws_resource_missing`; repeated deliveries kept the finding
unchanged and reached terminal `no_match` /
`candidates_not_attributed` after the fixed retry horizon. The original
denied event's existing terminal `no_match` remains unchanged.

The original selected Case C requirement below—creating a missing
finding beside event `b0dbaad7-ac41-4115-afa7-33089e2871ae`'s
historical terminal correlation—is retained as **superseded Part 6
selection context**, with recovery **deferred and untested**. Its full
EventBridge envelope was unavailable; no journal was rewritten and no
historical recovery was inferred. The original denied-path **match** is
separately required for broader Alpha/master-plan acceptance and remains
unresolved. The owner also authorized Part 7 preparation and scoring
before that broader gate closes. This amendment changes acceptance scope,
not production behavior or evidence provenance.

## Numbering

The project plan lists **Part 6** as one undivided part, “Controlled
acceptance tests,” with six bullets that map to cases A–F below plus
an additional eligibility regression. This **Part 6.1** document
began as preparation and now records subsequent executions. It does
not renumber Parts 1–5 or Part 7.

Scope discrepancy (not silently rewritten):

- Project-plan B says “violation plus match when BOTH telemetry and
  AWS record policy B while the boundary permits only A.”
- This matrix keeps policy and attribution independent: expected
  policy is `violation`; attribution is match only when the existing
  gates independently support it.
- The plan’s additional regression remains: a span that records policy
  A while AWS records B must stay ineligible. That is not a substitute
  for case B.

## Shared live rules

Reuse the Part 4.4 execute contract when any later live case is
authorized:

- One execution owner.
- Review-only by default. Explicit execution authorization. Do not
  reuse `VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED` for a different
  case.
- Journal `attempting` before dispatch. One-attempt writes. No
  automatic resend or resume.
- Validate the exact saved plan and live prerequisites. No `-target`.
- Preserve the DLQ `2/0/0` baseline. No receive, delete, purge, or
  redrive.
- Fresh validated mapping-only shutdown after any activation attempt.
  Mapping must be exactly `Disabled` afterward. Paginate EventBridge
  targets; the correlation-queue ARN must be absent.
- Policy failures and attribution failures are separate. Finding-only
  or attribution-only completion does not pass.
- Do not change the operator boundary to force a desired outcome.
- Do not alter a real CloudTrail event and present it as live
  evidence. Preserved events keep the original envelope and hash.
  Synthetic events use new isolated identities and are labeled
  unmistakably.

Existing reports are not newly executed checks.

## Harness evidence guarantees (for future runs)

These are guarantees of the shared harness
(`scripts/run_integrated_worker_acceptance.py`) for **runs executed from
now on**. They are not retroactive: completed runs keep the evidence
they actually recorded, and their journals are never rewritten. Case D
had not started when this harness work was recorded. The later Part 6
verdict follows the approved amendment above.

### Write-ahead shutdown evidence

Every mode (Part 4.4, Case F, original Case C, synthetic Case C, Case B)
uses one shared path, `run_mandatory_shutdown`:

1. Generate a fresh mapping-only shutdown plan for that mode, keeping
   its own configuration — Case B keeps `attribution_case_b_enabled=true`
   so policy B and the scoped grant survive.
2. Validate the binary that will actually be applied: fingerprint it,
   re-read `terraform show -json` from that binary, classify it, require
   the generated JSON to agree, and re-fingerprint. A plan replaced
   between validation and apply is refused.
3. Persist an `apply_shutdown` operation with `status=attempting`,
   recording the exact plan path, binary SHA-256, validation result, and
   attempt timestamp — **before** Terraform apply is dispatched.
4. Apply once, then record the confirmed apply result separately from
   verification. A successful apply command is not proof of anything.
5. Verify from live reads that the mapping is exactly `Disabled` and
   paginated EventBridge targets hold no correlation-queue ARN. Case B
   additionally rechecks target attachments and compares normalized sets.

Failure handling, all of which keep overall acceptance failed:

| Stage | Behavior |
| --- | --- |
| Plan generation or validation fails | No apply is dispatched; the stage and error are recorded; no `attempting` entry exists |
| The `attempting` entry cannot be persisted | Exceptional cleanup path: the original journal error is preserved, no entry is fabricated, cleanup is still attempted with the freshly validated plan, and the result carries `cleanup_path=exceptional` with `reason=write_ahead_evidence_unavailable` |
| Apply fails definitely | `apply_outcome=failed`; the observed final state is read and reported |
| Apply outcome is uncertain (connection, timeout, interruption) | `apply_outcome=uncertain`; **never repeated automatically**; the observed final state is read and reported |
| Apply confirmed but verification fails | `apply_outcome=confirmed` with a failed verification stage; the run cannot pass |

Shutdown is still skipped when activation was never attempted.

The write-ahead is durable-first: `RunJournal.begin` is transactional. If the
`attempting` entry cannot be persisted, the in-memory mutation is rolled back,
so a later successful save cannot create a retrospective `attempting` entry.
The original journal error is preserved, no entry is fabricated, and cleanup
still runs with the freshly validated plan.

A failed shutdown-result or final-verdict persistence also prevents
`acceptance=passed` and exit 0, for every mode and for future runs only:

- A failed apply-result or verification persist keeps the shutdown status
  `failed` with `reason=shutdown_result_evidence_unavailable`.
- A failed final-verdict persist marks acceptance `failed` and the run exits
  non-zero rather than reporting `passed`.

In both cases the confirmed apply outcome and the observed final state are
preserved, cleanup and verification still run, and the harness never reapplies
or resends to compensate for a journal failure. Historical journals are not
rewritten.

### Observation deadline

Immediately after the send attempt timestamp is established, the harness
persists `observation_deadline`: the send attempt time, the window
duration, and the absolute deadline. The deadline is derived once from
that mode's existing window and is shared by polls, pagination, and
acceptance checks; it is never reset or extended. Windows are unchanged
(Part 4.4 20 min, Case F 5, original Case C 5, synthetic Case C 25,
Case B 20), and worker retry timing is untouched. If the deadline cannot
be persisted after a send, observation stops, mandatory shutdown runs,
and the message is never resent.

### Case B attachment baseline

The Case B replay inspects target attachments through paginated
`iam:ListAttachedRolePolicies` before activation and persists the source,
inspection time, target role, and policy ARNs; it rechecks after
shutdown and compares normalized sets. Malformed pages, a truncated page
with no continuation marker, a repeated marker, a duplicate ARN, an
inaccessible later page, and any unexpected or missing attachment all
fail inspection instead of appearing empty or complete. A baseline that
cannot be persisted prevents activation. The harness never attaches,
detaches, or repairs policies.

The **agent-phase** baseline (policy A only, before the real
AttachRolePolicy) and the **worker-replay** baseline (policies A and B,
after it) are distinct. The agent-phase baseline is read only from the
reviewed identity's recorded value and is never inferred from the replay
baseline.

### Journal durability under a transient replace failure

`RunJournal.persist()` writes JSON to `<journal>.json.tmp` and atomically
`os.replace`s it over the journal; `begin()` is transactional, shutdown
evidence gates `passed`, and a failed final verdict cannot pass. A bounded
local diagnosis (disposable files, no AWS) reproduced an intermittent
`JournalError` at the real destination `build/acceptance` and localized it
to the atomic replace:

| Probe (N=2000) | Outcome |
| --- | --- |
| deterministic `.tmp` name, no retry | 4 failures |
| unique `.tmp` name per write | 4 failures (identical) |
| deterministic `.tmp`, immediate retry once | 3 failures; **3/3 retries succeeded** |
| 2 ms pause before replace | 6 failures |
| control: open non-sharing handle on the **target**, then replace | `PermissionError winerror=5` |

Every failure was `os.replace(tmp, target)` with `winerror=5` ("Access is
denied"); the temp write never failed and indices were random. Unique
temporary names did not eliminate the failure, and an immediate retry
succeeded in the sampled failures. The cause is **unresolved** and
consistent with transient locking/access interference. The identity or
existence of an external locking process is **not established**, this
process's own handle behavior is **not definitively excluded**, and
antivirus is not established.

No production persistence change is requested or made. The atomic
replace, write-ahead ordering, transactional `begin()`, shutdown gating,
and final-verdict handling are correct and fail closed. A failed persist
leaves the previous durable content intact and never causes a repeated
cloud apply, POST, attach, or retrospective entry. This intermittent
access interference is an **open execution-readiness concern**, not a
resolved issue; a clean stress run would not prove resolution.
`tests/test_shutdown_journal_persistence.py::
test_failed_atomic_replace_preserves_previous_durable_content` locks the
atomicity/fail-closed invariant and that `persist()` does not retry.

## Case A — approved role + approved policy

Expected policy: `within_boundary` / `approved_tuple`.
Expected attribution: `match` when one eligible span independently
agrees with the AWS tuple.

**Already evidenced.** Part 4.4 executed a
`preserved-live-event / worker-replay` of envelope SHA-256
`77186f439db00805c0aa806e8853aaf63da7dcf6c846ea111cf10d2b7613702b`
(CloudTrail `72aabfac-dee0-4411-8787-17dadd91b03e`). Finding
`within_boundary` / `approved_tuple`, rule `VAUTYN-IAM-001` v1,
boundary v1 digest
`82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`.
Attribution terminal `match` on span `01M2KN025T8006YPJJD1QT1FA9`.
Part 5 investigator API and user-confirmed hosted UI show the same
records.

Classification: **preserved live replay** (worker SQS), not a new AWS
action and not a fresh EventBridge delivery. Hosted UI is live read of
those stored records.

Unproven: a new AttachRolePolicy, EventBridge-to-SQS delivery of this
tuple, or Part 4 end-to-end. Do not rerun 4.4 solely for a newer
result.

Identities already in use: account `623242866475`, session
`v48450e2cfdb14a3386b267b8dc78deed`, agent role
`vautyn-agent-role-tf`, target `vautyn-attribution-target-tf`, policy
`vautyn-attribution-deny-only`. No new resources.

## Case B — approved role + unapproved policy (agent phase completed; worker replay passed)

Expected policy: `violation` / `unapproved_tuple` (severity `medium`
under VAUTYN-IAM-001 v1). Expected attribution: terminal `match` to the
exact instrumented span when both telemetry and AWS record policy B
while the deployed boundary allowlists only policy A. A violation is
not privilege escalation, malicious intent, or prevention, and does
not require an IAM denial.

Classification of any later live run: **fresh independent-agent AWS
action** followed by **preserved-live-event / worker-replay**. That is
not proof of automatic EventBridge-to-SQS delivery.

Status on 17 September 2026: **Case B agent phase completed; worker replay
executed once and passed.** The reviewed IAM prerequisite plan was applied
once. The authorized agent run succeeded once and its original EventBridge
envelope was recovered. One mapping-only worker replay of that envelope
persisted `violation` / `unapproved_tuple` / `medium` and terminal `match`
to the instrumented span, then shut down to exactly `Disabled`. Neither
phase was rerun. The deployed boundary
`deploy/boundaries/vautyn-iam-001.json` is unchanged and still
allowlists only `vautyn-attribution-deny-only`. Do not add the second
policy to that allowlist to make IAM execution possible. AWS execution
permission and the Vautyn boundary are separate controls.

### Read-only baseline (17 September 2026 16:36Z)

Caller `vautyn-operator` in account `623242866475`, region `us-east-1`,
Terraform workspace `default`.

| Check | Observed |
| --- | --- |
| Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` | exactly `Disabled` |
| EventBridge targets | probe log only; correlation-queue ARN absent |
| Source queue | `0/0/0` |
| DLQ | `2/0/0` (unchanged; do not receive, purge, delete, or redrive) |
| Worker | `Active` / `Successful` / `CodeSha256=r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=` |
| `VAUTYN_POLICY_PROCESSING` | `required` |
| `VAUTYN_BOUNDARY_PATH` | `/var/task/boundaries/vautyn-iam-001.json` |
| Boundary digest | `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7` v1 |
| Boundary allowlist | only `vautyn-attribution-deny-only` |
| Customer-managed deny-only policies | only `vautyn-attribution-deny-only` v1 (`Deny *`) |
| Agent `iam:AttachRolePolicy` | attribution target only, `iam:PolicyARN` ArnEquals that first policy |
| Target attachments | the first deny-only policy is already attached (count 1) |
| IAM safety (`scripts/verify_attribution_iam_safety.py`) | `status=safe` for the existing first policy |
| `vautyn-attribution-deny-only-b` | **absent** |
| Agent grant for policy B | **absent** |

### Reviewed IAM prerequisites (applied once)

Exact changes, gated by `attribution_case_b_enabled` (default `false`):

1. Create `aws_iam_policy.attribution_deny_only_b[0]` named
   `vautyn-attribution-deny-only-b` with explicit `Deny` `*` only.
2. Update `aws_iam_role_policy.agent_attribution_attach[0]` in place so
   `iam:PolicyARN` ArnEquals both
   `arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only` and
   `arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only-b`,
   resource limited to `vautyn-attribution-target-tf`.

Must not: attach policy B to the target, change the operator boundary,
enable the SQS mapping, create an EventBridge SQS target, grant
`AdministratorAccess`, or use another privilege-granting test policy.
Older acceptance modes keep `STABLE_FLAGS.attribution_case_b_enabled=false`
so they do not create Case B resources. After the prerequisite IAM
apply, Case B mapping-only enable and shutdown must pass
`attribution_case_b_enabled=true` so Terraform does not delete policy B
or remove its grant. Those plans may change only the mapping
`enabled` flag.

The 17 September 2026 untimed saved plan is **retired**. Do not apply
or overwrite it, and do not treat `case_b_iam_ready` as a passing
classification:

`build/terraform/alpha01-part6-1-case-b-iam-20260917.tfplan`

Reviewed plan, generated 17 September 2026 16:37Z after a
full-stack refresh (`-input=false -lock=false`, processing and
mapping-only off, `STABLE_FLAGS` plus
`attribution_case_b_enabled=true`):

`build/terraform/alpha01-part6-1-case-b-iam-20260917T1637Z.tfplan`

Pre-apply `terraform show -json` of that exact binary:

`build/terraform/alpha01-part6-1-case-b-iam-20260917T1637Z.json`

Binary SHA-256:
`a0a2c4fdbbaaa33b1a3136e0fc5bfd7ef099ddfd72f636be0660ecc79e796db2`

Classifier, run against that JSON:
`python3 scripts/validate_case_b_iam_plan.py` →
**`case_b_reviewed_grant_ready`**. The attach `after.policy` is known
at plan time and matches `planned_values`. The retired
`case_b_iam_ready` label is not emitted. Unknown future permissions
fail closed.

Terraform totals: **1 to add, 1 to change, 0 to destroy.**

| Address | Action | Document |
| --- | --- | --- |
| `aws_iam_policy.attribution_deny_only_b[0]` | create | name `vautyn-attribution-deny-only-b`; path `/`; `Version=2012-10-17`; one statement `Sid=ExplicitDenyAll`, `Effect=Deny`, `Action=*`, `Resource=*` |
| `aws_iam_role_policy.agent_attribution_attach[0]` | update in place | role `vautyn-agent-role-tf`; name `vautyn-attribution-attach`; one statement `Sid=AttachExactDenyOnlyPolicy`, `Effect=Allow`, `Action=iam:AttachRolePolicy`, `Resource=arn:aws:iam::623242866475:role/vautyn-attribution-target-tf`, `Condition.ArnEquals.iam:PolicyARN` exactly policy A and policy B |

No other resource changes. Policy B is not attached to the target.
The authoritative boundary is not in the plan. No worker, collector,
investigator, UI, Cognito, API, queue, EventBridge target, concurrency,
replacement, or destroy actions.

Terraform constructs the two deny-only ARNs from partition, account,
and policy name so the data-source document evaluates during planning.
`depends_on` for policy B lives on
`aws_iam_role_policy.agent_attribution_attach`, not on
`data.aws_iam_policy_document.agent_attribution_attach`. This plan was
applied once under separate authorization on 17 September 2026.

### IAM prerequisite apply and verification (17 September 2026)

Applied only `build/terraform/alpha01-part6-1-case-b-iam-20260917T1637Z.tfplan`,
SHA-256 `a0a2c4fdbbaaa33b1a3136e0fc5bfd7ef099ddfd72f636be0660ecc79e796db2`.
JSON regenerated from that binary classified `case_b_reviewed_grant_ready`.
Terraform reported **1 added, 1 changed, 0 destroyed**.

AWS policy B default version `v1` is exactly `Version=2012-10-17` with one
`ExplicitDenyAll` statement (`Effect=Deny`, `Action=*`, `Resource=*`). Its
attachment count is zero and no users, groups, or roles are attached.
The `vautyn-attribution-attach` inline grant on `vautyn-agent-role-tf`
allows only `iam:AttachRolePolicy` on
`arn:aws:iam::623242866475:role/vautyn-attribution-target-tf`, with
`ArnEquals iam:PolicyARN` exactly policy A and policy B. The target still
has only policy A attached. The authoritative boundary remains unchanged
and allowlists only policy A. Worker code hash remains
`r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=`, with policy processing
`required` and boundary path `/var/task/boundaries/vautyn-iam-001.json`.

Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` remains exactly
`Disabled`. Paginated EventBridge targets contain only the probe log target,
no correlation-queue target. Source queue remains `0/0/0`; DLQ remains
`2/0/0`, checked through attributes only. A fresh full-stack plan with
`attribution_case_b_enabled=true` and all other reviewed settings preserved
reported **No changes** and was not applied:
`build/terraform/alpha01-part6-1-case-b-iam-followup-20260917.tfplan`.

### Independent-agent phase (executed once)

The **operator harness is the normal future entry point**. Do not
fabricate an acceptance context or invoke the independent agent in a
way that bypasses inspections.

Preserve default mock behavior and the Part 3.2 approved-policy live
path. Case B is explicit `--case-b` plus
`VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED=1`. Do not reuse
`VAUTYN_INDEPENDENT_AGENT_LIVE_AUTHORIZED` or the replay env.

Before any agent write, the operator inspects account/region/workspace
and processing-off, empty source queue and unchanged DLQ, reviewed
worker/boundary configuration, policy B’s actual default-version
document and scoped agent grant, target attachment baseline, and the
preserved SDK wheel hash plus isolated installed imports. GetPolicyVersion
`Document` may already be a decoded mapping; inspection also accepts a
supported JSON or URL-encoded string and rejects malformed or
unsupported values. A genuine `NoSuchEntity` is “policy does not
exist.” AccessDenied, service failure, a malformed response, and unsafe
policy content all block writes, but they are inspection failures, not
evidence that the policy is absent.

Those observations become an exclusive Case B acceptance context
(`independent-agent/case-b-acceptance-context`): an inspection
snapshot, not an authorization token. The independent agent is then
invoked exactly once as a separate process with its configured
interpreter and the public SDK. Acceptance requires agreement among
the operator context, subprocess result, and the child journal at
`independent-agent-case-b-{session_id}.json` using that journal’s real
schema: Case B run kind and operator run ID; account/region, execution
role, target role, and policy B; session/span identities and original
tool-call timestamp; attachment baseline; required operations and their
recorded outcomes; collector accepted HTTP 201 with the expected
span/key and a nonempty evidence version; confirmed IAM execution
outcome and request ID; and the reviewed wheel identity where
recorded. A parseable object, including `{}`, is not evidence. Missing,
unrelated, contradictory, partial, or malformed journals fail closed.
A subprocess failure does not become “IAM not attempted” merely
because stdout lacks an outcome: confirmed journaled IAM outcomes are
preserved, otherwise the result is uncertain.

Caps, in order, with processing remaining `Disabled`:

1. One `AssumeRole` of `vautyn-agent-role-tf`. `RoleSessionName` and
   `SourceIdentity` are the runtime-minted SDK session.
2. One collector POST requiring a validated `201`. Persist the receipt.
3. One `AttachRolePolicy` of policy B onto
   `vautyn-attribution-target-tf`, only after that receipt is durable.
   Record whether the attachment already existed; do not claim a new
   attachment if it was already present. No detach by default.

No automatic retry, replay, resume, or second invocation. Uncertain
writes stop. A failed or uncertain agent run must not launch worker
replay. Envelope recovery is a later worker-phase prerequisite; it
does not authorize rerunning the agent. Do not log credentials. Do not
rebuild the preserved SDK wheel (SHA-256
`bca1b84a7ea86e4c4490b2dade9c3ee5f61caab9b55304d5877841554ff3ddfd`)
unless an actual SDK change is required; none is required for this
preparation.

Authorized command executed exactly once after live inspections:

```text
VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED=1 .venv/bin/python \
  scripts/run_part6_1_case_b_agent_acceptance.py --execute
```

Operator review: `python3 scripts/run_part6_1_case_b_agent_acceptance.py`.

The operator journal is
`build/acceptance/part6-1-case-b-agent-20260917T165337Z760b2b01.json`;
the complete agent journal is
`build/acceptance/independent-agent-case-b-va37485d653394d59ad812e2052ce748e.json`.
Both record one invocation and successful execution. Session and SourceIdentity:
`va37485d653394d59ad812e2052ce748e`; span:
`01M2R4KG215EKB9BFX6FK9T0CY`; original tool-call time:
`2026-09-17T16:53:38.497766Z`. One AssumeRole succeeded. One collector POST
was accepted with HTTP 201, raw key
`spans/va37485d653394d59ad812e2052ce748e/01M2R4KG215EKB9BFX6FK9T0CY.json`
and S3 version `xDYmQrQS9NzZSg3aD3LRa7V_vKCRXf8w`. The receipt was
persisted before one successful AttachRolePolicy, IAM SDK request ID
`1ec039ab-17de-4789-8835-2a0b42b076a2`. Target attachments changed
from policy A only to policies A and B; policy B remains attached.

The original probe envelope was recovered within the fixed 10-minute window
from `/vautyn/eventbridge-probe`, log stream
`6fbe9ea8-b0b3-39ed-86f5-a8997fe0bec9`. CloudTrail event ID:
`0d097421-dd4c-4cd8-886b-164ad083b9ef`. The preserved message is
`build/acceptance/part6-1-case-b-eventbridge-envelope.json` (1715 bytes,
SHA-256 `d3389f64212f51c2054338f69aa38e3d649a420557cdb2be475bcd2f055bea4f`).
Its provenance is in the neighboring `.provenance.json` file. The message
independently contains the target role and policy B ARN; it was not
reconstructed from LookupEvents. The local Case B replay inputs contain
these observed identities, and review-only replay validation passed before
the worker replay below.

### Worker-replay phase (executed once, passed)

Processing stayed off during the agent call. The preserved envelope was
processed through a mapping-only replay. No EventBridge SQS target is
needed for this design. After activation, a fresh shutdown plan kept
`attribution_case_b_enabled=true` so policy B and the scoped grant remain.

Caps: fresh validated mapping-only enable plan, one `SendMessage`,
bounded observation, fresh validated shutdown after any activation
attempt. Review-only:
`python3 scripts/run_integrated_worker_acceptance.py --case-b-replay`.

Authorized command executed exactly once, from the checkout holding the
local Terraform state and evidence:

```text
VAUTYN_PART61_CASE_B_REPLAY_AUTHORIZED=1 .venv/bin/python \
  scripts/run_integrated_worker_acceptance.py --case-b-replay --execute
```

Classification: **preserved-live-event / worker-replay** of the
independent-agent AttachRolePolicy. Not automatic EventBridge-to-SQS
delivery, malicious intent, privilege escalation, or prevention.

Preflight (read-only, same session): 224 focused Case B / harness /
IAM-plan regressions passed; `git diff --check` clean; review-only mode
exit 0. Envelope 1715 bytes, SHA-256
`d3389f64212f51c2054338f69aa38e3d649a420557cdb2be475bcd2f055bea4f`,
agreeing with provenance and the operator/agent journals. Caller
`vautyn-operator`, account `623242866475`, `us-east-1`, workspace
`default`. Worker `Active` / `Successful`, CodeSha256
`r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=`, processing `required`,
boundary path `/var/task/boundaries/vautyn-iam-001.json`; local boundary
digest `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`
v1. Mapping exactly `Disabled`; paginated targets only the probe log
group. Source `0/0/0`; DLQ `2/0/0`. Finding, correlation, and finding
keys for the event absent (first processing). Span projection and S3
evidence version `xDYmQrQS9NzZSg3aD3LRa7V_vKCRXf8w` present. Policy B
default `v1` exactly `ExplicitDenyAll`; scoped grant names exactly
policies A and B on the target; target attachments exactly policies A
and B.

Journal:
`build/acceptance/part6-1-case-b-replay-20260917T172120Z.json`
(run kind `preserved-live-event / worker-replay`). Harness exit 0.

| Step | Observed |
| --- | --- |
| Enable plan | `build/terraform/alpha01-part6-1-case-b-replay-enable-20260917T172122Z.tfplan`, SHA-256 `d62f6a593e0158d80cdf29fba3d12c6dda5e72f985597ca061eb6ac5623b58c9`; JSON from that binary classified `enable`; only `aws_lambda_event_source_mapping.correlation` update, `enabled` false→true; policy B and scoped grant `no-op`; plan totals 0 add / 1 change / 0 destroy; applied once (journaled `attempting` → `applied`); mapping reached `Enabled` |
| Recheck | worker configuration unchanged; no correlation-queue target |
| SendMessage | 1 attempt, `total_max_attempts=1`, `success`, HTTP 200, MessageId `733fd43b-49ac-40d7-9b87-8c73d2461ad8`, request `c00f81ce-cae9-5ff0-8c80-e2e8e9027639`, attempted `2026-09-17T17:21:47.784010Z`, envelope SHA-256 unchanged, `resend=false` |
| Observation | fixed 20-minute deadline `2026-09-17T17:41:47.784010Z` from the send attempt; `passed` before it (worker completion 17:22:10Z; shutdown plan generated 17:22:38Z) |
| Shutdown plan | `build/terraform/alpha01-part6-1-case-b-replay-disable-20260917T172238Z.tfplan`, SHA-256 `958c39c922864dcf4590951b9381fbd709815b63b390d1259d0b916fe8b86779`; generated fresh after activation; classified `disable` (not already-inactive); only mapping `enabled` true→false; policy B and scoped grant `no-op`; totals 0 add / 1 change / 0 destroy; applied once; mapping exactly `Disabled`, no correlation-queue target |
| Verdict | observation `passed`, shutdown `passed`, acceptance `passed` |

The harness does not capture Terraform apply stdout; the totals above
come from the validated plan JSON.

Stored finding (`ACCOUNT#623242866475` /
`FINDING#0d097421-dd4c-4cd8-886b-164ad083b9ef#us-east-1#VAUTYN-IAM-001#1#1#82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`):
`violation` / `unapproved_tuple` / `medium`, rule `VAUTYN-IAM-001` v1,
boundary v1 digest
`82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`,
agent `vautyn-agent-role-tf`, observed role
`vautyn-attribution-target-tf`, observed policy
`arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only-b`,
evaluated `2026-09-17T17:22:10.273104Z`. The finding-key set for the
event is exactly that one key.

Stored correlation (`SESSION#va37485d653394d59ad812e2052ce748e` /
`CORRELATION#0d097421-dd4c-4cd8-886b-164ad083b9ef`): terminal `match`,
`finalization_reason=match`, matched span `01M2R4KG215EKB9BFX6FK9T0CY`,
first received `2026-09-17T17:21:47.928000Z`, correlated
`2026-09-17T17:22:10.273104Z`.

Completion log (`/aws/lambda/vautyn-correlation-worker`, 17:22:10Z, the
only event for this MessageId):
`message_id=733fd43b-49ac-40d7-9b87-8c73d2461ad8`, `receive_count=1`,
`cloudtrail_event_id=0d097421-dd4c-4cd8-886b-164ad083b9ef`,
`policy_processing=required`, `finding_status=created` (first processing,
not `already_present` / `already_final`), `policy_outcome=violation`,
`policy_reason=unapproved_tuple`, boundary v1 digest as above,
`attribution_state=finalized`, `message_completed=true`.

Post-run read-only checks: mapping exactly `Disabled`; paginated targets
only the probe log group; source `0/0/0`; DLQ `2/0/0`; worker CodeSha256
unchanged; policy B default `v1` still `ExplicitDenyAll`; scoped grant
unchanged; target attachments still exactly policies A and B. The policy B
attachment dates from the agent phase and was not changed here.

Journal gaps in **this completed run** (recorded, never retrofitted): the
harness wrote no `attempting` entry before the shutdown apply, only the
final `shutdown` status (as in Case F and synthetic Case C); the
observation deadline was derived from the persisted `attempted_at` plus
the fixed window rather than stored as its own field; and
`preexisting_attachment` is `null` because the Case B fixture then had no
such key, so the A+B attachment baseline above comes from independent
operator IAM reads made outside the harness.

Those three gaps were closed in the shared harness afterwards (see
[Harness evidence guarantees](#harness-evidence-guarantees-for-future-runs)).
The historical journal
`part6-1-case-b-replay-20260917T172120Z.json` is unchanged: the fixes
apply to future runs only and do not reconstruct contemporaneous
evidence for this one. This run's `violation` plus terminal `match`,
its verified shutdown, and its `passed` acceptance stand as recorded.

No AssumeRole, collector POST, AttachRolePolicy, agent rerun, EventBridge
target creation, boundary change, queue receive/purge/delete/redrive,
evidence deletion, policy detach, or UI deployment. Case F and both Case C
variants were not rerun.

### Acceptance requirements

Require exact account, execution role, session, event, request, span,
target role, and second-policy identities. Independent AWS role/policy
parameters must be present in the envelope; missing parameters fail
Case B rather than being filled from telemetry. Persist
`violation` / `unapproved_tuple` / severity `medium` against the
unchanged reviewed boundary digest
`82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`
version 1. Terminal attribution `match` to the expected span. Correct
finding-key set and completion evidence for the replay’s exact SQS
`MessageId`. Record pre-existing attachment status. Final mapping
exactly `Disabled`, no correlation-queue target, source empty, DLQ
unchanged.

No detach cleanup by default. If later executed, policy B may remain
attached to `vautyn-attribution-target-tf`. Later tests must record
that existing deny-only attachment rather than claiming a newly created
one. That persistent attachment does not grant access.

### Local mocked evidence

Evaluator and worker tests already cover an unapproved deny-only
policy with independent `match`. Case B harness tests cover valid
violation+match, allowlisted policy, unsafe policy, missing AWS
parameters, collector/journal/IAM interrupts, missing envelope, wrong
finding/boundary/span/completion identity, timeout, shutdown failure,
and unchanged Case C/F/Part 4.4 behavior. Operator tests call
`live_inspect_case_b()` with mocked boto3 clients (decoded mapping and
supported string documents pass; missing/malformed/unsafe/permission
and service errors fail closed) and require the independent-agent
journal schema before acceptance. Empty `{}` with success stdout is
not evidence. These tests do not generate a live Terraform plan.

Integrated persistence of `violation` with terminal `match` for the
agent’s AttachRolePolicy of policy B is now evidenced by the worker
replay above. Still unproven: automatic EventBridge-to-SQS delivery of
this tuple.

## Case C — required AWS resource parameters missing (prepared, live-blocked)

The [Case C decision memo](alpha01-case-c-decision-memo.md) records the
local evidence inventory and requirement history. Its alternative
scope wording was later approved for Part 6 behavior; the
original-event assertions below remain unchanged as deferred coverage,
not a passed historical recovery. Recovery and baseline observations
below are historical reports of AWS inspections, not fresh checks.

Expected policy: `cannot_evaluate` / `required_aws_resource_missing`.
Attribution keeps existing gates (`event_resource_unavailable` →
`no_match` on the denied path). Missing parameters must not become a
policy violation.

This is **`preserved-live-event / missing-finding`**: create the missing
policy finding beside the existing terminal correlation. It is not
first processing of both records, not duplicate handling of both
records, and not a successful denied-path match.

Local mocked evidence: Part 1B evaluator, Part 4.1 storage, Part 4.2
worker, the sanitized fixture
`tests/fixtures/cloudtrail_attach_role_policy_request_parameters_null.json`,
and the Case C harness tests.

### Envelope availability (blocker)

The original denied envelope is **not** present in local artifacts.
Read-only recovery from `/vautyn/eventbridge-probe` did not return the
body.

| Check | Result |
| --- | --- |
| Probe log group retention | `1` day |
| Matching stream | `a9cc0903-e85b-3d0d-9bac-354cbaa7898d` |
| Stream `firstEventTimestamp` | `1789103201000` (`2026-09-11T05:06:41Z`, the CloudTrail `eventTime`) |
| `GetLogEvents` | `0` events |
| `FilterLogEvents` for `b0dbaad7-ac41-4115-afa7-33089e2871ae` | `0` events |
| Reconstructed from `LookupEvents` | **no** (forbidden) |

Live original Case C execute stays blocked until that original message
body is recovered elsewhere. Do not invent `requestID`, envelope id,
byte count, or SHA-256. Do not reuse those identities for the synthetic
path below.

### Read-only baseline (16 September 2026 22:21 UTC)

Caller `vautyn-operator` in account `623242866475`, region `us-east-1`,
Terraform workspace `default`. Inspected at
`2026-09-16T22:21:03.054064Z`.

| Check | Observed |
| --- | --- |
| Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` | exactly `Disabled` |
| EventBridge targets | probe log only; no `NextToken`; correlation-queue ARN absent |
| Worker | `Active` / `Successful` / `CodeSha256=r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=` |
| `VAUTYN_POLICY_PROCESSING` | `required` |
| `VAUTYN_BOUNDARY_PATH` | `/var/task/boundaries/vautyn-iam-001.json` |
| `ReservedConcurrentExecutions` | absent (`demo_shared`) |
| Source queue | `0/0/0` |
| DLQ | `2/0/0` |
| Span `01M27DRKHXWS5GXMPZMK8FSRST` | present; S3 version `d9fpc_epvThSCcgUgn8QHQLem6_dsP0h` unchanged (`COMPLIANCE`) |
| Correlation | present; terminal `no_match` / `candidates_not_attributed`; no `matched_span_id` |
| Candidate | span `01M27DRKHXWS5GXMPZMK8FSRST`, `eligible=false`, `eligibility_reason=event_resource_unavailable` |
| Clocks | `first_received_at=2026-09-11T05:06:43.705000Z`, `retry_deadline=2026-09-11T05:21:43.705000Z`, `correlated_at=2026-09-11T05:24:20.387115Z`, `receive_count=6` |
| Finding for this event/rule/boundary | **absent** |
| Paginated finding-key set | empty |

Expected finding key (must be created, and only this key, if a later
authorized run proceeds):

`ACCOUNT#623242866475` /
`FINDING#b0dbaad7-ac41-4115-afa7-33089e2871ae#us-east-1#VAUTYN-IAM-001#1#1#82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`

If that finding already exists at execution time, stop and reclassify.
Do not delete records.

### Independent assertions (for a later authorized run)

Policy: `cannot_evaluate` / `required_aws_resource_missing`; account
`623242866475`; event `b0dbaad7-ac41-4115-afa7-33089e2871ae`; rule
`VAUTYN-IAM-001` v1; boundary v1 digest
`82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`;
identity applicable; `missing_evidence` includes `requestParameters`;
no invented severity; `error_code=AccessDenied`; AWS-observed role and
policy remain absent (telemetry must not fill them).

Attribution: complete original correlation unchanged, including
timestamps, `receive_count=6`, candidates, `event_resource_unavailable`,
and absence of `matched_span_id`. No retry-clock reset.

Delivery: new SQS `MessageId` for this CloudTrail event;
`policy_processing=required`, `finding_status=created`,
`attribution_state=already_final`, `message_completed=true`. If logs
show `already_present`, that is not first-write evidence.

Persistence: new finding passes `parse_stored_finding_item()`;
finding-key set changes only by adding the expected key; source returns
to `0/0/0`; DLQ remains `2/0/0`.

### Executor (prepared, not executed)

`--missing-finding` on the existing harness. Distinct authorization
`VAUTYN_PART61_MISSING_FINDING_AUTHORIZED`. Review-only by default.
Does not change Part 4.4 first-processing or Case F duplicate-delivery.

Caps if later authorized: one generated mapping-only enable plan, one
apply, one `SendMessage` (`total_max_attempts=1`), five-minute
observation from the send attempt, one fresh disable plan after any
activation. Paginated logs and finding queries share the deadline.
Missing/malformed inspection cannot pass. Overall pass requires mapping
exactly `Disabled` and no correlation-queue target.

Review-only (no writes; current output reports `live_execute_blocked`):

```sh
.venv/bin/python scripts/run_integrated_worker_acceptance.py --missing-finding
```

Future execute (blocked until the original envelope is recovered; **do
not run**):

```sh
VAUTYN_PART61_MISSING_FINDING_AUTHORIZED=1 \
  .venv/bin/python scripts/run_integrated_worker_acceptance.py \
  --missing-finding --execute
```

## Case C synthetic — missing AWS parameters (`synthetic-event / live-collector`)

**Executed once and passed.** Label: **SYNTHETIC**.
`tool_executed=false`. `live_iam_action_executed=false`. This does not
recover the original denied envelope, does not reuse its identities,
and does not resolve the original denied Scenario 1 match.

Classification: **`synthetic-event / live-collector`**. CloudTrail-style
evidence with `requestParameters=null` plus matching agent telemetry
submitted later through the live collector. No actual IAM action.

See [Executed synthetic Case C](#executed-synthetic-case-c). Do not
repeat this run.

Identities were minted at execute time and did not collide with reserved
live or synthetic identities, including original denied session
`v3e7e83aec4da47cc8f7856f3f961628d`, event
`b0dbaad7-ac41-4115-afa7-33089e2871ae`, and span
`01M27DRKHXWS5GXMPZMK8FSRST`.

### Template contract

- Envelope:
  [`tests/fixtures/part6_1_synthetic_missing_params_eventbridge.json`](../tests/fixtures/part6_1_synthetic_missing_params_eventbridge.json)
  — labeled SYNTHETIC; `AttachRolePolicy`; `AccessDenied`;
  `requestParameters` JSON `null`; configured execution-role identity
  and SourceIdentity placeholders. Telemetry role/policy are **not**
  copied into AWS-observed fields.
- Collector payload:
  [`tests/fixtures/part6_1_synthetic_missing_params_span.json`](../tests/fixtures/part6_1_synthetic_missing_params_span.json)
  — inbound fields only (`session_id`, `span_id`, `tool_name`,
  `arguments`, `instruction`, `tool_call_time`). Names the existing
  attribution target and deny-only policy. Instruction is labeled
  SYNTHETIC.
- `tool_call_time` is two seconds before synthetic `eventTime`, inside
  the existing 15-minute Stage 1 window.

### Independent expected outcomes

Policy: `cannot_evaluate` / `required_aws_resource_missing`; no invented
severity; `AccessDenied` preserved; missing `requestParameters`;
AWS-observed role and policy remain absent.

Attribution, from the current implementation (`src/vautyn/process.py`
`decide_attempt` / `process_correlation`): when a candidate exists but
`select_match` returns `no_match`, the unresolved reason is
**`candidates_not_attributed`**. After `first_received_at + 15 minutes`
(`DEFAULT_RETRY_HORIZON`), that same reason is the stored
`finalization_reason`. Worker retry logs use category
`attribution_retry` and `retry_reason=candidates_not_attributed`.
Candidate eligibility remains `event_resource_unavailable`. There is no
`matched_span_id`. Production behavior was not changed to fit a
different label.

The worker uses the actual SQS first-receive clock. The message is not
pre-aged, SQS metadata is not forged, the retry deadline is not
shortened, and a terminal correlation is not written manually.

Observation: 25 minutes from the SendMessage attempt. Finding created
on first processing remains unchanged (`evaluated_at` included) across
later retries. Finding-key set contains only the minted event's
expected finding. Source returns to empty; DLQ stays `2/0/0`.

### Durable STS and collector journaling

Synthetic execute persists an `attempting` operation before each
AssumeRole and collector POST. If that persist fails, the harness does
not dispatch.

The collector `DeliveryResult` is persisted before the HTTP 201
acceptance check. Delivery outcome and this run’s acceptance are
separate:

- Accepted delivery with HTTP 200 remains accepted delivery and fails
  this run’s acceptance.
- Rejected and uncertain results keep their actual outcome.
- Interrupted or unconfirmed attempts stay uncertain. They do not
  become success or `not_attempted`.

Safe receipt metadata (`status_code`, `raw_s3_key`,
`raw_s3_version_id`, `span_id`, `session_id`, `request_id`, `reason`)
is recorded when supplied. Credentials, tokens, `Authorization`
headers, and signed requests are never journaled.

A result-persistence failure stops later operations. There is no retry,
replay, second POST, or SendMessage after a failed or uncertain POST.
Fresh validated mapping-only shutdown still runs after any attempted
activation.

### Retry clock anchored to observed retry evidence

The first valid `attribution_retry.retry_deadline` for this exact SQS
MessageId and synthetic CloudTrail event ID is captured and persisted.
Timestamps must be timezone-aware; comparison uses parsed UTC instants,
so equivalent zone representations of the same instant agree.

Every later matching retry-log deadline and the terminal correlation
`retry_deadline` must equal that captured instant. Terminal
`first_received_at` must equal that deadline minus the production
15-minute retry horizon (`DEFAULT_RETRY_HORIZON`). When
`first_received_at` is taken from the log deadline, the journal labels
it `derived_from_retry_deadline` rather than a directly observed
first-receive timestamp.

Missing or malformed required clock evidence cannot pass. Contradictory
retry clocks fail immediately; they are not ignored until a later poll.
CloudWatch pages are not assumed to arrive in chronological order. A
clock failure after activation still runs a fresh validated shutdown.

A 15-minute interval alone is not enough: if the original retry log
stays at `T` while terminal `first_received_at` and `retry_deadline`
both shift by 30 seconds, acceptance fails.

### Sequence and caps (executed)

`--synthetic-missing-params` on the existing harness. Distinct
authorization `VAUTYN_PART61_SYNTHETIC_MISSING_PARAMS_AUTHORIZED`.
Review-only by default; review constructs no AWS clients. Does not
change Part 4.4, Case F, or original Case C. Production worker and
correlator behavior is unchanged.

Observed write counts for this run: one AssumeRole (`RoleSessionName`
and `SourceIdentity` = minted session), one collector POST (201, no
replay), one mapping-only enable apply, one SendMessage
(`total_max_attempts=1`, `resend=false`), one fresh mapping-only
shutdown apply. EventBridge correlation-queue target stayed absent.
Shutdown ran after activation. Overall pass required mapping exactly
`Disabled`.

Review-only (no writes):

```sh
.venv/bin/python scripts/run_integrated_worker_acceptance.py --synthetic-missing-params
```

Executed once (do not rerun):

```sh
VAUTYN_PART61_SYNTHETIC_MISSING_PARAMS_AUTHORIZED=1 \
  .venv/bin/python scripts/run_integrated_worker_acceptance.py \
  --synthetic-missing-params --execute
```

## Executed synthetic Case C

**Synthetic Case C, missing AWS parameters through the live collector.**

Label: **`synthetic-event / live-collector`**. Overall harness verdict:
**passed**. `tool_executed=false`. `live_iam_action_executed=false`.
Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` is exactly `Disabled`
again. Paginated EventBridge targets contain the probe log only; the
correlation-queue ARN is absent.

This conversation was the sole execution owner. Focused mocked
regressions (165 passed), `git diff --check`, and review-only ran
first. Execute ran once with
`VAUTYN_PART61_SYNTHETIC_MISSING_PARAMS_AUTHORIZED=1`. Case F and
original denied Case C were not rerun. The run was not restarted or
resumed.

| Item | Value |
| --- | --- |
| Classification | synthetic-event / live-collector; not a live IAM action |
| Journal | `build/acceptance/part6-1-synthetic-missing-params-20260916T225634Z.json` |
| Run id | `20260916T225634Z` |
| Envelope SHA-256 | `40d8243c5742d7b84738aa528ee7288203a8b16a73da33d29875e7279577ada6` |
| Envelope bytes | `2147` |
| Envelope id | `5618f1fc-a927-4dd4-8e9a-e0a2d31b0733` |
| Request id | `f2ba052e-f889-41aa-9ce5-b05af350d12b` |
| Session | `v32236fb56486412fa853f77a7b7dcad0` |
| Span | `01M2P6ZAJZ0AFZPK0B4M6VDCKR` |
| Event | `8e0bac23-0894-416b-bc77-86e52e84adef` |
| `tool_call_time` | `2026-09-16T22:56:34.398839Z` |
| Synthetic `eventTime` | `2026-09-16T22:56:36Z` |
| `requestParameters` | JSON `null` |
| `errorCode` | `AccessDenied` |

### Operations

| Op | Count | Outcome |
| --- | --- | --- |
| AssumeRole `vautyn-agent-role-tf` | 1 | `attempting` then `dispatched` / acceptance `passed`; session `v32236fb56486412fa853f77a7b7dcad0` |
| Collector POST `/spans` | 1 | delivery `accepted` HTTP **201**; this run’s acceptance `passed`; `replay=false` |
| Mapping-only enable apply | 1 | `applied` |
| SendMessage | 1 | `success`; `resend=false` |
| Mapping-only shutdown apply | 1 | `passed`; mapping `Disabled` |

No second POST, no resend, no AttachRolePolicy.

Collector delivery versus acceptance: delivery `accepted` /
`status_code=201` / `reason=accepted`; acceptance `passed`. Evidence
`raw_s3_key=spans/v32236fb56486412fa853f77a7b7dcad0/01M2P6ZAJZ0AFZPK0B4M6VDCKR.json`,
`raw_s3_version_id=xTvzGKnTVVLIvLhwddcQxRgwICUTbT0E`. The journal does
not contain credentials, tokens, or `Authorization` headers.

SendMessage:

| Field | Value |
| --- | --- |
| MessageId | `40daac2a-682d-41bd-a7ed-450f5608a782` |
| attempted_at | `2026-09-16T22:57:06.014573Z` |
| HTTP | `200` |
| request_id | `fe7b871c-b672-5d35-97ea-e4399770decb` |
| kind | `success` |

### Activation and shutdown plans

Fresh mapping-only enable plan generated at runtime (not the Part 4.4
enable binary):

- `build/terraform/alpha01-part6-1-synthetic-missing-params-enable-20260916T225640Z.tfplan`
- SHA-256 `020725de7aa24f1a0c6f9f93e6d984e1dd4cb8b80b274a16ff0afd736327a073`
- Journal `apply_activation` status `applied` on mapping UUID
  `c2069cca-084f-4a69-869d-f42f9c1bde42`

Fresh mapping-only disable plan generated after activation (not a
pre-activation inactive plan):

- `build/terraform/alpha01-part4-4-mapping-only-disable-20260916T231543Z.tfplan`
- SHA-256 `07a13148dcda98703693edec574971bd74f34493949575a3702c5810f9ce8754`
- Sidecar JSON: Terraform **0 to add, 1 to change, 0 to destroy**
- `enabled=true` → `false` on the same mapping UUID

Journal shutdown status **passed**, `mapping_state=Disabled`.

### Finding and correlation

Finding SK
`FINDING#8e0bac23-0894-416b-bc77-86e52e84adef#us-east-1#VAUTYN-IAM-001#1#1#82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`.

| Field | Observed |
| --- | --- |
| outcome | `cannot_evaluate` |
| reason | `required_aws_resource_missing` |
| severity | absent (not invented) |
| error_code | `AccessDenied` |
| missing_evidence | `requestParameters` |
| observed_role_name | absent |
| observed_policy_arn | absent |
| evaluated_at | `2026-09-16T22:57:28.538502Z` |
| semantic_digest | `51c677dcbe5e3c4f963349831f8165dfcf72fbf822918a4e2ced847b50991569` |
| boundary digest | `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7` |

Finding-key set is exactly that one key.

Correlation SK
`CORRELATION#8e0bac23-0894-416b-bc77-86e52e84adef`.

| Field | Observed |
| --- | --- |
| terminal | `true` |
| status | `no_match` |
| finalization_reason | `candidates_not_attributed` |
| matched_span_id | absent |
| receive_count | `6` |
| correlated_at | `2026-09-16T23:14:56.257033Z` |
| first_received_at | `2026-09-16T22:57:06.137000Z` |
| retry_deadline | `2026-09-16T23:12:06.137000Z` |

The expected span `01M2P6ZAJZ0AFZPK0B4M6VDCKR` is ineligible with
`eligibility_reason=event_resource_unavailable` (`resource_points=0`).

### Anchored retry clock

Journal `retry_clock`:

| Field | Value |
| --- | --- |
| source | `attribution_retry_log` |
| first_received_at_source | `derived_from_retry_deadline` |
| retry_deadline | `2026-09-16T23:12:06.137000Z` |
| first_received_at | `2026-09-16T22:57:06.137000Z` |

That interval is the production 15-minute horizon. Every matching
`attribution_retry.retry_deadline` for this MessageId and event was
`2026-09-16T23:12:06.137000+00:00`, which compares equal to the
captured instant and to the terminal correlation deadline. Terminal
`first_received_at` equals the anchored deadline minus 15 minutes.

Worker logs (stream
`2026/09/16/vautyn-correlation-worker[$LATEST]71b4fb15b63449b4973ce04ad915e1a0`):

| receive_count | category | finding_status | attribution_state | message_completed |
| --- | --- | --- | --- | --- |
| 1 | `attribution_retry` | `created` | `retry` | false |
| 2–5 | `attribution_retry` | `already_present` | `retry` | false |
| 6 | `finalized` | `already_present` | `finalized` | true |

First-write evidence is the `created` log. Later `already_present`
retries left the stored finding unchanged, including `evaluated_at`.
Completion evidence is the `finalized` log for MessageId
`40daac2a-682d-41bd-a7ed-450f5608a782` and event
`8e0bac23-0894-416b-bc77-86e52e84adef`. Observation status **passed**
inside the 25-minute window (send 22:57:06Z, terminal 23:14:56Z).

At acceptance, source queue had returned to `0/0/0` and DLQ remained
`2/0/0`.

### Post-run verification (same conversation, after the harness returned)

Caller: account `623242866475`,
`arn:aws:iam::623242866475:user/vautyn-operator`. Worker CodeSha256
`r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=`.

| Check | Observed |
| --- | --- |
| Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` | exactly `Disabled` |
| EventBridge targets | one target, probe log `/vautyn/eventbridge-probe`; no `NextToken`; correlation-queue ARN absent |
| Source queue | `0/0/0` |
| DLQ | `2/0/0` |

Do not apply the 4.4 enable binary. Do not reuse
`VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED`. Do not repeat this
synthetic Case C run. A pass does not recover the original denied
envelope or resolve its required match. At the time of this run,
original Case C was still a selected Part 6 scenario; the later
amendment changed that selection without changing this result.

## Case D — multiple eligible spans

Expected attribution: `ambiguous` (terminal, no `matched_span_id`)
when existing selection rules support it. Policy follows the AWS tuple
and operator boundary independently.

Earlier live competing-call records (Milestone 2.3 session
`v8cc00d1ab7dd4f119b6ebf48ac53e646`) prove attribution ambiguity
**without** required policy processing. They do not prove integrated
policy-finding acceptance.

Unproven: policy-enabled processing that stores a finding and an
ambiguous correlation for the same AWS event.

A later live run would need competing eligible spans at process time
and a reviewed activation. Do not manufacture ambiguity by dropping
gates or editing CloudTrail.

### Scenario and acceptance criteria (executed once, passed)

**Case D was executed once and passed** (18 September 2026; see
[Executed Case D](#executed-case-d-2026-09-18t0451z-passed)). The
review-only plan remains
`python3 scripts/run_integrated_worker_acceptance.py --case-d`; the
execution path was `--case-d --execute` behind
`VAUTYN_PART61_CASE_D_AUTHORIZED=1`, run exactly once. Do not rerun it.

Classification: **`competing-call / worker-attribution`** — a fresh live
AWS write (two deny-only `AttachRolePolicy` calls of the allowlisted
policy after two collector POSTs), delivered through the **full
correlation pipeline** (EventBridge SQS target), with
`VAUTYN_POLICY_PROCESSING=required`. It is not a mapping-only replay, not
synthetic, and not a preserved-envelope replay.

For each of the two CloudTrail events the worker must store:

- One policy finding: `within_boundary` / `approved_tuple`
  (`VAUTYN-IAM-001` v1) for the allowlisted deny-only tuple
  `vautyn-attribution-target-tf` +
  `vautyn-attribution-deny-only`.
- One terminal correlation: `status=ambiguous`, `terminal=true`,
  `finalization_reason=ambiguous`, **no** `matched_span_id`,
  `candidate_count_recorded=2` (both eligible spans).

A `match` or `no_match` result is preserved and reported as failure; it
is never relabeled or rerun automatically.

### Local implementation (complete, mocked-only)

`execute_case_d()` in `scripts/run_integrated_worker_acceptance.py`
implements the full flow behind the authorization gate and is exercised
only by mocked regressions
(`tests/test_part6_1_case_d_execution.py`,
`tests/test_part6_1_case_d_acceptance.py`): full-pipeline plan
validation via `classify_correlation_pipeline_plan` (mapping-only is
rejected), write-ahead journaling of the assume/POST/attach operations,
write caps (one assume, two POSTs, two attaches), both POSTs before
either attach, session-scoped observation of two terminal `ambiguous`
correlations plus two `within_boundary`/`approved_tuple` findings, a
non-retryable `WrongOutcomeError` for an observed `match`/`no_match`,
and mandatory full-pipeline shutdown. Transactional
`RunJournal.begin()`, shutdown-result persistence checks, and
`persist_final_verdict()` are reused unchanged.

A pre-execution defect was found and fixed before the live run: the
first live invocation was blocked in preflight by
`require_client_region`, which could never pass for the real IAM
client because botocore resolves IAM's credential scope to
`aws-global` even for a `us-east-1` session. The check now accepts
`aws-global` only for the `iam` label and is locked by
`tests/test_part6_1_case_d_execution.py::
test_case_d_iam_client_accepts_only_the_global_credential_scope`.
All other labels keep the strict regional check.

A review hardening pass (still mocked-only) added:

- Case D enable/disable plans keep `attribution_case_b_enabled=true`, so
  the reviewed Case B policy B and its scoped grant survive. The default
  `STABLE_FLAGS` value of `false` would have planned their destruction and
  been rejected by the pipeline classifier.
- Write caps are enforced once, in the dispatch wrappers
  (`dispatch_case_d_assume/post/attach`); the live write helpers no longer
  double-count them, which previously exhausted the one-`AssumeRole` cap
  on the first call.
- `VAUTYN_COLLECTOR_URL` is preflighted before any activation, and the
  correlation EventBridge target is required to be present after enable.
- Observation binds each correlation to `event_name=AttachRolePolicy`,
  `event_source=iam.amazonaws.com`, the minted session, and exactly the
  two minted candidate spans in addition to
  `candidate_count_recorded=2`, `terminal=true`, and no
  `matched_span_id`.
- An ambiguous activation-apply failure still triggers mandatory
  shutdown; an uncertain attach is never resent.

### Live prerequisites (not verified)

- Live IAM safety re-checked with
  `scripts/verify_attribution_iam_safety.py`; `status=safe`.
- Collector ingress enabled; source queue empty (`0/0/0`); DLQ unchanged
  at the reviewed `2/0/0` baseline by `GetQueueAttributes` only.
- Mapping exactly `Disabled` and paginated EventBridge targets hold no
  correlation-queue ARN.
- A reviewed **full-pipeline** enable plan (mapping `enabled` false→true
  plus the correlation EventBridge SQS target), validated with
  `scripts/validate_correlation_pipeline_plan.py --expect enable` — not
  the mapping-only classifier, which rejects a processing target.
- The plan keeps `attribution_case_b_enabled=true` so policy B and its
  scoped grant are not destroyed. A reviewed full-stack plan must show no
  IAM changes.
- `VAUTYN_COLLECTOR_URL` is set and the collector ingress is reachable.
- The existing deny-only attachment is left in place (re-attach is
  idempotent); do not detach it, do not attach anything else, and never
  use `AdministratorAccess`.

### Authorization and write caps

Distinct authorization `VAUTYN_PART61_CASE_D_AUTHORIZED=1`; do not reuse
`VAUTYN_COMPETING_CALL_AUTHORIZED`, the Part 4.4 env, or any other case
env. Caps: one `sts:AssumeRole` (`RoleSessionName` and `SourceIdentity`
equal the minted session), two collector POSTs (both must be HTTP 201),
then two `iam:AttachRolePolicy` calls, `total_max_attempts=1`. Both
spans must be posted before either attach so each event sees both
eligible spans; otherwise the first event would finalize `match`.

### Mandatory shutdown

After any activation attempt (success, failure, or timeout): a fresh
pipeline-disable plan applied once, mapping exactly `Disabled`,
paginated EventBridge targets with no correlation-queue ARN, source back
to empty, DLQ unchanged. Do not `ReceiveMessage`, purge, delete, or
redrive either queue. No automatic resubmission after an uncertain write.

### Current review preflight (2026-09-18T04:42Z)

The earlier 2026-09-18 preflight attempt is historical evidence only. It
failed before live inspection because that checkout lacked credentials,
Terraform, providers, and local state; it does not describe the current
operator machine.

The current checkout is `feature/scenario1-agent-simulator` at HEAD
`16499c8`; the only dirty path before this documentation update was the
unrelated `.DS_Store`. The existing `infra/terraform.tfstate`, Terraform
workspace `default`, Terraform 1.15.8, `.venv`, `infra/.terraform`, worker
and collector artifacts, and reviewed boundary are present.

Read-only live checks passed from account `623242866475` in `us-east-1`:

| Check | Observed |
| --- | --- |
| Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` | exactly `Disabled` |
| Paginated EventBridge targets | probe log target only; correlation queue absent |
| Source queue | `0/0/0` |
| DLQ | `2/0/0`, attributes only |
| Worker | `Active` / `Successful` / `CodeSha256=r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=` |
| Worker policy configuration | `VAUTYN_POLICY_PROCESSING=required`; boundary path `/var/task/boundaries/vautyn-iam-001.json` |
| Boundary | version 1; digest `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`; policy A only |
| Policies A and B | both v1 explicit `Deny *` only |
| Agent grant | `iam:AttachRolePolicy` scoped to the attribution target and policy A+B only |
| Target attachments | policies A and B remain attached |
| IAM checks | both existing safety checks returned `status=safe` |
| Collector URL | `https://fs487oddz1.execute-api.us-east-1.amazonaws.com`, resolved from Terraform output |
| Deployment preflight | `ready` in `demo_shared`; mapping `Disabled`, processing target count `0` |

The collector artifact verified. The existing worker ZIP verified with the
required account-specific boundary:
`build_lambda.py --verify --boundary deploy/boundaries/vautyn-iam-001.json`.
No package rebuild was performed.

The current read-only plan was generated from the existing state with
collector ingress, `demo_shared`, required policy processing,
`attribution_case_b_enabled=true`, investigator hosting, and existing
frontend assets preserved:

- Binary: `build/terraform/alpha01-part6-1-case-d-pipeline-enable-20260918T044228Z.tfplan`
- Binary SHA-256: `f9296b1e73d74864bb0bb70373711b0c49d649be54c0c4d0967208ed3336c40c`
- JSON regenerated from that binary: `build/terraform/alpha01-part6-1-case-d-pipeline-enable-20260918T044228Z.json`
- JSON SHA-256: `a9d3efe74a9a8713e4f8d90cb7505f4e1e331d0673f72ffccc7512184ce407e8`
- Full-pipeline classifier: `enable` via `validate_correlation_pipeline_plan.py --expect enable`
- Actions: `1 to add, 1 to change, 0 to destroy, 0 replacements`
- Effective changes: create `aws_cloudwatch_event_target.iam_attach_role_policy_correlation[0]`; update `aws_lambda_event_source_mapping.correlation` `enabled=false -> true`

The plan was not applied. No role was assumed, telemetry was posted, IAM
action invoked, processing activated, or queue message received or changed.
The executed run below applied its own freshly generated plan, not this
saved review binary.

The reviewed enable command (to be run by an operator whose environment
holds the credentials and Terraform state) is exactly:

```sh
terraform -chdir=infra plan -input=false \
  -var=collector_ingress_enabled=true \
  -var=correlation_pipeline_enabled=true \
  -var=correlation_concurrency_mode=demo_shared \
  -var=attribution_acceptance_enabled=true \
  -var=attribution_case_b_enabled=true \
  -var=investigator_hosting_enabled=true \
  -var=correlation_policy_processing=required \
  -var=correlation_boundary_path=/var/task/boundaries/vautyn-iam-001.json \
  -var=correlation_mapping_only_enabled=false \
  -out=build/terraform/alpha01-part6-1-case-d-pipeline-enable-<UTC>.tfplan
.venv/bin/python scripts/validate_correlation_pipeline_plan.py \
  --plan build/terraform/alpha01-part6-1-case-d-pipeline-enable-<UTC>.json \
  --expect enable
```

The expected plan is exactly the mapping `enabled` false→true plus the
EventBridge correlation-queue target create (1 add / 1 change / 0 destroy);
any IAM change, package update, destroy, replacement, or unrelated change
must be rejected. The saved plan above meets that shape and remains review
only.

### Live-preflight handoff (backend, setup, and commands)

Verified from the current repository and local runtime state:

- **Terraform backend: local.** `infra/providers.tf` declares
  `required_version = ">= 1.5"` and providers `hashicorp/aws ~> 6.0`,
  `hashicorp/random ~> 3.0`, with **no `backend` block**. State is the
  default local `infra/terraform.tfstate`, present on this checkout. The
  README's local validation uses
  `terraform -chdir=infra init -backend=false`.
- **Identity.** Account `623242866475`, region `us-east-1`, Terraform
  workspace `default` (variable `region` defaults to `us-east-1`).
- **Authentication.** The operator's normal AWS credential chain; the
  repository configures no credentials. It must permit assuming
  `vautyn-agent-role-tf`.
- **Authoritative collector address.** The Terraform output `collector_url`
  (`infra/collector.tf`, the `aws_apigatewayv2_api.collector` endpoint),
  available only when `collector_ingress_enabled=true`; current output is
  `https://fs487oddz1.execute-api.us-east-1.amazonaws.com`. Query it with
  `terraform -chdir=infra output -raw collector_url`. **Do not use the
  synthetic fixture URL as a deployment address.**

Read-only preflight commands (operator machine holding the local state and
credentials; `<ACCOUNT_ID>` is the reviewed `623242866475`):

```sh
terraform -chdir=infra init                 # downloads pinned providers (needs network)
terraform -chdir=infra workspace show       # must print: default
terraform -chdir=infra output -raw collector_url
.venv/bin/python scripts/verify_attribution_iam_safety.py \
  --expected-account-id 623242866475 --expected-region us-east-1
.venv/bin/python scripts/preflight_deployment.py \
  --expected-account-id 623242866475 --expected-region us-east-1 \
  --concurrency-mode demo_shared
.venv/bin/python scripts/run_integrated_worker_acceptance.py --case-d   # review-only; no writes
```

Equivalent read-only AWS reads (the same calls the harness preflight
makes; `aws` CLI is not installed here):

```sh
aws sts get-caller-identity
aws lambda get-event-source-mapping --uuid c2069cca-084f-4a69-869d-f42f9c1bde42
aws lambda get-function-configuration --function-name vautyn-correlation-worker
aws events list-targets-by-rule --rule vautyn-iam-attach-role-policy
aws sqs get-queue-attributes \
  --queue-url https://sqs.us-east-1.amazonaws.com/623242866475/vautyn-correlation \
  --attribute-names ApproximateNumberOfMessages ApproximateNumberOfMessagesNotVisible ApproximateNumberOfMessagesDelayed
aws sqs get-queue-attributes \
  --queue-url https://sqs.us-east-1.amazonaws.com/623242866475/vautyn-correlation-dlq \
  --attribute-names ApproximateNumberOfMessages ApproximateNumberOfMessagesNotVisible ApproximateNumberOfMessagesDelayed
aws iam list-attached-role-policies --role-name vautyn-attribution-target-tf
```

Expected: caller account `623242866475`; mapping exactly `Disabled`; no
correlation-queue target; worker `VAUTYN_POLICY_PROCESSING=required` and
`VAUTYN_BOUNDARY_PATH=/var/task/boundaries/vautyn-iam-001.json`; source
`0/0/0`; DLQ `2/0/0`; target attachments safe (no `AdministratorAccess`).

The Case D implementation and acceptance tests are present in the pulled
checkout at HEAD `16499c8` as tracked repository files. This review did not
commit, push, or modify unrelated dirty paths.

### Executed Case D (2026-09-18T04:51Z, passed)

Executed exactly once under `VAUTYN_PART61_CASE_D_AUTHORIZED=1` as
`--case-d --execute`, after the review preflight above and the same
read-only rechecks repeated immediately before execution. Overall
verdict: **passed** — observation `passed`, shutdown `passed`,
acceptance `passed`; harness exit 0. The harness, not a manual
sequence, performed every operation.

A first invocation at 2026-09-18T04:48:56Z was blocked by the harness
preflight **before any write** (`PrerequisiteError: iam must use region
us-east-1`). Its journal
`build/acceptance/part6-1-case-d-20260918T044856Z.json` records
`acceptance=blocked`, `shutdown=skipped (activation_not_attempted)`,
and zero operations; its minted session was never used. The cause was
the harness's `require_client_region` (see the local-implementation
fix above): botocore resolves the IAM client's credential scope to
`aws-global`, so the live preflight could never pass. After the minimal
fix and its regression, 152 focused tests passed. The blocked
invocation performed no activation, assume, POST, attach, or
shutdown, so it is not an executed case.

Identities:

| Item | Value |
| --- | --- |
| Journal | `build/acceptance/part6-1-case-d-20260918T045113Z.json` |
| Run id | `20260918T045113Z` |
| Session / SourceIdentity | `v904b9bd893be4e4fbdc48ef465288d5c` |
| Span 1 | `01M2SDNDKVJY54CSSWMMD390QE` (S3 version `HM8V87IJ4N0O1acN.le8M1hp5sSczJpA`) |
| Span 2 | `01M2SDNDKVJY54CSSWMMD390QF` (S3 version `C4XhkZqBICLt5G9dxfdA6EEjOC1nExwe`) |
| CloudTrail event 1 | `43f0b57a-2104-47e2-816e-d455aa380153` |
| CloudTrail event 2 | `58cf9b09-a324-4df0-a819-752cd715d452` |
| AttachRolePolicy request ids | `c29dbae0-1d3f-48e8-89e9-5ceffd5d5941`, `881a048d-89e7-4d1b-aadb-dc8206055675` |

Plans. The harness generates a fresh plan at execution and applies that
exact binary; the saved review binary
(`alpha01-part6-1-case-d-pipeline-enable-20260918T044228Z.tfplan`) was
**not** applied:

| Stage | Binary | SHA-256 | Classifier | Totals |
| --- | --- | --- | --- | --- |
| Enable | `build/terraform/alpha01-part6-1-case-d-pipeline-enable-20260918T045114Z.tfplan` | `1d9668e0e74b33bc4f761cae7a4c8d3c1e5298709b8810fb63f6c45a9f6ba8db` | `enable` | 1 add / 1 change / 0 destroy: create `aws_cloudwatch_event_target.iam_attach_role_policy_correlation[0]`; mapping `enabled` false→true |
| Shutdown | `build/terraform/alpha01-part6-1-case-d-pipeline-disable-20260918T045210Z.tfplan` | `2de48b1363a13e32924a12b30e14680e50195e35a65f1e9565d0d7f7c9ff77fe` | `disable` | 0 add / 1 change / 1 destroy: mapping `enabled` true→false; delete the correlation target |

Operations, in journal order, exactly once each:

1. Apply activation (fresh enable plan, validated and fingerprinted
   before apply): `applied`; mapping reached `Enabled`; the
   correlation EventBridge SQS target was verified present after
   enable.
2. One `sts:AssumeRole` of `vautyn-agent-role-tf` with
   `RoleSessionName` and `SourceIdentity`
   `v904b9bd893be4e4fbdc48ef465288d5c`: `dispatched`, acceptance
   `passed`.
3. Collector POST span 1: HTTP **201**, evidence
   `spans/v904b9bd893be4e4fbdc48ef465288d5c/01M2SDNDKVJY54CSSWMMD390QE.json`.
4. Collector POST span 2: HTTP **201**, evidence
   `spans/v904b9bd893be4e4fbdc48ef465288d5c/01M2SDNDKVJY54CSSWMMD390QF.json`.
   The observation deadline was persisted after this POST and before
   either attach: fixed 20 minutes from `2026-09-18T04:51:33.850947Z`
   (`2026-09-18T05:11:33.850947Z`), never extended.
5. `AttachRolePolicy` 1 — policy A
   (`vautyn-attribution-deny-only`) onto
   `vautyn-attribution-target-tf`, using the assumed-role session:
   HTTP 200, request `c29dbae0-1d3f-48e8-89e9-5ceffd5d5941`,
   `retry_count=0`.
6. `AttachRolePolicy` 2 — the same allowlisted policy A, idempotent
   re-attach: HTTP 200, request
   `881a048d-89e7-4d1b-aadb-dc8206055675`, `retry_count=0`.
7. Observation through the actual EventBridge→SQS→Lambda pipeline:
   `passed` (both correlations finalized 04:52:02Z, before the
   deadline's first poll interval).
8. Mandatory shutdown: fresh disable plan generated **after**
   activation, classified `disable`, fingerprinted
   (`2de48b13…`), `attempting` persisted at
   `2026-09-18T04:52:18.286779Z` before apply, applied once
   (`confirmed`, `reapplied=false`), verification `passed`.

No resend, replay, restart, second activation, extra attach, repair
attempt, queue receive/purge/delete/redrive, policy detach, or package
rebuild occurred.

Stored evidence, read back independently after the run:

- Correlations at
  `SESSION#v904b9bd893be4e4fbdc48ef465288d5c` /
  `CORRELATION#43f0b57a-2104-47e2-816e-d455aa380153` and
  `CORRELATION#58cf9b09-a324-4df0-a819-752cd715d452`: both
  `AttachRolePolicy` / `iam.amazonaws.com`, `status=ambiguous`,
  `terminal=true`, `finalization_reason=ambiguous`, **no**
  `matched_span_id`, `candidate_count_recorded=2`, candidates exactly
  the two minted spans; first received `2026-09-18T04:51:39.979Z` /
  `04:51:40.016Z` (EventBridge→SQS delivery of the two IAM calls);
  correlated `2026-09-18T04:52:02.351Z` / `04:52:02.426Z`.
- Findings for both events at the expected keys (rule
  `VAUTYN-IAM-001` v1, boundary v1 digest
  `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`):
  `within_boundary` / `approved_tuple`, observed role
  `vautyn-attribution-target-tf`, observed policy
  `arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only`.
- Worker completion logs (`/aws/lambda/vautyn-correlation-worker`,
  04:52:03Z): SQS MessageIds
  `7db7da74-60a2-46f8-8f61-2c18961a9ae0` and
  `b105a1ee-5245-4023-897e-6675ca4fb09f`, each `receive_count=1`,
  `policy_processing=required`, `finding_status=created`,
  `policy_outcome=within_boundary`, `policy_reason=approved_tuple`,
  boundary v1 digest as above, `attribution_state=finalized`,
  `message_completed=true` — connecting the IAM calls → CloudTrail
  events → SQS deliveries → stored records.

Final read-only state, verified after the run: mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` exactly `Disabled`; paginated
EventBridge targets probe log only; source `0/0/0`; DLQ `2/0/0`;
worker `Active` / `CodeSha256=r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=`
with `VAUTYN_POLICY_PROCESSING=required` and the reviewed boundary
path; policies A and B still v1 explicit-deny-only; the scoped agent
grant still exactly A+B on the attribution target; target attachments
still exactly A and B (the second policy-A attach was idempotent);
Terraform outputs back to
`correlation_pipeline_enabled=false`,
`correlation_mapping_enabled=false`,
`correlation_eventbridge_target_enabled=false`, with
`attribution_case_b_enabled=true`, `collector_ingress_enabled=true`,
and `investigator_hosting_enabled=true` preserved. The operator
boundary was not changed.

### Live execution (completed; do not rerun)

Case D has been executed once and passed. Do not rerun it, do not
reuse `VAUTYN_PART61_CASE_D_AUTHORIZED` for another case, and do not
attach or detach policies to "repeat" the scenario. At this Case D
checkpoint, Case E had not run; its later outcomes are recorded below.
The original denied Scenario 1 match remains unresolved; Part 6 was
still incomplete at this Case D checkpoint.

## Case E — unrelated human/manual AWS activity

**Executed and passed in a separately authorized new run.** The tested
event was `iam:AttachRolePolicy`
against the existing attribution target role and existing deny-only
policy A, performed by a separate assumed role whose CloudTrail
`sessionIssuer.arn` differs from the authoritative boundary's
`execution_identity.role_arn`. Both request parameters must be valid;
an unrelated human assuming `vautyn-agent-role-tf` cannot serve as
Case E because this boundary cannot distinguish that person from the
monitored agent. An IAM user would exercise the separate
`unsupported_identity_type` branch and is not this selected case.

**Policy applicability:** The exact expected finding is
`cannot_evaluate` / `no_applicable_boundary`, with
`boundary_applicable=false`, no `agent_id`, no severity, and no
violation. Identity applicability is checked before resource
extraction, so the finding can omit observed role and policy fields
even when the event's request parameters are valid. The event and
finding must be linked by the actual event ID; neither the synthetic
fixture nor a planned ARN is AWS evidence.

**Attribution:** Stage 1 keys candidates by account and SourceIdentity,
not by the policy boundary. With **missing SourceIdentity**, the
previous worker persisted the finding but repeatedly failed the SQS
record, including after the retry deadline. Redelivery cannot add a
SourceIdentity to the immutable event, so delayed telemetry cannot
repair this case. The locally corrected worker records an explicit
`skipped` / `source_identity_absent` attribution disposition and
acknowledges after a durable `created` or validated `already_present`
finding. It writes **no correlation**, and this is not a terminal
`no_match` record. The correction is deployed. The successful live
action used an unrelated role session without SourceIdentity;
do not mint an artificial Vautyn session or collector span merely to
make a UI attribution record. A distinct SourceIdentity with no spans
is a separate local control: it retries before the deadline and can
finalize `no_match` / `no_candidates` after the deadline. A colliding
SourceIdentity can still produce attribution independently, so Case E
must not assert that an unrelated issuer alone makes correlation
impossible.

**Message completion and persistence:** Required-policy mode completes
this delivery only when the finding write returns `created` or
`already_present` and the supported action plus assumed-role identity
are structurally usable. Unsupported actions, malformed or contradictory
identity, and malformed SourceIdentity values are not acknowledged as
skips. A confirmed or uncertain finding write failure, conflict, or
unusable collision returns partial failure and prevents correlation.
An uncertain write may already have committed; a later delivery can
validate it as `already_present` before completing. The attribution-only
mode still fails a missing-SourceIdentity record because it has no
durable policy finding gate; this local change does not broaden that
mode. No operator resend of the IAM action is permitted. The executor
inspects the durable finding by key and reconciles uncertainty
before claiming policy acceptance. A preserved-event replay, if
separately authorized later, cannot prove automatic
EventBridge-to-SQS delivery.

**Investigator visibility:** A persisted finding is independently
queryable by account and event ID through the finding lookup contract.
The session timeline attaches findings to correlation events; without
a correlation there is no session-linked Case E row. UI visibility
must therefore be reported separately from durable finding acceptance.

**Local evidence:** `tests/test_part6_1_case_e_preparation.py` and
`tests/test_part6_1_case_e_execution.py` use synthetic event, plan,
journal, and in-memory table fixtures. Run
`.venv/bin/python scripts/run_part6_1_case_e_acceptance.py --review-only`
for the current review plan; it constructs no AWS client. The live
executor has a separate `--execute` plus
`VAUTYN_PART61_CASE_E_AUTHORIZED=1` gate. Its [bounded procedure](alpha01-part6-case-e-live-procedure.md)
documents the command, evidence, and shutdown. One authorized
invocation stopped during plan validation before any operation attempt.
A separately authorized invocation executed one Case E IAM action and
observed the expected finding, skipped attribution completion, and no
exact-event correlation; the durable overall verdict is
`failed_shutdown` because broader post-shutdown inspection failed.
Both journals and the later read-only final-state check are recorded in
that procedure. The historical failing check and underlying cause are
unknown; the local executor now records check-level safe diagnostics for
future failures. A third, separately authorized invocation passed with
new event `9380cb2a-d7e0-4acf-9288-4933cb7677a7`, the required
finding and exact-event completion, an exhausted one-page no-correlation
scan, and durable verified shutdown. Its journal and plan hashes are in
the procedure. The earlier `failed_shutdown` verdict is unchanged;
Case E is passed on the new run.

**Identity prerequisite:** The opt-in Case E role and its exact inline
grant were deployed once and verified through read-only IAM inspection.
The existing agent grant still belongs to the monitored agent role and
includes policy B when Case B is enabled. The dedicated Case E role
trusts only the named operator principal and has an inline grant allowing
only `iam:AttachRolePolicy` on
`arn:aws:iam::623242866475:role/vautyn-attribution-target-tf` when
`iam:PolicyARN` equals
`arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only`.
Deployed role name: `vautyn-case-e-unrelated-role-tf`. The preapply
read-only AWS inspection found no role of that name and identified the caller as
`arn:aws:iam::623242866475:user/vautyn-operator`. The proposed trust
permits only that exact principal to call `sts:AssumeRole` and omits
`sts:SetSourceIdentity`; the successful direct-user AssumeRole call
omitted `SourceIdentity`. A changed credential path or explicit deny
would be a future execution blocker. The exact proposed JSON policies and
read-only observations are in the linked preparation document. The
IAM prerequisite deployment and postapply verification are recorded
in the linked preparation document and deployment journal.
Preserve the authoritative boundary, policy B, its scoped agent grant,
and A+B attachments. The opt-in flag `attribution_case_e_enabled`
defaults to false and must remain true in future activation and
shutdown plans, alongside `attribution_case_b_enabled=true`.

**Bounded execution contract:** Use a distinct Case E authorization token,
separate from Cases B and D, and one owner. Cap at one role assumption,
one deny-only policy A attach, zero collector POSTs, zero manual queue
sends, and zero retries or resends after an uncertain write. Use the
existing harness's validated plan, durable `attempting` entries before
every write, fixed observation deadline, separate delivery and
acceptance results, and mandatory fresh validated full-pipeline
shutdown after any activation attempt. Both activation and shutdown
must retain `attribution_case_b_enabled=true` and, after prerequisite
deployment, `attribution_case_e_enabled=true`. Stop on failed
prerequisite, unexpected identity, ambiguous write, absent durable
finding, unexpected attribution, timeout, or failed shutdown. Verify
the mapping is exactly `Disabled` and the correlation queue target is
absent; persist the final verdict and shutdown evidence before any
pass. If automatic delivery is absent, record that outcome without
resending the action. The second authorized invocation has a durable
`failed_shutdown` verdict. A third authorized invocation followed this
contract and durably passed; these are separate runs with separate
events. Part 6 remained incomplete at this Case E checkpoint, before
the later approved Case C amendment.

## Case F — duplicate delivery (executed, passed)

Replay **only** an event whose finding and correlation are already
finalized. Require both records unchanged, including original
timestamps, a new delivery-specific completion log, and no extra
finding revision.

**Executed once.** This is a `preserved-live-event / duplicate-delivery`
replay of the Part 4.4 envelope. It is not first processing, not a new
AWS action, and not a fresh EventBridge-delivery test. Do not repeat
it. Do not resend the envelope.

See [Executed Case F](#executed-case-f).

## Additional eligibility regression

A span that records policy A while AWS records policy B must remain
ineligible. Sequential telemetry that finalizes before a later
competitor arrives is a recorded limitation, not manufactured
ambiguity. Local mocked worker tests already cover mismatch
ineligibility. Not selected as the next live write.

## Executed Case F

**Case F, duplicate delivery of the Part 4.4 preserved envelope.**

Label: **`preserved-live-event / duplicate-delivery`**. Overall harness
verdict: **passed**. Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` is
exactly `Disabled` again. Paginated EventBridge targets contain the
probe log only; the correlation-queue ARN is absent.

This conversation was the sole execution owner. Review-only ran first.
Execute ran once with `VAUTYN_PART61_DUPLICATE_DELIVERY_AUTHORIZED=1`.
Part 4.4 authorization was not set. The run was not restarted or
resumed.

| Item | Value |
| --- | --- |
| Classification | preserved live replay (duplicate), not first processing |
| Envelope | gitignored `build/acceptance/part4-4-preserved-live-event-72aabfac-eventbridge-envelope.json` |
| SHA-256 | `77186f439db00805c0aa806e8853aaf63da7dcf6c846ea111cf10d2b7613702b` |
| Bytes | `1713` |
| Event | `72aabfac-dee0-4411-8787-17dadd91b03e` |
| Session | `v48450e2cfdb14a3386b267b8dc78deed` |
| Finding SK | `FINDING#72aabfac-dee0-4411-8787-17dadd91b03e#us-east-1#VAUTYN-IAM-001#1#1#82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7` |
| Original `evaluated_at` | `2026-09-16T06:38:55.576591Z` |
| Correlation SK | `CORRELATION#72aabfac-dee0-4411-8787-17dadd91b03e` |
| Original `first_received_at` | `2026-09-16T06:38:33.203000Z` |
| Original `retry_deadline` | `2026-09-16T06:53:33.203000Z` |
| CloudTrail `event_time` | `2026-09-15T23:03:59Z` (unchanged) |

The executor reuses the Part 4.4 harness helpers. Part 4.4 `--execute`
still requires first-processing and still rejects existing records.
`--duplicate-delivery` journals `preserved-live-event / duplicate-delivery`.

`require_duplicate_replay()` is only a presence gate. Execution
deserialized the complete DynamoDB finding and correlation items
(Decimal numbers, never float), then reused
`parse_stored_finding_item()` / `validate_policy_finding_item()` and
the correlation recovery contract. It also required parseable
timezone-aware timestamps, a positive integral `receive_count`, the
prepared original `evaluated_at` / `first_received_at` /
`retry_deadline`, identities, terminal match on the selected span, and
finding semantic-digest integrity. It did not reevaluate the event or
rewrite a supplied digest. The original typed items were journaled and
compared after replay. Presence alone cannot pass.

The prepared fixture does not record historical `correlated_at` or
`receive_count`. Those values were captured from the live items at
execution and remained unchanged; they are not invented originals.

### Journal and baseline

Journal:
`build/acceptance/part6-1-duplicate-delivery-20260916T221305Z.json`
(`run_id=20260916T221305Z`). Caller during post-run verification:
`vautyn-operator` in account `623242866475`.

Complete typed baseline digest:
`bdcc36edea33498879fa9955c5305fd047629597627a74a6c4ac6fa2f33ab284`.

Captured pre-replay values (not independently preserved earlier):

| Field | Captured value |
| --- | --- |
| `correlated_at` | `2026-09-16T06:38:55.576591Z` |
| `receive_count` | `1` |
| finding `semantic_digest` | `4cad129dc1d0a017678e1053105bbc22e734e92376ad1ea86c31055a735ffccc` |

Finding-key set at baseline was exactly the prepared key.

Source baseline `0/0/0`. DLQ baseline `2/0/0`.

### Activation and send

Fresh mapping-only enable plan generated at runtime (not the Part 4.4
enable binary):

- `build/terraform/alpha01-part6-1-mapping-only-enable-20260916T221307Z.tfplan`
- SHA-256 `354fdf4ce57127412bd1ded15da5e0833c35dbe5d1b43c00d93a86eec637c1a9`
- Terraform **0 to add, 1 to change, 0 to destroy**
- `aws_lambda_event_source_mapping.correlation` update in place:
  `enabled=false` → `true` on UUID `c2069cca-084f-4a69-869d-f42f9c1bde42`

Harness validated JSON from that exact binary, then applied it. Journal
operation `apply_activation` status `applied`.

One `SendMessage` (`total_max_attempts=1`, `resend=false`):

| Field | Value |
| --- | --- |
| MessageId | `22acbec0-ceed-4b86-9192-a7bcc78e8ea8` |
| attempted_at | `2026-09-16T22:13:33.693051Z` |
| HTTP | `200` |
| request_id | `1da8803b-5596-562a-8c5c-e31e435b5813` |
| kind | `success` |
| envelope SHA-256 | `77186f439db00805c0aa806e8853aaf63da7dcf6c846ea111cf10d2b7613702b` |

### Observation (five minutes from send)

Observation status **passed** inside the five-minute window. The
harness required complete equality of the typed finding and
correlation against the captured baseline, unchanged original clocks,
unchanged captured `correlated_at` / `receive_count`, and an unchanged
finding-key set. It did **not** require `first_received_at` to follow
this new send.

Completion log (one `FilterLogEvents` page, no `nextToken`; stream
`2026/09/16/vautyn-correlation-worker[$LATEST]20cbb5f2082c483188312e0caf84d5b4`;
CloudWatch `timestamp=1789596836697` / `2026-09-16T22:13:56Z`):

| Field | Value |
| --- | --- |
| `message_id` | `22acbec0-ceed-4b86-9192-a7bcc78e8ea8` |
| `cloudtrail_event_id` | `72aabfac-dee0-4411-8787-17dadd91b03e` |
| `policy_processing` | `required` |
| `finding_status` | `already_present` |
| `attribution_state` | `already_final` |
| `message_completed` | `true` |
| `processing_state` / `category` | `already_final` |
| `policy_outcome` | `within_boundary` |
| `policy_reason` | `approved_tuple` |

Full-record comparison: complete finding equal to baseline; complete
correlation equal to baseline; finding-key set unchanged (exactly the
prepared key). Original `evaluated_at`, `first_received_at`,
`retry_deadline`, captured `correlated_at`, and captured
`receive_count` unchanged.

At acceptance, source queue had returned to `0/0/0` and DLQ remained
`2/0/0`.

### Shutdown

Fresh mapping-only disable plan generated after activation:

- `build/terraform/alpha01-part4-4-mapping-only-disable-20260916T221409Z.tfplan`
- SHA-256 `db03b0806bae607cb9332d82e6237aae0018c72f7836699788ac64fe328617c1`
- Terraform **0 to add, 1 to change, 0 to destroy**
- `enabled=true` → `false` on the same mapping UUID

Journal shutdown status **passed**, `mapping_state=Disabled`.

Post-run verification (same conversation, after the harness returned):

| Check | Observed |
| --- | --- |
| Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` | exactly `Disabled` |
| EventBridge targets | one target, probe log `/vautyn/eventbridge-probe`; no `NextToken`; correlation-queue ARN absent |
| Source queue | `0/0/0` |
| DLQ | `2/0/0` |

Do not apply the 4.4 enable binary. Do not reuse
`VAUTYN_PART44_INTEGRATED_WORKER_AUTHORIZED`. Do not repeat this Case F
run.

Executed command (do not rerun):

```sh
.venv/bin/python scripts/run_integrated_worker_acceptance.py --duplicate-delivery
```

```sh
VAUTYN_PART61_DUPLICATE_DELIVERY_AUTHORIZED=1 \
  .venv/bin/python scripts/run_integrated_worker_acceptance.py \
  --duplicate-delivery --execute
```

## Local artifacts (this subpart)

- [`tests/fixtures/part6_1_duplicate_delivery.json`](../tests/fixtures/part6_1_duplicate_delivery.json)
- [`tests/test_part6_1_duplicate_acceptance.py`](../tests/test_part6_1_duplicate_acceptance.py)
- [`tests/fixtures/part6_1_missing_finding.json`](../tests/fixtures/part6_1_missing_finding.json)
- [`tests/test_part6_1_missing_finding_acceptance.py`](../tests/test_part6_1_missing_finding_acceptance.py)
- [`tests/fixtures/part6_1_synthetic_missing_params.json`](../tests/fixtures/part6_1_synthetic_missing_params.json)
- [`tests/fixtures/part6_1_synthetic_missing_params_eventbridge.json`](../tests/fixtures/part6_1_synthetic_missing_params_eventbridge.json)
- [`tests/fixtures/part6_1_synthetic_missing_params_span.json`](../tests/fixtures/part6_1_synthetic_missing_params_span.json)
- [`tests/test_part6_1_synthetic_missing_params_acceptance.py`](../tests/test_part6_1_synthetic_missing_params_acceptance.py)
- Duplicate-delivery, original missing-finding, and synthetic
  missing-params modes on the existing Part 4.4 harness
  (`scripts/run_integrated_worker_acceptance.py`):
  `--duplicate-delivery` / `--missing-finding` /
  `--synthetic-missing-params`, distinct authorization variables. Part
  4.4 `--execute` still requires first-processing. Case F `--execute`
  still requires both records already final. Original Case C
  `--execute` stays blocked without the recovered envelope.

Local Case F tests and Part 4.4 regressions passed before the Case F
live run. Case F live execute is recorded above; it was not rerun.
Original Case C remains live-blocked. Synthetic Case C journal and
retry-clock acceptance gaps were closed locally with mocked tests, then
this synthetic Case C live execute passed once; it was not rerun.

## Status

Case A passed its paired outcome in preserved-live-event worker replay.
Case B's agent action and preserved-live-event worker replay passed
their respective scopes; automatic EventBridge-to-SQS delivery was not
demonstrated for A or B. Original Case C missing-finding is **prepared
locally and live-blocked** on the unrecovered original EventBridge
envelope. Synthetic C (`synthetic-event / live-collector`) **passed**
once (`tool_executed=false`, `live_iam_action_executed=false`). The
approved amendment credits this result for the Part 6 behavioral
criterion; it does not close original-event recovery. Case D passed
once in a fresh full-pipeline run
after a blocked preactivation attempt. Case E passed in a new,
separately authorized full-pipeline run; its earlier `failed_shutdown`
journal remains failed with unknown cause. Case F duplicate delivery
passed by preserved-event replay. The
[reconciliation](alpha01-acceptance-reconciliation.md) links each
available journal and the approved scope decision.
The new run's fresh shutdown and broad final inspection found mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` exactly `Disabled`, no
correlation-queue target across pagination, source `0/0/0`, DLQ `2/0/0`,
and reviewed worker, boundary, and IAM state. Part 6 meets its amended
criteria; original-event recovery remains deferred and untested. The
original denied Scenario 1 match remains a separate unresolved broader
Alpha/master-plan gate; it is not a Case C or Part 6 finish clause. The
[decision memo](alpha01-case-c-decision-memo.md#approved-amendment--18-september-2026)
preserves the original Case C recovery requirement and records the
owner's approved scope change.
[Part 7](alpha01-part7-self-run-comparison.md) is prepared
but not scored.
