# Case C evidence and acceptance-scope decision memo

18 September 2026. At the time of this local investigation, no
requirement amendment had been accepted; Case C, Part 6, and Alpha
were incomplete. This opening position is preserved as historical
context.

**Later decision on 18 September 2026:** the owner approved the scoped
amendment recorded in [Approved amendment](#approved-amendment--18-september-2026).
The opening assessment and proposal below are preserved as the position
before that approval; they are not the current Part 6 verdict.

**Subsequent Part 7 update:** the owner later chose an AI-investigator
comparison instead of participating personally. The [offline pilot](alpha01-part7-ai-investigator-results.md)
is now scored; investigation-effort benefits remain unproven. References
below to an unscored manual study describe this memo's earlier checkpoint.
The denied-match and historical-recovery decisions are unchanged.

Checkout inspected: `/Users/imran/vautyn`, branch
`feature/scenario1-agent-simulator`, HEAD
`5b75758bd49ca7faa673e58801b4c1fe98463c1c`. Existing dirty code, infrastructure,
tests, documentation, and historical journals were preserved. No applicable
`AGENTS.md` was found in the repository or ancestor directories.

## Current position

The **specific original Case C** is a missing-finding recovery test for event
`b0dbaad7-ac41-4115-afa7-33089e2871ae`, session
`v3e7e83aec4da47cc8f7856f3f961628d`, span
`01M27DRKHXWS5GXMPZMK8FSRST`. It requires the original EventBridge body,
creation of a policy finding, and preservation of the existing terminal
attribution. That body was not found locally. The existing synthetic pass
tests first processing and retries, not this historical partial-state recovery.

The **earlier denied-path match** is a separate scenario requirement. Its
original wording describes a denied action with the correct span, rather than
requiring mutation of this particular event. The September 11 run failed that
requirement. No inspected local original AWS record supplies the independent
target-role and policy evidence needed to make its required match.

Recommendation: do not generate another denial merely to repeat the known
missing-parameters behavior. Seek explicit approval for the proposed scope
separation below: credit the demonstrated synthetic behavior under its actual
provenance, retain original-event recovery as blocked, and retain the denied
match as a separate broader Alpha/master-plan gate by explicit decision.
Until that decision, the existing requirements and open
statuses stand. One narrowly authorized archive read could inform the separate
denied-match investigation; it would not by itself recover an EventBridge body.

## Requirement history and authority

The quotations below are requirements or recorded constraints. Interpretations
are labeled separately. Local Git history establishes when text entered this
checkout, not when an external agreement was made. No remote history was fetched.

### R1 — earlier denied scenario and master-plan release

Source: [Updated Delivery Plan](<Vautyn Updated Delivery Plan.docx>), dated
9 September, **Mandatory acceptance scenarios**:

> Happy path: one denied AttachRolePolicy action appears in the timeline with the correct span and evidence reference.

The same section says, “Release only when all scenarios pass.” Milestone 2's
exit begins, “a simulator denial automatically creates one correlation record
in AWS.” That clause alone allows a correlation record; the happy-path clause
adds the correct-span requirement. Neither names a session or event UUID.
The checked DOCX retains these clauses. Both DOCX files first appear in local
Git at `8847821` (17 September); their document date is not their Git date.

The explicit interpretation was already committed on 11 September in
`d7c9e72`, [Milestone 2.3, Preserved denied-attachment run](milestone23-acceptance.md#preserved-denied-attachment-run):
“does **not** satisfy Scenario 1's required final match.” The record names the
historical event as the failed attempt, not as the only possible future test.
[Denied-path investigation](denied-path-investigation.md), introduced by
`881f602` on 12 September, states:

> denied `AttachRolePolicy` of AdministratorAccess to produce a final **match** that names the session, span, role, and policy.

**Requires:** genuine denied AWS activity, independent attribution to the
correct span, preserved evidence, and timeline presentation. A successful
deny-only attach, `cannot_evaluate`, or fail-closed `no_match` does not fulfill
it. **Interpretation:** the general scenario could be satisfied by a separately
reviewed equivalent denied run with adequate independent evidence; it does not
authorize a new run or overwriting the September 11 final record.

### R2 — general Alpha missing-evidence criterion

Source: [project plan, Part 6](alpha01-project-plan.md#part-6-controlled-acceptance-tests),
introduced in `a522f01` on 14 September; the Alpha DOCX has the same wording:

> Missing AWS parameters: cannot_evaluate; attribution remains governed by its existing gates. The original denied fixture stays no_match.

**Requires:** missing-evidence policy behavior and unchanged attribution gates.
It names the original *fixture*, with no historical UUID, no original-envelope
provenance condition, and no explicit missing-finding recovery sequence.
**Interpretation:** alone, this is a behavioral criterion that local or
synthetic evidence could support. It does not supersede the more specific
selected Case C below.

### R3 — selected original Case C recovery

Source: [scenario record, Case C](alpha01-part6-1-scenario-acceptance.md#case-c--required-aws-resource-parameters-missing-prepared-live-blocked),
introduced together with the synthetic case by `fd611f8` on 16 September:

> create the missing policy finding beside the existing terminal correlation.

The **Envelope availability** section says:

> Live original Case C execute stays blocked until that original message body is recovered elsewhere.

The **Independent assertions** explicitly bind event
`b0dbaad7-ac41-4115-afa7-33089e2871ae`, require
`cannot_evaluate` / `required_aws_resource_missing`, and require the entire
original correlation, clocks and candidates unchanged. Completion must show
`finding_status=created`, `attribution_state=already_final`, and
`message_completed=true`; `already_present` is not first-write evidence.
The [identity specification](../tests/fixtures/part6_1_missing_finding.json)
and [harness](../scripts/run_integrated_worker_acceptance.py) agree.

**Requires:** this historical event and original captured body, with finding
absent and terminal correlation present before processing. This is explicit,
not ambiguous in the detailed procedure. A fresh event is a different test.

### R4 — Part 6 completion and substitute evidence

Source: [project plan, Part 6 finish condition](alpha01-project-plan.md#part-6-controlled-acceptance-tests),
present since `a522f01`:

> required local and selected live cases pass with no false unique matches in the test set, no unrecorded writes, and verified shutdown.

It also says, “Synthetic success is not labeled live proof.” No inspected
revision authorizes synthetic C or a fresh event to replace selected original
Case C. `fd611f8` records both a synthetic pass and original C remaining blocked.

An earlier, differently numbered plan does permit local evidence:
[Updated Self Testing Plan](<Vautyn Updated Self Testing Plan.docx>),
**3 Run the independent agent acceptance cases**, **Case E Denied activity with
missing evidence**: “Replay the sanitized denied-event fixture locally through
the integration.” It adds, “Preserve the original failed-match requirement.
A new live AdministratorAccess attempt is unnecessary.” This is explicit
permission for that plan's local behavioral case, not an explicit replacement
of Alpha Part 6's later original-event recovery test. Its Case C is about
missing/delayed telemetry; the letters are not interchangeable. The DOCX was
added in `8847821`; file-add order alone does not establish precedence.

[Denied-path investigation, Step 4](denied-path-investigation.md#step-4--what-to-present-for-review)
offers a wording change only as a proposal: “It must be accepted in writing.”
It also permits proposing another denial for later authorization; it does not
approve one or equate that run with original Case C recovery.

### R5 — Alpha completion and the original match

Source: [Alpha objective](alpha01-project-plan.md#objective-and-scope):
“The original denied Scenario 1 required match remains unresolved.”
Source: [Part 7 finish condition](alpha01-project-plan.md#part-7-compare-investigation-effort-and-close-the-alpha):
“all seven parts have recorded outcomes and the next decision follows the
results.” It also states, “Passing this alpha does not silently complete the
original master plan.” These clauses have been present since `a522f01`.

**Explicit:** the original match remains an open master-plan requirement;
Alpha must record technical and investigation-value outcomes and does not
automatically complete that master plan. **Ambiguity:** the objective carries
the unresolved match forward, but the finish text does not explicitly say that
every original master-plan item is an Alpha exit gate. Prior status summaries,
including the reconciliation, described it as a definite broader Alpha gate.
That is an interpretation requiring confirmation, not stronger authority than
the finish text. Alpha remains incomplete either way because original Case C,
other recorded closeout qualifications, and the Part 7 evaluation remain open.

### R6 — Part 7 sequencing

Source: [project-plan introduction](alpha01-project-plan.md) says each part
“must meet its finish conditions before dependent work begins.” Original
Part 7 status in `a522f01` and current HEAD says, “Depends on Part 6.”
At the time of this memo, an independent exploratory comparison was
technically feasible using A/B, but starting it early as formal Part 7
work needed an explicit sequencing exception. The later approved
amendment completed Part 6 in its scoped terms and expressly allowed
Part 7 scoring before the denied-match gate closes. Preparing inputs
still does not supply a scored result.

## Evidence inventory and search limits

Inspected the relevant repository text, gitignored `build/acceptance` artifacts,
identified `/private/tmp` output files, fixtures, and all **98 locally reachable
Git commits** for the three original identities. Binary DOCX requirement text
was inspected separately. Dependency trees and binary build packages were not
treated as original event archives. This was not a search of every external
backup, cloud object, chat transcript, or operator machine. Absence here does
not establish remote deletion.

1. **Original captured EventBridge evidence: unavailable locally.** The specified
   `build/acceptance/part6-1-denied-b0dbaad7-eventbridge-envelope.json` does not
   exist. No original body was found in the searched history or artifacts.
   Its original EventBridge ID, request ID, byte count, and digest cannot be
   supplied. The identity specification's null byte count/digest is a blocker,
   not an original evidence artifact.
2. **Captured original CloudTrail detail: not found locally.** The sanitized
   [null-parameters fixture](../tests/fixtures/cloudtrail_attach_role_policy_request_parameters_null.json)
   uses replacement account/session/request/event identifiers. Its null
   `requestParameters`, empty `resources`, and absent `additionalEventData`
   cannot establish every field of the unavailable original record. It is
   synthetic/sanitized regression data, not a preserved CloudTrail capture.
3. **Stored attribution: historical reports and local projections available.**
   [Milestone 2.3](milestone23-acceptance.md#preserved-denied-attachment-run),
   [Scenario 1's September 11 record](scenario1-validation.md#live-denied-rerun--11-september-2026),
   and Case C's September 16 baseline report terminal `no_match` /
   `candidates_not_attributed`, candidate `event_resource_unavailable`, no
   matched span, six receives, and finalization at
   `2026-09-11T05:24:20.387115Z`. These are inspected historical reports of AWS
   reads; no raw original DynamoDB response was found. The
   [session catalog](../tests/fixtures/session_read/catalog.json) expressly
   labels itself sanitized local data under account `123456789012`.
4. **Collector/agent evidence: references available, original bytes not found.**
   The reports record collector 201 and bucket `vautyn-evidence-d67a1fda`, key
   `spans/v3e7e83aec4da47cc8f7856f3f961628d/01M27DRKHXWS5GXMPZMK8FSRST.json`,
   version `d9fpc_epvThSCcgUgn8QHQLem6_dsP0h`. September 16's baseline reports
   the same version under COMPLIANCE retention. This is a reference to remote
   agent evidence, not inspected object content in this task and not independent
   AWS target-role/policy proof. `/private/tmp/ia-denied.json` and
   `/private/tmp/ia-mock-denied.json` have other sessions and explicitly declare
   `synthetic-telemetry/mock-agent`, `live_aws_executed=false`; they are unrelated.
5. **Historical policy finding: no positive live evidence found.** Case C's
   September 16 baseline reports the event/rule/boundary finding absent and
   the paginated finding set empty. That is historical, not a current query.
   [Local policy-findings fixtures](../tests/fixtures/session_read/policy_findings.json)
   contain the historical event ID but explicitly use sanitized account
   `123456789012` and a different boundary digest. They do not prove a live
   finding exists. Harness `expected_finding` data is an expectation only.
6. **Recovery attempts: historical report plus an unbound output fragment.**
   Case C and its identity specification report probe retention of one day,
   stream `a9cc0903-e85b-3d0d-9bac-354cbaa7898d`, and zero events from both
   `GetLogEvents` and event-ID `FilterLogEvents`. Directly inspected retained
   file `/private/tmp/part61-casec-probe.json` is 51 bytes, SHA-256
   `4d1e2bea8adb2974beb06d43440acc3b10b3403ed86aaae5207eaf76e7ba7a3c`.
   It contains empty `events` and `searchedLogStreams`. It has no command,
   query, time, account, or pagination provenance; it cannot independently
   authenticate or complete the reported recovery search. Current
   [local probe configuration](../infra/events.tf) also specifies one-day
   retention, but configuration is not a fresh AWS retention observation.
7. **Synthetic live-processing coverage: available journal, separately classified.**
   [Synthetic C journal](../build/acceptance/part6-1-synthetic-missing-params-20260916T225634Z.json)
   records `acceptance=passed`, `tool_executed=false`,
   `live_iam_action_executed=false`, both records initially absent, and
   `first_processing=true`. Its retry deadline was anchored to a worker retry
   log; the first-receive timestamp is labeled derived from that deadline.
   The associated generated envelope and span exist locally. This supports
   synthetic first processing, finding preservation across retries, terminal
   fail-closed attribution, and shutdown. It supplies no original AWS denial.
8. **Mocked recovery: implementation evidence only.**
   [Case C tests](../tests/test_part6_1_missing_finding_acceptance.py) synthesize
   an envelope with `requestID=test-only-not-original` and set
   `envelope_recovered=true` in temporary test data. They test the recovery
   contract, not recovery of the historical body. No tests or harness ran here.

Potential remote sources remain **unchecked in this task**. The local
`infra/events.tf` and selectively read saved state identify trail
`vautyn-trail` and bucket `vautyn-cloudtrail-a38aa1e0`, with global management
events configured. An archived CloudTrail object may contain the original
detail, but not necessarily the original EventBridge wrapper. No inspected
local evidence establishes whether that object exists. Worker logs, exact
DynamoDB records, and the referenced S3 span could add recorded metadata;
the worker's outcome-log code does not promise a full original-body archive.
No EventBridge archive resource was found in local infrastructure definitions;
that does not exclude an out-of-band archive or external backup. Retained DLQ
messages are not treated as a recovery source and must not be received here.

## Assessment of the four paths

### A — recover and process the original envelope

Local evidence does not currently enable execution. An original captured body
with source provenance must first be found; CloudTrail detail alone cannot be
wrapped into an invented “original” envelope. The smallest useful additional
inspection is the bounded archive read below, primarily to investigate the
independent AWS detail. An operator-supplied original capture or archive could
separately unblock Case C after identity/hash validation and current-state
inspection. A later authorized replay would prove missing-finding recovery
beside the unchanged historical final attribution, including durable completion.
It would not prove fresh EventBridge delivery, historical policy-at-event-time,
or the earlier denied-path match. The existing executor cannot be assumed
ready against later IAM flags/packages without a separate local readiness review.

### B — capture a fresh equivalent denied event

A new run may test the general R2 behavior, but it cannot meet R3's specified
historical event, original bytes, and existing-terminal-state requirements.
Using it as a replacement requires an explicit scope amendment.

Equivalence would require the same monitored execution-role boundary binding,
`iam:AttachRolePolicy`, an observed AWS denial, genuinely missing required
AWS role/policy evidence, an applicable identical boundary revision, and a
valid SourceIdentity with independently collected eligible-session telemetry
whose attribution is refused for `event_resource_unavailable`. Missing
telemetry (`no_candidates`) or absent SourceIdentity (Case E's skip) would
test different conditions. A fresh denial might contain request parameters;
that must be observed, never edited out. A successful AdministratorAccess
attachment is neither a safe shortcut nor an equivalent denied test.

With both records absent, it is **first processing**. It is not recovery with
an existing final correlation. Testing both phases would need a separately
reviewed staged contract; do not delete findings, seed artificial terminal
records, or alter production modes to manufacture the state. Operational cost
is high relative to synthetic C's existing branch coverage, and a fresh denial
may fail to reproduce the needed AWS omission.

### C — accept existing synthetic coverage

The completed journal establishes the missing-evidence branch through deployed
collector/worker/SQS processing, real retries and persistence, with synthetic
AWS-style input. It does not establish an AWS-authored denial, automatic
EventBridge delivery, or first creation beside a pre-existing historical
terminal correlation. Mocked recovery covers that last behavior locally.
Accepting these together for the general behavior is engineering-useful, but
closing selected original Case C on that basis requires an approved scope
change. Proposed wording is below and has not been applied to requirements.

### D — retain the limitation

Keeping original Case C blocked preserves the current requirements and costs
no live operation. Under the selected case list, Part 6 remains open. The
original denied-match acceptance in Milestones 2.3/3 and master-plan release
remains unresolved independently; the Milestone 2 clause requiring *one
correlation record* should not be relabeled as requiring a unique match.
Alpha remains incomplete and Part 7 is unscored. Local documentation, SDK/UI
work, evidence preparation, and a separately approved exploratory comparison
can still add value without changing any historical verdict.

## Decision answers and recommendation

1. **Does original C require the historical event?** Yes, R3 explicitly does.
   The broader R2 bullet is less specific; that difference is the scope issue.
2. **Can Part 6 close now under current wording?** No. A selected required
   original recovery case is blocked; a separate synthetic pass has not been
   accepted as its replacement. The denied match is not an explicit Part 6
   case or an explicit clause of its finish condition.
3. **Can a fresh equivalent event replace it without changing requirements?**
   No for R3. It could provide additional R2 evidence, with new authorization,
   but it cannot retrospectively satisfy the original recovery sequence.
4. **What still blocks broader acceptance?** The denied-path final match is
   unfulfilled under R1 and the retained denied-path investigation. Alpha also
   lacks original C/Part 6 closeout and a scored Part 7 result, with Parts 3/4
   qualifications still recorded. Whether R1 independently gates Alpha's own
   closure needs explicit confirmation against R5; it unquestionably remains
   an open master-plan requirement.
5. **What must the user decide?** Whether to retain R3 as mandatory for Part 6,
   or explicitly amend Part 6 to accept existing synthetic behavioral coverage
   while retaining original-event recovery as a blocked/deferred item. Also
   confirm the original match's Alpha exit-gate placement and any early Part 7
   sequencing exception. None is inferred from the suggestion to separate them.

**Recommended scope proposal — NOT ACCEPTED OR APPLIED:**

> For Part 6, missing-AWS-parameters behavior may be demonstrated by the
> separately labeled synthetic-event/live-processing Case C result, with
> mocked coverage for missing-finding recovery. Original-event recovery for
> b0dbaad7-ac41-4115-afa7-33089e2871ae remains blocked and deferred; it is not
> passed or replaced by a claim of live AWS provenance. Part 6 does not require
> the separate original denied-path match. That match remains a required
> broader Alpha and master-plan acceptance gate unless separately amended;
> this explicitly resolves its Alpha gate placement while keeping it open.
> No historical record changes.

This is recommended because it preserves evidence integrity, credits behavior
already demonstrated, and avoids an experiment that may only reproduce a
known omission. It changes selected acceptance scope and explicitly settles
the ambiguous Alpha gate placement, so no checkbox or
overall verdict is changed here. If this proposal is rejected, path A remains
the route to the currently specified Case C; if authentic bytes cannot be
found, retain path D. A denied match still requires independent AWS evidence;
agent claims cannot supply missing AWS facts and attribution gates stay intact.

## Approved amendment — 18 September 2026

The owner subsequently approved four explicit scope changes:

1. The completed [synthetic Case C run](../build/acceptance/part6-1-synthetic-missing-params-20260916T225634Z.json)
   satisfies **Part 6's missing-AWS-evidence evaluation and retry behavior**.
   Its event was synthetic, the collector and worker processing were live,
   and no live IAM action occurred (`tool_executed=false`,
   `live_iam_action_executed=false`). The observed finding was
   `cannot_evaluate` / `required_aws_resource_missing`; the attribution
   retries ended in terminal `no_match` / `candidates_not_attributed`.
   Local mocked tests support, but do not replace, this recorded run.
2. The R3 historical-event recovery criterion is **deferred outside Part 6**.
   Recovery of the missing finding beside the existing terminal correlation
   for event `b0dbaad7-ac41-4115-afa7-33089e2871ae` remains **untested**;
   its original EventBridge body was not recovered. The original R3 text,
   prepared procedure, and historical outcome remain below and in the
   [scenario record](alpha01-part6-1-scenario-acceptance.md#case-c--required-aws-resource-parameters-missing-prepared-live-blocked).
   The synthetic run is no evidence that this recovery occurred.
3. The original denied-path **final match** in R1 remains a separate,
   unresolved **broader Alpha and master-plan gate**. Neither the historical
   `no_match` nor the synthetic `cannot_evaluate` fulfills it. Attribution
   gates and the original journal are unchanged.
4. Part 7 preparation and scoring may proceed before that broader gate
   closes. This is sequencing authorization, not an Alpha pass or a value
   result. See the [comparison procedure](alpha01-part7-self-run-comparison.md).

The rationale is to credit the branch actually demonstrated without
mislabeling synthetic evidence as original AWS provenance, while preserving
the separate denied-match and recovery questions. The amended Part 6
criterion is the general R2 behavior plus the existing retry and shutdown
requirements; R3 remains the superseded selected-case requirement for Part 6
and an open deferred coverage item. The [reconciliation](alpha01-acceptance-reconciliation.md)
checks every Part 6 case and records the resulting verdict. This decision
changes acceptance scope and status documentation only; it does not rewrite
any journal or infer a new AWS observation.

## One recommended next bounded task

**Objective:** inspect the retained CloudTrail archive for the original event
to determine whether AWS independently recorded the target role and policy
anywhere in its detail. This is evidence acquisition for R1/R3 decisions,
not a new denial, envelope reconstruction, or acceptance run.

**Inputs:** the identities and `eventTime=2026-09-11T05:06:41Z` above; the
locally recorded bucket `vautyn-cloudtrail-a38aa1e0`; date prefix
`AWSLogs/623242866475/CloudTrail/us-east-1/2026/09/11/`; existing direct
operator access, if separately authorized. Saved state is only a locator,
not proof of current access or object presence.

**Proposed allowed operations:** one account-identity read and a bounded S3
list/get under that exact prefix, at most five list pages and twenty log
objects, ten minutes total, no SDK automatic retries. Prefer objects whose
names indicate the nearest delivery time; late delivery outside those bounds
remains uninspected. Cap total downloaded bytes at 100 MiB and decompressed
bytes at 250 MiB. No queue access, role assumption, processing activation,
Terraform, IAM writes, or manual sends. Do not silently widen prefix, date,
account, or bounds if no event is found.

**Authorization needed:** a new explicit grant for those AWS identity/S3 reads
and credential use. This task did not grant or perform them. Any later replay,
fresh denial, deployment, or IAM change needs its own reviewed plan and
separate live authorization.

**Deliverables and acceptance:** a new exclusively created read-only inventory
artifact with UTC timestamps, actual operation counts, inspected prefixes and
limits, and a memo addendum. If found, retain original downloaded object bytes
with object metadata, SHA-256, event selection provenance, and the exact detail
in a private local artifact; report only safe field-presence metadata in docs.
Validate event/account/region/action/time and inspect AWS role/policy fields
without filling omissions. Label any extracted detail as a detail, never the
original EventBridge body. An honest bounded not-found or incomplete result
also completes this investigation task; it does not complete Case C or prove
global absence.

**Stop conditions:** unexpected account, denied permission, malformed data,
ambiguous event binding, unsafe content exposure, deadline/page/byte/object
limit, or inability to persist the new evidence artifact. Preserve the failure
and do not repair AWS permissions, retry automatically, or launch an experiment.

## Part 7 independent path forward

The [procedure](alpha01-part7-self-run-comparison.md) already uses two available
preserved events, the same boundary and identity mapping, identical questions,
counterbalanced P/A, Q/B, P/B, Q/A order, and explicit familiarity disclosure.
It records elapsed time, lookups, conclusions and uncertainty. Its limited
two-event sample cannot measure the full ambiguity/missing-evidence range or
establish independent customer value.

Concrete gaps corrected with this memo: both arms receive the same generic
rule semantics so exact severity/reason scoring is fair; timed packets must
exclude reference answers and harness journals; source-opening counts and
post-timeout handling are defined; the results template records protocol
deviations and reference disclosure. No time or value result was invented.

The A/B comparison is technically independent of recovering original C.
Local packet preparation may proceed now. **A scored early exploratory run
needs an explicit exception to the plan's Part 6 dependency**, plus a separate
task permitting any necessary hosted read-only access. It can then be labeled
exploratory evidence while formal Part 7 and Alpha remain open. This memo does
not grant that exception or declare Part 7 started/completed.
