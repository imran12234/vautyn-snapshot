# Alpha 0.1 acceptance reconciliation

18 September 2026. This is a local review of the requirement text and the
available, gitignored acceptance journals. It makes no new AWS observation.
An absent artifact or unexecuted path is not treated as a pass.
The subsequent [Case C decision memo](alpha01-case-c-decision-memo.md)
checks local Git history and distinguishes explicit requirements from
the interpretations in this initial reconciliation. Its proposal was
approved by the owner on 18 September 2026, with the exact scope and
limits in the [amendment](alpha01-case-c-decision-memo.md#approved-amendment--18-september-2026).
Historical observations in this record remain unchanged.

## Separate verdicts

- **Implementation:** Parts 1 and 2 have completed their stated local and
  SDK acceptance. Part 3.1/3.2, Part 4.1–4.4, and Part 5 have the
  implementation and bounded acceptance results stated in the
  [project plan](alpha01-project-plan.md). Part 3 remains formally open
  because its pending status and unchecked bounded-task item have not
  been reconciled with its stated finish condition. Part 4 retains its
  broader end-to-end qualification.
  The [19 September Part 3 audit](alpha01-part3-closeout-audit.md) verified
  the local journal chain and current mocked behavior, and identified
  missing separate setup-measurement evidence. It did not close Part 3
  or add a fresh live-run gate.
  The [19 September Part 4 audit](alpha01-part4-closeout-audit.md) verified
  its written local finish condition against all six requirements. Formal
  closeout still carries the Part 3 dependency and broader qualification;
  no additional local implementation defect was identified.
- **Technical acceptance:** Part 5 hosted API/UI acceptance passed. Part 6
  **meets every amended criterion**: A, B, D, E, and F passed in their
  stated scopes, and synthetic C is credited for missing-evidence
  evaluation and retry behavior. Original-event recovery remains deferred
  and untested. The Alpha remains **incomplete** because the denied-path
  final match and other closeout/value gates remain open. A replay result
  is not evidence of automatic EventBridge-to-SQS delivery for that event.
- **Investigation value:** the owner-approved [AI-investigator pilot](alpha01-part7-ai-investigator-results.md)
  is executed and scored. Both arms reached the same policy conclusions;
  B supplied additional recorded attribution/evidence context. Human
  usability and investigation-effort savings remain unproven. The earlier
  manual comparison was not run. The subsequent [equal-evidence synthetic retrieval experiment](alpha01-part7-retrieval-results.md)
  found identical correct conclusions and raw reads, with additional index
  requests and bytes. No retrieval advantage was demonstrated. This does not close Alpha.

## Part 6 case-by-case record

The criteria are from [Part 6 of the project plan](alpha01-project-plan.md#part-6-controlled-acceptance-tests)
and the [Case A–F matrix](alpha01-part6-1-scenario-acceptance.md).
Journal links below refer to available **local** files; the journals
remain unmodified. The original denied event has no recovered full
EventBridge envelope or original Case C execution journal.

### A — allowed tuple

**Criterion:** `within_boundary` plus terminal `match` when an
independent span agrees with the AWS role and policy. **Observed:**
`within_boundary` / `approved_tuple` and `match` to span
`01M2KN025T8006YPJJD1QT1FA9` for CloudTrail event
`72aabfac-dee0-4411-8787-17dadd91b03e`.
[Part 4.4 journal](../build/acceptance/part4-4-integrated-worker-20260916T063818Z.json):
`acceptance=passed`. **Provenance:** preserved live EventBridge envelope,
manually replayed once through SQS and the deployed worker; hosted
investigator read was separately observed. **Status:** criterion passed
in replay scope. A new IAM action and automatic EventBridge-to-SQS
delivery of this tuple were not tested by that journal; Part 4's
broader end-to-end acceptance remains pending.

### B — tuple outside the boundary

**Criterion:** `violation` plus `match` when both AWS and telemetry
record policy B while the boundary permits only A. **Observed:** the
independent agent attached B once; the recovered original envelope
then yielded `violation` / `unapproved_tuple` / `medium` and terminal
`match` to span `01M2R4KG215EKB9BFX6FK9T0CY` for event
`0d097421-dd4c-4cd8-886b-164ad083b9ef`.
[Agent journal](../build/acceptance/part6-1-case-b-agent-20260917T165337Z760b2b01.json)
and [worker journal](../build/acceptance/part6-1-case-b-replay-20260917T172120Z.json):
both `acceptance=passed`. **Provenance:** fresh live agent/IAM action,
followed by preserved-event SQS replay; no automatic
EventBridge-to-SQS delivery was established. **Status:** the stated
paired outcome passed in replay scope. It does not establish intent,
prevention, or a fresh full-pipeline result. The plan/matrix wording
discrepancy about whether `match` is an unconditional Case B
expectation remains documented in the
[matrix scope note](alpha01-part6-1-scenario-acceptance.md#numbering);
this observation meets the stricter paired outcome.

### C — missing AWS request parameters

**Criterion:** original denied event receives `cannot_evaluate` for
missing AWS parameters; existing attribution remains governed by its
gates, with the denied event's terminal `no_match` unchanged. The
original event `b0dbaad7-ac41-4115-afa7-33089e2871ae` has
`requestParameters=null` and a terminal `no_match` /
`candidates_not_attributed`; the required policy finding was absent
at the documented checkpoint. **Provenance of that attribution result:**
the original fresh live denied EventBridge-to-SQS worker path. The
original full EventBridge envelope
was not recovered, so the original missing-finding executor did not
run. See [Case C evidence and blocker](alpha01-part6-1-scenario-acceptance.md#case-c--required-aws-resource-parameters-missing-prepared-live-blocked).
**Historical status:** original Case C **blocked**, not passed. Under
the [approved amendment](alpha01-case-c-decision-memo.md#approved-amendment--18-september-2026),
this specific recovery test is deferred outside Part 6 and remains
**untested**. Its prepared procedure and original requirement are retained
as superseded Part 6 selection context.

A different [synthetic Case C journal](../build/acceptance/part6-1-synthetic-missing-params-20260916T225634Z.json)
has `acceptance=passed`: synthetic SQS event plus live collector
telemetry, with `tool_executed=false` and
`live_iam_action_executed=false`, produced `cannot_evaluate` /
`required_aws_resource_missing` and terminal `no_match`.
**Provenance:** synthetic event and live collector/worker processing, no
live IAM action. It demonstrated `cannot_evaluate` /
`required_aws_resource_missing`, stable finding across retries,
anchored deadline, and terminal `no_match`. This meets the **amended
Part 6 behavioral criterion**, not the original denied event's missing
finding or its separate required match. Local mocked tests are
lower-provenance supporting evidence.

### D — competing eligible spans

**Criterion:** keep policy evaluation independent and finalize
attribution as `ambiguous`, without a matched span, when two spans meet
the existing gates. The [first journal](../build/acceptance/part6-1-case-d-20260918T044856Z.json)
is `blocked` before activation. A separate
[live journal](../build/acceptance/part6-1-case-d-20260918T045113Z.json)
is `passed`: two accepted collector spans, two deny-only IAM calls and
distinct CloudTrail events traversed the full EventBridge-to-SQS worker
path. Each event produced `within_boundary` / `approved_tuple` and a
terminal `ambiguous` correlation with two eligible candidates and no
`matched_span_id`; shutdown passed. **Provenance:** fresh live pipeline.
**Status:** passed on the later run; the blocked attempt remains
historical evidence. This does not turn the original denied event into
a match.

### E — unrelated execution identity

**Criterion:** no applicable monitored-agent boundary and no inferred
agent from action similarity. The [blocked prewrite journal](../build/acceptance/part6-1-case-e-20260918T061550Z-7a3edf18.json)
made zero operation attempts. The [next journal](../build/acceptance/part6-1-case-e-20260918T063600Z-b622e613.json)
observed the intended finding and completion but is durably
`failed_shutdown` after broader final inspection; its underlying
cause is unknown. The later [passing live journal](../build/acceptance/part6-1-case-e-20260918T065927Z-76e825f3.json)
is a distinct event (`9380cb2a-d7e0-4acf-9288-4933cb7677a7`):
`cannot_evaluate` / `no_applicable_boundary`, no agent ID or severity,
exact-event `attribution_skipped` / `source_identity_absent` completion,
and a complete bounded scan observing no exact-event correlation.
Fresh shutdown and broader final inspection passed. **Provenance:**
fresh live pipeline. **Status:** passed on the later run; the earlier
failure and unknown cause remain unchanged. No session-linked
investigator row is implied by the absence of a correlation.

### F — duplicate delivery

**Criterion:** replay preserves the original finding and terminal
correlation, including versions and timestamps. The
[Case F journal](../build/acceptance/part6-1-duplicate-delivery-20260916T221305Z.json)
has `acceptance=passed` after duplicate delivery of Case A's preserved
live envelope; `already_present` finding and `already_final`
correlation handling preserved both prior records. **Provenance:**
preserved-event SQS replay, not another IAM action or automatic
EventBridge delivery. **Status:** passed for duplicate handling in
that scope.

## Where the denied-path match is required

The [9 September delivery plan](<Vautyn Updated Delivery Plan.docx>),
under **Mandatory acceptance scenarios**, requires one denied
`AttachRolePolicy` action in the timeline with the correct span and
evidence reference. Its Milestone 2 and Milestone 3 exit text also
requires a simulator denial to create a correlation and a viewer to
follow one denied action from instruction to observed event.
The [Milestone 2.3 acceptance record](milestone23-acceptance.md#preserved-denied-attachment-run),
[Milestone 3 status](milestone3.md), and
[denied-path investigation](denied-path-investigation.md) explicitly
retain the original denied Scenario 1 **final match** requirement.
That is an earlier milestone/master-plan gate. The
[Alpha objective](alpha01-project-plan.md#objective-and-scope) carries
the unresolved requirement forward, but Part 7 also says that passing
Alpha does not silently complete the original master plan. The
[requirement-history memo](alpha01-case-c-decision-memo.md#r5--alpha-completion-and-the-original-match)
records that textual ambiguity. The owner has now explicitly placed
the match as a **broader Alpha and master-plan gate**. It remains open.

The current [Part 6 Case C criterion](alpha01-project-plan.md#part-6-controlled-acceptance-tests)
explicitly says the original denied fixture stays `no_match`, while
the [matrix](alpha01-part6-1-scenario-acceptance.md#case-c--required-aws-resource-parameters-missing-prepared-live-blocked)
asks for a separate `cannot_evaluate` finding. It does **not** say
that this Case C test must turn into a `match`. Thus the earlier
master-plan match requirement and current Part 6 Case C expectation
conflict if treated as the same criterion. The detailed Case C procedure
explicitly requires recovery for the historical event, while the older
general Part 6 bullet does not name its UUID. Status summaries cannot
turn the separate denied-match requirement into an explicit Part 6
finish condition. No document here changes that
requirement or relabels `no_match` or synthetic `cannot_evaluate` as
its fulfillment.

**Approved 18 September scope resolution:** the owner credited the
synthetic run for Part 6's behavioral Case C, deferred historical
original-event recovery as untested, kept the denied match as a separate
broader Alpha/master-plan gate, and authorized Part 7 scoring before
that gate closes. See the
[decision addendum](alpha01-case-c-decision-memo.md#approved-amendment--18-september-2026).
No historical failure becomes a pass.

## Part 6 amended finish check

The six selected outcomes are recorded above: A and B paired outcomes
and F duplicate handling by preserved-event worker replay; C behavior
by synthetic-event/live processing; D and E by fresh full-pipeline
runs. The additional wrong-policy eligibility regression is covered by
local mocked tests; sequential telemetry's early-finalization limit
is documented in the
[scenario matrix](alpha01-part6-1-scenario-acceptance.md#additional-eligibility-regression).
No case claims a false unique match: D remains ambiguous, C remains
`no_match`, and E has no correlation. The journals and scenario record
enumerate the scoped writes and verified shutdowns, including B's
historical missing write-ahead shutdown entry and E's earlier
`failed_shutdown` run; these evidence limits are retained. The later
passing D and E runs do not erase their failed or blocked attempts.
Each amended Part 6 criterion is satisfied in its stated scope; Part 6
is **complete under the approved amendment**. This is not fresh live
proof for A, B, C, or F and does not satisfy the original denied match.

## Remaining work in order

1. Review the [completed AI pilot](alpha01-part7-ai-investigator-results.md)
   and [completed synthetic retrieval experiment](alpha01-part7-retrieval-results.md).
   The index added overhead without improving accuracy or reducing raw reads
   in this small task. Do not expand investigator scope on these results.
   Human usability and customer validation remain unperformed.
2. Investigate the original denied-path match and its AWS evidence
   limits under the [bounded investigation](denied-path-investigation.md).
   A correct fail-closed `no_match` is evidence of safety, not a match.
   Do not weaken attribution gates to satisfy the old clause.
3. Revisit deferred original-event recovery only with authentic evidence
   and separate authorization; the original EventBridge envelope is not
   locally available. Keep the historical `no_match` record intact.
4. Reconcile Part 3's pending bounded-task item and Part 4's broader
   end-to-end qualification against their own finish conditions. No
   automatic-delivery result for a replayed A or B event is inferred.
