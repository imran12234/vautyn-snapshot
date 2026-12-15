# Vautyn Alpha 0 1 Project Plan

September 2026 | Owner and tester Imran Ahmed

Build and test Vautyn yourself as an investigation product with one agent-boundary rule. This plan divides the work into seven sequential parts. Each part produces a reviewable result and must meet its finish conditions before dependent work begins. External users, collaborators, and outreach are deferred.

## Objective and scope

Monitor a separately built AWS agent through an importable Vautyn SDK, evaluate an operator-owned AttachRolePolicy boundary, keep policy findings separate from attribution, and measure investigation effort against CloudTrail plus the same boundary configuration.

Policy outcomes are within_boundary, violation, and cannot_evaluate. Attribution outcomes remain match, ambiguous, and no_match. Severity comes from an explicit rule. Neither outcome establishes malicious intent.

The existing collector, evidence storage, correlator, and hosted timeline are the foundation. Their demonstrated pipeline behaviors do not mark these new parts complete. The original denied Scenario 1 required match remains unresolved as a separate broader Alpha/master-plan gate; missing AWS request parameters must not become a confirmed policy violation.

## Part 1 Authoritative boundary evaluator

Status: **Complete** for the local configuration model and evaluator.
Persistence, SDK, hosted integration, and live tests are later parts.
See [`docs/alpha01-part1a-boundary.md`](alpha01-part1a-boundary.md) and
[`docs/alpha01-part1b-evaluator.md`](alpha01-part1b-evaluator.md).

- [x] Define a strict operator-authored configuration with exact identity, action, role, policy, version, and content digest.
- [x] Bind the boundary to supported AWS-observed execution identity. Agent telemetry cannot choose or broaden its boundary.
- [x] Implement a pure local evaluator with three outcomes, stable reasons, and explicit severity. Missing required AWS evidence returns cannot_evaluate.
- [x] Test allowed and disallowed tuples, missing evidence, unrelated identity, denied requests, malformed configuration, role-path limitations, and deterministic output.

Deliverable: configuration model, evaluator, sanitized fixtures, tests, and contract documentation. Do not add persistence, SDK changes, UI changes, or AWS operations in this part.

Finish condition: a validated boundary and CloudTrail event produce a deterministic finding without reading agent telemetry or changing attribution. Existing attribution regressions and the full Python suite pass.

<!-- pagebreak -->

## Part 2 Minimal Python SDK

Status: **Complete** for capture, SigV4 collector transport, independent
wheel install, and bounded live collector acceptance. See
[`docs/alpha01-part2a-sdk-contract.md`](alpha01-part2a-sdk-contract.md),
[`docs/alpha01-part2b-collector-transport.md`](alpha01-part2b-collector-transport.md),
[`docs/alpha01-part2c-independent-install.md`](alpha01-part2c-independent-install.md),
and
[`docs/alpha01-part2d-live-sdk-acceptance.md`](alpha01-part2d-live-sdk-acceptance.md).

- [x] Provide importable session and tool-call helpers that capture unique IDs, truthful timestamps, and explicitly allowed telemetry fields.
- [x] Sign requests to the existing collector using temporary AWS credentials. Preserve the collector schema and collector-owned normalization.
- [x] Keep configuration, credentials, and boundary authority separate from agent-submitted instructions and arguments.
- [x] Return explicit collection results. Test authentication failures, timeouts, malformed replies, concurrent calls, and exceptions inside tools.
- [x] Exclude credentials, tokens, authorization headers, and secrets from captured payloads, results, and errors. No automatic retries.

Deliverable: locally installable SDK, API documentation, examples, and failure tests. A public interface means another project can import it; publishing to a package registry is not required.

Finish condition: a separate clean Python environment can install and use the SDK without copying collector-request code. An uncertain collection result is visible and never reported as successful evidence delivery. Existing collector compatibility tests pass.

## Part 3 Independent AWS test agent

Status: **pending formal closeout**. Depends on Part 2. Owner and
operator remain Imran.
Part 3.1 (independent test-agent scaffold; mock-only) is **complete**.
Part 3.2 (bounded live independent-agent acceptance) is **complete**.
The later Part 4.4 replay and Part 6 cases demonstrate worker
attribution and policy findings in their recorded scopes. The stated
Part 3 finish condition concerns local independent-agent behavior,
while this status and the unchecked bounded-task item have not been
formally reconciled with that evidence. A fresh automatic matched
agent-to-finding path was not shown by the replay; whether that is a
Part 3 gate needs an explicit closeout decision.
The agent is a sibling project,
[`../../vautyn-independent-agent`](../../vautyn-independent-agent).
See [`docs/alpha01-part3-1-independent-agent.md`](alpha01-part3-1-independent-agent.md)
and [`docs/alpha01-part3-2-independent-agent-live.md`](alpha01-part3-2-independent-agent-live.md).
Part 3 remains formally open; this review does not infer a new gate or
mark its unchecked item complete without that scope decision.
The [19 September local audit](alpha01-part3-closeout-audit.md) verifies
the original journal chain and fresh mocked behavior. It also identifies
the missing separate setup measurement that the former combined checkbox
did not substantiate. No new live run is required by this audit.

- [x] Build a small agent in a separate project with its own dependencies and one framework adapter. It must access Vautyn only through the SDK interface.
- [ ] Give it a bounded task involving disposable IAM roles. Read-only inspection may support the task, but attribution coverage remains AttachRolePolicy only.
- [x] Add a controlled operation attaching the approved deny-only policy to the approved test target. Do not describe that attachment as role cleanup or privilege escalation.
- [x] Journal operation intent, actual request timing, request IDs, collection results, and uncertain outcomes independently from Vautyn findings.
- [x] Provide local dry runs and a reproducible installation guide.
- [ ] Record SDK setup separately from infrastructure setup. No historical timing/effort breakdown was located in the reviewed Part 3 evidence; current test duration is not setup duration.

Deliverable: separate agent project, local smoke test, configuration example, and run-journal format. Part 3.2 live acceptance is complete; subsequent worker replay matched its event, while fresh automatic delivery of that matched path remains untested. The listed Part 3 finish condition and pending status require closeout reconciliation.

Finish condition: the agent runs locally against mocked services, emits compatible telemetry through the SDK, preserves tool exceptions, and requires no example-specific changes to Vautyn internals. No Vautyn scorer or test fixture is imported to determine agent behavior.

<!-- pagebreak -->

## Part 4 Store policy findings independently

Status: **written local finish condition verified; formal broader closeout open**
(19 September audit). Depends on Parts 1 and 3
establishing the contracts. The inactive worker package is deployed.
Part 4.1 (local policy-finding record and mocked persistence) is
**complete**. See
[`docs/alpha01-part4-1-policy-finding-storage.md`](alpha01-part4-1-policy-finding-storage.md).
Part 4.2 (local worker policy-finding integration, mocked) is
**complete**. See
[`docs/alpha01-part4-2-worker-policy-integration.md`](alpha01-part4-2-worker-policy-integration.md).
Part 4.3 (inactive policy-worker deployment) is **deployed**. See
[`docs/alpha01-part4-3-disabled-deployment.md`](alpha01-part4-3-disabled-deployment.md).
Part 4.4 (integrated policy-finding and attribution acceptance) is
**executed and passed** for one preserved-live-event / worker-replay.
See
[`docs/alpha01-part4-4-integrated-worker-acceptance.md`](alpha01-part4-4-integrated-worker-acceptance.md).
Part 4 remains pending end-to-end acceptance. The SQS mapping remains
Disabled.
Part 3's formal closeout remains pending. The original
denied Scenario 1 remains unresolved.
The [Part 4 audit](alpha01-part4-closeout-audit.md) maps all six requirements
to 272 passing local tests and qualifies the retained replay/fresh-pipeline
evidence. No missing local implementation requirement was identified.
The remaining broader end-to-end label needs explicit scope reconciliation;
it is not, by itself, authorization or a defined requirement for another run.

- [x] Design how deployed operator-owned boundaries are loaded and mapped to execution identity. The monitored agent cannot write that configuration. This alpha uses one explicit operator file per worker; there is no registry.
- [x] Define when a boundary version becomes applicable. Never silently evaluate an old event against a newer boundary or invent historical applicability. The worker uses the currently configured revision and records that version/digest; it does not claim policy-at-event-time.
- [x] Evaluate supported events independently of span availability. Missing telemetry must not prevent a valid AWS-only boundary evaluation.
- [x] Store policy findings separately from existing attribution records, including AWS event reference, outcome, reason, applicable boundary version/digest, and rule version.
- [x] Define duplicate and re-evaluation behavior. A replay preserves the original finding; deliberate re-evaluation must be separately versioned rather than overwrite history.
- [x] Test partial failures and retries so a failed finding write is neither lost nor allowed to change an existing terminal attribution record.

Deliverable: finding schema, local persistence integration, explicit boundary-selection semantics, and regression tests. Keep cross-account access restrictions intact.

Finish condition: local end-to-end processing produces independently inspectable policy and attribution results. Duplicate delivery changes neither original result nor its configuration reference. No historical version is guessed. No AWS deployment occurs in this part. Part 4.2 satisfies this locally with mocks; live worker acceptance remains later.

## Part 5 Investigator API and timeline

Status: **Complete** for investigator API/UI deployment and
user-confirmed hosted acceptance. Part 4 remains pending end-to-end
acceptance. The original denied Scenario 1 remains unresolved. The
Alpha as a whole is not complete.
Part 5.1 (investigator API exposure of policy findings, local mocked
integration) is **complete**. See
[`docs/alpha01-part5-1-investigator-findings.md`](alpha01-part5-1-investigator-findings.md).
Part 5.2 (investigator timeline display of policy findings, local UI) is
**complete**. See
[`docs/alpha01-part5-2-investigator-timeline.md`](alpha01-part5-2-investigator-timeline.md).
Part 5.3 applied the reviewed investigator ZIP and UI, then recorded
user-confirmed signed-in CloudFront acceptance. Processing stayed
Disabled. Browser checks are operator-confirmed, not automated checks
from this conversation. See
[`docs/alpha01-part5-3-investigator-rollout.md`](alpha01-part5-3-investigator-rollout.md).

- [x] Extend the investigator read contract so policy outcome, severity, reason, boundary version, and AWS-observed evidence are available alongside attribution. Part 5.2 displays those fields in the local timeline.
- [x] Keep violation separate from match. A violation can be attributed, ambiguous, or unattributed when the available evidence permits those results.
- [x] Display cannot_evaluate clearly for missing evidence or no applicable boundary. Do not use VERIFIED, a combined risk score, or inferred intent.
- [x] Preserve investigator authorization, account-scoped reads, UTC ordering, pagination, partial-timeline warnings, and the unresolved denied-path banner.

Deliverable: local API/UI integration and browser-tested examples. Finish condition: a reader can distinguish what AWS recorded, which boundary applied, why the finding was produced, and what attribution remains uncertain. Backend and UI tests pass and the production build succeeds. Prepare deployment separately from applying it. Part 5.1 satisfies the additive read contract locally with mocks. Part 5.2 satisfies local timeline display. Part 5.3 applied the combined investigator ZIP and UI. User-confirmed hosted screenshots complete Part 5 hosted acceptance. They do not complete Part 4, the original denied-path match, or the Alpha.

<!-- pagebreak -->

## Part 6 Controlled acceptance tests

Status: **complete for the amended Part 6 criteria** (owner decision,
18 September 2026). A and B passed their stated paired outcomes by
preserved-event worker replay; B also has a fresh independent-agent
IAM action. D and E passed in distinct fresh full-pipeline runs, and
F passed duplicate delivery by replay. The approved amendment credits
the separate synthetic C's missing-evidence evaluation and retry behavior;
`tool_executed=false` and `live_iam_action_executed=false`. Recovery
alongside the original denied event's terminal correlation remains
**untested and deferred** because its full EventBridge envelope was not
recovered. The original selected-case requirement and outcome are
preserved in the [Case C decision memo](alpha01-case-c-decision-memo.md#approved-amendment--18-september-2026).
The
blocked D/E attempts and E's earlier `failed_shutdown` journal remain
historical, not overwritten by later passes. The Case E passing run's
final inspection observed mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` exactly `Disabled`.
See the [case matrix](alpha01-part6-1-scenario-acceptance.md) and
[evidence reconciliation](alpha01-acceptance-reconciliation.md) for
artifacts, provenance, and limitations. The original denied-path
match is a separate unresolved broader Alpha/master-plan gate. Part 6
completion does not close that gate or complete the Alpha.

Numbering: this plan lists Part 6 as one undivided part. The 6.1
document began as matrix preparation and now also records the executed
cases. It does not renumber Parts 1–5 or Part 7.

Scope discrepancy (documented, not rewritten): the second bullet below
pairs a `violation` with match when both telemetry and AWS record
policy B. Part 6.1 keeps policy and attribution independent: expected
policy is `violation`; attribution follows existing gates and is not
required to be match.

- [x] Allowed role and policy: within_boundary plus match when the span independently agrees with the AWS event. Case A passed for one preserved-live-event / worker-replay in Part 4.4. This does not demonstrate fresh automatic EventBridge-to-SQS delivery of that tuple.
- [x] Policy outside the boundary: violation plus match when BOTH telemetry and AWS record policy B while the boundary permits only A. One authorized Case B agent action and a separate preserved-live-event / worker-replay produced `violation` / `unapproved_tuple` / `medium` plus terminal `match`. This does not prove automatic EventBridge-to-SQS delivery, malicious intent, or prevention. Neither phase is to be rerun.
- [x] Missing AWS parameters: cannot_evaluate; attribution remains governed by its existing gates. Under the 18 September approved amendment, the synthetic Case C (`synthetic-event / live-collector`, `cannot_evaluate` / `required_aws_resource_missing` plus anchored retries and terminal `no_match` / `candidates_not_attributed`) satisfies this behavioral criterion. `tool_executed=false`, `live_iam_action_executed=false`; no live AWS request with missing parameters was generated. The original denied fixture stays `no_match`. Its separate missing-finding recovery beside the historical terminal correlation remains untested and deferred, not passed.
- [x] Competing eligible spans: evaluate policy independently and require ambiguous when the existing selection rules support it. Case D passed in a fresh full-pipeline run after an earlier blocked preactivation attempt; two events each had `within_boundary` / `approved_tuple` and terminal `ambiguous` with no matched span.
- [x] Unrelated human/manual identity: no applicable agent boundary; do not assign an agent by action similarity. A human using the same configured role cannot automatically be distinguished from the agent. Case E [passed in a new authorized full-pipeline run](alpha01-part6-case-e-live-procedure.md): one policy-A attachment by the unrelated role produced `cannot_evaluate` / `no_applicable_boundary`, exact-event `attribution_skipped` / `source_identity_absent`, and an exhausted scan observing no exact-event correlation, followed by a verified full shutdown and broad final inspection. The earlier invocation remains durably `failed_shutdown` with unknown underlying cause; its journal was not changed or reinterpreted. The worker package and exact-scope, opt-in Case E IAM prerequisites were [deployed and verified inactive](alpha01-part6-case-e-inactive-worker-preparation.md).
- [x] Duplicate delivery: preserve both original policy finding and terminal correlation, including versions and timestamps. Part 6.1 Case F passed for one preserved-live-event / duplicate-delivery replay.

Additional regression: a span that records policy A while AWS records B must remain ineligible. Test normal sequential telemetry too; if early finalization misses a later competing span, record that limitation rather than manufacture ambiguity.

Live rules: use safe deny-only resources and synthetic privilege-escalation fixtures. Any new role, policy, permissions, package deployment, or processing activation needs a concrete reviewed plan. Use one execution owner, unique identities, exact operation caps, a fixed observation timeout, and verified shutdown. Do not receive, purge, or delete retained DLQ messages as part of this work.

Deliverable: case-by-case acceptance log with expected and actual results, source labels, evidence references, failures, and final processing state. Finish condition: required local and selected live cases pass with no false unique matches in the test set, no unrecorded writes, and verified shutdown. Synthetic success is not labeled live proof.

## Part 7 Compare investigation effort and close the alpha

Status: **owner-approved offline packet and retrieval experiments executed and scored;
investigation-effort benefit unproven; Alpha closeout remains open**
(18 September 2026). The owner chose automated investigation instead of
personally running the manual comparison. The amended Part 6 criteria
remain complete. The separate denied-path Alpha/master-plan gate and
recorded Part 3/4 qualifications remain open.

The [frozen AI protocol](alpha01-part7-ai-investigator-protocol.md)
replaces the active manual procedure. The original [self-run procedure](alpha01-part7-self-run-comparison.md)
and [blank sheet](alpha01-part7-results-template.md) are retained without
inventing human measurements. Historical [Case C scope approval](alpha01-case-c-decision-memo.md#approved-amendment--18-september-2026)
is unchanged. See the [pilot report and walkthrough](alpha01-part7-ai-investigator-results.md).

- [x] Compare isolated AI investigators given A: CloudTrail plus boundary, or B: Vautyn extract plus the same boundary and telemetry; preserve evidence provenance.
- [x] Freeze rubric and input hashes before dispatch; exclude answer keys and prior conversation from investigators; repeat with reversed case order.
- [x] Score supported conclusions and uncertainty fairly; report B's extra context separately from accuracy. Report static-packet limitations and omit unsupported speed/lookup claims.
- [x] Record a next decision from the pilot. Human usability, real retrieval effort, customer demand and general effectiveness remain unproven.
- [x] Run a frozen equal-evidence synthetic retrieval comparison with a telemetry-equipped raw baseline. Both arms scored all tasks correctly; the index added requests and bytes without reducing raw reads. See the [retrieval report](alpha01-part7-retrieval-results.md). Do not expand the investigator feature on this evidence.

Deliverable: comparison report and a short walkthrough. Technical acceptance and investigation-value acceptance receive separate verdicts. If value is inconclusive, say so; do not claim demand or willingness to pay.

Finish condition: all seven parts have recorded outcomes and the next decision follows the results. Fix collection/correlation failures first. Consider a read-only AI investigator only if a measured retrieval or explanation task warrants it. Broad detection libraries, autonomous remediation, multi-cloud expansion, and external pilots remain deferred. Passing this alpha does not silently complete the original master plan.
