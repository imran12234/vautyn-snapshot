# Part 7 AI-investigator pilot — 18 September 2026

**Result: both workflows reached the correct policy conclusions; Vautyn supplied additional recorded attribution and evidence-reference context. Investigation-effort savings remain unproven.**

The owner approved an AI-investigator comparison instead of performing the manual study. This first offline pilot is executed and scored. It does not close Alpha, the original denied-match gate, or the Part 3/4 qualifications.

## Experiment and evidence

The [protocol](alpha01-part7-ai-investigator-protocol.md) and input hashes were frozen before dispatch. Four fresh-context investigator agents ran: A1/B1 in case order 01,02,04 and A2/B2 in order 04,02,01. Each workflow therefore produced six case answers over three distinct cases, not six independent scenarios. Cases 01/02 contain preserved live events with replayed worker outcomes; 04 is synthetic and is reported separately. Case 03 was excluded because its complete CloudTrail event is missing.

A received AWS event material and the common boundary/rule. B received the existing offline transcription of Vautyn findings, correlations and telemetry plus the same boundary/rule. B was not a live UI or raw-record retrieval. Its precomputed verdicts are part of the product output being studied; reproducing them does not independently validate the engine.

The agents inherited identical model/reasoning settings and had no parent conversation history. Exact serving snapshot, seed, and usage counters were unavailable. All four reported no constraint violations. Input isolation was enforced by instructions in a shared filesystem, not OS isolation or tools being disabled. Answers were hashed and frozen before the parent opened the reference key; the parent already knew the project and was not a blind judge.

Local provenance checks confirmed cases 01/02 A packets were byte-identical to retained envelopes. Synthetic A material matched its retained source after the documented removal of harness-only metadata. Retained worker journals recorded passed observations but were not complete copies of stored records; B conclusions were checked against the reference key and supplied extracts, not freshly read from AWS.

## Results

- **Policy conclusions: A 6/6; B 6/6.** Each repeat reached within_boundary / approved_tuple for 01, violation / unapproved_tuple / medium for 02, and cannot_evaluate / required_aws_resource_missing without severity for synthetic 04.
- **Attribution restraint:** neither arm invented a unique span. A correctly reported that SourceIdentity supports a session lookup but does not establish a span match. B reported the supplied recorded matches, preserving the fact that raw matching evidence had not been independently inspected.
- **Additional live-case context:** in all four B answers over cases 01/02, investigators named the recorded matched span and versioned evidence locator. A packets lacked this information and received full credit for saying so.
- **Synthetic missing-evidence case:** both A answers and both B answers preserved missing AWS resources and did not call the synthetic event a real IAM action. B additionally explained the recorded terminal no_match, ineligible candidate and 15-minute horizon. This is synthetic coverage, not proof of original denied-event recovery.
- **Shared support limitation:** all eight live-case answers used indicated/apparent API-success language from absent error fields. They did acknowledge lack of subsequent-state verification. Neither packet included the independent IAM response; under the conservative frozen Q1 rule, these result claims were not given full factual-support credit.

Strict question totals are **A 52/60 and B 52/60**: each live case answer receives 8/10 and each synthetic answer 10/10. This is a parent-assessed support score, not a calibrated accuracy percentage. The zero for Q1 follows its frozen unsupported-outcome rule, despite correct action/time/issuer fields. Tentative success language is a judgment-sensitive issue: granting it full credit makes **both arms 60/60**, still with no accuracy advantage. The historic action actually succeeding does not make its withheld IAM response available to an investigator.

Per-question rationales and frozen Q1 excerpts are in [scores.json](../build/acceptance/part7-ai-pilot-20260918/scores.json). Answers were not edited after scoring.

## What this does and does not establish

The useful signal is **access to tool-call attribution and versioned evidence pointers**, not superior policy evaluation on these simple cases. CloudTrail plus the supplied rule was sufficient for the same policy classifications. The experiment does not distinguish benefits of telemetry alone from benefits of Vautyn's correlator or presentation.

No speed or effort advantage is claimed. Sources were prebundled, so there was no realistic search or retrieval task; equal tool limits made lookup counts uninformative. Concurrent dispatch, scheduling, tool overhead and batched cases make elapsed wall time unsuitable for comparison. No artificial timings, internal reasoning-step counts, or token usage were invented.

Other limits: two repeats per arm, three project-selected cases, one synthetic, no usable ambiguity case, same model family, curated B extracts, explicit generic rule, non-blind parent scoring, and instruction-only isolation. No statistical significance, human usability, customer demand, live UI reliability, or general accuracy claim follows.

## Next decision and walkthrough

**Keep the narrow attribution/evidence direction; do not expand detection scope based on this pilot.** This pilot recommended a bounded retrieval experiment with equally accessible underlying artifacts, distractors, a frozen rubric/tool budget and a telemetry-equipped baseline. That experiment was subsequently authorized and [completed separately](alpha01-part7-retrieval-results.md): accuracy remained equal, while index reads added overhead. The original packet-pilot evidence and scores above are unchanged.

To inspect this completed pilot: read the frozen protocol, compare A1 and B1 for case 02, then read the scoring rationale. A determines the boundary violation but cannot name a span; B reports the stored span and locator with provenance limits. Then compare case 04 to see both preserve uncertainty despite B's extra telemetry. This is the short walkthrough, not a timed measurement.

## Reproduction artifacts

- [Input hashes and source manifest](../build/acceptance/part7-ai-pilot-20260918/manifest.json)
- [Frozen answer hashes](../build/acceptance/part7-ai-pilot-20260918/frozen-answers.json)
- [A1 answers](../build/acceptance/part7-ai-pilot-20260918/A1-output.json), [A2 answers](../build/acceptance/part7-ai-pilot-20260918/A2-output.json)
- [B1 answers](../build/acceptance/part7-ai-pilot-20260918/B1-output.json), [B2 answers](../build/acceptance/part7-ai-pilot-20260918/B2-output.json)
- [Question-level scores](../build/acceptance/part7-ai-pilot-20260918/scores.json)

The local directory also retains the four exact input bundles. It is gitignored; a Git checkout alone will not contain these raw artifacts. Hashes establish byte identity, not trusted provenance. Preserve this directory if transferring or auditing the pilot. No AWS requests, infrastructure changes, commits or pushes occurred.
