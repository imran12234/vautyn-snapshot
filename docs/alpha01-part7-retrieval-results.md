# Part 7 retrieval experiment — 18 September 2026

**Completed: no retrieval advantage demonstrated on these tasks.** Both raw-evidence and indexed investigators answered every task correctly with retrieved supporting evidence. The indexed runs opened the same raw records and incurred additional index reads. This is an offline synthetic experiment, not hosted-product acceptance or human usability evidence. Alpha remains incomplete.

## Controlled comparison

The owner authorized the follow-up to the [packet pilot](alpha01-part7-ai-investigator-results.md). The [protocol](alpha01-part7-retrieval-protocol.md), corpus, generation-intent key, source hashes, broker and four briefs were frozen before dispatch. All hashes were checked again after submission. Answers were frozen before scoring and were not rewritten or rerun.

Both arms had identical access to 60 synthetic raw records: twelve sessions, each containing one AWS-shaped event and four telemetry spans. Three target sessions covered an approved unique match, a violation with a unique match, and a violation with ambiguous attribution. Distractors included other sessions, wrong policies, wrong roles and out-of-window spans. Both arms received telemetry, the boundary and selection rules, eliminating the earlier pilot's telemetry-availability difference.

The indexed arm additionally received a custom local projection computed using production parsing, evaluation and attribution functions. It is not a deployed API feature or a stored worker result. All records are fictional; no AWS action occurred.

Four fresh-context investigators ran, two per arm, with reversed task order in the second repeat. Each had a 24-request cap and had to retrieve the event and selected or competing spans before citing them. The same inherited model/reasoning configuration was used without overrides; the exact serving snapshot and token usage are unavailable. Shared filesystem access was restricted by instructions, not an OS sandbox. All four investigators reported no constraint violations.

## Results

Each run answered three tasks and scored **30/30** under the frozen rubric. Each arm therefore scored **60/60 across six answers**, covering the same three distinct scenarios. All event identities, policy outcomes/reasons/severities, attribution outcomes and selected/competing span sets matched the generation-intent key. Required raw records were retrieved and cited. No cited-but-unread document, retrieval error or unsupported unique attribution was found.

The automated checks contribute eight points per task. The remaining two points are the project-informed parent's non-blind judgment of provenance, uncertainty and unsupported claims. All answers explicitly qualified synthetic evidence and avoided treating an absent error as proof of success; indexed answers identified the projection as derived. This perfect rubric score is limited to these tasks, not a general accuracy estimate.

- **Raw R1 and R2, each:** 18 requests: 3 searches and 15 raw-document reads; 11,973 response bytes.
- **Indexed I1 and I2, each:** 21 requests: the same 3 searches and 15 raw-document reads, plus 3 index reads; 17,294 response bytes.
- **Across both repeats:** raw used 36 requests and 23,946 bytes; indexed used 42 requests and 34,588 bytes. Indexed retrieval added **16.7% more requests and 44.4% more response bytes**, with no reduction in raw-document reads.

Response bytes are compact UTF-8 broker responses, including search results and index data. They exclude briefs, answer text, shell overhead, hidden reasoning and index construction. They are not token counts or billing measurements.

The simple deterministic strategy of searching each known session and opening its five hits requires 18 requests for three tasks. Both raw investigators followed that baseline. Both indexed investigators also checked all five records per session, even though the protocol permitted index-supported near-miss explanations. Their extra reads were retained as observed rather than rerunning them with a more favorable strategy.

## Interpretation and decision

The index supplied correct summaries, but did not save instrumented retrieval work here. Equal underlying evidence let the raw baseline recover the same policy and attribution conclusions. This controls one important information imbalance in the earlier pilot; it does not establish that every index or hosted investigator workflow lacks value.

The known-session starting point narrows each task to five records, making the raw baseline simple despite the 60-record corpus. There are only three distinct scenarios and two repeats per arm; no statistical significance is claimed. The custom broker's single-document reads, page size and verification requirements affect effort. Ground truth comes from generation intent checked against production functions, not an independent audit of the evaluator. No wall-clock comparison, human-speed claim, UI test, customer-demand conclusion or production-scale result is supported.

**Decision: do not expand the AI-investigator feature on the strength of these results.** Keep the current attribution/evidence capability and address the recorded Alpha closeout gaps. Any further retrieval experiment should be a separately scoped, prospectively specified test of a realistic search problem; this turn does not start another benchmark or tune against these answers.

Part 6 remains complete under its owner-approved amendment. The original denied-path match and Part 3/4 qualifications remain open. No human Part 7 attempts have been scored, and Alpha is not closed by this experiment.

## Evidence and verification

- [Frozen manifest and input hashes](../build/acceptance/part7-retrieval-20260918/manifest.json)
- [Frozen answer hashes](../build/acceptance/part7-retrieval-20260918/frozen-answers.json)
- [Automated scores](../build/acceptance/part7-retrieval-20260918/automated-scores.json) and [final scores with manual judgments](../build/acceptance/part7-retrieval-20260918/scores.json)
- [Execution record](../build/acceptance/part7-retrieval-20260918/execution-record.json)
- [R1 answer](../build/acceptance/part7-retrieval-20260918/R1/submitted.json), [R2 answer](../build/acceptance/part7-retrieval-20260918/R2/submitted.json), [I1 answer](../build/acceptance/part7-retrieval-20260918/I1/submitted.json), [I2 answer](../build/acceptance/part7-retrieval-20260918/I2/submitted.json)
- [Retrieval broker](../scripts/part7_retrieval_lab.py), [scorer](../scripts/score_part7_retrieval.py) and [eight local tests](../tests/test_part7_retrieval_lab.py)

Each run directory preserves its brief, append-only retrieval log and numbered response files. The scorer verifies frozen answer hashes and response hashes/byte counts. The eight tests cover equal access, index gating, pagination, budget/submission closure, corpus near misses, citation support and tamper detection. All eight passed. Protocol, broker, corpus, index, key, briefs and production source hashes remained unchanged through execution. Local links and `git diff --check` were checked before handoff.

The evidence directory is gitignored; a Git checkout alone will not include it. Preserve it for transfer or audit. Hashes establish byte identity, not independent trusted provenance. No live service calls, infrastructure changes, commit or push occurred.
