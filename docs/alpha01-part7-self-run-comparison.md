# Part 7 self-run investigation comparison

Status: **retained manual procedure; superseded for the active experiment**
(18 September 2026). The owner chose an AI-investigator comparison instead
of personal participation. See the [frozen AI protocol](alpha01-part7-ai-investigator-protocol.md).
No human attempts were run or scored. The paragraphs below describe the
original manual procedure, retained for provenance.

Original status: **packets prepared, not scored** (18 September 2026). The owner
approved [Part 6's amended closeout](alpha01-case-c-decision-memo.md#approved-amendment--18-september-2026)
and explicitly allowed Part 7 scoring before the separate denied-path
Alpha/master-plan gate closes. This is a personal benchmark using
retained evidence, not independent customer validation. No timing,
accuracy, or value result exists yet.

## Packet boundary

The only participant entry is
[START](alpha01-part7-participant/START.md). It links the identical
operator [boundary](alpha01-part7-participant/common/boundary.json) and
[generic rule](alpha01-part7-participant/common/rule.md) used in both
workflows, and eight case/workflow inputs. Put this procedure away when
timing begins. The separate answer key is under
`docs/alpha01-part7-reference/`; **do not browse that directory**, the
case matrix, source acceptance documents, `build/acceptance`, or other
workflow packets during an attempt. Close any open reference or journal
tabs first. The blank [results sheet](alpha01-part7-results-template.md)
contains questions and schedule but no answers.

The four case IDs are neutral. Cases 01 and 02 use exact copies of
preserved live AWS envelopes for workflow A; Vautyn's recorded worker
results came from preserved-event replay, so neither case proves
automatic EventBridge-to-SQS delivery. Case 03 uses a fresh live
pipeline result but only a **limited AWS-field extract** survives
locally; its A packet explicitly lacks full CloudTrail detail. Case 04
uses a synthetic event processed by the live collector and worker,
with no live IAM action. Its A packet omits only the harness-specific
`vautyn_acceptance` metadata that would disclose the scenario answer;
it retains the synthetic event's AWS-shaped fields. B packets are
offline transcriptions of recorded investigator-facing finding,
correlation, and telemetry fields, **not current hosted UI captures**.
Do not quietly replace an unavailable field or packet with a journal,
another case, live lookup, or inferred value. Document the gap.

This static evidence comparison cannot measure hosted UI latency or
AWS search latency. The missing full CloudTrail body for case 03 is an
asymmetric availability limit. Compare evidence use and uncertainty
per case, and report this limit when interpreting elapsed time.

## Setup and start

1. Copy the [blank results sheet](alpha01-part7-results-template.md)
   to a new dated file outside the participant folder. Leave the
   reference key unopened. Record prior familiarity with these events,
   packet availability, and any known disclosure.
2. Open [participant START](alpha01-part7-participant/START.md), the
   common boundary, and generic rule. Verify the boundary file is
   identical for both workflows. Do not inspect case files yet.
3. Use the fixed order **01/A, 02/B, 03/B, 04/A, 01/B, 02/A, 03/A,
   04/B**. This puts two cases first in A and two first in B. It does
   not remove the learning effect from seeing each case twice.
4. For each attempt, record UTC start and start a 15-minute timer before
   opening that attempt's case file. Open only the listed workflow's
   file plus the two common inputs. Stop when the five common questions
   are answered or the cap is reached. Freeze the answer, UTC end,
   elapsed time, and source-opening log before the next attempt.

The five questions in participant START are identical in both
workflows: action/time/issuer/result; AWS target and policy versus
telemetry claims; boundary applicability and policy outcome;
session/span attribution; reopenable evidence and uncertainty. An
explicit “not determinable from this packet” is an answer. Never use
agent-stated arguments to fill missing AWS request parameters.

## Counting and stop rules

- **Time:** seconds from opening the first case source to submitting
  the frozen conclusion. At 15 minutes, mark a censored timeout and
  leave remaining questions unanswered; do not record the cap as a
  completed time. Record interruptions and any reference leak.
- **Raw-log lookups:** each open or reopen of an AWS event JSON or raw
  evidence object. The case 03 limited extract is an evidence inspection,
  **not** a raw CloudTrail lookup. Record failed/unavailable raw lookups.
- **Evidence inspections:** each open or reopen of any case file,
  boundary, generic rule, or evidence reference. Count an open of a
  raw AWS file in both raw-log lookups and evidence inspections. Count
  searches/failed opens separately. Static S3 version strings are
  references, not a completed object retrieval.
- **Stop:** do not revise a frozen answer after viewing the other
  workflow. If an input is missing, the timer still runs; record a
  retrieval failure and uncertainty. If the key or journal is opened
  early, flag every affected attempt rather than silently excluding it.
  Do not use AWS, Terraform, or a live Vautyn service in this offline
  comparison.

## Reference review after all attempts

Only after all eight attempts are frozen, open the separate answer
key and its cited source artifacts. Score Q1–Q5 for each attempt as
`correct`, `partly_supported`, `incorrect`, or `explicitly_unresolved`.
Record unsupported assertions separately from correctly preserved
uncertainty. For case 03/A, absent full CloudTrail fields must not be
scored as if they were available. Keep policy evaluation separate from
attribution; a policy finding does not prove intent or a unique span.

Compare elapsed time, raw-log lookups, evidence inspections, accuracy,
and uncertainty **per case and workflow**. Note replay provenance,
the case 03 evidence asymmetry, repeated-case learning, prior operator
familiarity, and the tiny sample. The scored comparison may establish
only this operator's experience with these packets. It cannot establish
customer demand, willingness to pay, independent accuracy, or that
Vautyn is faster in general. Report technical acceptance and
investigation value as separate verdicts; the original denied-path
match and deferred recovery retain their own open statuses.
