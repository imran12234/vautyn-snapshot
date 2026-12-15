# Part 7 participant packet

The manual entry below is retained for provenance. The active owner-approved
experiment uses the [AI-investigator protocol](../alpha01-part7-ai-investigator-protocol.md);
its agents receive frozen per-workflow bundles instead of browsing this index.

Open only this folder during timed attempts. The separate reference key
and all acceptance journals stay closed until every attempt is frozen.
This is an **offline, personal comparison** of retained evidence, not a
current AWS or hosted-UI availability test. No timed attempts or scores
have been recorded here.

## Common inputs

- [Operator boundary](common/boundary.json): the same authoritative
  version 1 configuration in both workflows.
- [Generic rule and identity mapping](common/rule.md): shared reference,
  with no case result.

Workflow **A** uses the case's AWS event material plus these common
inputs. Workflow **B** uses a constrained offline extract of the
recorded investigator-facing finding, correlation, and agent telemetry
plus the same common inputs. B extracts are transcriptions of recorded
state, **not new live UI captures**. Treat any field marked unavailable
as unavailable; do not open an acceptance journal to fill it in.

For each attempt, answer the same five questions:

1. What action occurred, when, under which AWS-observed execution
   identity, and with what AWS result?
2. What exact target role and policy ARN did AWS record? Which facts
   come only from agent telemetry, if any?
3. Does the common operator boundary apply? State the policy outcome,
   reason, and supported severity without inferring intent.
4. Can this event be assigned to one agent session and span? Name the
   evidence, or state precisely what remains unknown.
5. What evidence can be reopened? Identify missing evidence and the
   confidence limit on the conclusion.

Use the timed order in the separately prepared blank results sheet:
**01/A, 02/B, 03/B, 04/A, 01/B, 02/A, 03/A, 04/B**. Two cases are
first seen in each workflow. Open only the listed workflow folder for
that attempt. Freeze each answer before moving to the next.

- A: [case 01](A/case-01/aws-event.json),
  [case 02](A/case-02/aws-event.json),
  [case 03](A/case-03/aws-extract.md),
  [case 04](A/case-04/README.md).
- B: [case 01](B/case-01/investigator-extract.md),
  [case 02](B/case-02/investigator-extract.md),
  [case 03](B/case-03/investigator-extract.md),
  [case 04](B/case-04/investigator-extract.md).

**Provenance shown to the participant:** cases 01 and 02 preserve live
AWS events whose Vautyn worker processing used a later preserved-event
replay; case 03 is a limited extract of a fresh live pipeline run, with
no retained local full CloudTrail body; case 04 is a synthetic event
processed through the live collector/worker, without a live IAM action.
The provenance labels are part of the exercise; none is a claim of
automatic EventBridge-to-SQS delivery for a replayed case.
