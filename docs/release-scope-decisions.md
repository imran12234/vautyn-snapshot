# Release scope decision: IAM denied path

**Decision D5 — 1 October 2026.** The original denied-path Scenario 1 match
remains unmet and is outside the v0.2 release claim. Do not mark Scenario 1 or
the Alpha complete.

The live `iam:AttachRolePolicy` denial produced CloudTrail `AccessDenied`, but
CloudTrail's `requestParameters` was null and the required event-side resource
identity was unavailable to the scorer. The candidate span contained the
intended role and policy, but those values are agent-submitted evidence and
cannot supply missing AWS facts. Vautyn therefore correctly returned terminal
`no_match / candidates_not_attributed`; the candidate was ineligible with
`event_resource_unavailable`. This records the missing independent evidence;
it does not mean Vautyn denied the IAM request. IAM denied it.

Keep the scorer's resource and policy eligibility gates. Do not infer the role
or policy from the span, instruction, or error text. The existing final
`no_match` is first-write-wins and remains unchanged. This decision does not
revise any frozen fixture or historical acceptance record.

Evidence and prior analysis:

- [Denied-path investigation](denied-path-investigation.md) describes the
  original event and why its AWS evidence cannot establish the target role or
  policy.
- [Alpha acceptance reconciliation](alpha01-acceptance-reconciliation.md)
  retains the original requirement and its open status.
- [Phase 1 live evidence](evidence/phase1-live-20260929.json) and
  [Phase 2 clean-install evidence](evidence/phase2-clean-install-20261001.json)
  document separate successful, scoped actions; neither is the original
  denied-path match.

For v0.2, describe denied-path attribution as **unmet**. A future scope change
requires an owner decision recorded separately; implementation must continue
to use AWS-authored evidence and the existing fail-closed gates.

## Alpha closeout labels

The [Part 3 audit](alpha01-part3-closeout-audit.md) supports its local behavior
and the bounded live task, but formal Part 3 closeout remains open. The audit
records the missing separate SDK setup measurement and unresolved scope
questions; it does not add a fresh automatic-delivery requirement.

The [Part 4 audit](alpha01-part4-closeout-audit.md) verifies the written local
finish condition against its six requirements. Formal Part 4 closeout remains
open because Part 3 is open and a broader end-to-end qualification remains
undefined. Part 6 meets its amended criteria in the stated scopes; original
event recovery remains deferred and untested. These labels preserve the
distinction between local checks, preserved-event replay, synthetic input, and
fresh AWS processing. The Alpha remains incomplete.
