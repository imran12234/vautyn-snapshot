# Case E live acceptance procedure and results

Status: **Case E passed in a new, separately authorized live run**.
The first authorized invocation stopped before writes. A second,
separately authorized invocation observed the expected policy and
attribution evidence, then durably recorded `failed_shutdown` because
its broader post-shutdown inspection raised `PrerequisiteError`.
The fresh shutdown apply and immediate mapping/target verification
succeeded; a later read-only full inspection also passed. The failed
journal verdict and its unknown underlying cause are preserved. A third
invocation passed with a new event and complete shutdown evidence. A
later [owner-approved Case C amendment](alpha01-case-c-decision-memo.md#approved-amendment--18-september-2026)
completed Part 6 in its amended scope. The original denied Scenario 1
match remains unresolved.

## Review and future command

Local review requires no AWS client or credential:

```sh
.venv/bin/python scripts/run_part6_1_case_e_acceptance.py --review-only
```

After a **separate, explicit Case E live authorization** and fresh
operator coordination, the future execution command is:

```sh
VAUTYN_PART61_CASE_E_AUTHORIZED=1 .venv/bin/python scripts/run_part6_1_case_e_acceptance.py --execute
```

`--execute` and the dedicated Case E variable must both be present.
Part 4.4, Case B, Case D, and the independent-agent authorization
variables do not unlock it. The code creates no AWS clients in review
mode. All three authorizations have been consumed; another live run
would need separate authorization.

## Bounded sequence

1. Create an exclusive local journal under `build/acceptance` and check
   the caller is exactly `arn:aws:iam::623242866475:user/vautyn-operator`
   in account `623242866475`, region `us-east-1`, Terraform workspace
   `default`. Check the mapping exactly `Disabled`, paginated
   EventBridge targets without the correlation queue, source `0/0/0`,
   DLQ `2/0/0`, worker `Active` / `Successful` at
   `CodeSha256=yaGD0PdoWMdu6qjyM6A/fifr/LccOxchxwjEhE8/9Ho=`,
   required policy mode, package boundary path, runtime, handler,
   role, timeout, memory, boundary version `1` and digest
   `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`.
   Verify the Case E role trust and exact inline policy, no other
   inline or managed policy, policy A and B, original agent A+B grant,
   and target A+B attachments. Failed or inaccessible reads stop before
   activation.
2. Generate a **fresh full-stack** Terraform enable plan. The Case E
   validator requires exactly an in-place mapping enable and creation
   of the full-envelope EventBridge correlation target, plus only the
   three reviewed pipeline-derived output updates, with no other
   resource or output changes. It requires
   `attribution_case_b_enabled=true` and
   `attribution_case_e_enabled=true`, required policy mode, collector
   ingress and investigator hosting retained, and `demo_shared`.
   Fingerprint the binary, regenerate JSON from that binary, compare
   with the generated JSON, and fingerprint again. Persist an
   `attempting` entry before one apply dispatch.
3. Confirm the mapping reaches `Enabled` and the correlation target is
   present. Then journal and perform **at most one** direct
   `sts:AssumeRole` of `vautyn-case-e-unrelated-role-tf` from the
   reviewed IAM user. The request omits `SourceIdentity`. Journal and
   perform **at most one** `iam:AttachRolePolicy` using those temporary
   credentials, targeting `vautyn-attribution-target-tf` and only
   `arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only`.
   STS and IAM clients use `total_max_attempts=1`. There are **zero**
   collector POSTs and **zero** manual queue sends, receives, purges,
   deletes, or redrives. No uncertain write is retried or resent.
4. Persist the one observation deadline, 20 minutes from the IAM attach
   attempt, before polling. Query the EventBridge probe log for the IAM
   response request ID and require the real full CloudTrail envelope:
   same request ID, `AttachRolePolicy`, exact target/policy, unrelated
   assumed-role ARN and issuer, matching EventBridge, recipient, and
   issuer/identity account fields, matching EventBridge and CloudTrail
   regions, no CloudTrail error, and **absent `sourceIdentity` in the
   actual event**. A present `null` value fails this check. The AssumeRole
   request alone does not prove that absence.
5. Query the durable finding by account and event ID. Require
   `cannot_evaluate` / `no_applicable_boundary`, boundary applicability
   false, no stored agent ID or severity, the unrelated execution role,
   and the reviewed boundary digest. Require an exact-event worker log
   with `attribution_skipped` / `source_identity_absent`, finding status
   `created` or `already_present`, and `message_completed=true`.
   Delivery evidence and policy acceptance are journaled separately.
6. No Vautyn session is minted and no collector telemetry is posted.
   Correlations have session-partitioned keys, so the executor does not
   invent a session key. It runs a **strongly consistent, fully
   exhausted scan** filtered to `SK=CORRELATION#<eventID>`, with a
   40-page cap and the same deadline. Any matching item fails. An
   inaccessible, repeated, truncated, capped, or malformed scan page
   (including missing or inconsistent page counts) leaves absence
   unproven and fails acceptance. This proves only a complete scan's
   exact-event result at that observation time; it does not claim that
   unrelated sessions elsewhere do not exist.
7. After **any attempted activation**, generate a fresh full-pipeline
   shutdown plan retaining both true Case B and Case E flags. Revalidate
   its exact binary against the generated JSON, journal `attempting`,
   apply once, and verify the
   mapping exactly `Disabled` and correlation target absent. Recheck
   source empty, DLQ unchanged, worker, boundary, IAM grant and target
   attachments against preflight. Persist the shutdown result and final
   verdict. A failed shutdown or result persist prevents `passed`.

If persisting the shutdown `attempting` entry fails after activation,
the shared shutdown helper may dispatch the one freshly validated plan
as exceptional cleanup. It records that evidence was unavailable and
cannot pass the run. It never repeats that apply.

All probing and scanning share the fixed deadline. Unexpected identity,
SourceIdentity, attribution, policy outcome, or IAM state is preserved
in the journal as a failed or incomplete observation. It is never
repaired, relabeled, or turned into a fabricated `no_match` correlation.
Missing automatic delivery is a failed acceptance, without an IAM
resend. The session timeline may show no Case E row because there is no
correlation; the finding is independently queryable by event ID.

## Local verification

`tests/test_part6_1_case_e_execution.py` uses temporary plans, journals,
synthetic CloudTrail envelopes, fake AWS responses, and a real mocked
worker finding. It does not read historical gitignored journals or
create AWS clients. These tests establish the local procedure only.

## Blocked prewrite invocation and plan review

The one authorized `--execute` invocation on 18 September 2026 created
the durable journal at
`build/acceptance/part6-1-case-e-20260918T061550Z-7a3edf18.json`.
It recorded `acceptance=blocked`, `PrerequisiteError`, zero operation
attempts, no delivery or observation deadline, and shutdown skipped as
`activation_not_attempted`. No activation, role assumption, IAM attach,
collector POST, or queue operation occurred. A read-only final check at
`2026-09-18T06:16:54Z` still found mapping `Disabled`, no correlation
target, source `0/0/0`, DLQ `2/0/0`, and the reviewed worker and IAM
state intact. The journal was not edited.

The saved activation binary was
`build/terraform/part6-case-e-pipeline-enable-20260918T061552Z.tfplan`
(`sha256=8f95bc3bce17f2d3910e8d18e070d9af87692200147886d38a622f3eb75ae044`).
Its Terraform JSON contained exactly one mapping update and one
correlation target create. The validator initially rejected the
unchanged Case E role because Terraform projected the reviewed inline
grant onto the role and encoded absent optional policy fields as `""`
and `[]`. The next local validation exposed three expected pipeline
output updates that were also rejected. The corrected validator accepts
only that exact grant and the three `false` → `true` pipeline outputs;
it still rejects broadened IAM, unknown security values, and
`change.after`/`planned_values` contradictions. `terraform show -json`
regenerated the saved binary's JSON, and exact-binary validation passed
locally after the correction. That binary was **not applied**.

After fresh read-only preflight and local tests, the executor's planning
path generated a new review-only enable binary:
`build/terraform/part6-case-e-pipeline-enable-20260918T063005Z.tfplan`
(`sha256=d47ec949602a0d54a21483bfb2edf12f34cb8a30abf64fc31b79a24281520e7e`).
Its regenerated binary JSON classified `enable`: one mapping update,
one correlation target create, zero deletes, and no other effective
resource changes. Both IAM flags were `true`; the mapping-only flag was
`false`. It was **not applied**. Shutdown validation is covered by
local enable/disable fixtures that reject an already-inactive no-op as
a shutdown; no live shutdown plan was generated.

That review-only checkpoint left Case E and Part 6 incomplete and led
to the separately authorized invocation below.

## Authorized live invocation — evidence passed, final verdict failed

On 18 September 2026, 227 focused regressions passed and the
pre-execution binary at
`build/terraform/part6-case-e-pipeline-enable-20260918T063500Z.tfplan`
(`sha256=2338a7d2669a36319c87ed4ecc4792f973d1073ac3c8ffcc08d6be26a38c755a`)
passed exact-binary validation: one mapping update, one correlation
target create, and only the three reviewed pipeline output updates.
Both Case B and Case E IAM flags were true. Read-only preflight at
`2026-09-18T06:35:32Z` confirmed the direct operator IAM user, account,
region, workspace, processing off, source `0/0/0`, DLQ `2/0/0`, worker
hash, boundary, scoped grants, policies, and A+B attachments.

The single `--execute` invocation wrote the durable journal at
`build/acceptance/part6-1-case-e-20260918T063600Z-b622e613.json`.
Its independently generated enable plan had
`sha256=29f882ea10e3fe1971ceeba97e4c32f17f36e5e3594ae03ad4f811eb00dc9a4d`;
the fresh disable plan had
`sha256=9b0b368ff6e1cb9df673607b1d427d579bea5b1f10833279cc42a0975228dfc3`.
Each classified in the intended direction and was applied once. The
journal records one activation, one direct assumption, one policy-A
attachment, one shutdown, zero collector posts, and zero manual queue
sends or resends. The role session was
`case-e-cbbea7173563484cb133cdb1` (STS request
`45192fad-8ae4-4010-97f3-df6476f86086`). The IAM request was
`43549e86-3824-4334-96bd-dc69eee5e1d9`; its actual CloudTrail event
was `f196b28d-78d7-474a-829d-d74f104eb8bb`, bound to the unrelated
issuer, exact target and policy A, with SourceIdentity absent.

The stored finding was `cannot_evaluate` / `no_applicable_boundary`,
with no agent ID or severity. Worker message
`2b2707c3-6edb-4ee5-88dc-429699d292bf` completed as
`attribution_skipped` / `source_identity_absent`, with finding status
`created`. After that completion, a strongly consistent exact-event
correlation scan exhausted one page and observed no matching
correlation. The scan cap was 40 pages and it completed in one page;
the fixed deadline was `2026-09-18T06:56:39.268107Z`;
observation passed at `2026-09-18T06:37:17.127197Z`.

The shutdown plan applied once and its immediate verification found
mapping `Disabled` and no correlation target. The later broad
post-shutdown inspection raised `PrerequisiteError`; the journal does
not contain the underlying read error, so its durable verdict is
`acceptance=failed_shutdown`. A separate read-only full check at
`2026-09-18T06:38:20Z` found mapping exactly `Disabled`, target absent,
source `0/0/0`, DLQ `2/0/0`, and the same worker, boundary, Case E
grant, agent grant, policies A+B, and A+B target attachments. That
later observation does not rewrite the failed verdict. No operation
was resent or restarted. That invocation is not marked passed and Part 6
remains incomplete.

## Local diagnosis of the post-shutdown inspection failure

The preserved journal records a confirmed shutdown apply, a passed
immediate mapping/target verification, then
`post_shutdown_verification_failed` with `error=PrerequisiteError` and
`acceptance=failed_shutdown`. The retained command output only said to
inspect the run journal. Neither source records the individual failing
check, an AWS error code, a request ID, or an underlying exception.
**Underlying cause unknown.** The later successful read-only check is
separate evidence; it cannot establish what failed at the earlier
inspection time. The historical journal and verdict remain untouched.

The local executor now names the failing caller, operator, mapping,
target, queue, worker, boundary, or IAM inspection check. A future
failure journal records the safe exception type and, when a botocore
service error supplies them, a validated AWS error code and request ID.
It records immediate disable verification separately from broader final
inspection and preserves `failed_shutdown` if the latter fails or its
evidence cannot be persisted. It does not retain raw response or
exception text in those diagnostics. Mocked diagnostic regressions cover
the possible failure paths; they are not a reproduction of this
historical incident. No Lambda source or package changed in this local
diagnostic update. No parsing or validation defect can be established
from the historical evidence, so the worker, IAM, queue, and pipeline
invariants were not relaxed.

## Read-only broad final-inspection rehearsal

On 18 September 2026, the local command
`.venv/bin/python scripts/rehearse_part6_1_case_e_final_inspection.py`
called the same `inspect_live(clients, workspace, active=False)` function
used after shutdown. It uses the production read-only client factory and
`terraform workspace show`; it does not invoke the Case E executor,
create plans, or change AWS resources. The entry point exclusively
creates a new local artifact before inspection and records only selected
validated fields and safe failure diagnostics.

The first attempt in the restricted shell failed at
`caller_account_workspace`, before any check completed, with no AWS
error code or request ID. Its artifact is
`build/acceptance/part6-1-case-e-final-inspection-rehearsal-20260918T065403Z-aaa941fc.json`.
The underlying cause of that attempt was not captured. The separately
permitted read-only shell invocation passed at
`2026-09-18T06:54:41.718998Z`; its artifact is
`build/acceptance/part6-1-case-e-final-inspection-rehearsal-20260918T065439Z-dfdbbfe2.json`.
It checked account `623242866475`, region `us-east-1`, workspace
`default`, and the reviewed operator IAM user; mapping `Disabled`;
no correlation-queue target across exhausted EventBridge pagination
(one other target); source `0/0/0`; DLQ `2/0/0`; worker hash and full
configuration; authoritative boundary digest; Case E role trust and
scoped grant; original agent grant; policies A+B; and target A+B
attachments. IAM inline, Case E managed, and target-attachment reads
each completed in one page. SDK total attempts were capped at one,
with 3-second connect and 10-second read timeouts. The pagination
helpers exhaust continuation tokens and reject repeated/malformed
markers; they have no fixed page cap.

This is a current read-only rehearsal, **not Case E acceptance**. It
does not identify the historical inspection failure or guarantee a
future run. The historical journal remains `failed_shutdown` and Part 6
remains incomplete.

## New authorized live acceptance — passed

On 18 September 2026, 277 focused Case E and shared shutdown tests
passed. Read-only Terraform state inspection found the existing mapping,
Case E IAM role and grant, worker, queues, and policies. The exact broad
inactive inspection passed at `2026-09-18T06:58:38.481041Z`; its
exclusive preflight artifact is
`build/acceptance/part6-1-case-e-final-inspection-rehearsal-20260918T065835Z-3be45a1f.json`.
It checked account `623242866475`, `us-east-1`, workspace `default`,
the direct operator IAM user, mapping `Disabled`, absent correlation
target across pagination, source `0/0/0`, DLQ `2/0/0`, reviewed worker
hash/configuration and boundary, scoped Case E and agent grants, policies
A+B, and target A+B attachments.

The executor's pre-execution planning path generated
`build/terraform/part6-case-e-pipeline-enable-20260918T065857Z.tfplan`
(`sha256=aa7262784dd09327198a7e021a93d1b5ba526e31eeb209e4ebc1b7e5183f2ba8`).
JSON regenerated from that exact binary passed the execute-path
validator: one mapping enable, one correlation target create, and only
the three reviewed pipeline output updates. Both Case B and Case E IAM
flags were `true`. That precheck binary was not applied.

The single gated `--execute` invocation wrote
`build/acceptance/part6-1-case-e-20260918T065927Z-76e825f3.json`.
Its independently generated enable binary had
`sha256=eb7a3c9932883c6ab6dedba94488c60336f85aeac3b94f0b4aaa0fa006cb749c`;
the fresh shutdown binary had
`sha256=c02048bc0968579e22a8811278ecd74f44ae767bfd1b008600f8519a1a128c1d`.
Both passed exact validation and retained the true Case B and Case E
flags. The effective changes were mapping enable/target create, then
mapping disable/target delete; each direction changed only the three
reviewed pipeline outputs. The journal has one confirmed activation
apply, one direct role assumption, one confirmed policy-A attachment,
and one confirmed shutdown apply. It records zero collector posts,
manual queue sends, and resends.

The unrelated session was
`case-e-632333bd416f47a88ffce3f3`, with assumed ARN
`arn:aws:sts::623242866475:assumed-role/vautyn-case-e-unrelated-role-tf/case-e-632333bd416f47a88ffce3f3`
and STS request `d9a753a2-c422-4d58-ad52-8d25135f2a86`.
The only IAM attach request was
`0fee9522-6733-45b7-80a3-d98f146ed1a5`; the real AWS event was
`9380cb2a-d7e0-4acf-9288-4933cb7677a7` (EventBridge ID
`d08b36c7-e6cf-134a-b9c3-0e50eada4ff1`). The event validator bound
the request, unrelated issuer, account, region, action, target, and
policy A, and confirmed SourceIdentity was absent in the event. The
stored finding was `cannot_evaluate` / `no_applicable_boundary`, with
boundary applicability false and no agent ID or severity. Exact-event
worker message `d500d621-ee55-452f-b822-2ad394e25c5c` completed as
`attribution_skipped` / `source_identity_absent`, with finding status
`created` and `message_completed=true`.

The 20-minute deadline was durably fixed at
`2026-09-18T07:19:49.792554Z` before polling. Observation passed at
`2026-09-18T07:00:24.787444Z`. After worker completion, the strongly
consistent exact-event correlation scan completed in one page within
its 40-page cap and observed zero matching correlations. This is an
observed absence at that completed scan, not a permanent guarantee.

The shutdown plan was attempted at `2026-09-18T07:00:33.721668Z`,
applied once, and immediately verified mapping `Disabled` and target
absent. The exact broad final inspection also passed. Its durable
post-shutdown record has source `0/0/0`, DLQ `2/0/0`, the same worker
hash and boundary digest, exact Case E and agent grants, policies A+B,
and target A+B attachments. The journal's top-level verdict is
`acceptance=passed`; the prior `failed_shutdown` journal is unchanged
and its underlying cause remains unknown. Case E needs no repeat. The
later approved amendment closed Part 6's missing-evidence behavioral
criterion while leaving the original denied Scenario 1 match open as a
broader Alpha/master-plan gate.
