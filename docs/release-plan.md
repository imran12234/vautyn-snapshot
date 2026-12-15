# Vautyn v0.2 release plan

Owner: Imran. Drafted 23 September 2026. Replaces the Alpha 0.1 plan as the
working plan; [`alpha01-project-plan.md`](alpha01-project-plan.md) stays as
history. Dates are targets, not commitments.

## Goal

Ship a solo technical release that someone else can understand, install, run,
inspect, and shut down. Demand is untested; this release makes no claim about
it.

**Target release claim:** “Vautyn correlates agent tool calls with AWS audit
evidence across two supported actions, including recorded denied S3 attempts,
exposes uncertainty, and provides a reproducible investigation workflow.” Live
acceptance passed for IAM `AttachRolePolicy` and successful and denied S3
`PutBucketPolicy` attempts on 1 October. D13 is met within that scope. Policy
evaluation remains limited to IAM `AttachRolePolicy`; S3 is attribution-only.
A match does not prove that a bucket changed or that a request succeeded. The
original IAM denied-resource match requirement remains unmet.

## Not in this release

Multi-tenant SaaS, continuous alerting, more than two actions, other clouds,
AI-driven investigation, remediation, customer discovery, and any customer
time-saving claim. The original denied-path Scenario 1 match is not pursued
(see D5).

## Timeline

| Step | Target (2026) | Focus | Owner-only parts |
|---|---|---|---|
| 0 | Oct 1–2 | Housekeeping and batch 1 | Merges |
| 3.2 | Oct 2 | Review and freeze Stage 2 scenarios | Approve/freeze expected answers |
| 3.3 | Oct 2–7 | Implement `s3:PutBucketPolicy` end to end | Review |
| 3.4 | Oct 2–5 | Decouple investigator UI deployment from `web/dist` (parallel) | D11 |
| 3.5 | Oct 6–7 | S3 quickstart section and harness mode | — |
| 3.6 | Oct 8–9 | Deploy and live S3 runs, then shutdown | Every apply and live run |
| 4 | Oct 12–16 | Release packaging | Publishing, tag |
| Buffer | Oct 19–23 | Do not pre-fill | — |

AI assistance may shorten the coding. It does not shorten decisions,
review, or live AWS runs, which are owner-only.

---

## Phase 0 — Setup (Sep 24–25)

Local preparation on 24 September is on `codex/phase0-setup`, based on merged
`main` (`d57a515`). The historical test now names missing assets when it skips;
deployment validation still rejects missing files. The 123 files in `metrics/`
are preserved byte-for-byte as historical measurements. An isolated worktree,
virtualenv and frontend dependencies are ready; Codex is already installed.

Validation in that worktree: **1,653 Python tests passed, one historical-asset
skip, one expected failure for the Phase 3 unsupported-attribution gap**, plus
nine passing subtests; all **50 web tests** and the web build passed. Existing
Lambda ZIPs passed source/lock verification. Terraform formatting and validation
passed (existing provider deprecation warnings). These are local checks, not
live AWS acceptance or verification on the eventual merged `main`.

Phase 0 completed on 24 September after PR #49 merged to `main` at
`f55f2d5`. The same Python and web results above were verified on `main`.
The owner authorized the remaining Phase 0 work in this task. Stage-1
`tests/scenarios/release-v1.json` is frozen at SHA-256
`b1490a1668e54a23b9724fcc4938a5bef4d8fc76e6812720280436d46197736a`.
This paragraph records approval separately: the JSON retains its original
`pending_owner_review` drafting metadata so its bytes and expected answers
remain unchanged. Future corrections require a new reviewed version.

Remote state migration completed; all 91 resource records, outputs and check
results were preserved. Terraform generated a new lineage and serial for the
empty S3 destination; the investigation and recovery copies are documented in
[`operations.md`](operations.md). No application deployment or live acceptance
run was performed. S6 remains an explicit Phase 3 gap, not a passed scenario.

| # | Task | Who |
| --- | --- | --- |
| 0.1 | Review and commit `AGENTS.md` and `CLAUDE.md` | Owner |
| 0.2 | Merge `feature/scenario1-agent-simulator` into `main`; start new work from `main` | Owner |
| 0.3 | Stale-test fix (see below) | Agent |
| 0.4 | Commit or archive `metrics/` (6 MB) — D7 | Owner |
| 0.5 | Back up `infra/terraform.tfstate`, then move state to an S3 backend with locking | Owner (applies) |
| 0.6 | Create worktrees and a venv per worktree; install Codex | Owner |
| 0.7 | Stage-1 scenario freeze (see Evaluation) | Owner writes; agents may draft |

**0.3 detail.** `test_reviewed_saved_plan_still_classifies` checks a
historical Part 5.3 plan against the current `web/dist`. It may skip only
when that plan's exact referenced assets are unavailable locally, and the
skip reason must name them. The deterministic classifier tests keep running.
Deployment validation must still reject missing assets. A green suite must
never mean a missing release artifact was silently accepted.

**Ordering.** Remote state (0.5) must precede any infrastructure change,
including Phase 1's route deployment. It does not block local read-path work.

**Scenario gate (by behavior, not filename).** Stage-1 scenarios must be
committed before any change that can alter which candidates reach
attribution, how candidates are scored or gated, when an attempt retries or
finalizes, or which policy outcome is produced. Investigator read-path work
(1.1a) does none of these and can start immediately.

**Done when:** Python and web suites pass on `main` (with the 0.3 skip
visible, if it applies), and stage-1 scenarios are committed.

## Phase 1 and Phase 2 — acceptance record

The Phase 1 investigation workflow and Phase 2 clean-install acceptance were
recorded on 1 October. Their implementation and acceptance narratives are in
[HISTORY.md](HISTORY.md); prior live observations are dated evidence, not a
claim about current deployment state. Current operating procedures are in
[operations.md](operations.md).

## Step 0 — Housekeeping and batch 1 (Oct 1–2)

Merge the Phase 3.1 evidence and decisions before returning the main checkout
to `main`. Keep the prepared README and HISTORY; the README and `AGENTS.md`
now warn that `web/dist` is a Terraform upload input until deployment
decoupling lands. Add `.DS_Store` to `.gitignore` and remove its tracked entry
without deleting the owner’s local file. The parent coordinator handles that
index operation if a worktree cannot write the shared Git index.

Batch 1 fixes the event-read and request-binding issues and adds the harness
guard before any live run. A non-final or contradictory linked correlation
must not hide valid findings: return them with
`session_link.status="correlation_unreadable"` and log the condition; keep 500
for finding-read failures. In `investigator_api.py`, use a sentinel default
for requested event/session state so missing request binding returns 403 rather
than falling back to a path value. The optional coverage message clarification—that
`policy_processing_required` is a requirement rather than the actual deployment
mode—is low priority and may be deferred. The harness refuses to run when `src/`, `pyproject.toml`,
`docs/quickstart.md`, or `scripts/release_harness.py` differs from `HEAD`.

## Phase 3 — Second action and live validation (Oct 1–9)

**3.1 Evidence investigation — complete 1 October.** The field-level evidence
is in [the discovery record](evidence/phase3-put-bucket-policy-20261001.json).
Three successful and one `AccessDenied` CloudTrail event recorded a bucket
name, bucket ARN, and parsed policy; two `NoSuchBucket` probes retained the
bucket name and parsed policy with empty `resources[]`. The formatting probe
preserved a string `Action` and matched the submitted policy's canonical
digest. The owner selected `s3:PutBucketPolicy` as the second action (D3).
These one-account samples do not guarantee future events contain the same
fields; missing evidence must fail closed. The evidence record is discovery,
not attribution acceptance.

**3.2 Stage-2 scenario freeze — completed 1 October after batch 1.** The
owner approved the reviewed 20-case set and the gate-order clarification.
`tests/scenarios/release-v2.json` is frozen at SHA-256
`1ea5875c9c5656a305525c32105069296391eac9730f230f2138f4dcef7b4dd9`.
Approval is recorded here, outside the fixture. Its `pending_owner_review`
approval field and drafting provenance notes are retained as drafting metadata,
as for v1; they do not override this approval. Only the version/scope metadata
and the approved gate-order requirement changed from the reviewed draft; all
20 case inputs and expected answers are unchanged. Both frozen digests are
checked by the existing scenario harness. This freeze is not a passing result
for the not-yet-implemented v2 behaviors.

The frozen v2 supersedes **only** v1 S6, because S3 `PutBucketPolicy` is now
the selected action. Keep the frozen `release-v1.json` bytes and digest
unchanged. At implementation time the harness must run all v1 cases except
that superseded S6 together with v2. The v2 set covers missing event policy
(B10) and explicitly unsupported activity (B12 and B12-no-candidates). Any
correction after freeze requires a reviewed, versioned v2.1 set with its reason
recorded; never change a frozen expected answer in place.

The expected eligibility gate order is **action → resource → policy**; record
the first failing gate as the rejection reason. This makes an IAM span against
an S3 event reject as `action_identity` before resource or policy checks. For
`PutBucketPolicy`, `requestParameters.bucketName` is required and authoritative;
`resources[]`, when present, must agree with it and can corroborate but cannot
replace a missing bucket name. Compare only AWS-recorded policy content with a
collector-owned digest. A successful or denied-attempt match does not prove the
bucket changed.

**3.3 Implement `s3:PutBucketPolicy` end to end (Oct 2–7).** Implemented and
merged in PR #63 after the v2 freeze. This is implementation status; live S3
acceptance remains gated by 3.6.

- **SDK:** the selected action/tool contract is
  `aws_s3_put_bucket_policy` with `Bucket` and `Policy` (D10).
  Validate the bucket name and require `Policy` to be JSON. Continue rejecting
  unknown tools.
- **Canonicalization and collector:** use one shared function for collector,
  worker, and future probes: `json.dumps(obj, sort_keys=True,
  separators=(",", ":"), ensure_ascii=True)`, UTF-8 bytes, SHA-256 lowercase
  hexadecimal. Preserve JSON value types and array order. Accept only complete
  JSON policy objects. Set collector-owned `primary_resource` and
  `bucket_policy_sha256`; caller input cannot supply or override these fields.
  Bump span schema and normalizer versions, and retain storage-size checks.
- **Scorer:** map the S3 action; require AWS `bucketName`; cross-check a bucket
  ARN in `resources[]` when present (`event_resource_conflict`); gate on policy
  digest (`policy_identity`, `event_policy_unavailable`,
  `span_policy_unavailable`); and enforce action identity for every action.
  Keep resource and policy eligibility gates fail closed.
- **Worker and policy:** persist an explicit unsupported reason for unmapped
  events, finalized immediately, as required by D4 and B12. Reuse policy
  `cannot_evaluate / unsupported_action` for S3 (D2); do not infer an IAM policy
  result for it. B12 is direct synthetic worker input because EventBridge must
  remain scoped to the supported actions.
- **EventBridge:** add only `s3.amazonaws.com` / `PutBucketPolicy` to the rule.
- **Timeline UI:** show bucket and policy digest; show `AccessDenied` or
  `NoSuchBucket` beside a match with the qualification that a match does not
  prove the bucket changed; display unsupported attribution as “Unsupported”;
  align error-code wording between the UI and evidence.

**Done when:** all applicable v1 and v2 cases pass, unsupported attribution is
explicit, the Python and web suites pass, and Lambda and investigator packages
pass `--verify`. Label results by source (`live`, `replay`, or `synthetic`).

**3.4 Decouple the investigator UI deployment (Oct 2–5, parallel).** Merged in
PR #61: Terraform uploads only `build/frontend/investigator-deploy`; the
landing page remains on Vercel. D11 is selected: the reviewed apply deletes
old hashed UI objects no longer in the deployment directory; do not retain
them as rollback copies. The apply and post-deployment acceptance remain
owner-only and pending.

**Done when:** a full Terraform plan after an ordinary web build shows no UI
asset changes. Only the owner runs that plan, with specific approval.

**3.5 Make the S3 path reproducible (Oct 6–7).** Add a short second-action
section to `docs/quickstart.md`, using a throwaway bucket. Add a `live-s3` mode
to the existing release harness, reusing its journal, preflight, and
verification. Include a bounded denied-attempt case using an explicit-deny
session policy and expect the recorded CloudTrail event to match with
`AccessDenied`. Terraform may define a throwaway bucket and grant the agent
role `s3:PutBucketPolicy` on that bucket only. Never use the investigator UI,
Terraform state, or CloudTrail buckets.

The owner-run commands are:

```sh
.venv/bin/python scripts/release_harness.py live-s3 --case success --confirm-live-aws-action
.venv/bin/python scripts/release_harness.py live-s3 --case denied --confirm-live-aws-action
.venv/bin/python scripts/release_harness.py live-quickstart --confirm-live-aws-action
```

Run these only after the quickstart/harness and throwaway-resource PRs are
merged, the complete deployment plan is reviewed, and processing is enabled
with specific owner approval. `VAUTYN_AGENT_ROLE_ARN` and
`VAUTYN_COLLECTOR_URL` default to the corresponding Terraform outputs;
`investigator_api_url` is read from Terraform output. The throwaway bucket must
match Terraform's `s3_acceptance_bucket_name`; `--bucket` or
`VAUTYN_S3_BUCKET_NAME` may supply that same name. The status command and
alarms are a separate follow-up PR.

**3.6 Deploy and live runs (Oct 8–9, owner only).** The owner approves and
applies the throwaway-resource infrastructure and code deployment, checks that
the plan contains no unrelated changes, enables processing with the targeted
two-change plan, then runs `live-s3` success, `live-s3` denied, and the
`live-quickstart` IAM regression. Browser-check one S3 result. Shut down
processing and perform refresh-only verification; preserve evidence using the
Phase 1/2 pattern.

Completed 1–2 October with specific owner approval. Deployment used fresh
`main` at `963617c` after the version/D10 PR merged. The rule-only saved plan
changed only the EventBridge pattern; the subsequent full plan applied exactly
the three Lambda code updates, investigator-only UI (one new bundle, three
updates and nine old-asset deletions), throwaway S3 resources and two alarms.
The targeted enablement changed only the queue target and worker mapping.

The harness then ran once per case, in order: cold `live-quickstart` with
`PIP_NO_CACHE_DIR=1`, S3 success, S3 denied. All passed with label `live`:
IAM `match / within_boundary`; both S3 cases `match` with independent
`cannot_evaluate / unsupported_action`, and the denied case recorded
`AccessDenied`. The three unchanged journals, six investigator API captures,
selected CloudTrail fields and saved-plan hashes are in
[live acceptance evidence](evidence/phase3-live-acceptance-20261001.json).
The browser check was **Claude-observed after the owner signed in**: the denied
event linked to its terminal matched session, showed `AccessDenied`, the matching
bucket and digest, and the qualification that a match does not mean the bucket
changed. Human setup time was not measured.

Processing was disabled on 2 October. The owner separately approved the exact
refresh-only plan's observations of the successful test's bucket policy, the
already-applied S3 agent policy and provider empty-value normalization; it
applied with zero resource actions or output changes. Post-refresh reads verified
the mapping Disabled, the queue target absent and all three enablement outputs
false. The throwaway bucket retaining its success-run policy is expected. See
[shutdown evidence](evidence/phase3-shutdown-20261002.json).

**Done when:** both actions have a live `match`, and the denied S3 attempt has
a live `match` showing `AccessDenied` (D13). This supports only attribution of
the recorded attempt; it does not establish that the request changed a bucket.
Processing is Disabled and the shutdown is recorded. Until this gate passes,
do not qualify the release claim as covering denied S3 attempts.

## Phase 4 — Release (Oct 12–16)

**4.1 Health visibility.** Add alarms and a read-only status command for
processing and policy-mode state, queue age, worker errors, finding-write
failures, DLQ backlog versus new arrivals, and candidate-budget exhaustion.
Establish the deployment's DLQ baseline when it is deployed; do not hardcode a
historical count. “Disabled” must display as disabled, not healthy. The
1,000-candidate limit in a 15-minute window currently retries until the DLQ;
surface this failure mode.

**4.2 Operations.** The current [operations guide](operations.md) documents
enable, disable, and full teardown, includes a non-secret repeatable variables
example and cost drivers, and records the D11 UI asset deletion choice. Phase
1/2 operating narratives are in `docs/HISTORY.md`.

**4.3 README.** The README reflects both implemented attribution actions
after PR #63, and the UI build note after PR #61. Keep policy evaluation
qualified as IAM `AttachRolePolicy` only.

**4.4 Reproducible demo.** See the [local scenario and evidence walkthrough](demo-walkthrough.md)
for the v1/v2 command and source-labeled evidence (D6). Frozen fixtures are
synthetic inputs; preserved live AWS evidence is separate. A live demo is
optional.

**4.5 Alpha reconciliation.** The [scope decision memo](release-scope-decisions.md)
records D5 and the remaining Part 3/4 closeout labels. Keep unsupported claims
open.

**4.6 Final checks — complete (2 October 2026).** Package version `0.2.0`
was live-tested at `963617c`: the cold IAM quickstart used
`PIP_NO_CACHE_DIR=1`, followed by successful and denied S3 runs; all three
passed. Human setup time was not measured. See the
[live acceptance evidence](evidence/phase3-live-acceptance-20261001.json)
and [unchanged cold-install journal](evidence/release-harness-2abdb698fa7a449e8b9fe710b7137e2e.json).
The [tag `v0.2.0`](https://github.com/imran12234/vautyn/tree/v0.2.0) resolves
to [`2e328a1`](https://github.com/imran12234/vautyn/commit/2e328a174cc10f37f8c11970ebbaccd586ce424a),
whose code is identical to live-tested `963617c`; the
[tag comparison](https://github.com/imran12234/vautyn/compare/963617c...v0.2.0)
contains only instructions, documentation and preserved evidence.
[Main CI passed](https://github.com/imran12234/vautyn/actions/runs/36975656301).
The qualified landing-page copy is prepared in
[PR #69](https://github.com/imran12234/vautyn/pull/69), which remains open;
publication remains owner-only. GitHub release notes are drafted only in the
closeout PR description, not published.

Deployed resources remain and processing is Disabled as recorded on 2 October;
see [operations.md](operations.md#phase-3-live-acceptance-and-closeout).

**Done when:** someone can understand, install, run, inspect, and shut down
the project from the documentation alone, and all owner-only live and release
gates are recorded.

## Roles and batch order

| Role | Responsibility |
|---|---|
| Owner | Decisions, freezes, merges, every infrastructure apply and live run, browser checks, publishing |
| Codex coordinator | Short decisions and acceptance checks; avoid repeating code reviews already completed by Sol |
| Sol 6.1 implementer | Batch 1 code fixes after dispatch; then the frozen v2 implementation and deployment decoupling |
| Luna | README/history and plan docs, build cautions, straightforward cleanup, bounded scenario review |
| Claude | Review each completed batch and scenario set |

The Sol 6.1 implementation assignment is distinct from the earlier Sol scenario-drafting/review work. The person who drafts expected answers does not implement them. Keep one writer per branch. Reuse completed reviews and verify only the reported fixes; re-review after substantive corrections.

**Batch order:**

1. **Batch 1:** fix event reads so an unreadable or contradictory linked
   correlation leaves valid findings visible with
   `session_link.status="correlation_unreadable"` and a safe log; keep 500 for
   finding-read failures. In `investigator_api.py`, use a sentinel default for
   requested event/session state so a missing binding returns 403 instead of
   falling back to the path value. Optionally clarify that the coverage response describes a
   policy-processing requirement, not actual deployment mode. Add
   a harness dirty-checkout guard for `src/`, `pyproject.toml`,
   `docs/quickstart.md`, and `scripts/release_harness.py`; it refuses to run if
   any differ from `HEAD`. Do this before the 3.6 live runs. Add the README and
   `AGENTS.md` caution for the current `web/dist` Terraform upload input.
2. **Freeze v2:** coordinator commits the owner-approved scenario set and
   records its SHA-256 separately from the file metadata.
3. **Batch 2:** deployment decoupling (3.4) and S3 implementation (3.3);
   parallelize only while they do not touch the same files.
4. Complete 3.5, then owner-only 3.6, then Phase 4.

Tests should target changed behavior during development and run the full suites at integration checkpoints. Owner-only steps remain decisions, freezes, merges, live AWS runs, the clean-install run, and publishing.

## Evaluation

The frozen sets live in `tests/scenarios/`. Expected answers are approved and
committed before matching implementation. Stage 1 remains frozen. The owner-approved
20-case Stage 2 set is frozen with its SHA-256 recorded above.

- **Stage 1 (Phase 0):** shared correctness rules and `AttachRolePolicy`
  scenarios.
- **Stage 2 (Phase 3.2):** the approved v2 cases for `PutBucketPolicy`, after
  inspecting its AWS evidence and before implementing it. V2 supersedes only
  v1 S6; v1 remains unchanged. PR #63 activates v2 behavior. The superseded
  v1 S6 expected failure is retired; the remaining v1 cases and v2 are run
  together by the existing scenario test.

**Corrections.** Frozen sets are preserved. If an expected answer is
demonstrably wrong, propose a new explicitly reviewed version (v2.1 for Stage
2) that records the reason. Never edit a frozen answer in place.

| ID | Scenario | Expected attribution | Policy: `AttachRolePolicy` | Policy: second action (D2) |
| --- | --- | --- | --- | --- |
| S1 | One clearly attributable call | `match`, named span | per boundary | `cannot_evaluate / unsupported_action` |
| S2 | Two competing eligible calls | `ambiguous`, no winner | per boundary, per event | `cannot_evaluate / unsupported_action` |
| S3a | Telemetry delayed but before deadline | retry, then `match` | unaffected by telemetry | `cannot_evaluate / unsupported_action` |
| S3b | Telemetry never arrives | terminal `no_match` / `no_candidates` | unaffected by telemetry | `cannot_evaluate / unsupported_action` |
| S4 | Span resource or policy conflicts with AWS | candidate ineligible; `no_match` / `candidates_not_attributed` | from AWS evidence only | `cannot_evaluate / unsupported_action` |
| S5 | AWS omits resource evidence | `no_match`, `event_resource_unavailable` | `cannot_evaluate / required_aws_resource_missing` | `cannot_evaluate / unsupported_action` |
| S6 | Unsupported activity | explicit unsupported (SDK and worker) | — | — |

Label every result `live` (fresh AWS action, full pipeline), `replay`
(preserved real envelope), or `synthetic` (constructed fixture). One
parameterized harness runs the set; consider building on
`metrics/measure.py`'s local runner. Existing pytest regressions (duplicate
delivery, unrelated identity) stay as they are.

The owner's timed walkthrough finds usability problems. It does not establish
customer time savings.

## Coordination

Use the roles and batch order above together with the shared rules in
[`AGENTS.md`](../AGENTS.md). The owner controls decisions, freezes, merges,
infrastructure applies, live runs, browser checks, and publishing.

## Decisions

| ID | Decision | Recommended default | By |
| --- | --- | --- | --- |
| D1 | Event-lookup coverage | Require policy processing `required` in the release deployment; document that events processed while it was disabled cannot be found by event ID. No event-keyed pointer | Phase 1 start |
| D2 | Policy evaluation for the second action? | **Selected 1 October:** attribution only; policy returns the existing `cannot_evaluate / unsupported_action` | Phase 3 start |
| D3 | Which second action? | **Selected 1 October:** `s3:PutBucketPolicy`, after the Phase 3.1 CloudTrail evidence check | End of 3.1 |
| D4 | Meaning of “unsupported” | **Selected 1 October:** SDK rejects unknown tools; worker records an explicit reason for unmapped events; do not widen EventBridge beyond the two actions | Phase 3 start |
| D5 | Denied-path Scenario 1 match | Selected: retain the IAM denied-path match as unmet. When CloudTrail omits the resource, fail-closed `no_match` is correct; it does not satisfy the original match requirement. See [scope decision](release-scope-decisions.md) | Phase 4 |
| D6 | Demo form | Selected: one local v1/v2 synthetic scenario walkthrough; live optional | Phase 4 |
| D7 | `metrics/` folder | Commit as a dated measurement record | Phase 0 |
| D8 | Supersede v1 S6 | **Selected 1 October:** yes, through v2 with the reason recorded; v1 bytes stay unchanged | Phase 3.2 |
| D9 | Missing `bucketName`, ARN present | **Selected 1 October:** fail closed; resources corroborate but cannot replace the request parameter | Phase 3.2 |
| D10 | S3 SDK tool and arguments | Selected: `aws_s3_put_bucket_policy` with `Bucket` and `Policy` | Phase 3.3 |
| D11 | Old hashed UI assets | Selected: delete old hashed objects on the decoupling apply; do not retain them as rollback copies | Phase 3.4 |
| D12 | Version and tag | Selected: package version `0.2.0`; create `v0.2.0` only at Phase 4.6 | Phase 4 |
| D13 | Claim denied S3-attempt attribution | Met 1–2 October: live denied run passed with `match` and `AccessDenied`, browser checked and processing shut down; a match proves neither bucket change nor success | Phase 3.6 |

## Risks

| Risk | Mitigation |
| --- | --- |
| Process overhead (scripts and docs outgrow code) | `AGENTS.md` process rules; one harness; one evidence doc |
| Tests that agree with their own implementation | Two-stage freeze before implementation; cross-agent review |
| Frozen scenarios lock in a mistake | Reviewed, versioned corrections |
| An agent weakens a gate to get a match | Correctness rules in `AGENTS.md`; reviewer checks `score.py` diffs specifically |
| Terraform run with missing state | Remote backend before infrastructure changes; agents never run Terraform |
| Event lookup silently incomplete | D1; UI states the coverage limit |
| Second action's evidence doesn't support comparison | 3.1 timebox before selection; fallback action |
| Live runs slip (quotas, delivery, approvals) | Batch live runs; keep processing Disabled between them |
| Review bandwidth | Small PRs; parallel work only on separate files |

## Later (optional, not part of this release)

Customer discovery ([`customer-discovery.md`](customer-discovery.md)), pilot
design ([`design-partner-pilot.md`](design-partner-pilot.md)), and any
pilot action-scope decision. If pursued: measure an investigation-time
baseline before a pilot, count misleading results (not only false matches),
and require committed engineering time, representative incidents, and a
budget-owner conversation before calling it demand.

## Release checklist

- [x] Approved 20-case v2 is frozen with SHA-256; v1 remains unchanged
- [x] PR #63 activates v2 behavioral checks and retires only superseded v1 S6
- [x] Frozen scenarios (both stages) pass in CI; results labelled by source
- [x] Python and web suites pass on `main`; any skip names its missing artifact ([main CI](https://github.com/imran12234/vautyn/actions/runs/36975656301))
- [x] Event lookup, finding view, and deep links deployed and checked ([live API and browser evidence](evidence/phase3-live-acceptance-20261001.json); [Phase 1 checks](HISTORY.md#phase-1-deployment-and-closeout))
- [x] Release deployment runs policy processing `required`; coverage limit documented ([operations](operations.md#phase-3-live-acceptance-and-closeout))
- [x] Timed cold clean install passes from the quickstart alone after Phase 3; human setup time unmeasured ([journal](evidence/release-harness-2abdb698fa7a449e8b9fe710b7137e2e.json))
- [x] Health visibility shows Disabled/Enabled truthfully; DLQ backlog and new failures separate ([shutdown status evidence](evidence/phase3-shutdown-20261002.json))
- [x] Operations doc covers enable, disable, teardown, costs, and D11 asset deletion
- [x] README reflects both supported attribution actions after PR #63 and UI build inputs after PR #61; history moved
- [x] D5 memo records the unmet IAM denied-path requirement and Part 3/4 labels
- [x] Terraform state remote; processing Disabled at release ([shutdown evidence](evidence/phase3-shutdown-20261002.json))
- [x] `v0.2.0` tagged at `2e328a1`; landing release-claim copy prepared in [PR #69](https://github.com/imran12234/vautyn/pull/69), with owner publication pending
