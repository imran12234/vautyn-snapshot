# Part 4 local closeout audit — 19 September 2026

**The written local finish condition is verified.** All six Part 4 requirements have passing mapped regression evidence. No additional implementation defect was found in this audit. Formal closeout remains open because Part 3 is still formally open and the project status carries an additional, undefined broader end-to-end qualification. This report does not silently turn replay into fresh automatic delivery or amend acceptance.

## Repeatable audit

```sh
.venv/bin/python scripts/audit_part4_closeout.py --verify-local
```

The [script](../scripts/audit_part4_closeout.py) creates a new local report directory, hashes current production/test sources and historical journals, validates available recorded evidence, runs six focused test modules with network connections and ambient AWS access disabled, and maps actual JUnit test cases to requirements. Missing tests, failed/errored/skipped cases, collection failures, nonzero exit and changed input hashes cannot yield a verified local finish condition. All parameterized variants returned by the run must pass. Default invocation omits test execution and leaves the local condition unverified.

Exit **1** indicates an evidence/verification failure. Exit **2** indicates that verification completed but formal closeout remains open. The script cannot authorize AWS work or approve scope. It never calls a live harness, changes historical journals, rebuilds a package or deploys anything. `--output-dir` may specify a new directory; existing directories are refused.

## Requirement-to-evidence findings

1. **Operator-owned configuration:** the worker loads the operator file through its handler, validates it before processing, rejects missing/invalid configuration, and ignores event/telemetry attempts to supply a boundary. Evaluator tests check exact issuer/account applicability. This verifies software configuration selection; current deployed IAM enforcement was not re-inspected.
2. **Explicit version semantics:** revision changes create new findings while preserving prior items and original event time. The worker records the configured version/digest used for evaluation; it does not discover which boundary was historically effective at the AWS event time. That limitation is explicit, not an inferred historical policy.
3. **Evaluation independent of telemetry:** tests persist findings while telemetry is absent/delayed, then attribute later without rewriting the finding. A supported assumed-role event with omitted SourceIdentity completes only after durable finding persistence, skips attribution explicitly, and does not create or overwrite a correlation.
4. **Separate inspectable records:** local handler tests produce findings and correlations independently for approved activity and violations. Record keys isolate AWS accounts, and the investigator read test rejects a foreign-account session. A match does not become authorization, and a violation does not become proof of intent.
5. **Duplicate/re-evaluation behavior:** complete local record comparisons show both records unchanged on duplicate delivery. Different boundary digests, boundary revisions and rule versions create separate findings. These are regression results, not a claim that every versioned re-evaluation path was exercised live.
6. **Partial failures/retries:** local tests cover finding commit followed by timeout, later duplicate recovery, terminal attribution with a missing finding, conflicts, malformed collision reads, confirmed rejection, partial batch failure and the explicit one-attempt finding client. Failed finding persistence does not acknowledge the record or start/modify attribution on that delivery.

The [machine report](../build/acceptance/part4-closeout-20260919-verified/report.json) names every mapped test, its observed case count and status. The reviewed mappings link assertions in existing tests to the written requirements; green test names alone are not an independent proof of arbitrary behavior outside those tests.

## Retained live evidence and its limits

- **Part 4.4:** the retained journal records passed first-processing observation and shutdown for the preserved independent-agent event. It is a worker replay, and its observation field is a summary rather than a complete post-processing capture.
- **Case F:** the journal records passed duplicate observation/shutdown and retains complete typed pre-replay finding/correlation items. The audit deserializes the items, validates the finding schema and semantic digest using `parse_stored_finding_item`, and validates the correlation using its production recovery contract. The event/session/span, approved finding and exact finding-key set agree. A separate complete post-replay snapshot is not retained in that journal, so this audit does not independently repeat the live before/after equality comparison. That claim remains the recorded harness verdict, supported separately by current local duplicate tests.
- **Case D:** the retained journal records the expected operation sequence, two span IDs, passed observation and shutdown for a fresh pipeline run. Its full event/finding/correlation bodies are absent. The documented ambiguous outcomes are not independently reconstructed from that summary here.
- **Case E:** the retained observation binds one IAM request to the exact event, finding, completion log summary and complete strongly consistent correlation-scan summary. It records `cannot_evaluate / no_applicable_boundary`, no agent/severity, explicit SourceIdentity-absent attribution skip, zero matching correlations and passed final shutdown inspection. This is fresh automatic delivery without a unique attribution match. It does not replace the earlier failed-shutdown journal.

These historical journal files were present locally and their hashes remained unchanged. The audit makes no fresh claim about AWS processing state, queue counts, current IAM grants or deployed package identity.

## Verification and closeout recommendation

**272 tests passed, 0 skipped**, with one existing Starlette/httpx deprecation warning. The audit's own failure-path suite passed **13 tests**. `git diff --check` and local documentation links passed. No production source was modified.

The initial audit attempt failed test collection because isolated Python did not include the repository root needed by tests importing `scripts`. It correctly reported the local condition unverified. The runner was corrected to add its explicit repository working directory; the successful rerun is stored separately. The [initial report](../build/acceptance/part4-closeout-20260919/report.json) was retained, not overwritten. This was a local runner failure, not an AWS attempt or a Part 4 product failure.

**Recommended disposition:** credit the stated local Part 4 implementation/finish condition as verified. Resolve the Part 3 dependency and define or retire the extra broader acceptance label explicitly. A fresh automatically delivered independent-agent event with a unique match is not demonstrated by A/B replay, but the written local Part 4 finish condition does not require that new run. Do not launch it solely to satisfy an undefined label.

The original finish-condition sentence says no AWS deployment occurs “in this part,” while separately authorized later subparts 4.3/4.4 did deploy/test the worker. This is a chronology/scope inconsistency in the plan, not a reason to deny that deployment occurred. Preserve the later deployment history and distinguish local implementation acceptance from separately authorized live acceptance.

Part 3, the separate denied-path Alpha gate and the broader Alpha closeout remain open. This audit neither resolves nor repeats the original denied event. Raw reports, JUnit output and journal captures are gitignored and must be transferred separately for another checkout to reproduce this audit.
