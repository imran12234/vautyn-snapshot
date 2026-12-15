"""Audit saved raw counters and generate the human-readable metrics report."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import statistics
import math

ROOT = Path(__file__).resolve().parents[1]
METRICS = ROOT / "metrics"


def main():
    suite = json.loads((METRICS / "raw/suite/suite-summary.json").read_text())
    measured = json.loads((METRICS / "raw/measurements/summary.json").read_text())
    calls = [json.loads(line) for line in (METRICS / "raw/suite/production-calls.jsonl").read_text().splitlines()]
    actual = Counter(r["function"] for r in calls)
    assert dict(actual) == suite["production_function_returns"]
    samples = json.loads((METRICS / "raw/measurements/local-latency-samples.json").read_text())
    ns = sorted(r["elapsed_ns"] for r in samples if not r["warmup"])
    assert statistics.median([n/1e6 for n in ns]) == measured["latency"]["local_processing_median_ms"]
    assert ns[math.ceil(.95*len(ns))-1]/1e6 == measured["latency"]["local_processing_p95_ms"]
    coverage = []
    for path in sorted((ROOT / "tests").glob("*acceptance.py")):
        name = str(path.relative_to(ROOT))
        tests = [r for r in suite["all_test_phase_results"] if r["test"].startswith(name+"::") and r["phase"] == "call" and not r["subtest"]]
        subset = [r for r in calls if r["test"].startswith(name+"::")]
        coverage.append({"module": name, "test_outcomes": dict(Counter(t["outcome"] for t in tests)),
                         "actual_production_function_returns": dict(Counter(r["function"] for r in subset)),
                         "test_ids": [t["test"] for t in tests]})
    (METRICS / "raw/acceptance-coverage.json").write_text(json.dumps(coverage, indent=2)+"\n")
    latency = measured["latency"]
    a = measured["attribution"]
    effort = measured["investigation_effort"]
    head = json.loads((METRICS / "raw/measurements/manifest.json").read_text())["git_head"]
    report = f"""# Reproducible repository measurements

Measured against Git HEAD `{head}`, with the working tree source hashes saved in the manifests. Only `metrics/` was added for this task. No live AWS acceptance action was performed. Test fixtures and AWS dependencies are largely synthetic/mocked; these results are not production accuracy, load, or end-to-end latency measurements.

## Commands and reproduction

Run from the repository root with the existing Python virtualenv and installed frontend dependencies:

```sh
.venv/bin/python metrics/run_suite.py > metrics/suite-output.txt 2>&1
.venv/bin/python metrics/measure.py > metrics/measure-output.txt 2>&1
.venv/bin/python metrics/report.py > metrics/report-output.txt 2>&1
```

Or run `.venv/bin/python metrics/run_all.py`. This executes all three even if a test fails, then returns failure if any command failed. The present full suite intentionally reports its observed failure; the metrics scripts do not repair it or hide it. Re-running replaces this folder's current raw outputs. Timing and generated fixture IDs can vary by run.

## 1. Attribution

**{a['unique_match_cases_correct']}/{a['unique_match_cases']} expected unique matches; {a['local_fixture_outcomes_correct']}/{a['local_fixture_scenarios']} expected local fixture outcomes.** The other six outcomes are two ambiguities, three no-matches, and one missing-SourceIdentity skip. The separate duplicate replay preserved the original record and returned `already_final`; it is not another incident. Command: `.venv/bin/python metrics/measure.py`.

The nine scenarios are A (approved tuple), B (unapproved policy with matching telemetry), C (missing AWS parameters), both events in the competing-call scenario D, missing SourceIdentity E, delayed telemetry, no candidates, and the sanitized denied/null-parameters regression. A/B/C use existing worker-integration fixture factories; D and the other regressions use their existing test factories. The inputs, expected outcomes, and exact selected span IDs are saved in [incident-inputs.json](raw/measurements/incident-inputs.json) and [incident-results.json](raw/measurements/incident-results.json). A/B/C intentionally reuse fixture IDs in separate isolated stores; these are nine scenario evaluations, not nine distinct real AWS incidents.

**All 371 tests in all 15 acceptance-named modules passed.** The entire Python suite ran, including related case execution/integration tests outside those filenames: **1,643 passed, 1 failed**, plus nine passing subtests. All **50 frontend tests passed**. Command: `.venv/bin/python metrics/run_suite.py`. [Per-module acceptance coverage](raw/acceptance-coverage.json), [Python stdout](raw/suite/python-tests.txt), [JUnit XML](raw/suite/pytest.xml), [frontend stdout](raw/suite/web-tests.txt).

The failure is `test_reviewed_saved_plan_still_classifies`: the saved deployment plan references missing `web/dist/assets/client-BW4HFQ8H.js`. It is retained in the report, not counted as an attribution failure.

**All historical acceptance-incident accuracy is unavailable.** Passing harness/preflight tests is not an incident-level accuracy denominator. Many return mocked stored results, historical fixtures are incomplete, the original denied event remains a documented non-match, and original Case C's full EventBridge envelope was never recovered. A complete frozen event/span corpus with independently specified expected span IDs and explicit abstention cases is needed before reporting an all-incident accuracy percentage. The nine replays above are an explicitly scoped local subset, not a replacement denominator for those missing incidents.

## 2. Clock offset and delivery delay

Command: `.venv/bin/python metrics/measure.py`. [All 1,505 offset trials, delay trials, and retry schedules](raw/measurements/tolerance-trials.json).

With one semantically matching span, the accepted **span timestamp minus CloudTrail event timestamp** interval was **−15.0833333333 to +0.0833333333 minutes** (−905 to +5 seconds, inclusive). Both endpoints passed, and probes one microsecond outside each endpoint failed. The largest symmetric clock offset demonstrated is therefore **±0.0833333333 minutes (±5 seconds)**. The negative side includes the 15-minute candidate lookback; describing it as ±15 minutes of clock-skew tolerance would be incorrect.

**No maximum CloudTrail delivery delay was established.** The largest simulated event-arrival delay tested was **43,200 minutes**, and it still matched with the span retained and visible. This is a chosen test endpoint with a simulated clock, not an observed 30-day AWS delivery or a system limit. Lookup bounds depend on event time rather than arrival time. Measuring an operational maximum requires a live delivery/replay test, storage-retention assumptions, and real queue/retry behavior.

The separate delayed-telemetry schedule matched when telemetry became available at **15 minutes**, but a no-match finalized at that time prevented later telemetry from changing it. A different schedule with no finalization at the deadline still matched on a second receive at **30 minutes**. The configured 15-minute retry horizon is therefore not an unconditional maximum delay tolerance. Clock-offset results also do not establish resilience to competing candidates or late-arriving competitors.

## 3. Investigation effort

**The requested human/manual comparison is unavailable.** No timed or step-counted human attempts exist. It needs three to five paired raw-CloudTrail/Vautyn investigations, equal task scope and evidence access, a defined step-count or elapsed-time rule, and correctness checks.

Command: `.venv/bin/python metrics/measure.py`. The script reruns the repository's actual `score_run` code on the frozen September 18 AI-investigator experiment and verifies answer and response hashes/byte counts. It also checks the corpus and answer-key hashes against the original manifest. Original inputs and response logs are copied into [retrieval-evidence/](raw/measurements/retrieval-evidence/); [rescored output](raw/measurements/retrieval-rescored.json) and [per-incident counts](raw/measurements/retrieval-per-incident.json) are saved.

For **three synthetic incidents, two repeats per arm**, raw evidence required **6 requests per incident**, while the indexed workflow required **7**. Totals: **{effort['raw_requests']} raw versus {effort['indexed_requests']} indexed requests**. Mean reduction, calculated per incident/repeat as `(raw − indexed) / raw × 100`, was **{effort['historical_ai_mean_request_reduction_percent']:.6f}%**: **16.67% more steps**, with **0% fewer raw-document reads**. These are historical AI retrieval steps, not newly measured human time. Both arms had CloudTrail-shaped events plus telemetry; the index was a local production-function projection rather than the hosted Vautyn UI. This provides no supported resume claim of manual investigation savings.

## 4. Scale / test workload

Command: `.venv/bin/python metrics/run_suite.py`. The instrumented full Python suite recorded:

- **{suite['parsed_event_calls']} successful CloudTrail parser returns**, representing **{suite['distinct_parsed_event_account_ids']} distinct account/event-ID pairs** and **{suite['distinct_parsed_event_variants']} parsed payload variants**.
- **{suite['span_scoring_calls']} successful candidate-span scoring calls**, across **{suite['distinct_scored_span_variants']} span payload variants**.
- **{suite['successful_span_normalization_calls']} successful inbound-span normalizations**, across **{suite['distinct_normalized_span_identity_tuples']} identity tuples**.

[Every observed production call](raw/suite/production-calls.jsonl) and [counter definitions/results](raw/suite/suite-summary.json) are saved. These are separate processing-stage counters: do not add them, because one span can be normalized and scored repeatedly. The profiler counts actual production returns, not mock returns or files merely present on disk. Some scorer fixtures omit account/session identifiers; identity-tuple counts are not necessarily globally unique spans.

**A single total of distinct CloudTrail events and trace spans processed across every test process is unavailable.** These exact counts cover the main Python pytest process, excluding child processes, frontend display fixtures, and event paths that do not call this parser (e.g. policy-only evaluation). They are reproducible workload counters, not an all-process ingestion total or capacity claim. End-to-end ingestion instrumentation across processes, consistent record identities, and a dedicated scale/load run are needed for that claim. Separate tolerance/latency runs are intentionally excluded so benchmark repetitions cannot inflate the suite count.

## 5. Correlation latency

**Event landing → available attribution median/p95 cannot be measured from current retained instrumentation.** `record.py` writes `correlated_at` from `finalization.attempted_at`; `worker.py` captures that clock before policy processing/correlation. `first_received_at` means first SQS receive, not queue arrival. Their difference is not result latency. Required additions: an event-ID-linked landing timestamp at a defined boundary (for example SQS `SentTimestamp`) and a timestamp after successful correlation persistence, including retries, with enough matched samples for median/p95.

Command: `.venv/bin/python metrics/measure.py`. A separately labeled **local in-memory correlation benchmark** measured **median {latency['local_processing_median_ms']:.6f} ms; p95 {latency['local_processing_p95_ms']:.6f} ms**, using **1,000 samples after 50 excluded warmups**, nearest-rank p95 and `perf_counter_ns`. Each sample used fresh storage and asserted the correct matched span, avoiding an idempotent cache-hit benchmark. [All 1,050 raw samples](raw/measurements/local-latency-samples.json).

The timed region executes `process_correlation`, including the real parser, query-condition generation, scorer, retry policy and record writer against the in-memory table. It excludes network/storage service latency, event transport, Lambda cold start, policy evaluation and UI. It must not be presented as production correlation latency.

## Evidence and resume wording

The scripts are [run_suite.py](run_suite.py), [observe_tests.py](observe_tests.py), [measure.py](measure.py), and [report.py](report.py). [Measurement stdout](measure-output.txt), [machine-readable results](raw/measurements/summary.json), [suite environment/commands/source hashes](raw/suite/manifest.json), and [measurement environment/source hashes](raw/measurements/manifest.json) preserve this run. [SHA-256 file index](evidence-sha256.json) protects against accidental later changes; hashes do not independently prove provenance.

A supported narrow resume statement is: “Validated attribution behavior across nine local acceptance scenarios, including three exact span matches, ambiguity, delayed telemetry, and missing-evidence handling; all 371 acceptance tests passed.” Do not turn this into a general accuracy percentage, production-scale claim, manual-effort reduction, or end-to-end latency figure.
"""
    (METRICS / "README.md").write_text(report)
    hashes = {str(p.relative_to(METRICS)): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in sorted(METRICS.rglob("*")) if p.is_file() and "__pycache__" not in p.parts
              and p.name not in {"evidence-sha256.json", "report-output.txt"}}
    (METRICS / "evidence-sha256.json").write_text(json.dumps(hashes, indent=2)+"\n")
    print(json.dumps({"audited_production_calls": len(calls), "audited_latency_samples": len(ns), "acceptance_modules": len(coverage),
                      "acceptance_tests": sum(sum(r["test_outcomes"].values()) for r in coverage), "report": "metrics/README.md", "hashed_files": len(hashes)}, indent=2))


if __name__ == "__main__":
    main()
