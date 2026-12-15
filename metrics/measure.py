"""Offline, reproducible measurements of current Vautyn production code.

Real parsing, GSI bounds, scoring, retry decisions and record construction run.
Only AWS storage is replaced with a condition-aware in-memory table. This is
not a new AWS acceptance run, production load test, or human study.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import math
import platform
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]
from metrics.observe_tests import safe
from tests import test_worker_policy_integration as w
from tests import test_delayed_telemetry_acceptance as delayed
from tests import test_terminal_no_candidates_acceptance as empty
from tests import test_denied_request_parameters as denied
from tests import test_competing_call_acceptance as competing
from vautyn.correlate import parse_event
from vautyn.process import process_correlation
from vautyn.record import RetryContext
from vautyn.spans import isoformat_z
from scripts.score_part7_retrieval import score_run

OUT = ROOT / "metrics/raw/measurements"


def save(name, data):
    (OUT / name).write_text(json.dumps(safe(data), indent=2, sort_keys=True) + "\n")


def condition_matches(condition, item):
    expr = condition.get_expression()
    values = expr["values"]
    if expr["operator"] == "AND":
        return all(condition_matches(v, item) for v in values)
    if expr["operator"] == "=":
        return item.get(values[0].name) == values[1]
    if expr["operator"] == "BETWEEN":
        actual = item.get(values[0].name)
        return actual is not None and values[1] <= actual <= values[2]
    raise ValueError(f"Unimplemented query condition {expr}")


class Table(w.FakeTable):
    def query(self, **kwargs):
        self.query_calls.append(kwargs)
        return {"Items": [deepcopy(s) for s in self.items.values()
                          if condition_matches(kwargs["KeyConditionExpression"], s)]}


def add_spans(table, event, spans):
    detail = event["detail"]
    session = detail["userIdentity"]["sessionContext"]["sourceIdentity"]
    for raw in spans:
        span = deepcopy(raw)
        span.setdefault("session_id", session)
        span.setdefault("aws_account", detail["recipientAccountId"])
        span["GSI1PK"] = f"AWSIDENTITY#{span['aws_account']}#{span['session_id']}"
        span["GSI1SK"] = span["tool_call_time"]
        span["PK"] = f"SESSION#{span['session_id']}"
        span["SK"] = f"SPAN#{span['span_id']}"
        table.items[(span["PK"], span["SK"])] = span


def run(event, spans, *, now=None, first=None, table=None, count=1):
    parsed = parse_event(event)
    event_time = datetime.fromisoformat(parsed.event_time.replace("Z", "+00:00"))
    first = first or event_time
    now = now or first + timedelta(minutes=15)
    table = table if table is not None else Table()
    add_spans(table, event, spans)
    with patch("boto3.resource", return_value=w.FakeResource(table)):
        outcome = process_correlation(event, w.TABLE_NAME, retry=RetryContext(first), receive_count=count, now=now)
    return outcome, table


def incidents():
    base = w.envelope()
    span = w.matching_span()
    wrong = w.envelope(w.detail_event(requestParameters={"roleName": w.TARGET_ROLE, "policyArn": w.policy_arn(w.POLICY_B)}))
    bspan = w.matching_span(policy=w.policy_arn(w.POLICY_B))
    null = w.envelope(w.detail_event(requestParameters=None))
    compete_spans = [competing.span("01COMPETINGSPAN00000000000001", competing.EVENT_TIME),
                     competing.span("01COMPETINGSPAN00000000000002", competing.shift(competing.EVENT_TIME, 3))]
    specs = [
        ("A-approved", "tests/test_worker_policy_integration.py::test_within_boundary_finding_plus_terminal_match", base, [span], "match", span["span_id"]),
        ("B-unapproved-policy", "tests/test_worker_policy_integration.py::test_violation_finding_is_independent_of_attribution_match", wrong, [bspan], "match", bspan["span_id"]),
        ("C-missing-parameters", "tests/test_worker_policy_integration.py::test_missing_aws_resource_cannot_evaluate", null, [span], "no_match", None),
        ("D-first-event", "tests/test_competing_call_acceptance.py::test_each_of_two_events_sees_both_eligible_spans", competing.attach_event(event_id="event-a"), compete_spans, "ambiguous", None),
        ("D-second-event", "tests/test_competing_call_acceptance.py::test_each_of_two_events_sees_both_eligible_spans", competing.attach_event(event_id="event-b", event_time=competing.shift(competing.EVENT_TIME, 3)), compete_spans, "ambiguous", None),
        ("delayed-telemetry", "tests/test_delayed_telemetry_acceptance.py", delayed.envelope(), [delayed.matching_projection()], "match", delayed.SPAN_ID),
        ("terminal-no-candidates", "tests/test_terminal_no_candidates_acceptance.py", empty.envelope(), [], "no_match", None),
        ("denied-null-parameters", "tests/test_denied_request_parameters.py", denied.envelope(), [denied.matching_span()], "no_match", None),
    ]
    rows, inputs = [], []
    for name, source, event, spans, expected, winner in specs:
        inputs.append({"case": name, "source": source, "event": event, "spans": spans, "expected_status": expected, "expected_span": winner})
        if name == "delayed-telemetry":
            first, table = run(event, [], first=delayed.FIRST_RECEIVED, now=delayed.FIRST_RECEIVED)
            assert first.state.value == "retry"
            result, table = run(event, spans, first=delayed.FIRST_RECEIVED,
                                now=delayed.FIRST_RECEIVED + timedelta(seconds=210), table=table, count=2)
        else:
            result, table = run(event, spans)
        actual = result.record or {}
        correct = actual.get("status") == expected and actual.get("matched_span_id") == winner
        if expected == "ambiguous":
            correct = correct and {c["span_id"] for c in actual["candidates"]} == {s["span_id"] for s in spans}
        rows.append({"case": name, "expected_status": expected, "correct": correct, "result": safe(result)})
    # F is a replay of A; never count it as a second distinct incident.
    original, table = run(base, [span])
    before = deepcopy(table.items)
    duplicate, table = run(base, [span], table=table, count=2)
    duplicate_correct = duplicate.state.value == "already_final" and table.items == before
    # E requires the policy worker's durable-finding gate to acknowledge a skip.
    no_source = w.envelope()
    no_source["detail"]["userIdentity"]["sessionContext"].pop("sourceIdentity")
    table = Table()
    with patch.dict("os.environ", {"VAUTYN_TABLE": w.TABLE_NAME, "VAUTYN_CORRELATION_QUEUE_ARN": w.QUEUE_ARN}):
        response = w.run_handler([w.sqs_record("case-e", body=no_source)], table, context=w.policy_context(table))
    skip_correct = response == {"batchItemFailures": []} and len(w.findings(table)) == 1 and not w.correlations(table)
    inputs.append({"case": "E-no-source-identity", "source": "tests/test_worker_policy_integration.py", "event": no_source, "spans": [], "expected_status": "skipped"})
    rows.append({"case": "E-no-source-identity", "expected_status": "skipped", "correct": skip_correct, "response": response, "stored_records": list(table.items.values())})
    save("incident-inputs.json", inputs)
    save("incident-results.json", {"cases": rows, "duplicate_delivery": {"correct": duplicate_correct, "result": duplicate},
                                     "scope": "Nine local fixture scenarios plus one duplicate check; fixture identities may be reused across scenarios. Not all historical live incidents."})
    positives = [r for r in rows if r["expected_status"] == "match"]
    return {"local_fixture_outcomes_correct": sum(r["correct"] for r in rows), "local_fixture_scenarios": len(rows),
            "unique_match_cases_correct": sum(r["correct"] for r in positives), "unique_match_cases": len(positives),
            "expected_outcome_counts": dict(Counter(r["expected_status"] for r in rows)), "duplicate_correct": duplicate_correct,
            "historical_all_incident_accuracy": None,
            "limitation": "Tests include mocked results and repeated variants, not one ground-truthed incident per test. A complete historical replay corpus and independent event-to-span truth are missing; nine fixture scenarios are not an all-live accuracy denominator."}


def tolerance():
    event = w.envelope()
    event_time = datetime.fromisoformat(parse_event(event).event_time.replace("Z", "+00:00"))
    rows = []
    # Exhaustive at one-second resolution, then probe both bounds at 1 microsecond.
    offsets = [float(s) for s in range(-1200, 301)] + [-905.000001, -904.999999, 4.999999, 5.000001]
    for offset in offsets:
        span = w.matching_span()
        span["tool_call_time"] = isoformat_z(event_time + timedelta(seconds=offset))
        result, _ = run(event, [span])
        rows.append({"span_minus_event_seconds": offset, "status": result.record["status"], "matched_span_id": result.record.get("matched_span_id")})
    matching = [r["span_minus_event_seconds"] for r in rows if r["status"] == "match"]
    assert all((r["status"] == "match") == (-905 <= r["span_minus_event_seconds"] <= 5) for r in rows)
    delivery_rows = []
    # Simulated processing clocks; no wall-clock waiting and no AWS transport.
    for minutes in [0, 1, 5, 15, 16, 60, 1440, 10080, 43200]:
        arrival = event_time + timedelta(minutes=minutes)
        result, _ = run(event, [w.matching_span()], first=arrival, now=arrival)
        delivery_rows.append({"delivery_delay_minutes": minutes, "state": result.state.value, "status": result.record["status"]})
    schedule_rows = []
    for available_after in [899, 900, 901, 960, 1800]:
        table = Table()
        attempts = []
        for second in [0, 899, 900, 901, 960, 1800]:
            spans = [w.matching_span()] if second >= available_after else []
            result, table = run(event, spans, table=table, first=event_time, now=event_time+timedelta(seconds=second), count=len(attempts)+1)
            attempts.append({"seconds": second, "state": result.state.value, "status": result.record.get("status") if result.record else None})
        schedule_rows.append({"span_available_after_seconds": available_after, "attempts": attempts})
    # A delayed second receive can still match after the nominal horizon if
    # no earlier receive finalized no_match: matches are checked first.
    late_first, table = run(event, [], first=event_time, now=event_time)
    late, _ = run(event, [w.matching_span()], table=table, first=event_time, now=event_time+timedelta(minutes=30), count=2)
    assert all(r["status"] == "match" for r in delivery_rows)
    assert [r["attempts"][-1]["status"] for r in schedule_rows] == ["match", "match", "no_match", "no_match", "no_match"]
    assert late.record["status"] == "match"
    save("tolerance-trials.json", {"offsets": rows, "delivery_delays": delivery_rows, "telemetry_schedules": schedule_rows, "late_second_receive": safe(late)})
    return {"negative_offset_bound_minutes": min(matching)/60, "positive_offset_bound_minutes": max(matching)/60,
            "symmetric_clock_offset_tolerance_minutes": min(abs(min(matching)), abs(max(matching)))/60,
            "offset_trial_count": len(rows), "largest_simulated_delivery_delay_tested_minutes": max(r["delivery_delay_minutes"] for r in delivery_rows if r["status"] == "match"),
            "actual_max_delivery_delay_minutes": None, "retry_horizon_minutes": 15,
            "limitation": "Single eligible span; local condition-aware storage. Delivery limit not found: event timestamp, not arrival time, determines lookup bounds. A 15-minute retry horizon is not a maximum CloudTrail delivery delay. Actual transport/retention and late competing spans are unmeasured."}


def latency():
    event = w.envelope()
    span = w.matching_span()
    instant = datetime.fromisoformat(parse_event(event).event_time.replace("Z", "+00:00"))
    measurements = []
    # Setup and seeding are outside the timed production call; each call has
    # fresh storage so idempotency cannot turn the benchmark into cache reads.
    for index in range(1050):
        table = Table()
        add_spans(table, event, [span])
        with patch("boto3.resource", return_value=w.FakeResource(table)):
            start = time.perf_counter_ns()
            result = process_correlation(event, w.TABLE_NAME, retry=RetryContext(instant), receive_count=1, now=instant)
            elapsed = time.perf_counter_ns() - start
        assert result.state.value == "finalized" and result.record["matched_span_id"] == span["span_id"]
        measurements.append({"index": index, "warmup": index < 50, "elapsed_ns": elapsed})
    save("local-latency-samples.json", measurements)
    values = sorted(r["elapsed_ns"] / 1e6 for r in measurements if not r["warmup"])
    return {"samples": len(values), "warmup_excluded": 50, "local_processing_median_ms": statistics.median(values),
            "local_processing_p95_ms": values[math.ceil(.95*len(values))-1], "p95_method": "nearest rank",
            "event_landing_to_attribution_median_ms": None, "event_landing_to_attribution_p95_ms": None,
            "limitation": "In-memory process_correlation only; excludes EventBridge, SQS, Lambda, network, DynamoDB, policy evaluation and UI. Existing correlated_at is attempted_at, not result completion; first_received_at is first SQS receive, not queue landing. Need event-ID-linked arrival and completion timestamps."}


def effort():
    source = ROOT / "build/acceptance/part7-retrieval-20260918"
    if not source.exists():
        source = OUT / "retrieval-evidence"
    if not source.exists():
        return {"human_manual_reduction_percent": None, "missing": "Original retrieval artifacts and human attempts unavailable."}
    # Preserve all inputs used by score_run, making the recount portable.
    archived = OUT / "retrieval-evidence"
    archived.mkdir(exist_ok=True)
    def copy(source_file, destination):
        if source_file.resolve() != destination.resolve():
            shutil.copy2(source_file, destination)
    for name in ["answer-key.json", "corpus.json", "manifest.json"]:
        copy(source / name, archived / name)
    for run_id in ["R1", "I1", "R2", "I2"]:
        (archived / run_id).mkdir(exist_ok=True)
        for name in ["submitted.json", "submission.json", "retrieval.jsonl", "brief.json"]:
            copy(source / run_id / name, archived / run_id / name)
        for path in (source / run_id).glob("response-*.json"):
            copy(path, archived / run_id / path.name)
    manifest = json.loads((archived / "manifest.json").read_text())
    for name, key in [("corpus.json", "corpus_sha256"), ("answer-key.json", "ground_truth_sha256")]:
        assert hashlib.sha256((archived / name).read_bytes()).hexdigest() == manifest[key]
    results = [score_run(archived, run_id) for run_id in ["R1", "I1", "R2", "I2"]]
    save("retrieval-rescored.json", results)
    corpus = json.loads((archived / "corpus.json").read_text())
    rows = []
    for run_id in ["R1", "I1", "R2", "I2"]:
        brief = json.loads((archived / run_id / "brief.json").read_text())
        task_by_session = {t["session"]: t["task_id"] for t in brief["tasks"]}
        buckets = {task: Counter() for task in task_by_session.values()}
        for line in (archived / run_id / "retrieval.jsonl").read_text().splitlines():
            entry = json.loads(line)
            args = entry["args"]
            session = (corpus[args["id"]]["session"] if entry["command"] == "get" else args.get("session") or args["text"])
            buckets[task_by_session[session]][entry["command"]] += 1
        for task, counts in sorted(buckets.items()):
            rows.append({"run": run_id, "task": task, "requests": sum(counts.values()), "by_command": dict(counts)})
    save("retrieval-per-incident.json", rows)
    reductions = []
    for repeat in ["1", "2"]:
        for task in sorted({r["task"] for r in rows}):
            raw = next(r for r in rows if r["run"] == "R"+repeat and r["task"] == task)
            indexed = next(r for r in rows if r["run"] == "I"+repeat and r["task"] == task)
            reductions.append(100*(raw["requests"]-indexed["requests"])/raw["requests"])
    save("retrieval-hashes.json", {str(p.relative_to(archived)): hashlib.sha256(p.read_bytes()).hexdigest() for p in archived.rglob("*") if p.is_file()})
    return {"human_manual_reduction_percent": None, "historical_ai_distinct_incidents": len({r["task"] for r in rows}),
            "repeats_per_arm": 2, "historical_ai_mean_request_reduction_percent": statistics.mean(reductions),
            "raw_requests": sum(r["requests"] for r in rows if r["run"].startswith("R")),
            "indexed_requests": sum(r["requests"] for r in rows if r["run"].startswith("I")),
            "limitation": "Recomputed from frozen September 18 AI retrieval logs, not newly performed human investigations. Both arms have raw synthetic CloudTrail AND telemetry; indexed arm uses a local projection, not hosted Vautyn. Need 3-5 prospectively instrumented human paired attempts for the requested manual comparison."}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    logging.disable(logging.CRITICAL)
    summary = {"attribution": incidents(), "tolerance": tolerance(), "investigation_effort": effort(), "latency": latency()}
    save("summary.json", summary)
    save("manifest.json", {
        "command": ".venv/bin/python metrics/measure.py > metrics/measure-output.txt 2>&1",
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "python": sys.version, "platform": platform.platform(),
        "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                          for folder in ["src", "tests", "scripts", "metrics"]
                          for p in sorted((ROOT/folder).rglob("*.py")) if "raw" not in p.parts},
    })
    print(json.dumps(summary, indent=2))
    return int(summary["attribution"]["local_fixture_outcomes_correct"] != summary["attribution"]["local_fixture_scenarios"] or not summary["attribution"]["duplicate_correct"])


if __name__ == "__main__":
    raise SystemExit(main())
