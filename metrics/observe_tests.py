"""Run the complete Python suite and record actual production function returns.

No mocked function is counted. Counts cover this pytest process (not child
processes), and are work counters, not a throughput or unique-incident claim.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
from pathlib import Path
import sys
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]
import pytest


def safe(value):
    if dataclasses.is_dataclass(value):
        return safe(dataclasses.asdict(value))
    if isinstance(value, dict):
        return {str(k): safe(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


class Observer:
    def __init__(self, output):
        self.output = output
        self.test = "collection"
        self.rows = []
        self.calls = []
        self.handle = (output / "production-calls.jsonl").open("w")

    def pytest_runtest_logstart(self, nodeid, location):
        self.test = nodeid

    def pytest_runtest_logreport(self, report):
        self.rows.append({"test": report.nodeid, "phase": report.when,
                          "outcome": report.outcome, "duration_seconds": report.duration,
                          "subtest": hasattr(report, "context")})

    def profile(self, frame, event, result):
        if event != "return" or result is None:
            return
        filename = frame.f_code.co_filename
        if not filename.startswith(str(ROOT / "src/vautyn")):
            return
        name = frame.f_code.co_name
        module = Path(filename).stem
        data = frame.f_locals
        row = {"test": self.test, "function": f"{module}.{name}"}
        if module == "correlate" and name == "parse_event":
            row["event"] = safe(result)
        elif module == "score" and name == "score_candidate":
            row.update(event=safe(data["event"]), span=safe(data["span"]), score=safe(result))
        elif module == "spans" and name == "span_from_inbound":
            row["span"] = safe(result)
        elif module == "score" and name == "select_match":
            row.update(event=safe(data["event"]), result=safe(result))
        elif module == "process" and name == "process_correlation":
            row.update(event=safe(data["raw_event"]), result=safe(result))
        else:
            return
        self.calls.append(row)
        self.handle.write(json.dumps(row, sort_keys=True) + "\n")


def main():
    output = Path(sys.argv[1]).resolve()
    output.mkdir(parents=True, exist_ok=True)
    observer = Observer(output)
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    sys.setprofile(observer.profile)
    try:
        status = pytest.main(["tests", "-q", "--tb=short", f"--junitxml={output / 'pytest.xml'}"], plugins=[observer])
    finally:
        sys.setprofile(None)
        observer.handle.close()
    counts = Counter(r["function"] for r in observer.calls)
    events = [r["event"] for r in observer.calls if r["function"] == "correlate.parse_event"]
    spans = [r["span"] for r in observer.calls if r["function"] == "score.score_candidate"]
    accepted = [r["span"] for r in observer.calls if r["function"] == "spans.span_from_inbound"]
    identity = lambda s: (s.get("aws_account"), s.get("session_id"), s.get("span_id"))
    variant = lambda s: hashlib.sha256(json.dumps(s, sort_keys=True).encode()).hexdigest()
    test_calls = [r for r in observer.rows if r["phase"] == "call" and not r["subtest"]]
    summary = {
        "pytest_exit_code": int(status),
        "scope": "Actual successful returns in the main pytest process; mocks and subprocesses excluded. Repeated calls count as work, not distinct incidents. Fixture IDs can be reused with different payloads.",
        "test_outcomes": dict(Counter(r["outcome"] for r in test_calls)),
        "subtest_outcomes": dict(Counter(r["outcome"] for r in observer.rows if r["subtest"])),
        "acceptance_test_outcomes": dict(Counter(r["outcome"] for r in test_calls if "acceptance.py::" in r["test"])),
        "production_function_returns": dict(counts),
        "parsed_event_calls": len(events),
        "distinct_parsed_event_account_ids": len({(e["aws_account"], e["event_id"]) for e in events}),
        "distinct_parsed_event_variants": len({variant(e) for e in events}),
        "span_scoring_calls": len(spans),
        "distinct_scored_span_identity_tuples": len({identity(s) for s in spans}),
        "distinct_scored_span_variants": len({variant(s) for s in spans}),
        "successful_span_normalization_calls": len(accepted),
        "distinct_normalized_span_identity_tuples": len({identity(s) for s in accepted}),
        "all_test_phase_results": observer.rows,
    }
    (output / "suite-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "all_test_phase_results"}, indent=2))
    return int(status)


if __name__ == "__main__":
    raise SystemExit(main())
