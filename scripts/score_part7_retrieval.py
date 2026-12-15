"""Score frozen local retrieval answers against intent and recorded reads.

Q5 is deliberately not automated: a documented evaluator judgment supplies it
after reviewing all frozen answers. Never reads credentials or calls a service.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path


def hash_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def score_run(base, run):
    folder = base / run
    answer = json.loads((folder / "submitted.json").read_text())
    freeze = json.loads((folder / "submission.json").read_text())
    if freeze["sha256"] != hash_file(folder / "submitted.json"):
        raise ValueError("frozen answer changed")
    key = json.loads((base / "answer-key.json").read_text())
    logs = [json.loads(line) for line in (folder / "retrieval.jsonl").read_text().splitlines()]
    raw_reads, index_reads = set(), set()
    for seq, entry in enumerate(logs, 1):
        if entry["sequence"] != seq: raise ValueError("non-sequential retrieval log")
        response = json.loads((folder / f"response-{seq:02d}.json").read_text())
        blob = json.dumps(response, sort_keys=True, separators=(",", ":")).encode()
        if hashlib.sha256(blob).hexdigest() != entry["response_sha256"] or len(blob) != entry["returned_bytes"]:
            raise ValueError("response measurement mismatch")
        if entry["status"] == "ok":
            raw_reads.update(entry["raw_ids"])
            if entry["command"] == "index": index_reads.add(entry["args"]["session"])
    if answer.get("run_id") != run: raise ValueError("answer run mismatch")
    cases = answer.get("answers", [])
    ids = [a.get("task_id") for a in cases]
    if len(ids) != len(set(ids)) or set(ids) != set(key):
        raise ValueError("missing/duplicate/unexpected tasks; report incomplete run separately")
    rows = []
    for case in cases:
        expected = key[case["task_id"]]
        cited_raw = set(case.get("raw_evidence_ids", []))
        cited_index = set(case.get("index_evidence_ids", []))
        att = case.get("attribution", {})
        supplied_spans = att.get("span_ids", [])
        checks = {"target_event": case.get("event_id") == expected["event_id"],
                  "policy": case.get("policy") == expected["policy"],
                  "attribution": att.get("outcome") == expected["attribution"]["outcome"] and sorted(supplied_spans) == expected["attribution"]["span_ids"],
                  "raw_support": set(expected["required_raw"]) <= cited_raw <= raw_reads and cited_index <= index_reads}
        rows.append({"task_id": case["task_id"], "checks": checks, "automated_score": sum(2 for value in checks.values() if value),
                     "automated_maximum": 8, "q5_manual": "pending", "required_raw": expected["required_raw"],
                     "cited_but_unread_raw": sorted(cited_raw - raw_reads), "cited_but_unread_index": sorted(cited_index - index_reads)})
    counts = Counter(entry["command"] for entry in logs)
    return {"run_id": run, "answer_sha256": freeze["sha256"], "tasks": rows,
            "metrics": {"requests": len(logs), "search_calls": counts["search"], "raw_get_calls": counts["get"],
                        "distinct_raw_read": len(raw_reads), "index_calls": counts["index"],
                        "errors": sum(e["status"] != "ok" for e in logs),
                        "returned_bytes": sum(e["returned_bytes"] for e in logs)}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    results = [score_run(args.base, run) for run in ["R1", "I1", "R2", "I2"]]
    with args.output.open("x") as handle:
        json.dump({"runs": results, "manual_review": "pending"}, handle, indent=2)
