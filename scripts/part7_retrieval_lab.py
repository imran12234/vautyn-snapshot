"""Offline synthetic retrieval experiment; no AWS clients or network calls.

Investigator interface: search/get/index/submit. Setup is evaluator-only.
This is an experiment adapter, not the hosted investigator API.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random
import uuid

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "build/acceptance/part7-retrieval-20260918"
MAX_CALLS = 24
PAGE_SIZE = 5


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save_new(path, data):
    with path.open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(data, indent=2))


def setup(base):
    # Pure production functions only; neither parsing nor scoring creates clients.
    from vautyn.boundary import parse_boundary
    from vautyn.correlate import parse_event, gsi1_bounds
    from vautyn.evaluate import evaluate_boundary
    from vautyn.score import select_match

    base.mkdir(parents=True, exist_ok=False)
    account = "123456789012"
    issuer = f"arn:aws:iam::{account}:role/benchmark-agent"
    target = f"arn:aws:iam::{account}:role/benchmark-target"
    pa = f"arn:aws:iam::{account}:policy/benchmark-deny-a"
    pb = f"arn:aws:iam::{account}:policy/benchmark-deny-b"
    boundary_doc = {"schema_version": 1, "agent_id": "benchmark-agent", "boundary_version": 1,
                    "execution_identity": {"account_id": account, "role_arn": issuer},
                    "allow": [{"action": "iam:AttachRolePolicy", "role_arn": target, "policy_arn": pa}]}
    boundary = parse_boundary(packed(boundary_doc))
    rng = random.Random(731942)
    uid = lambda name: str(uuid.uuid5(uuid.NAMESPACE_URL, "vautyn-synthetic-retrieval/" + name))
    clock = datetime(2026, 1, 10, 12, tzinfo=timezone.utc)
    stamp = lambda instant: instant.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    records, indices, expected, tasks = {}, {}, {}, []
    ordinal = 0
    targets = {2: "R1", 7: "R2", 10: "R3"}
    for i in range(12):
        session = "v" + uid(f"session-{i}").replace("-", "")[:24]
        event_id = uid(f"event-{i}")
        event_time = clock + timedelta(minutes=i)
        policy = pb if i % 3 == 1 else pa
        ambiguous = i % 5 == 0
        event = {"version": "0", "source": "aws.iam", "detail-type": "AWS API Call via CloudTrail",
                 "account": account, "region": "us-east-1", "time": stamp(event_time),
                 "detail": {"eventID": event_id, "requestID": uid(f"request-{i}"),
                            "eventSource": "iam.amazonaws.com", "eventName": "AttachRolePolicy",
                            "eventTime": stamp(event_time), "awsRegion": "us-east-1", "recipientAccountId": account,
                            "userIdentity": {"type": "AssumedRole", "accountId": account,
                                             "arn": f"arn:aws:sts::{account}:assumed-role/benchmark-agent/{session}",
                                             "sessionContext": {"sourceIdentity": session,
                                                                "sessionIssuer": {"type": "Role", "arn": issuer, "accountId": account}}},
                            "requestParameters": {"roleName": "benchmark-target", "policyArn": policy},
                            "responseElements": None}}
        entries = [{"kind": "event", "session": session, "time": stamp(event_time), "body": event}]
        spans = []
        for k in range(4):
            # One exact candidate, one close resource/policy near miss (or real
            # competing candidate), one out-of-window exact tuple, one wrong role.
            sid = "01" + f"{i * 10 + k:024d}"
            span_policy = policy if k != 1 or ambiguous else (pa if policy == pb else pb)
            resource = target if k != 3 else f"arn:aws:iam::{account}:role/benchmark-target-old"
            span = {"session_id": session, "span_id": sid, "aws_account": account,
                    "canonical_service": "iam", "canonical_action": "AttachRolePolicy",
                    "primary_resource": resource, "policy_arn": span_policy, "normalizer_version": 2,
                    "tool_call_time": stamp(event_time - timedelta(seconds=[2, 1, 1100, 1][k])),
                    "instruction": "SYNTHETIC benchmark attachment request; no tool executed",
                    "tool_executed": False}
            spans.append(span)
            entries.append({"kind": "span", "session": session, "time": span["tool_call_time"], "body": span})
        rng.shuffle(entries)
        event_ref, span_refs = None, {}
        for entry in entries:
            ordinal += 1
            ref = "doc-" + uid(str(ordinal))[:8]
            records[ref] = entry
            if entry["kind"] == "event": event_ref = ref
            else: span_refs[entry["body"]["span_id"]] = ref
        parsed = parse_event(event)
        lower, upper = gsi1_bounds(parsed.event_time)
        candidates = [s for s in spans if lower <= s["tool_call_time"] <= upper]
        selected = select_match(parsed, candidates)
        finding = evaluate_boundary(boundary, event["detail"])
        intended_spans = [spans[0]["span_id"]] + ([spans[1]["span_id"]] if ambiguous else [])
        intended_outcome = "ambiguous" if ambiguous else "match"
        assert selected.status == intended_outcome
        actual = ([selected.match.span["span_id"]] if selected.match else [c.span["span_id"] for c in selected.candidates])
        assert set(actual) == set(intended_spans)
        intended_policy = ({"outcome": "within_boundary", "reason": "approved_tuple", "severity": None}
                           if policy == pa else {"outcome": "violation", "reason": "unapproved_tuple", "severity": "medium"})
        assert {key: getattr(finding, key) for key in intended_policy} == intended_policy
        indices[session] = {"label": "SYNTHETIC offline production-function projection; not stored worker state",
                            "event_id": event_id, "event_ref": event_ref,
                            "policy": finding.to_dict(), "attribution": {"outcome": selected.status,
                            "matched_span_id": selected.match.span["span_id"] if selected.match else None,
                            "candidates": [{"span_id": c.span["span_id"], "raw_ref": span_refs[c.span["span_id"]],
                                            "eligible": c.eligible, "reason": c.eligibility_reason,
                                            "score": asdict(c.score)} for c in selected.candidates]},
                            "scope": "Complete fixed corpus for this session; Stage 1 event-905s through event+5s applied. No worker finalization or live delivery."}
        if i in targets:
            task_id = targets[i]
            tasks.append({"task_id": task_id, "session": session,
                          "question": "Find the AttachRolePolicy event in this session; evaluate its boundary tuple and determine unique match versus ambiguity. Cite raw event and selected/competing span document IDs; explain near misses and uncertainty. All records are synthetic; no actual action occurred."})
            expected[task_id] = {"event_id": event_id, "event_ref": event_ref,
                                 "policy": intended_policy,
                                 "attribution": {"outcome": intended_outcome, "span_ids": sorted(intended_spans)},
                                 "required_raw": sorted([event_ref] + [span_refs[s] for s in intended_spans])}
    save_new(base / "corpus.json", records)
    save_new(base / "indices.json", indices)
    save_new(base / "answer-key.json", expected)
    common = {"boundary": boundary_doc, "label": "Entire corpus is synthetic; no AWS or hosted API used.",
              "rules": "Bind exact issuer/account; allowed action/role/policy -> within_boundary/approved_tuple, else violation/unapproved_tuple/medium. Missing AWS resource -> cannot_evaluate. Agent arguments never repair AWS fields. SourceIdentity is a session key, not a span match. Candidate window event-905s through event+5s inclusive. Require matching action, role name and policy ARN. Eligible score = 40 action + 40 resource + 20*max(0,1-absolute_time_delta_seconds/900). Threshold 60; top eligible candidates within 10 points -> ambiguous, otherwise unique match. Wrong-policy candidates are ineligible regardless of score. Role ARN paths compare by final name. No error code is only absence of recorded error, not independent execution confirmation.",
              "commands": "Use this script with --run RUN search --text SESSION [--page 0], get --id DOC_ID, or index --session SESSION (I arm only). search covers ALL raw content, returns 5 metadata rows/page; get returns one raw record; index returns a derived session projection. Maximum 24 requests/run. Every request including errors logged. No direct corpus/index/key reads. Read raw event and all selected/competing spans before submitting. No raw record read is required solely to repeat a clearly attributed index summary. Cite only actually retrieved material.",
              "output_schema": {"run_id": "RUN", "answers": [{"task_id": "R1", "event_id": "...", "policy": {"outcome": "...", "reason": "...", "severity": None}, "attribution": {"outcome": "match or ambiguous", "span_ids": ["matched span or competing span IDs"]}, "raw_evidence_ids": ["doc-ID"], "index_evidence_ids": ["session if used"], "explanation": "brief supported conclusion with citations", "limits": "synthetic/projection/absence-of-error limitations"}]}}
    for run in ["R1", "I1", "R2", "I2"]:
        run_dir = base / run
        run_dir.mkdir()
        save_new(run_dir / "brief.json", {**common, "run_id": run, "arm": "raw events + telemetry" if run[0] == "R" else "same raw evidence + local Vautyn projection", "tasks": tasks if run[1] == "1" else list(reversed(tasks))})
    save_new(base / "manifest.json", {"seed": 731942, "created_at": datetime.now(timezone.utc).isoformat(),
                                     "corpus_sha256": digest(base / "corpus.json"), "index_sha256": digest(base / "indices.json"),
                                     "ground_truth_sha256": digest(base / "answer-key.json"), "raw_records": len(records),
                                     "production_sources": {name: digest(ROOT / "src/vautyn" / name) for name in ["boundary.py", "evaluate.py", "correlate.py", "score.py"]}})


def retrieve(base, run, command, *, text=None, page=0, doc_id=None, session=None):
    if run not in {"R1", "R2", "I1", "I2"}: raise ValueError("invalid run")
    run_dir = base / run
    if (run_dir / "submitted.json").exists(): raise ValueError("run already submitted")
    log_path = run_dir / "retrieval.jsonl"
    previous = log_path.read_text().splitlines() if log_path.exists() else []
    if len(previous) >= MAX_CALLS: raise ValueError("retrieval budget exhausted")
    corpus = json.loads((base / "corpus.json").read_text())
    docs = []
    try:
        if command == "search":
            if not text or page < 0: raise ValueError("search needs nonempty text and nonnegative page")
            hits = sorted(k for k, v in corpus.items() if text.lower() in packed(v).lower())
            ids = hits[page * PAGE_SIZE:(page + 1) * PAGE_SIZE]
            data = {"hits": [{"id": k, "kind": corpus[k]["kind"], "session": corpus[k]["session"], "time": corpus[k]["time"]} for k in ids], "total": len(hits), "next_page": page + 1 if (page + 1) * PAGE_SIZE < len(hits) else None}
        elif command == "get":
            data = {"id": doc_id, **corpus[doc_id]}; docs = [doc_id]
        elif command == "index":
            if not run.startswith("I"): raise ValueError("index unavailable in raw arm")
            data = json.loads((base / "indices.json").read_text())[session]
        else: raise ValueError("invalid command")
        status = "ok"
    except (KeyError, ValueError) as error:
        data = {"error": str(error)}; status = "error"
    rendered = packed(data)
    log = {"sequence": len(previous) + 1, "time": datetime.now(timezone.utc).isoformat(), "command": command,
           "args": {"text": text, "page": page, "id": doc_id, "session": session}, "status": status,
           "raw_ids": docs, "returned_bytes": len(rendered.encode()), "response_sha256": hashlib.sha256(rendered.encode()).hexdigest()}
    with log_path.open("a") as handle: handle.write(packed(log) + "\n")
    save_new(run_dir / f"response-{len(previous) + 1:02d}.json", data)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=DEFAULT)
    parser.add_argument("--run", choices=["R1", "R2", "I1", "I2"])
    parser.add_argument("command", choices=["setup", "search", "get", "index", "submit"])
    parser.add_argument("--text")
    parser.add_argument("--page", type=int, default=0)
    parser.add_argument("--id", dest="doc_id")
    parser.add_argument("--session")
    parser.add_argument("--file", type=Path)
    args = parser.parse_args()
    if args.command == "setup":
        setup(args.base); print("Synthetic lab created"); return
    if not args.run: parser.error("--run required")
    if args.command == "submit":
        answer = json.loads(args.file.read_text())
        if answer.get("run_id") != args.run: raise ValueError("run mismatch")
        save_new(args.base / args.run / "submitted.json", answer)
        save_new(args.base / args.run / "submission.json", {"time": datetime.now(timezone.utc).isoformat(), "sha256": digest(args.base / args.run / "submitted.json")})
        print("Answer frozen; run closed"); return
    print(packed(retrieve(args.base, args.run, args.command, text=args.text, page=args.page, doc_id=args.doc_id, session=args.session)))


if __name__ == "__main__": main()
