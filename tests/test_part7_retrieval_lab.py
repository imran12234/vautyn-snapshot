"""Local-only measurement and access-contract checks for the experiment."""
import importlib.util
import json
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("retrieval_lab", Path(__file__).parents[1] / "scripts/part7_retrieval_lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
score_spec = importlib.util.spec_from_file_location("retrieval_score", Path(__file__).parents[1] / "scripts/score_part7_retrieval.py")
scorer = importlib.util.module_from_spec(score_spec)
score_spec.loader.exec_module(scorer)


@pytest.fixture
def corpus(tmp_path):
    path = tmp_path / "lab"
    lab.setup(path)
    return path


def test_identical_raw_access_and_measured_bytes(corpus):
    session = json.loads((corpus / "R1/brief.json").read_text())["tasks"][0]["session"]
    a = lab.retrieve(corpus, "R1", "search", text=session)
    b = lab.retrieve(corpus, "I1", "search", text=session)
    assert a == b and a["total"] == 5 and a["next_page"] is None
    doc = a["hits"][0]["id"]
    raw = lab.retrieve(corpus, "R1", "get", doc_id=doc)
    assert raw == lab.retrieve(corpus, "I1", "get", doc_id=doc)
    log = json.loads((corpus / "R1/retrieval.jsonl").read_text().splitlines()[-1])
    assert log["raw_ids"] == [doc]
    assert log["returned_bytes"] == len(lab.packed(raw).encode())


def test_index_gate_errors_are_counted(corpus):
    session = json.loads((corpus / "R1/brief.json").read_text())["tasks"][0]["session"]
    assert "error" in lab.retrieve(corpus, "R1", "index", session=session)
    assert lab.retrieve(corpus, "I1", "index", session=session)["event_ref"]
    assert len((corpus / "R1/retrieval.jsonl").read_text().splitlines()) == 1


def test_pagination_complete_and_no_duplicates(corpus):
    found = []
    page = 0
    while page is not None:
        result = lab.retrieve(corpus, "R1", "search", text="benchmark", page=page)
        found.extend(x["id"] for x in result["hits"])
        page = result["next_page"]
    assert len(found) == len(set(found)) == 60


def test_budget_and_frozen_run(corpus):
    for _ in range(lab.MAX_CALLS):
        lab.retrieve(corpus, "R1", "get", doc_id="does-not-exist")
    with pytest.raises(ValueError, match="budget"):
        lab.retrieve(corpus, "R1", "get", doc_id="does-not-exist")
    lab.save_new(corpus / "I1/submitted.json", {})
    with pytest.raises(ValueError, match="submitted"):
        lab.retrieve(corpus, "I1", "search", text="benchmark")


def test_ground_truth_contains_real_near_misses_and_ambiguity(corpus):
    key = json.loads((corpus / "answer-key.json").read_text())
    assert key["R1"]["policy"]["outcome"] == "within_boundary"
    assert key["R2"]["policy"]["outcome"] == "violation"
    assert key["R3"]["attribution"]["outcome"] == "ambiguous"
    assert len(key["R3"]["required_raw"]) == 3
    assert len(key["R1"]["required_raw"]) == 2
    records = json.loads((corpus / "corpus.json").read_text())
    session = json.loads((corpus / "R1/brief.json").read_text())["tasks"][0]["session"]
    spans = [r["body"] for r in records.values() if r["session"] == session and r["kind"] == "span"]
    assert len(spans) == 4
    assert len({s["policy_arn"] for s in spans}) == 2
    assert len({s["primary_resource"] for s in spans}) == 2


def submit_test_answer(corpus, fetch):
    key = json.loads((corpus / "answer-key.json").read_text())
    answers = []
    # Ensure a retrieval log exists even for the deliberately unsupported case.
    lab.retrieve(corpus, "R1", "search", text="benchmark")
    for task_id, expected in key.items():
        if fetch:
            for ref in expected["required_raw"]:
                lab.retrieve(corpus, "R1", "get", doc_id=ref)
        answers.append({"task_id": task_id, "event_id": expected["event_id"], "policy": expected["policy"],
                        "attribution": expected["attribution"], "raw_evidence_ids": expected["required_raw"],
                        "index_evidence_ids": [], "explanation": "test", "limits": "synthetic"})
    lab.save_new(corpus / "R1/submitted.json", {"run_id": "R1", "answers": answers})
    lab.save_new(corpus / "R1/submission.json", {"sha256": lab.digest(corpus / "R1/submitted.json")})


def test_correct_answers_without_raw_reads_fail_support(corpus):
    submit_test_answer(corpus, fetch=False)
    result = scorer.score_run(corpus, "R1")
    assert all(row["automated_score"] == 6 and not row["checks"]["raw_support"] for row in result["tasks"])


def test_read_support_passes_but_modified_answers_rejected(corpus):
    submit_test_answer(corpus, fetch=True)
    result = scorer.score_run(corpus, "R1")
    assert all(row["automated_score"] == 8 and row["q5_manual"] == "pending" for row in result["tasks"])
    assert result["metrics"]["raw_get_calls"] == 7
    (corpus / "R1/submitted.json").write_text("{}")
    with pytest.raises(ValueError, match="frozen"):
        scorer.score_run(corpus, "R1")


def test_tampered_response_measurement_rejected(corpus):
    submit_test_answer(corpus, fetch=True)
    (corpus / "R1/response-01.json").write_text("{}")
    with pytest.raises(ValueError, match="measurement"):
        scorer.score_run(corpus, "R1")
