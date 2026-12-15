"""The Case E final-inspection rehearsal uses only injected local read fakes."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from scripts import rehearse_part6_1_case_e_final_inspection as rehearsal
from scripts import run_integrated_worker_acceptance as h
from scripts import run_part6_1_case_e_acceptance as case_e

NOW = datetime(2026, 9, 18, 8, 0, tzinfo=timezone.utc)


def result() -> dict:
    return {"mapping_state": "Disabled", "targets": [{"Arn": "arn:aws:logs:probe"}],
            "source": h.EMPTY_QUEUE, "dlq": h.REVIEWED_DLQ_BASELINE,
            "worker_code_sha256": case_e.WORKER_HASH,
            "boundary_digest": case_e.BOUNDARY_DIGEST,
            "iam": {"role_arn": case_e.ROLE_ARN, "trust_exact": True,
                    "grant_exact": True, "agent_grant_exact": True,
                    "policy_a_exact": True, "policy_b_exact": True,
                    "target_attachments": [case_e.POLICY_A, case_e.POLICY_B],
                    "inline_pages": 1, "managed_pages": 1,
                    "target_attachment_pages": 1}}


def test_rehearsal_calls_broad_inspection_inactive_and_exclusively_records_result(tmp_path):
    calls = []

    def inspect(clients, workspace, *, active):
        calls.append((clients, workspace(), active))
        return result()

    first = rehearsal.rehearse(artifact_dir=tmp_path, clients=lambda: {"read": "only"},
                               workspace=lambda: "default", inspect=inspect, clock=lambda: NOW)
    second = rehearsal.rehearse(artifact_dir=tmp_path, clients=lambda: {"read": "only"},
                                workspace=lambda: "default", inspect=inspect, clock=lambda: NOW)
    assert first["journal_path"] != second["journal_path"]
    assert calls == [({"read": "only"}, "default", False)] * 2
    assert first["mode"] == "read_only_final_inspection_rehearsal"
    assert first["not_case_e_acceptance"] is True and first["status"] == "passed"
    assert first["checks_completed"] == list(rehearsal.CHECKS)
    assert first["observed"]["correlation_target_present"] is False
    assert first["observed"]["source"] == h.EMPTY_QUEUE
    assert first["observed"]["dlq"] == h.REVIEWED_DLQ_BASELINE
    assert first["inspection_limits"]["sdk_total_max_attempts"] == 1
    assert json.loads(Path(first["journal_path"]).read_text()) == first


def test_rehearsal_failure_records_safe_check_and_incomplete_check_list(tmp_path):
    service_error = ClientError({"Error": {"Code": "AccessDeniedException",
                                           "Message": "private signed request"},
                                 "ResponseMetadata": {"RequestId": "request-123"}},
                                "GetQueueAttributes")

    def inspect(_clients, _workspace, *, active):
        assert active is False
        with case_e.inspection_check("queue_counts"):
            raise service_error

    entry = rehearsal.rehearse(artifact_dir=tmp_path, clients=dict,
                               workspace=lambda: "default", inspect=inspect, clock=lambda: NOW)
    assert entry["status"] == "failed"
    assert entry["checks_completed"] == list(rehearsal.CHECKS[:4])
    assert entry["diagnostic"]["check"] == "queue_counts"
    assert entry["diagnostic"]["aws_error_code"] == "AccessDeniedException"
    assert entry["diagnostic"]["aws_request_id"] == "request-123"
    assert "private signed request" not in json.dumps(entry)


def test_rehearsal_result_persistence_failure_never_reports_pass(tmp_path, monkeypatch):
    original = h.RunJournal.persist

    def fail_result(self):
        if self.data.get("status") == "passed":
            raise h.JournalError("private persistence failure")
        return original(self)

    monkeypatch.setattr(h.RunJournal, "persist", fail_result)
    with pytest.raises(h.JournalError):
        rehearsal.rehearse(artifact_dir=tmp_path, clients=dict,
                           workspace=lambda: "default",
                           inspect=lambda *_args, **_kwargs: result(), clock=lambda: NOW)
    entry = json.loads(next(tmp_path.glob("part6-1-case-e-final-inspection-rehearsal-*.json")).read_text())
    assert entry["status"] == "attempting"
    assert "private persistence failure" not in json.dumps(entry)
