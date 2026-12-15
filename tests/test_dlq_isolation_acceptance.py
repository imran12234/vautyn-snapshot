"""DLQ isolation acceptance: malformed synthetic + valid envelope replay.

The malformed body is uniquely tokened. The valid replay must be the
preserved positive-attribution envelope identity, not a reconstructed
CloudTrail event. Visibility timeout and redrive settings stay unchanged.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from unittest.mock import Mock

import pytest

from vautyn.correlate import parse_event
from vautyn.process import ProcessingState
from vautyn.worker import handle_sqs_batch

from tests.test_duplicate_delivery_acceptance import (
    BASELINE,
    EVENT_ID as VALID_EVENT_ID,
    SESSION as VALID_SESSION,
)
from tests.test_worker import Context, NOW, QUEUE_ARN, outcome, sqs_record

ROOT = Path(__file__).resolve().parents[1]
MALFORMED = ROOT / "tests" / "fixtures" / "synthetic_dlq_malformed_message.json"
WORKER_TF = (ROOT / "infra" / "correlation_worker.tf").read_text()
TOKEN = "VAUTYN-SYNTHETIC-DLQ-MALFORMED-298cb54a"


def malformed_body() -> str:
    return MALFORMED.read_text()


def test_malformed_fixture_is_uniquely_tokened_and_not_cloudtrail() -> None:
    raw = malformed_body()
    payload = json.loads(raw)
    label = payload["vautyn_acceptance"]
    assert label["kind"] == "synthetic-dlq-malformed"
    assert label["token"] == TOKEN
    assert TOKEN in raw
    assert payload["not_an_eventbridge_envelope"] is True
    assert "detail" not in payload
    with pytest.raises(KeyError):
        parse_event(payload)
    assert VALID_EVENT_ID not in raw
    assert VALID_SESSION not in raw


def test_redrive_and_visibility_remain_unchanged() -> None:
    assert "correlation_visibility_timeout_seconds = 210" in WORKER_TF
    assert "maxReceiveCount     = 10" in WORKER_TF
    # Estimate only: nine visibility intervals after the first receive.
    estimated_redrive_seconds = 9 * 210
    assert estimated_redrive_seconds == 1890
    overall_timeout_minutes = 40
    assert overall_timeout_minutes * 60 > estimated_redrive_seconds


def test_malformed_fixture_fails_its_record_and_does_not_block_already_final(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    monkeypatch.setenv("VAUTYN_TABLE", "vautyn-spans")
    monkeypatch.setenv("VAUTYN_CORRELATION_QUEUE_ARN", QUEUE_ARN)

    from vautyn.process import process_correlation as real_process

    def side_effect(event, *args, **kwargs):
        if event.get("not_an_eventbridge_envelope"):
            return real_process(event, *args, **kwargs)
        return outcome(ProcessingState.ALREADY_FINAL)

    monkeypatch.setattr("vautyn.worker.process_correlation", Mock(side_effect=side_effect))
    response = handle_sqs_batch(
        {
            "Records": [
                sqs_record("poison", body=malformed_body()),
                sqs_record("valid"),
            ]
        },
        Context(),
        clock=lambda: NOW,
    )
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "poison"}]
    }
    assert any(
        getattr(record, "category", None) == "malformed_message"
        and getattr(record, "message_id", None) == "poison"
        for record in caplog.records
    )
    assert any(
        getattr(record, "category", None) == "already_final"
        and getattr(record, "message_id", None) == "valid"
        for record in caplog.records
    )


def test_malformed_body_still_logs_receive_count_for_redrive_evidence(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    monkeypatch.setenv("VAUTYN_TABLE", "vautyn-spans")
    monkeypatch.setenv("VAUTYN_CORRELATION_QUEUE_ARN", QUEUE_ARN)
    handle_sqs_batch(
        {"Records": [sqs_record("poison", body=malformed_body(), receive_count="10")]},
        Context(),
        clock=lambda: NOW,
    )
    logged = [
        record
        for record in caplog.records
        if getattr(record, "category", None) == "malformed_message"
    ]
    assert logged
    assert logged[0].message_id == "poison"
    assert logged[0].receive_count == 10


def test_valid_replay_target_is_the_preserved_positive_attribution_record() -> None:
    item = json.loads(BASELINE.read_text())
    assert item["event_id"]["S"] == VALID_EVENT_ID
    assert item["session_id"]["S"] == VALID_SESSION
    assert item["status"]["S"] == "match"
    assert item["terminal"]["BOOL"] is True
