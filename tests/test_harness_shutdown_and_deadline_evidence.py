"""Mocked write-ahead shutdown evidence and observation-deadline tests.

These tests do not apply Terraform, send SQS messages, invoke Lambda,
read live AWS, or re-run any historical scenario. They cover the shared
harness guarantees for future runs only.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from botocore.exceptions import EndpointConnectionError

from tests.test_integrated_worker_acceptance import (
    ExecuteRuntime,
    LIVE_ENVELOPE,
    MESSAGE_ID,
    WHEN,
    enable_with_worker,
    journal_path,
    load_harness,
    load_journal,
)

ROOT = Path(__file__).resolve().parents[1]


def _require_envelope() -> None:
    if not LIVE_ENVELOPE.is_file():
        pytest.skip("gitignored preserved envelope is absent")


def shutdown_ops(journal: dict, harness) -> list[dict]:
    return [
        op
        for op in journal.get("operations", [])
        if op.get("op") == harness.SHUTDOWN_OP
    ]


def send_result(harness, *, attempted_at: str = "2026-09-16T01:00:00.000000Z"):
    return harness.SendResult(
        kind="success",
        attempted_at=attempted_at,
        envelope_sha256="abc",
        message_id=MESSAGE_ID,
    )


def test_shutdown_persists_attempting_before_dispatching_apply(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    seen: list[dict] = []

    def apply_shutdown(path: Path) -> dict:
        # The write-ahead entry must already be on disk when apply runs.
        seen.append(json.loads(journal_path(tmp_path).read_text(encoding="utf-8")))
        return runtime.apply_shutdown(path)

    kwargs = runtime.kwargs()
    kwargs["apply_shutdown"] = apply_shutdown
    result = harness.execute(**kwargs)

    assert result["acceptance"] == "passed"
    assert seen, "apply ran without reading the journal"
    pending = shutdown_ops(seen[0], harness)
    assert len(pending) == 1
    assert pending[0]["status"] == "attempting"
    assert pending[0]["plan"] == str(runtime.shutdown_plans[0])
    assert pending[0]["plan_sha256"] == "shutdown-sha"
    assert pending[0]["validation"] == "disable"
    assert pending[0]["attempted_at"]

    journal = load_journal(tmp_path)
    entry = shutdown_ops(journal, harness)[0]
    assert entry["status"] == "applied"
    assert entry["apply_outcome"] == "confirmed"
    assert entry["reapplied"] is False
    # The confirmed apply is recorded separately from verification.
    assert entry["apply_result"]["outcome"] == "confirmed"
    assert entry["verification"]["status"] == "passed"
    assert entry["verification"]["mapping_state"] == "Disabled"
    assert journal["shutdown"]["status"] == "passed"
    assert journal["shutdown"]["mode"] == "part4.4"
    assert journal["shutdown"]["write_ahead_evidence"] == {"persisted": True}


def test_shutdown_validates_the_binary_actually_applied(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    # terraform show -json of the binary returns an enable plan.
    runtime.shutdown_plan_json = enable_with_worker()
    with pytest.raises(harness.ShutdownError, match="shutdown failed"):
        harness.execute(**runtime.kwargs())
    journal = load_journal(tmp_path)
    assert journal["shutdown"]["status"] == "failed"
    assert journal["shutdown"]["stage"] == "plan_validation"
    assert journal["shutdown"]["apply_dispatched"] is False
    assert runtime.applied_shutdown == []
    assert shutdown_ops(journal, harness) == []


def test_shutdown_rejects_a_plan_replaced_after_validation(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.shutdown_fingerprints = [
        {"sha256": "one", "size": 1, "mtime_ns": 1},
        {"sha256": "two", "size": 2, "mtime_ns": 2},
    ]
    with pytest.raises(harness.ShutdownError, match="shutdown failed"):
        harness.execute(**runtime.kwargs())
    journal = load_journal(tmp_path)
    assert journal["shutdown"]["stage"] == "plan_validation"
    assert "replaced between validation and apply" in journal["shutdown"]["message"]
    assert runtime.applied_shutdown == []


def test_shutdown_plan_generation_failure_dispatches_no_apply(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.shutdown_generate_error = RuntimeError("terraform plan failed")
    with pytest.raises(harness.ShutdownError, match="shutdown failed"):
        harness.execute(**runtime.kwargs())
    journal = load_journal(tmp_path)
    assert journal["shutdown"]["status"] == "failed"
    assert journal["shutdown"]["stage"] == "plan_generation"
    assert journal["shutdown"]["apply_dispatched"] is False
    assert journal["shutdown"]["error"] == "RuntimeError"
    assert journal["acceptance"] == "failed_shutdown"
    assert runtime.applied_shutdown == []
    assert shutdown_ops(journal, harness) == []


def test_journal_failure_still_cleans_up_without_fabricating_evidence(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    original = harness.RunJournal.begin

    def begin(self, operation):
        if operation.get("op") == harness.SHUTDOWN_OP:
            raise harness.JournalError("journal is unwritable")
        return original(self, operation)

    harness.RunJournal.begin = begin
    try:
        with pytest.raises(harness.ShutdownError, match="shutdown failed"):
            harness.execute(**runtime.kwargs())
    finally:
        harness.RunJournal.begin = original

    # Mandatory cleanup still ran with the freshly validated plan.
    assert runtime.applied_shutdown == runtime.shutdown_plans
    journal = load_journal(tmp_path)
    status = journal["shutdown"]
    assert status["status"] == "failed"
    assert status["reason"] == "write_ahead_evidence_unavailable"
    assert status["cleanup_path"] == "exceptional"
    assert status["write_ahead_evidence"]["persisted"] is False
    assert status["write_ahead_evidence"]["error"] == "JournalError"
    assert status["write_ahead_evidence"]["message"] == "journal is unwritable"
    # The original error is preserved and no attempting entry is invented.
    assert shutdown_ops(journal, harness) == []
    # Cleanup was verified even though the evidence could not be saved.
    assert status["verification"]["status"] == "passed"
    assert journal["acceptance"] == "failed_shutdown"


def test_definite_apply_failure_records_observed_final_state(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.shutdown_error = RuntimeError("terraform apply refused")
    with pytest.raises(harness.ShutdownError, match="shutdown failed"):
        harness.execute(**runtime.kwargs())
    journal = load_journal(tmp_path)
    status = journal["shutdown"]
    assert status["status"] == "failed"
    assert status["stage"] == "apply"
    assert status["apply_outcome"] == "failed"
    assert status["verification"]["status"] == "observed"
    assert status["verification"]["mapping_state"] == "Enabled"
    assert status["verification"]["inactive"] is False
    entry = shutdown_ops(journal, harness)[0]
    assert entry["status"] == "failed"
    assert entry["reapplied"] is False
    assert len(runtime.applied_shutdown) == 1


def test_uncertain_apply_is_never_repeated(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.shutdown_error = EndpointConnectionError(endpoint_url="https://example")
    with pytest.raises(harness.ShutdownError, match="shutdown failed"):
        harness.execute(**runtime.kwargs())
    journal = load_journal(tmp_path)
    status = journal["shutdown"]
    assert status["status"] == "failed"
    assert status["apply_outcome"] == "uncertain"
    assert status["verification"]["status"] == "observed"
    assert status["verification"]["mapping_state"] == "Enabled"
    entry = shutdown_ops(journal, harness)[0]
    assert entry["apply_outcome"] == "uncertain"
    assert entry["reapplied"] is False
    assert len(runtime.applied_shutdown) == 1


def test_confirmed_apply_with_failed_verification_does_not_pass(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.shutdown_mapping_state = "Disabling"
    with pytest.raises(harness.ShutdownError, match="shutdown failed"):
        harness.execute(**runtime.kwargs())
    journal = load_journal(tmp_path)
    status = journal["shutdown"]
    assert status["apply_outcome"] == "confirmed"
    assert status["status"] == "failed"
    assert status["stage"] == "verification"
    assert "exactly Disabled" in status["message"]
    assert status["verification"]["status"] == "failed"
    assert journal["acceptance"] == "failed_shutdown"


def test_pre_activation_failure_still_skips_shutdown(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    runtime.include_span = False
    with pytest.raises(harness.PrerequisiteError, match="span projection is missing"):
        harness.execute(**runtime.kwargs())
    journal = load_journal(tmp_path)
    assert journal["shutdown"] == {
        "status": "skipped",
        "reason": "activation_not_attempted",
    }
    assert runtime.applied_shutdown == []
    assert shutdown_ops(journal, harness) == []
    assert journal["acceptance"] == "blocked"


def test_classify_shutdown_apply_separates_definite_from_uncertain() -> None:
    harness = load_harness()
    assert harness.classify_shutdown_apply(RuntimeError("refused")) == "failed"
    assert (
        harness.classify_shutdown_apply(harness.AcceptanceError("terraform exit 1"))
        == "failed"
    )
    assert (
        harness.classify_shutdown_apply(
            EndpointConnectionError(endpoint_url="https://example")
        )
        == "uncertain"
    )
    assert harness.classify_shutdown_apply(TimeoutError()) == "uncertain"
    assert harness.classify_shutdown_apply(KeyboardInterrupt()) == "uncertain"


def test_scenario_observation_windows_are_unchanged() -> None:
    harness = load_harness()
    assert harness.OBSERVATION_WINDOW == timedelta(minutes=20)
    assert harness.DUPLICATE_OBSERVATION_WINDOW == timedelta(minutes=5)
    assert harness.MISSING_FINDING_OBSERVATION_WINDOW == timedelta(minutes=5)
    assert harness.SYNTHETIC_OBSERVATION_WINDOW == timedelta(minutes=25)
    assert harness.CASE_B_OBSERVATION_WINDOW == timedelta(minutes=20)
    # Worker retry timing is untouched by the harness.
    assert harness.DEFAULT_RETRY_HORIZON == timedelta(minutes=15)


@pytest.mark.parametrize(
    ("mode", "window_attr", "expected_minutes"),
    [
        ("part4.4", "OBSERVATION_WINDOW", 20),
        ("case-f-duplicate-delivery", "DUPLICATE_OBSERVATION_WINDOW", 5),
        ("case-c-missing-finding", "MISSING_FINDING_OBSERVATION_WINDOW", 5),
        ("case-c-synthetic-missing-params", "SYNTHETIC_OBSERVATION_WINDOW", 25),
        ("case-b-replay", "CASE_B_OBSERVATION_WINDOW", 20),
    ],
)
def test_persisted_deadline_matches_each_mode_window(
    tmp_path: Path, mode: str, window_attr: str, expected_minutes: int
) -> None:
    harness = load_harness()
    window = getattr(harness, window_attr)
    run_journal = harness.RunJournal.create_exclusive(
        tmp_path, f"test-{expected_minutes}-{mode}", {"mode": mode}
    )
    send = send_result(harness)
    deadline = harness.persist_observation_deadline(
        run_journal, send=send, window=window, mode=mode
    )
    expected = datetime(2026, 9, 16, 1, 0, tzinfo=timezone.utc) + timedelta(
        minutes=expected_minutes
    )
    assert deadline == expected
    stored = json.loads(run_journal.path.read_text(encoding="utf-8"))[
        "observation_deadline"
    ]
    assert stored["mode"] == mode
    assert stored["send_attempted_at"] == send.attempted_at
    assert stored["window_minutes"] == expected_minutes
    assert stored["deadline"] == harness.isoformat_z(expected)
    assert stored["extended"] is False


def test_execute_persists_the_deadline_before_polling(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    seen: list[dict] = []
    real_filter = runtime.clients()["logs"].filter_log_events

    def clients() -> dict:
        built = ExecuteRuntime.clients(runtime)
        logs = built["logs"]
        original = logs.filter_log_events.side_effect

        def filter_logs(**kwargs):
            # The deadline must be durable before the first poll.
            seen.append(json.loads(journal_path(tmp_path).read_text(encoding="utf-8")))
            return original(**kwargs)

        logs.filter_log_events.side_effect = filter_logs
        return built

    kwargs = runtime.kwargs()
    kwargs["clients"] = clients()
    result = harness.execute(**kwargs)
    assert result["acceptance"] == "passed"
    assert seen
    stored = seen[0]["observation_deadline"]
    assert stored["mode"] == "part4.4"
    assert stored["send_attempted_at"] == result["send"]["attempted_at"]
    assert stored["window_minutes"] == 20
    assert stored["deadline"] == harness.isoformat_z(WHEN + timedelta(minutes=20))
    assert real_filter is not None


def test_deadline_persistence_failure_stops_observation_without_resend(
    tmp_path: Path,
) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    original = harness.RunJournal.persist

    def persist(self):
        if "observation_deadline" in self.data:
            raise harness.JournalError("cannot persist the observation deadline")
        return original(self)

    kwargs = runtime.kwargs()
    clients = kwargs["clients"]
    harness.RunJournal.persist = persist
    try:
        with pytest.raises(harness.JournalError, match="observation deadline"):
            harness.execute(**kwargs)
    finally:
        harness.RunJournal.persist = original

    # Sent exactly once, never resent, and mandatory shutdown still ran.
    assert runtime.sent is True
    assert clients["sqs"].send_message.call_count == 1
    assert len(runtime.applied_shutdown) == 1
    # Observation never started.
    assert runtime.log_calls == []


def test_pagination_shares_the_single_deadline() -> None:
    harness = load_harness()
    expired = WHEN - timedelta(seconds=1)
    with pytest.raises(harness.PrerequisiteError, match="deadline expired"):
        harness.collect_worker_log_events(
            lambda **_kwargs: {"events": []},
            log_group_name=harness.WORKER_LOG_GROUP,
            message_id=MESSAGE_ID,
            start_time_ms=0,
            deadline=expired,
            clock=lambda: WHEN,
        )
    with pytest.raises(harness.PrerequisiteError, match="deadline expired"):
        harness.collect_finding_keys(
            lambda **_kwargs: {"Items": []},
            deadline=expired,
            clock=lambda: WHEN,
        )

    # A page that returns after the shared deadline cannot extend it.
    moments = iter([WHEN, WHEN + timedelta(minutes=21)])
    calls: list[dict] = []

    def filter_page(**kwargs):
        calls.append(dict(kwargs))
        return {"events": [], "nextToken": "next"}

    with pytest.raises(harness.PrerequisiteError, match="after the observation deadline"):
        harness.collect_worker_log_events(
            filter_page,
            log_group_name=harness.WORKER_LOG_GROUP,
            message_id=MESSAGE_ID,
            start_time_ms=0,
            deadline=WHEN + timedelta(minutes=20),
            clock=lambda: next(moments),
        )
    assert len(calls) == 1


def test_results_arriving_after_the_deadline_cannot_pass(tmp_path: Path) -> None:
    harness = load_harness()
    _require_envelope()
    runtime = ExecuteRuntime(harness, tmp_path)
    # Records exist, but the clock is past the persisted deadline.
    runtime.jump_after_send = True
    with pytest.raises(harness.AcceptanceError, match="timeout"):
        harness.execute(**runtime.kwargs())
    journal = load_journal(tmp_path)
    assert journal["observation"]["status"] == "timeout"
    assert journal["observation_deadline"]["deadline"] == harness.isoformat_z(
        WHEN + timedelta(minutes=20)
    )
    assert journal["observation_deadline"]["extended"] is False
    assert journal["acceptance"] == "failed"
    # Shutdown is still mandatory after an attempted activation.
    assert journal["shutdown"]["status"] == "passed"
