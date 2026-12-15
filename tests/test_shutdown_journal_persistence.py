"""Mocked shutdown-journal persistence regressions.

These tests fail inside ``RunJournal.persist()`` to cover the two
shutdown-journal defects without applying Terraform, sending SQS
messages, invoking Lambda, or reading live AWS:

1. A write-ahead ``attempting`` entry must not become durable
   retrospectively after a failed persist followed by a later successful
   save. ``RunJournal.begin`` is transactional.

2. A failed shutdown-result or final-verdict persistence must prevent
   ``acceptance == "passed"`` and exit 0, while mandatory cleanup still
   runs exactly once and nothing is reapplied or resent.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from tests.test_integrated_worker_acceptance import load_harness

WHEN = datetime(2026, 9, 17, 1, 0, tzinfo=timezone.utc)
PLAN_PATH = "shutdown.tfplan"


@pytest.fixture
def harness():
    return load_harness()


def _journal(harness, tmp_path: Path):
    return harness.RunJournal.create_exclusive(
        tmp_path, "shutdown-journal", {"part": "6.1"}
    )


def _shutdown_kwargs(harness, tmp_path: Path, journal):
    applied: list[Path] = []
    verified: list[dict] = []

    def generate():
        path = tmp_path / PLAN_PATH
        path.write_bytes(b"shutdown-plan")
        return path, {"resource_changes": []}

    def validate(plan, path):
        return "disable"

    def apply(path):
        applied.append(path)
        return {"outcome": "confirmed", "plan": str(path)}

    def verify():
        observed = {"mapping_state": "Disabled", "targets": []}
        verified.append(observed)
        return observed

    kwargs: dict[str, Any] = {
        "journal": journal,
        "mode": "unit",
        "generate": generate,
        "validate": validate,
        "apply": apply,
        "verify": verify,
        "clock": lambda: WHEN,
        "fingerprint": lambda path: {
            "sha256": "shutdown-sha",
            "size": 1,
            "mtime_ns": 1,
        },
    }
    return kwargs, applied, verified


def test_begin_is_transactional(harness, tmp_path: Path) -> None:
    journal = _journal(harness, tmp_path)
    original = journal.persist
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise harness.JournalError("write-ahead unwritable")
        original()

    journal.persist = flaky
    with pytest.raises(harness.JournalError, match="write-ahead unwritable"):
        journal.begin({"op": harness.SHUTDOWN_OP})
    assert journal.data.get("operations", []) == []

    # A later successful save must not flush the failed attempting entry.
    journal.persist = original
    journal.persist()
    saved = json.loads(journal.path.read_text(encoding="utf-8"))
    assert saved.get("operations", []) == []


def test_attempting_persist_failure_never_becomes_retrospective_entry(
    harness, tmp_path: Path
) -> None:
    journal = _journal(harness, tmp_path)
    original = journal.persist
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise harness.JournalError("cannot persist attempting entry")
        original()

    journal.persist = flaky
    kwargs, applied, _verified = _shutdown_kwargs(harness, tmp_path, journal)
    status = harness.run_mandatory_shutdown(**kwargs)

    assert status["status"] == "failed"
    assert status["reason"] == "write_ahead_evidence_unavailable"
    assert status["cleanup_path"] == "exceptional"
    assert status["write_ahead_evidence"]["persisted"] is False
    # Cleanup still ran with the freshly validated plan, exactly once.
    assert applied == [tmp_path / PLAN_PATH]

    journal.persist = original
    journal.persist()
    saved = json.loads(journal.path.read_text(encoding="utf-8"))
    assert saved.get("operations", []) == []


def test_one_time_shutdown_result_failure_prevents_pass(
    harness, tmp_path: Path
) -> None:
    journal = _journal(harness, tmp_path)
    original = journal.persist
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 2:
            raise harness.JournalError("cannot persist shutdown result")
        original()

    journal.persist = flaky
    kwargs, applied, verified = _shutdown_kwargs(harness, tmp_path, journal)
    status = harness.run_mandatory_shutdown(**kwargs)

    assert status["status"] == "failed"
    assert status["reason"] == "shutdown_result_evidence_unavailable"
    # Confirmed apply outcome and observed final state are preserved.
    assert status["apply_outcome"] == "confirmed"
    assert status["verification"]["status"] == "passed"
    # Cleanup once; no repeated apply and no re-read beyond one verify.
    assert applied == [tmp_path / PLAN_PATH]
    assert len(verified) == 1


def test_persistent_journal_failure_after_attempting_saved(
    harness, tmp_path: Path
) -> None:
    journal = _journal(harness, tmp_path)
    original = journal.persist
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] >= 2:
            raise harness.JournalError("journal unwritable after attempting")
        original()

    journal.persist = flaky
    kwargs, applied, verified = _shutdown_kwargs(harness, tmp_path, journal)
    status = harness.run_mandatory_shutdown(**kwargs)

    assert status["status"] == "failed"
    assert status["reason"] == "shutdown_result_evidence_unavailable"
    assert status["write_ahead_evidence"] == {"persisted": True}
    assert applied == [tmp_path / PLAN_PATH]
    assert len(verified) == 1


def test_final_verdict_persistence_failure_prevents_pass(
    harness, tmp_path: Path
) -> None:
    journal = _journal(harness, tmp_path)

    def fail():
        raise harness.JournalError("cannot persist final verdict")

    journal.persist = fail
    with pytest.raises(
        harness.ShutdownError, match="final verdict could not be persisted"
    ):
        harness.persist_final_verdict(
            journal=journal,
            observation={"observation": "passed"},
            shutdown_status={"status": "passed"},
        )
    assert journal.data["acceptance"] == "failed"
    assert journal.data["verdict_persistence"]["persisted"] is False
    assert journal.data["verdict_persistence"]["error"] == "JournalError"


def test_final_verdict_only_guards_a_passing_verdict(harness, tmp_path: Path) -> None:
    journal = _journal(harness, tmp_path)

    def fail():
        raise harness.JournalError("journal unwritable")

    journal.persist = fail
    # A non-passing verdict does not need to be durable to keep exit
    # non-zero: the caller already raises for a failed shutdown.
    harness.persist_final_verdict(
        journal=journal,
        observation={"observation": "passed"},
        shutdown_status={"status": "failed"},
    )
    assert journal.data["acceptance"] == "failed_shutdown"


def test_normal_shutdown_and_verdict_pass(harness, tmp_path: Path) -> None:
    journal = _journal(harness, tmp_path)
    kwargs, applied, verified = _shutdown_kwargs(harness, tmp_path, journal)
    status = harness.run_mandatory_shutdown(**kwargs)
    assert status["status"] == "passed"
    assert status["write_ahead_evidence"] == {"persisted": True}
    assert applied == [tmp_path / PLAN_PATH]
    assert len(verified) == 1

    harness.persist_final_verdict(
        journal=journal,
        observation={"observation": "passed"},
        shutdown_status=status,
    )
    saved = json.loads(journal.path.read_text(encoding="utf-8"))
    assert saved["acceptance"] == "passed"
    assert saved["shutdown"]["status"] == "passed"


def test_failed_atomic_replace_preserves_previous_durable_content(
    harness, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed journal replace must never corrupt or partially write the journal.

    This is why an intermittent ``os.replace`` failure (e.g. a transient
    external handle on the target) is safe: the previous durable content
    survives unchanged and ``persist`` fails closed. Filename collisions,
    concurrency, and this process's own handles are not involved; the
    replacement stays atomic and is not retried.
    """
    journal = _journal(harness, tmp_path)
    journal.data["marker"] = "durable"
    journal.persist()
    before = journal.path.read_bytes()

    real_replace = os.replace
    calls = {"n": 0}

    def flaky_replace(src, dst):
        calls["n"] += 1
        if calls["n"] == 1:
            raise PermissionError(5, "Access is denied", str(src), str(dst))
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", flaky_replace)
    journal.data["marker"] = "not-durable"
    with pytest.raises(harness.JournalError):
        journal.persist()

    # Exactly one atomic replacement was attempted (no retry).
    assert calls["n"] == 1
    # The previous durable bytes are intact; nothing was written in place.
    assert journal.path.read_bytes() == before
    assert json.loads(journal.path.read_text(encoding="utf-8"))["marker"] == "durable"

