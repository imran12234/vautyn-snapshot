"""Exclusive run journal for independent-agent live operations."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from independent_agent.sanitize import contains_forbidden


class JournalError(RuntimeError):
    """The run journal could not be created or updated safely."""


class RunJournal:
    def __init__(self, path: Path, data: dict[str, Any]) -> None:
        self.path = path
        self.data = data

    @classmethod
    def create_exclusive(
        cls,
        directory: Path,
        session_id: str,
        initial: Mapping[str, Any],
        *,
        name: str | None = None,
    ) -> RunJournal:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / (name or f"independent-agent-live-{session_id}.json")
        payload = dict(initial)
        payload["journal_path"] = str(path)
        if contains_forbidden(payload):
            raise JournalError("refusing to journal credentials or secrets")
        encoded = json.dumps(payload, indent=2) + "\n"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise JournalError(
                f"journal already exists; refusing to overwrite {path.name}"
            ) from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(encoded)
        except Exception as exc:  # noqa: BLE001
            raise JournalError("unable to create run journal") from exc
        return cls(path, payload)

    def persist(self) -> None:
        if contains_forbidden(self.data):
            raise JournalError("refusing to journal credentials or secrets")
        encoded = json.dumps(self.data, indent=2) + "\n"
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            tmp.write_text(encoded, encoding="utf-8")
            tmp.replace(self.path)
        except Exception as exc:  # noqa: BLE001
            raise JournalError("unable to update run journal") from exc

    def begin(self, operation: Mapping[str, Any]) -> int:
        record = dict(operation)
        record["status"] = "attempting"
        self.data.setdefault("operations", [])
        if not isinstance(self.data["operations"], list):
            raise JournalError("journal operations must be a list")
        self.data["operations"].append(record)
        self.persist()
        return len(self.data["operations"]) - 1

    def complete(self, index: int, updates: Mapping[str, Any]) -> None:
        operations = self.data["operations"]
        current = dict(operations[index])
        current.update(updates)
        operations[index] = current
        self.persist()

    def mark_uncertain(self, index: int | None, message: str) -> None:
        self.data["stop_reason"] = message
        self.data["acceptance"] = "incomplete"
        if index is None:
            self.persist()
            return
        operations = self.data["operations"]
        current = dict(operations[index])
        if current.get("status") == "attempting":
            current["acceptance"] = "incomplete"
            current["message"] = message
            if current.get("op") == "collector_post" and "delivery" not in current:
                current["delivery"] = {"outcome": "uncertain", "reason": "interrupted"}
            if current.get("op") == "iam_attach_role_policy" and "execution" not in current:
                current["execution"] = {"outcome": "uncertain", "reason": "interrupted"}
            operations[index] = current
        self.persist()
