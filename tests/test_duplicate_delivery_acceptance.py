"""Review-only duplicate-delivery acceptance fixtures and control matrix.

The live EventBridge envelope is preserved verbatim under
build/acceptance/positive-attribution-eventbridge-envelope.json (gitignored
because it contains a temporary access key). Do not reconstruct or modify its
CloudTrail fields. The terminal correlation baseline is committed so later
GetItem comparisons can require every original timestamp.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKER_TF = (ROOT / "infra" / "correlation_worker.tf").read_text()
VARIABLES_TF = (ROOT / "infra" / "variables.tf").read_text()
BASELINE = (
    ROOT
    / "tests"
    / "fixtures"
    / "positive_attribution_correlation_baseline.json"
)

EVENT_ID = "ba924586-edb6-41d5-9c80-ae534cd3fe3f"
SESSION = "v6275e6533ee24722955c7e185bd11a06"
SPAN = "01M27G17HS8TB9GWX03BT7ETA8"


def _attr(item: dict, name: str, kind: str) -> str:
    return item[name][kind]


def test_positive_attribution_baseline_is_complete_and_terminal() -> None:
    item = json.loads(BASELINE.read_text())
    assert _attr(item, "event_id", "S") == EVENT_ID
    assert _attr(item, "session_id", "S") == SESSION
    assert _attr(item, "matched_span_id", "S") == SPAN
    assert _attr(item, "status", "S") == "match"
    assert item["terminal"]["BOOL"] is True
    assert _attr(item, "finalization_reason", "S") == "match"
    assert _attr(item, "first_received_at", "S") == "2026-09-11T05:46:23.318000Z"
    assert _attr(item, "retry_deadline", "S") == "2026-09-11T06:01:23.318000Z"
    assert _attr(item, "correlated_at", "S") == "2026-09-11T05:46:44.481947Z"
    assert _attr(item, "event_time", "S") == "2026-09-11T05:46:21.000000Z"
    assert _attr(item, "receive_count", "N") == "1"
    assert _attr(item, "schema_version", "N") == "2"
    assert _attr(item, "PK", "S") == f"SESSION#{SESSION}"
    assert _attr(item, "SK", "S") == f"CORRELATION#{EVENT_ID}"
    assert set(item) == {
        "PK",
        "SK",
        "aws_account",
        "candidate_count_recorded",
        "candidates",
        "candidates_truncated",
        "correlated_at",
        "event_id",
        "event_name",
        "event_source",
        "event_time",
        "finalization_reason",
        "first_received_at",
        "matched_span_id",
        "receive_count",
        "record_type",
        "retry_deadline",
        "schema_version",
        "scorer",
        "session_id",
        "status",
        "terminal",
    }


def test_mapping_only_defaults_off_and_does_not_create_eventbridge_target() -> None:
    mapping_only = VARIABLES_TF.split(
        'variable "correlation_mapping_only_enabled"', 1
    )[1]
    pipeline = VARIABLES_TF.split('variable "correlation_pipeline_enabled"', 1)[1]
    assert "default     = false" in mapping_only.split("variable ", 1)[0]
    assert "default     = false" in pipeline.split("variable ", 1)[0]
    assert (
        "correlation_eventbridge_target_enabled = var.correlation_pipeline_enabled"
        in WORKER_TF
    )
    assert "var.correlation_mapping_only_enabled" not in WORKER_TF.split(
        "correlation_eventbridge_target_enabled =", 1
    )[1].split("\n", 1)[0]


def test_inactive_pipeline_with_mapping_only_enables_consumer_only() -> None:
    combinations = {
        (False, False): (False, False),
        (True, False): (True, True),
        (False, True): (False, True),
        (True, True): (True, True),
    }
    for (pipeline, mapping_only), (target, mapping) in combinations.items():
        assert (pipeline) is target
        assert (pipeline or mapping_only) is mapping
    assert (
        "count = local.correlation_eventbridge_target_enabled ? 1 : 0" in WORKER_TF
    )
    assert "enabled          = local.correlation_mapping_enabled" in WORKER_TF
    assert (
        "correlation_mapping_enabled            = "
        "var.correlation_pipeline_enabled || var.correlation_mapping_only_enabled"
        in WORKER_TF
    )
