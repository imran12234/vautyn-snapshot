"""Interrupted DLQ isolation recovery: no SendMessage, idempotent shutdown.

Review-only until separately authorized. Resume the existing source backlog.
Never receive from the source queue. Do not delete either DLQ message.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from botocore.config import Config

from scripts.validate_correlation_mapping_plan import (
    ALREADY_INACTIVE,
    DISABLE,
    DISABLED_MAPPING_STATE,
    ENABLE,
    EVENT_RULE_NAME,
    EXPECTED_FUNCTION_ARN,
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    MAPPING_UUID,
    TARGET_ADDRESS_PREFIX,
    PlanValidationError,
    classify_correlation_mapping_plan,
    collect_event_rule_targets,
    expect_classification,
    require_live_inactive_before_dlq_receive,
)

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "tests" / "fixtures" / "dlq_isolation_interrupted_runs.json"
MALFORMED = ROOT / "tests" / "fixtures" / "synthetic_dlq_malformed_message.json"
WORKER_TF = (ROOT / "infra" / "correlation_worker.tf").read_text()
TOKEN = "VAUTYN-SYNTHETIC-DLQ-MALFORMED-298cb54a"
AUTHORIZED_MALFORMED_ID = "446d8b0b-9800-47fd-b3d0-868103183668"
OVERLAPPING_MALFORMED_ID = "ad9eefef-c9ec-4a79-93e7-0906962d827e"
LAST_LOGGED_RECEIVE_COUNT = 6
MAX_RECEIVE_COUNT = 10
VISIBILITY_SECONDS = 210
RECOVERY_TIMEOUT_MINUTES = 20
SOURCE_QUEUE = "vautyn-correlation"
DLQ_NAME = "vautyn-correlation-dlq"
DLQ_URL = "https://sqs.us-east-1.amazonaws.com/623242866475/vautyn-correlation-dlq"


def runs() -> dict:
    return json.loads(RUNS.read_text())


def mapping_values(enabled: bool, **overrides: object) -> dict:
    values = {
        "enabled": enabled,
        "uuid": MAPPING_UUID,
        "id": MAPPING_UUID,
        "event_source_arn": EXPECTED_QUEUE_ARN,
        "function_name": EXPECTED_FUNCTION_ARN,
        "batch_size": 5,
        "maximum_batching_window_in_seconds": 1,
        "function_response_types": ["ReportBatchItemFailures"],
        "scaling_config": [{"maximum_concurrency": 5}],
        "last_modified": "2026-09-11T17:10:41Z",
        "state": "Disabled" if not enabled else "Enabled",
    }
    values.update(overrides)
    return values


def planned_plan(
    *,
    mapping_enabled: bool,
    include_mapping: bool = True,
    include_target: bool = False,
    changes: list | None = None,
    mapping_overrides: dict | None = None,
) -> dict:
    resources = []
    if include_mapping:
        resources.append(
            {
                "address": MAPPING_ADDRESS,
                "type": "aws_lambda_event_source_mapping",
                "values": mapping_values(mapping_enabled, **(mapping_overrides or {})),
            }
        )
    if include_target:
        resources.append(
            {
                "address": f"{TARGET_ADDRESS_PREFIX}[0]",
                "type": "aws_cloudwatch_event_target",
                "values": {"arn": EXPECTED_QUEUE_ARN},
            }
        )
    if changes is None:
        values = mapping_values(mapping_enabled, **(mapping_overrides or {}))
        changes = [
            {
                "address": MAPPING_ADDRESS,
                "change": {"actions": ["no-op"], "before": values, "after": values},
            }
        ]
    return {
        "planned_values": {"root_module": {"resources": resources, "child_modules": []}},
        "resource_changes": changes,
    }


def mapping_toggle(enabled_from: bool, enabled_to: bool, **after_overrides: object) -> dict:
    before = mapping_values(enabled_from)
    after = mapping_values(enabled_to, **after_overrides)
    change = {
        "actions": ["update"],
        "before": before,
        "after": after,
        "after_unknown": {"last_modified": True, "state": True},
    }
    return planned_plan(
        mapping_enabled=enabled_to,
        changes=[
            {
                "address": MAPPING_ADDRESS,
                "change": change,
            }
        ],
        mapping_overrides=after_overrides or None,
    )


def test_preserved_runs_keep_both_message_id_sets_and_infer_source_leftover() -> None:
    payload = runs()
    authorized = payload["authorized_run"]
    overlapping = payload["overlapping_run"]
    assert authorized["malformed_message_id"] == AUTHORIZED_MALFORMED_ID
    assert authorized["valid_message_id"] == "519f13da-0c4c-4fe7-adbd-a2fb6ae98d6c"
    assert authorized["source_leftover_identity"] == "inferred"
    assert (
        authorized["source_leftover_inferred_message_id"] == AUTHORIZED_MALFORMED_ID
    )
    assert overlapping["malformed_message_id"] == OVERLAPPING_MALFORMED_ID
    assert overlapping["valid_message_id"] == "1ffcdb1b-6fbd-4b82-be5e-3481e97d118a"
    assert overlapping["dlq_identified_message_id"] == OVERLAPPING_MALFORMED_ID
    assert overlapping["token"] == TOKEN
    assert AUTHORIZED_MALFORMED_ID != OVERLAPPING_MALFORMED_ID


def test_botocore_max_attempts_allows_one_retry_after_the_initial_request() -> None:
    """max_attempts=1 does not disable retries; total_max_attempts=1 does."""
    retries_after_initial = Config(
        retries={"max_attempts": 1, "mode": "standard"}
    ).retries["max_attempts"]
    assert retries_after_initial == 1
    total_attempts_if_converted = retries_after_initial + 1
    assert total_attempts_if_converted == 2
    disabled = Config(
        retries={"total_max_attempts": 1, "mode": "standard"}
    ).retries["total_max_attempts"]
    assert disabled == 1
    note = runs()["botocore_retry_correction"]
    assert "two total attempts" in note["actual"]
    assert "total_max_attempts=1" in note["actual"]
    assert "HTTP 200" in note["http_200_does_not_prove_no_retry"]
    assert "cannot support a no-retry claim" in note["http_200_does_not_prove_no_retry"]


def test_recovery_tracks_remaining_malformed_receives_then_dlq() -> None:
    remaining = list(range(LAST_LOGGED_RECEIVE_COUNT + 1, MAX_RECEIVE_COUNT + 1))
    assert remaining == [7, 8, 9, 10]
    remaining_after_first = len(remaining) - 1
    estimated_seconds = remaining_after_first * VISIBILITY_SECONDS
    assert estimated_seconds == 630
    assert RECOVERY_TIMEOUT_MINUTES * 60 > estimated_seconds
    assert "correlation_visibility_timeout_seconds = 210" in WORKER_TF
    assert "maxReceiveCount     = 10" in WORKER_TF


def test_recovery_procedure_forbids_send_source_receive_and_dlq_delete() -> None:
    procedure = Path(__file__).read_text()
    docs = (ROOT / "docs" / "milestone23-acceptance.md").read_text()
    for text in (procedure, docs):
        assert "NO SendMessage" in text or "No SendMessage" in text
        assert "Never receive from the source queue" in text or SOURCE_QUEUE in text
        assert "Do not delete either DLQ message" in text or "do not delete" in text.lower()
    assert "ReceiveMessage" in docs
    assert DLQ_NAME in docs
    assert DLQ_URL in docs
    assert "AWS_MAX_ATTEMPTS=1" in docs
    assert "exactly Disabled" in docs or "exactly **Disabled**" in docs
    assert "NextToken" in docs or "paginated" in docs


def test_complete_noop_disabled_plan_is_already_inactive() -> None:
    actual = classify_correlation_mapping_plan(planned_plan(mapping_enabled=False))
    assert actual == ALREADY_INACTIVE
    expect_classification(actual, DISABLE)
    expect_classification(actual, ALREADY_INACTIVE)
    with pytest.raises(PlanValidationError, match="expected enable"):
        expect_classification(actual, ENABLE)


def test_noop_plan_with_mapping_enabled_is_rejected() -> None:
    with pytest.raises(PlanValidationError, match="enabled must be false"):
        classify_correlation_mapping_plan(planned_plan(mapping_enabled=True))


def test_noop_plan_with_processing_target_is_rejected() -> None:
    with pytest.raises(PlanValidationError, match="processing target"):
        classify_correlation_mapping_plan(
            planned_plan(mapping_enabled=False, include_target=True)
        )


def test_empty_or_incomplete_plan_json_is_rejected() -> None:
    with pytest.raises(PlanValidationError, match="JSON object"):
        classify_correlation_mapping_plan([])  # type: ignore[arg-type]
    with pytest.raises(PlanValidationError, match="planned_values is required"):
        classify_correlation_mapping_plan({})
    with pytest.raises(PlanValidationError, match="planned_values is required"):
        classify_correlation_mapping_plan({"resource_changes": []})
    with pytest.raises(PlanValidationError, match="root_module is required"):
        classify_correlation_mapping_plan({"planned_values": {}})
    with pytest.raises(PlanValidationError, match="missing the correlation mapping"):
        classify_correlation_mapping_plan(
            planned_plan(mapping_enabled=False, include_mapping=False, changes=[])
        )
    incomplete = planned_plan(mapping_enabled=False)
    incomplete["planned_values"]["root_module"]["resources"][0]["values"].pop(
        "batch_size"
    )
    with pytest.raises(PlanValidationError, match="missing required fields"):
        classify_correlation_mapping_plan(incomplete)


def test_mapping_in_place_enable_and_disable_are_accepted() -> None:
    assert classify_correlation_mapping_plan(mapping_toggle(False, True)) == ENABLE
    assert classify_correlation_mapping_plan(mapping_toggle(True, False)) == DISABLE


def test_disablement_with_filter_or_other_configuration_changes_is_rejected() -> None:
    with pytest.raises(PlanValidationError, match="filter_criteria"):
        classify_correlation_mapping_plan(
            mapping_toggle(
                True,
                False,
                filter_criteria=[{"filters": [{"pattern": "{}"}]}],
            )
        )
    unknown_filter = mapping_toggle(True, False)
    unknown_filter["resource_changes"][0]["change"]["after_unknown"] = {
        "filter_criteria": True,
        "last_modified": True,
    }
    with pytest.raises(PlanValidationError, match="filter_criteria"):
        classify_correlation_mapping_plan(unknown_filter)
    with pytest.raises(PlanValidationError, match="batch_size"):
        classify_correlation_mapping_plan(mapping_toggle(True, False, batch_size=1))
    extra_key = mapping_toggle(True, False)
    extra_key["resource_changes"][0]["change"]["after"]["unexpected_flag"] = True
    with pytest.raises(PlanValidationError, match="unknown mapping configuration"):
        classify_correlation_mapping_plan(extra_key)
    wrong_uuid = mapping_toggle(True, False)
    wrong_uuid["resource_changes"][0]["change"]["after"]["uuid"] = "not-the-mapping"
    wrong_uuid["planned_values"]["root_module"]["resources"][0]["values"]["uuid"] = (
        "not-the-mapping"
    )
    with pytest.raises(PlanValidationError, match="unexpected mapping uuid"):
        classify_correlation_mapping_plan(wrong_uuid)


def test_eventbridge_target_create_or_replace_or_extra_resource_fail() -> None:
    target_create = mapping_toggle(True, False)
    target_create["resource_changes"].append(
        {
            "address": f"{TARGET_ADDRESS_PREFIX}[0]",
            "change": {"actions": ["create"], "before": None, "after": {}},
        }
    )
    with pytest.raises(PlanValidationError, match="EventBridge SQS target"):
        classify_correlation_mapping_plan(target_create)
    replace = mapping_toggle(True, False)
    replace["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
    with pytest.raises(PlanValidationError, match="update in place"):
        classify_correlation_mapping_plan(replace)
    two = mapping_toggle(True, False)
    two["resource_changes"].append(
        {
            "address": "aws_sqs_queue.correlation",
            "change": {"actions": ["update"], "before": {}, "after": {}},
        }
    )
    with pytest.raises(PlanValidationError, match="only the mapping"):
        classify_correlation_mapping_plan(two)


def test_dlq_receive_requires_exactly_disabled_and_paginated_target_absence() -> None:
    probe = {
        "Id": "probe",
        "Arn": "arn:aws:logs:us-east-1:623242866475:log-group:/vautyn/eventbridge-probe",
    }
    sqs_target = {"Id": "correlation", "Arn": EXPECTED_QUEUE_ARN}
    lister = Mock(
        side_effect=[
            {"Targets": [probe], "NextToken": "page-2"},
            {"Targets": [], "NextToken": None},
        ]
    )
    targets = collect_event_rule_targets(lister, rule_name=EVENT_RULE_NAME)
    assert targets == [probe]
    assert lister.call_args_list[1].kwargs == {
        "Rule": EVENT_RULE_NAME,
        "NextToken": "page-2",
    }
    require_live_inactive_before_dlq_receive(DISABLED_MAPPING_STATE, targets)
    with pytest.raises(PlanValidationError, match="exactly Disabled"):
        require_live_inactive_before_dlq_receive("Disabling", targets)
    with pytest.raises(PlanValidationError, match="processing target is present"):
        require_live_inactive_before_dlq_receive(
            DISABLED_MAPPING_STATE, [probe, sqs_target]
        )
    looping = Mock(return_value={"Targets": [probe], "NextToken": "loop"})
    with pytest.raises(PlanValidationError, match="NextToken repeated"):
        collect_event_rule_targets(looping)


def test_dlq_identification_accounts_for_retained_overlapping_message() -> None:
    payload = runs()
    identified = payload["overlapping_run"]["dlq_identified_message_id"]
    recovering = payload["authorized_run"]["malformed_message_id"]
    assert identified == OVERLAPPING_MALFORMED_ID
    assert recovering == AUTHORIZED_MALFORMED_ID
    expected_body = json.loads(MALFORMED.read_text())
    assert expected_body["vautyn_acceptance"]["token"] == TOKEN
    assert identified != recovering
