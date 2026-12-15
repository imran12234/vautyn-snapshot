from __future__ import annotations

from typing import Any

from scripts.validate_correlation_mapping_plan import (
    EXPECTED_FUNCTION_NAME,
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    MAPPING_UUID,
)
from scripts.validate_investigator_ui_rollout_plan import READY, REJECTED, classify


def _mapping_values() -> dict[str, Any]:
    return {
        "enabled": False,
        "uuid": MAPPING_UUID,
        "id": MAPPING_UUID,
        "event_source_arn": EXPECTED_QUEUE_ARN,
        "function_name": EXPECTED_FUNCTION_NAME,
    }


def _change(address: str, actions: list[str]) -> dict[str, Any]:
    return {"address": address, "change": {"actions": actions}}


def _plan(changes: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "resource_changes": changes
        + [_change(MAPPING_ADDRESS, ["no-op"])],
        "planned_values": {
            "root_module": {
                "resources": [{"address": MAPPING_ADDRESS, "values": _mapping_values()}],
                "child_modules": [],
            }
        },
    }


def test_ui_rollout_allows_index_update_and_new_hashed_assets() -> None:
    status, errors = classify(
        _plan(
            [
                _change('aws_s3_object.investigator_ui["index.html"]', ["update"]),
                _change('aws_s3_object.investigator_ui["assets/index-new.js"]', ["create"]),
                _change('aws_s3_object.investigator_ui["assets/index-old.js"]', ["no-op"]),
            ]
        )
    )
    assert status == READY
    assert errors == []


def test_ui_rollout_rejects_destroying_previous_hashed_assets() -> None:
    status, errors = classify(
        _plan(
            [
                _change('aws_s3_object.investigator_ui["index.html"]', ["update"]),
                _change('aws_s3_object.investigator_ui["assets/index-old.js"]', ["delete"]),
            ]
        )
    )
    assert status == REJECTED
    assert any("destroy" in error for error in errors)


def test_ui_rollout_rejects_lambda_iam_and_config_changes() -> None:
    for address in (
        "aws_lambda_function.investigator[0]",
        "aws_iam_role.investigator_caller[0]",
        "aws_cognito_user_pool.investigator[0]",
        "aws_apigatewayv2_api.investigator[0]",
        "aws_s3_object.investigator_runtime_config[0]",
        "aws_lambda_function.collector",
        "aws_sqs_queue.correlation",
    ):
        status, errors = classify(_plan([_change(address, ["update"])]))
        assert status == REJECTED, address
        assert errors
