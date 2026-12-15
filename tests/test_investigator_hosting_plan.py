from __future__ import annotations

from typing import Any

from scripts.validate_correlation_mapping_plan import (
    EXPECTED_FUNCTION_NAME,
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    MAPPING_UUID,
)
from scripts.validate_investigator_hosting_plan import READY, REJECTED, classify

COLLECTOR_HASH = "verifiedCollectorHash0123456789abcd="
OLD_COLLECTOR_HASH = "oldCollectorHash0123456789abcdef="
TARGET = "aws_cloudwatch_event_target.iam_attach_role_policy_correlation[0]"
INVESTIGATOR_LAMBDA = "aws_lambda_function.investigator[0]"
INVESTIGATOR_ROLE = "aws_iam_role.investigator_caller[0]"
INVESTIGATOR_UI = "aws_cloudfront_distribution.investigator_ui[0]"


def _mapping_values(*, enabled: bool = False) -> dict[str, Any]:
    return {
        "enabled": enabled,
        "uuid": MAPPING_UUID,
        "id": MAPPING_UUID,
        "event_source_arn": EXPECTED_QUEUE_ARN,
        "function_name": EXPECTED_FUNCTION_NAME,
    }


def _change(
    address: str,
    actions: list[str],
    *,
    after: dict[str, Any] | None = None,
    before: dict[str, Any] | None = None,
    after_unknown: dict[str, Any] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {"actions": actions}
    if before is not None:
        body["before"] = before
    if after is not None:
        body["after"] = after
    if after_unknown is not None:
        body["after_unknown"] = after_unknown
    return {"address": address, "change": body}


def _planned(
    *addresses: str,
    mapping: dict[str, Any] | None = None,
    extra: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    resources = [{"address": address, "values": {}} for address in addresses]
    if mapping is not None:
        resources.append({"address": MAPPING_ADDRESS, "values": mapping})
    if extra:
        resources.extend(extra)
    return resources


def _plan(
    changes: list[Any],
    *,
    planned: list[dict[str, Any]] | None = None,
    child_modules: list[dict[str, Any]] | None = None,
    planned_values: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"resource_changes": changes}
    if planned_values is not None:
        payload["planned_values"] = planned_values
        return payload
    payload["planned_values"] = {
        "root_module": {
            "resources": planned
            if planned is not None
            else [ {"address": MAPPING_ADDRESS, "values": _mapping_values()} ],
            "child_modules": child_modules or [],
        }
    }
    return payload


def _hosting_creates() -> list[dict[str, Any]]:
    return [
        _change(INVESTIGATOR_LAMBDA, ["create"]),
        _change(INVESTIGATOR_ROLE, ["create"]),
        _change(INVESTIGATOR_UI, ["create"]),
        _change('aws_s3_object.investigator_ui["index.html"]', ["create"]),
        _change(MAPPING_ADDRESS, ["no-op"], after=_mapping_values()),
    ]


def _collector_values(source_code_hash: str, **overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "function_name": "vautyn-collector",
        "handler": "vautyn.collector_handler.handler",
        "runtime": "python3.12",
        "role": "arn:aws:iam::623242866475:role/vautyn-collector-tf",
        "environment": {
            "variables": {
                "VAUTYN_AUTH_MODE": "api_gateway_iam",
                "VAUTYN_COLLECTOR_API_ID": "collectorapi",
            }
        },
        "reserved_concurrent_executions": None,
        "memory_size": 512,
        "timeout": 30,
        "source_code_hash": source_code_hash,
    }
    values.update(overrides)
    return values


def _classify(plan: dict[str, Any]) -> tuple[str, list[str]]:
    return classify(plan, collector_source_code_hash=COLLECTOR_HASH)


def test_hosting_plan_accepts_investigator_creates() -> None:
    status, errors = _classify(
        _plan(
            _hosting_creates(),
            planned=_planned(
                INVESTIGATOR_LAMBDA,
                INVESTIGATOR_ROLE,
                INVESTIGATOR_UI,
                mapping=_mapping_values(),
            ),
        )
    )
    assert status == READY
    assert errors == []


def test_hosting_plan_accepts_collector_placeholder_after_unknown() -> None:
    status, errors = _classify(
        _plan(
            [
                *_hosting_creates(),
                _change(
                    "aws_lambda_function.collector",
                    ["update"],
                    before=_collector_values(OLD_COLLECTOR_HASH),
                    after=_collector_values(COLLECTOR_HASH),
                    after_unknown={
                        "environment": [{"variables": {}}],
                        "logging_config": [{}],
                        "last_modified": True,
                    },
                ),
            ],
            planned=_planned(INVESTIGATOR_LAMBDA, mapping=_mapping_values()),
        )
    )
    assert status == READY
    assert errors == []


def test_hosting_plan_accepts_collector_package_only_update() -> None:
    status, errors = _classify(
        _plan(
            [
                *_hosting_creates(),
                _change(
                    "aws_lambda_function.collector",
                    ["update"],
                    before=_collector_values(OLD_COLLECTOR_HASH),
                    after=_collector_values(COLLECTOR_HASH),
                    after_unknown={"last_modified": True, "code_sha256": True},
                ),
            ],
            planned=_planned(INVESTIGATOR_LAMBDA, mapping=_mapping_values()),
        )
    )
    assert status == READY
    assert errors == []


def test_hosting_plan_walks_child_modules_for_mapping() -> None:
    status, errors = _classify(
        _plan(
            _hosting_creates(),
            planned=_planned(INVESTIGATOR_LAMBDA),
            child_modules=[
                {
                    "resources": [
                        {"address": MAPPING_ADDRESS, "values": _mapping_values()}
                    ],
                    "child_modules": [],
                }
            ],
        )
    )
    assert status == READY
    assert errors == []


def test_hosting_plan_rejects_unrelated_worker_update() -> None:
    status, errors = _classify(
        _plan(
            [
                *_hosting_creates(),
                _change("aws_lambda_function.correlation_worker", ["update"]),
            ]
        )
    )
    assert status == REJECTED
    assert any("correlation_worker" in error for error in errors)


def test_hosting_plan_rejects_enabled_mapping_marked_no_op() -> None:
    status, errors = _classify(
        _plan(
            [
                _change(INVESTIGATOR_LAMBDA, ["create"]),
                _change(MAPPING_ADDRESS, ["no-op"], after=_mapping_values(enabled=True)),
            ],
            planned=_planned(INVESTIGATOR_LAMBDA, mapping=_mapping_values(enabled=True)),
        )
    )
    assert status == REJECTED
    assert any("enabled" in error for error in errors)


def test_hosting_plan_rejects_missing_mapping() -> None:
    status, errors = _classify(
        _plan(
            [_change(INVESTIGATOR_LAMBDA, ["create"])],
            planned=_planned(INVESTIGATOR_LAMBDA),
        )
    )
    assert status == REJECTED
    assert any("missing the correlation mapping" in error for error in errors)


def test_hosting_plan_rejects_incomplete_planned_state() -> None:
    status, errors = _classify(
        {"resource_changes": [_change(INVESTIGATOR_LAMBDA, ["create"])]}
    )
    assert status == REJECTED
    assert any("planned_values" in error for error in errors)


def test_hosting_plan_rejects_existing_processing_target_no_op() -> None:
    status, errors = _classify(
        _plan(
            [
                _change(INVESTIGATOR_LAMBDA, ["create"]),
                _change(MAPPING_ADDRESS, ["no-op"], after=_mapping_values()),
                _change(TARGET, ["no-op"], after={"arn": "arn:aws:sqs:us-east-1:623242866475:vautyn-correlation"}),
            ],
            planned=_planned(
                INVESTIGATOR_LAMBDA,
                mapping=_mapping_values(),
                extra=[{"address": TARGET, "values": {"arn": "queue"}}],
            ),
        )
    )
    assert status == REJECTED
    assert any("EventBridge SQS processing target" in error for error in errors)


def test_hosting_plan_rejects_investigator_replacement() -> None:
    status, errors = _classify(
        _plan(
            [
                _change(INVESTIGATOR_LAMBDA, ["delete", "create"]),
                _change(MAPPING_ADDRESS, ["no-op"], after=_mapping_values()),
            ]
        )
    )
    assert status == REJECTED
    assert any("investigator" in error and "delete" in error for error in errors)


def test_hosting_plan_rejects_investigator_deletion() -> None:
    status, errors = _classify(
        _plan(
            [
                _change(INVESTIGATOR_LAMBDA, ["delete"]),
                _change(MAPPING_ADDRESS, ["no-op"], after=_mapping_values()),
            ]
        )
    )
    assert status == REJECTED
    assert any("delete" in error for error in errors)


def test_hosting_plan_rejects_unrelated_resource_named_investigator() -> None:
    status, errors = _classify(
        _plan(
            [
                *_hosting_creates(),
                _change("aws_s3_bucket.team_investigator_logs", ["create"]),
            ]
        )
    )
    assert status == REJECTED
    assert any("team_investigator_logs" in error for error in errors)


def test_hosting_plan_rejects_collector_package_plus_configuration_change() -> None:
    status, errors = _classify(
        _plan(
            [
                *_hosting_creates(),
                _change(
                    "aws_lambda_function.collector",
                    ["update"],
                    before=_collector_values(OLD_COLLECTOR_HASH),
                    after=_collector_values(
                        COLLECTOR_HASH,
                        environment={
                            "variables": {"VAUTYN_AUTH_MODE": "local_shared"}
                        },
                    ),
                    after_unknown={"last_modified": True},
                ),
            ]
        )
    )
    assert status == REJECTED
    assert any("environment" in error for error in errors)


def test_hosting_plan_rejects_unknown_mapping_enabled() -> None:
    status, errors = _classify(
        _plan(
            [
                _change(INVESTIGATOR_LAMBDA, ["create"]),
                _change(
                    MAPPING_ADDRESS,
                    ["no-op"],
                    after=_mapping_values(),
                    after_unknown={"enabled": True},
                ),
            ]
        )
    )
    assert status == REJECTED
    assert any("enabled" in error and "known" in error for error in errors)


def test_hosting_plan_rejects_unknown_collector_environment() -> None:
    status, errors = _classify(
        _plan(
            [
                *_hosting_creates(),
                _change(
                    "aws_lambda_function.collector",
                    ["update"],
                    before=_collector_values(OLD_COLLECTOR_HASH),
                    after=_collector_values(COLLECTOR_HASH),
                    after_unknown={"environment": True, "last_modified": True},
                ),
            ]
        )
    )
    assert status == REJECTED
    assert any("environment" in error for error in errors)


def test_hosting_plan_rejects_malformed_resource_change() -> None:
    status, errors = _classify(
        _plan(
            [
                _change(INVESTIGATOR_LAMBDA, ["create"]),
                {"address": "aws_iam_role.investigator[0]"},
            ]
        )
    )
    assert status == REJECTED
    assert any("must be an object" in error for error in errors)


def test_hosting_plan_rejects_malformed_actions() -> None:
    status, errors = _classify(
        _plan(
            [
                {
                    "address": INVESTIGATOR_LAMBDA,
                    "change": {"actions": "create", "after": {}},
                }
            ]
        )
    )
    assert status == REJECTED
    assert any("actions" in error for error in errors)
