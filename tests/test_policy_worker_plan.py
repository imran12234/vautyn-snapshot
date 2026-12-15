from __future__ import annotations

from typing import Any

import pytest

from scripts.validate_correlation_mapping_plan import (
    EXPECTED_FUNCTION_NAME,
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    MAPPING_UUID,
    PlanValidationError,
)
from scripts.validate_policy_worker_plan import (
    ALREADY_DEPLOYED,
    PACKAGE_ONLY_READY,
    PACKAGE_ONLY_VARIABLES,
    IAM_ADDRESS,
    READY,
    WORKER_ADDRESS,
    classify_policy_worker_plan,
    expected_worker_environment,
)

HASH = "verifiedPolicyWorkerHash0123456789abcd="
OLD_HASH = "oldPolicyWorkerHash0123456789abcdef="
TARGET = "aws_cloudwatch_event_target.iam_attach_role_policy_correlation[0]"
IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReadAndFinalizeCorrelations",
            "Effect": "Allow",
            "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
            "Resource": "arn:aws:dynamodb:us-east-1:623242866475:table/vautyn-spans",
        }
    ],
}


def _mapping_values(*, enabled: bool = False) -> dict[str, Any]:
    return {
        "enabled": enabled,
        "uuid": MAPPING_UUID,
        "id": MAPPING_UUID,
        "event_source_arn": EXPECTED_QUEUE_ARN,
        "function_name": EXPECTED_FUNCTION_NAME,
    }


def _worker_values(source_code_hash: str = HASH, **overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "architectures": ["x86_64"],
        "description": "Processes EventBridge CloudTrail events from SQS for Vautyn correlation",
        "function_name": EXPECTED_FUNCTION_NAME,
        "handler": "vautyn.worker.lambda_handler",
        "memory_size": 256,
        "reserved_concurrent_executions": -1,
        "role": "arn:aws:iam::623242866475:role/vautyn-correlation-worker-tf",
        "runtime": "python3.12",
        "source_code_hash": source_code_hash,
        "timeout": 30,
        "environment": {"variables": expected_worker_environment()},
    }
    values.update(overrides)
    return values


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


def _plan(
    changes: list[Any],
    *,
    planned: list[dict[str, Any]] | None = None,
    child_modules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "resource_changes": changes,
        "planned_values": {
            "root_module": {
                "resources": planned
                if planned is not None
                else [
                    {"address": MAPPING_ADDRESS, "values": _mapping_values()},
                    {"address": WORKER_ADDRESS, "values": _worker_values()},
                ],
                "child_modules": child_modules or [],
            }
        },
    }


def _package_only_plan() -> dict[str, Any]:
    plan = _plan(
        [
            _change(
                WORKER_ADDRESS,
                ["update"],
                before=_worker_values(OLD_HASH),
                after=_worker_values(),
                after_unknown={"last_modified": True, "source_code_size": True},
            ),
            _change(MAPPING_ADDRESS, ["no-op"], after=_mapping_values()),
        ]
    )
    plan["variables"] = {
        name: {"value": value} for name, value in PACKAGE_ONLY_VARIABLES.items()
    }
    plan["output_changes"] = {"attribution_case_b_enabled": {"actions": ["no-op"]}}
    return plan


def test_package_only_accepts_exact_inactive_worker_update() -> None:
    assert classify_policy_worker_plan(
        _package_only_plan(),
        expected_source_code_hash=HASH,
        package_only=True,
    ) == PACKAGE_ONLY_READY


@pytest.mark.parametrize("variable", list(PACKAGE_ONLY_VARIABLES))
def test_package_only_rejects_changed_required_flag(variable: str) -> None:
    plan = _package_only_plan()
    plan["variables"][variable]["value"] = "wrong"
    with pytest.raises(PlanValidationError, match=variable):
        classify_policy_worker_plan(
            plan, expected_source_code_hash=HASH, package_only=True
        )


def test_package_only_rejects_environment_or_other_worker_drift() -> None:
    for field, value in (
        ("environment", {"variables": {"VAUTYN_TABLE": "wrong"}}),
        ("filename", "other.zip"),
    ):
        plan = _package_only_plan()
        plan["resource_changes"][0]["change"]["before"][field] = value
        with pytest.raises(PlanValidationError):
            classify_policy_worker_plan(
                plan, expected_source_code_hash=HASH, package_only=True
            )


def test_package_only_rejects_iam_update_even_with_reviewed_policy() -> None:
    plan = _package_only_plan()
    plan["resource_changes"].append(
        _change(IAM_ADDRESS, ["update"], after={"policy": IAM_POLICY})
    )
    with pytest.raises(PlanValidationError, match="must not update IAM"):
        classify_policy_worker_plan(
            plan,
            expected_source_code_hash=HASH,
            expected_iam_policy=IAM_POLICY,
            package_only=True,
        )


def test_package_only_rejects_output_drift() -> None:
    plan = _package_only_plan()
    plan["output_changes"]["attribution_case_b_enabled"] = {"actions": ["update"]}
    with pytest.raises(PlanValidationError, match="output"):
        classify_policy_worker_plan(
            plan, expected_source_code_hash=HASH, package_only=True
        )


def _classify(
    plan: dict[str, Any],
    *,
    expected_iam_policy: dict[str, Any] | None = None,
) -> str:
    return classify_policy_worker_plan(
        plan,
        expected_source_code_hash=HASH,
        expected_iam_policy=expected_iam_policy,
    )


def _intended_worker_update() -> list[dict[str, Any]]:
    before = _worker_values(OLD_HASH)
    before["environment"] = {
        "variables": {
            "VAUTYN_TABLE": "vautyn-spans",
            "VAUTYN_CORRELATION_QUEUE_ARN": EXPECTED_QUEUE_ARN,
        }
    }
    return [
        _change(
            WORKER_ADDRESS,
            ["update"],
            before=before,
            after=_worker_values(),
            after_unknown={"last_modified": True, "source_code_size": True},
        ),
        _change(MAPPING_ADDRESS, ["no-op"], after=_mapping_values()),
    ]


def test_plan_accepts_worker_package_and_policy_env_update() -> None:
    assert _classify(_plan(_intended_worker_update())) == READY


def test_plan_accepts_already_deployed_complete_inactive_state() -> None:
    plan = _plan(
        [
            _change(WORKER_ADDRESS, ["no-op"], after=_worker_values()),
            _change(MAPPING_ADDRESS, ["no-op"], after=_mapping_values()),
            _change("data.aws_caller_identity.current", ["read"]),
        ]
    )
    assert _classify(plan) == ALREADY_DEPLOYED


def test_plan_rejects_incomplete_json_as_already_deployed() -> None:
    with pytest.raises(PlanValidationError, match="resource_changes is required"):
        _classify({"planned_values": {"root_module": {"resources": []}}})
    with pytest.raises(PlanValidationError, match="planned_values"):
        _classify({"resource_changes": []})
    with pytest.raises(PlanValidationError, match="missing correlation mapping"):
        _classify(
            _plan(
                [_change(WORKER_ADDRESS, ["no-op"], after=_worker_values())],
                planned=[{"address": WORKER_ADDRESS, "values": _worker_values()}],
            )
        )


def test_plan_rejects_mapping_activation() -> None:
    changes = _intended_worker_update()
    changes[1] = _change(
        MAPPING_ADDRESS,
        ["update"],
        before=_mapping_values(enabled=False),
        after=_mapping_values(enabled=True),
    )
    with pytest.raises(PlanValidationError, match="mapping enabled must be false"):
        _classify(
            _plan(
                changes,
                planned=[
                    {"address": MAPPING_ADDRESS, "values": _mapping_values(enabled=True)},
                    {"address": WORKER_ADDRESS, "values": _worker_values()},
                ],
            )
        )


def test_plan_rejects_eventbridge_target_creation() -> None:
    changes = [
        *_intended_worker_update(),
        _change(TARGET, ["create"], after={"arn": EXPECTED_QUEUE_ARN}),
    ]
    with pytest.raises(PlanValidationError, match="EventBridge"):
        _classify(
            _plan(
                changes,
                planned=[
                    {"address": MAPPING_ADDRESS, "values": _mapping_values()},
                    {"address": WORKER_ADDRESS, "values": _worker_values()},
                    {"address": TARGET, "values": {"arn": EXPECTED_QUEUE_ARN}},
                ],
            )
        )


def test_plan_rejects_replacements_and_destroys() -> None:
    with pytest.raises(PlanValidationError, match="create, replace, or destroy"):
        _classify(
            _plan(
                [
                    _change(
                        WORKER_ADDRESS,
                        ["delete", "create"],
                        before=_worker_values(OLD_HASH),
                        after=_worker_values(),
                    ),
                    _change(MAPPING_ADDRESS, ["no-op"], after=_mapping_values()),
                ]
            )
        )
    with pytest.raises(PlanValidationError, match="create, replace, or destroy"):
        _classify(
            _plan(
                [
                    *_intended_worker_update(),
                    _change("aws_sqs_queue.correlation", ["delete"]),
                ]
            )
        )


def test_plan_rejects_unrelated_resource_updates() -> None:
    with pytest.raises(PlanValidationError, match="unexpected"):
        _classify(
            _plan(
                [
                    *_intended_worker_update(),
                    _change(
                        "aws_lambda_function.collector",
                        ["update"],
                        before={"source_code_hash": "old"},
                        after={"source_code_hash": "new"},
                    ),
                ]
            )
        )


def test_plan_rejects_missing_planned_state() -> None:
    with pytest.raises(PlanValidationError, match="missing correlation worker"):
        _classify(
            _plan(
                _intended_worker_update(),
                planned=[{"address": MAPPING_ADDRESS, "values": _mapping_values()}],
            )
        )


def test_plan_rejects_unknown_critical_fields() -> None:
    changes = _intended_worker_update()
    changes[0]["change"]["after_unknown"] = {"environment": True, "last_modified": True}
    with pytest.raises(PlanValidationError, match="environment"):
        _classify(_plan(changes))


def test_plan_rejects_wrong_artifact_hash() -> None:
    after = _worker_values("wrongHash=")
    changes = _intended_worker_update()
    changes[0]["change"]["after"] = after
    with pytest.raises(PlanValidationError, match="source_code_hash"):
        _classify(
            _plan(
                changes,
                planned=[
                    {"address": MAPPING_ADDRESS, "values": _mapping_values()},
                    {"address": WORKER_ADDRESS, "values": after},
                ],
            )
        )


def test_plan_rejects_wrong_boundary_configuration() -> None:
    after = _worker_values()
    after["environment"] = {
        "variables": {
            **expected_worker_environment(),
            "VAUTYN_BOUNDARY_PATH": "/tmp/event-chosen.json",
        }
    }
    changes = _intended_worker_update()
    changes[0]["change"]["after"] = after
    with pytest.raises(PlanValidationError, match="environment"):
        _classify(
            _plan(
                changes,
                planned=[
                    {"address": MAPPING_ADDRESS, "values": _mapping_values()},
                    {"address": WORKER_ADDRESS, "values": after},
                ],
            )
        )


def test_plan_rejects_unrelated_worker_configuration_change() -> None:
    after = _worker_values()
    after["handler"] = "vautyn.worker.other_handler"
    changes = _intended_worker_update()
    changes[0]["change"]["after"] = after
    with pytest.raises(PlanValidationError, match="handler"):
        _classify(
            _plan(
                changes,
                planned=[
                    {"address": MAPPING_ADDRESS, "values": _mapping_values()},
                    {"address": WORKER_ADDRESS, "values": after},
                ],
            )
        )


def test_plan_rejects_iam_change_without_reviewed_policy() -> None:
    with pytest.raises(PlanValidationError, match="IAM policy"):
        _classify(
            _plan(
                [
                    *_intended_worker_update(),
                    _change(
                        IAM_ADDRESS,
                        ["update"],
                        before={"policy": json_policy(IAM_POLICY)},
                        after={"policy": json_policy({**IAM_POLICY, "Id": "extra"})},
                    ),
                ]
            )
        )


def test_plan_accepts_exact_reviewed_iam_change() -> None:
    plan = _plan(
        [
            *_intended_worker_update(),
            _change(
                IAM_ADDRESS,
                ["update"],
                before={"policy": json_policy({"Version": "2012-10-17", "Statement": []})},
                after={"policy": json_policy(IAM_POLICY)},
            ),
        ]
    )
    assert _classify(plan, expected_iam_policy=IAM_POLICY) == READY


def test_plan_rejects_iam_change_that_does_not_match_reviewed_policy() -> None:
    widened = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ReadAndFinalizeCorrelations",
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Scan"],
                "Resource": "arn:aws:dynamodb:us-east-1:623242866475:table/vautyn-spans",
            }
        ],
    }
    with pytest.raises(PlanValidationError, match="reviewed permission change"):
        _classify(
            _plan(
                [
                    *_intended_worker_update(),
                    _change(
                        IAM_ADDRESS,
                        ["update"],
                        before={"policy": json_policy(IAM_POLICY)},
                        after={"policy": json_policy(widened)},
                    ),
                ]
            ),
            expected_iam_policy=IAM_POLICY,
        )


def test_plan_inspects_child_modules_for_processing_target() -> None:
    with pytest.raises(PlanValidationError, match="EventBridge"):
        _classify(
            _plan(
                _intended_worker_update(),
                planned=[
                    {"address": MAPPING_ADDRESS, "values": _mapping_values()},
                    {"address": WORKER_ADDRESS, "values": _worker_values()},
                ],
                child_modules=[
                    {
                        "resources": [
                            {"address": TARGET, "values": {"arn": EXPECTED_QUEUE_ARN}}
                        ],
                        "child_modules": [],
                    }
                ],
            )
        )


def json_policy(value: dict[str, Any]) -> str:
    import json

    return json.dumps(value)
