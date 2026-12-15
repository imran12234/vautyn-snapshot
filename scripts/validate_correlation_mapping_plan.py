#!/usr/bin/env python3
"""Classify a Terraform plan that only toggles the correlation SQS mapping.

already_inactive requires the complete planned state: the expected mapping
with enabled=false and no EventBridge SQS processing target. Missing or
unknown state is a failure. Mapping-only updates may change enabled only.

Live DLQ receives still require mapping State exactly Disabled and a
paginated confirmation that the processing target is absent, regardless of
plan classification.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

MAPPING_ADDRESS = "aws_lambda_event_source_mapping.correlation"
WORKER_ADDRESS = "aws_lambda_function.correlation_worker"
TARGET_ADDRESS_PREFIX = (
    "aws_cloudwatch_event_target.iam_attach_role_policy_correlation"
)
DEPLOYED_BOUNDARY_PATH = "/var/task/boundaries/vautyn-iam-001.json"
EXPECTED_POLICY_MODE = "required"
EXPECTED_WORKER_CODE_SHA256 = "r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w="
MAPPING_UUID = "c2069cca-084f-4a69-869d-f42f9c1bde42"
EVENT_RULE_NAME = "vautyn-iam-attach-role-policy"
EXPECTED_QUEUE_ARN = "arn:aws:sqs:us-east-1:623242866475:vautyn-correlation"
EXPECTED_FUNCTION_ARN = (
    "arn:aws:lambda:us-east-1:623242866475:function:vautyn-correlation-worker"
)
EXPECTED_FUNCTION_NAME = "vautyn-correlation-worker"
DISABLED_MAPPING_STATE = "Disabled"

# Configurable aws_lambda_event_source_mapping arguments and nested blocks.
# enabled is the only configurable field a mapping-only plan may change.
CONFIGURABLE_ATTRIBUTES = frozenset(
    {
        "batch_size",
        "bisect_batch_on_function_error",
        "enabled",
        "event_source_arn",
        "function_name",
        "function_response_types",
        "kms_key_arn",
        "maximum_batching_window_in_seconds",
        "maximum_record_age_in_seconds",
        "maximum_retry_attempts",
        "parallelization_factor",
        "queues",
        "starting_position",
        "starting_position_timestamp",
        "tags",
        "topics",
        "tumbling_window_in_seconds",
        "use_resource_timeout_for_propagation",
    }
)
CONFIGURABLE_BLOCKS = frozenset(
    {
        "amazon_managed_kafka_event_source_config",
        "destination_config",
        "document_db_event_source_config",
        "filter_criteria",
        "metrics_config",
        "provisioned_poller_config",
        "scaling_config",
        "self_managed_event_source",
        "self_managed_kafka_event_source_config",
        "source_access_configuration",
        "timeouts",
    }
)
PROVIDER_COMPUTED_FIELDS = frozenset(
    {
        "arn",
        "function_arn",
        "last_modified",
        "last_processing_result",
        "region",
        "state",
        "state_transition_reason",
        "tags_all",
    }
)
IDENTITY_FIELDS = frozenset({"id", "uuid"})
REQUIRED_KNOWN_FIELDS = frozenset(
    {
        "batch_size",
        "enabled",
        "event_source_arn",
        "function_name",
        "function_response_types",
        "maximum_batching_window_in_seconds",
        "scaling_config",
        "uuid",
    }
)
ALLOWED_VALUE_KEYS = (
    CONFIGURABLE_ATTRIBUTES | CONFIGURABLE_BLOCKS | PROVIDER_COMPUTED_FIELDS | IDENTITY_FIELDS
)
STABLE_CONFIG_FIELDS = (CONFIGURABLE_ATTRIBUTES | CONFIGURABLE_BLOCKS) - {"enabled"}

ENABLE = "enable"
DISABLE = "disable"
ALREADY_INACTIVE = "already_inactive"
EXPECT_CHOICES = (ENABLE, DISABLE, ALREADY_INACTIVE)


class PlanValidationError(ValueError):
    """The plan or live processing state is not safe for mapping-only recovery."""


def _actions(change: Mapping[str, Any]) -> list[str]:
    raw = change.get("actions") or []
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise PlanValidationError("resource change actions must be a string list")
    return raw


def _as_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PlanValidationError(f"{label} must be an object")
    return value


def _deep_equal(left: Any, right: Any) -> bool:
    return json.dumps(left, sort_keys=True, default=str) == json.dumps(
        right, sort_keys=True, default=str
    )


def _is_unknown(change: Mapping[str, Any], field: str) -> bool:
    unknown = change.get("after_unknown") or {}
    if not isinstance(unknown, dict):
        raise PlanValidationError("after_unknown must be an object")
    marker = unknown.get(field)
    return bool(marker)


def _function_identity_ok(value: Any) -> bool:
    return value in {EXPECTED_FUNCTION_NAME, EXPECTED_FUNCTION_ARN}


def _require_mapping_identity(values: Mapping[str, Any], *, label: str) -> None:
    unknown_keys = sorted(set(values) - ALLOWED_VALUE_KEYS)
    if unknown_keys:
        raise PlanValidationError(
            f"{label} has unknown mapping configuration {unknown_keys}"
        )
    missing = sorted(field for field in REQUIRED_KNOWN_FIELDS if field not in values)
    if missing:
        raise PlanValidationError(f"{label} is missing required fields {missing}")
    enabled = values.get("enabled")
    if not isinstance(enabled, bool):
        raise PlanValidationError(f"{label} enabled must be a boolean")
    uuid = values.get("uuid")
    if uuid != MAPPING_UUID:
        raise PlanValidationError(f"{label} has unexpected mapping uuid {uuid!r}")
    identity = values.get("id")
    if identity not in {None, MAPPING_UUID}:
        raise PlanValidationError(f"{label} has unexpected mapping id {identity!r}")
    queue = values.get("event_source_arn")
    if queue != EXPECTED_QUEUE_ARN:
        raise PlanValidationError(f"{label} has unexpected event_source_arn {queue!r}")
    function = values.get("function_name")
    if not _function_identity_ok(function):
        raise PlanValidationError(f"{label} has unexpected function_name {function!r}")


def _walk_planned_resources(module: Mapping[str, Any]) -> list[dict[str, Any]]:
    resources: list[dict[str, Any]] = []
    raw_resources = module.get("resources") or []
    if not isinstance(raw_resources, list):
        raise PlanValidationError("planned resources must be a list")
    for item in raw_resources:
        resources.append(_as_object(item, "planned resource"))
    children = module.get("child_modules") or []
    if not isinstance(children, list):
        raise PlanValidationError("planned child_modules must be a list")
    for child in children:
        resources.extend(_walk_planned_resources(_as_object(child, "planned child module")))
    return resources


def _planned_resources(plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    planned = plan.get("planned_values")
    if not isinstance(planned, dict):
        raise PlanValidationError("planned_values is required")
    root = planned.get("root_module")
    if not isinstance(root, dict):
        raise PlanValidationError("planned_values.root_module is required")
    return _walk_planned_resources(root)


def _planned_mapping_values(resources: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    matches = [item for item in resources if item.get("address") == MAPPING_ADDRESS]
    if not matches:
        raise PlanValidationError("planned state is missing the correlation mapping")
    if len(matches) != 1:
        raise PlanValidationError("planned state has duplicate correlation mappings")
    values = matches[0].get("values")
    return _as_object(values, "planned mapping values")


def _planned_processing_targets(resources: Sequence[Mapping[str, Any]]) -> list[str]:
    return [
        str(item.get("address"))
        for item in resources
        if str(item.get("address") or "").startswith(TARGET_ADDRESS_PREFIX)
    ]


def _effective_changes(plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    if "resource_changes" not in plan:
        return []
    changes = plan.get("resource_changes")
    if not isinstance(changes, list):
        raise PlanValidationError("resource_changes must be a list")
    effective: list[dict[str, Any]] = []
    for item in changes:
        entry = _as_object(item, "resource change")
        actions = _actions(_as_object(entry.get("change") or {}, "resource change.change"))
        if not actions or actions == ["no-op"]:
            continue
        effective.append(entry)
    return effective


def _require_stable_configuration(change: Mapping[str, Any], before: Mapping[str, Any], after: Mapping[str, Any]) -> None:
    for field in STABLE_CONFIG_FIELDS:
        if _is_unknown(change, field):
            raise PlanValidationError(
                f"mapping field {field} must stay known and unchanged"
            )
        if field in before or field in after:
            if field not in before or field not in after:
                raise PlanValidationError(f"mapping field {field} must stay unchanged")
            if not _deep_equal(before[field], after[field]):
                raise PlanValidationError(
                    f"mapping field {field} must stay unchanged "
                    f"({before[field]!r} -> {after[field]!r})"
                )


def _environment_variables(values: Mapping[str, Any], *, label: str) -> dict[str, str]:
    environment = values.get("environment")
    if isinstance(environment, list):
        if len(environment) != 1 or not isinstance(environment[0], Mapping):
            raise PlanValidationError(f"{label} environment must be one object")
        environment = environment[0]
    env = _as_object(environment, f"{label} environment")
    variables = env.get("variables")
    if not isinstance(variables, Mapping):
        raise PlanValidationError(f"{label} environment.variables must be an object")
    result: dict[str, str] = {}
    for key, value in variables.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise PlanValidationError(f"{label} environment values must be strings")
        result[key] = value
    return result


def _require_preserved_policy_configuration(
    resources: Sequence[Mapping[str, Any]],
    *,
    require_worker: bool,
) -> dict[str, str] | None:
    matches = [item for item in resources if item.get("address") == WORKER_ADDRESS]
    if not matches:
        if require_worker:
            raise PlanValidationError(
                "planned state is missing the correlation worker; "
                "full-stack mapping-only plans must retain required policy configuration"
            )
        return None
    if len(matches) != 1:
        raise PlanValidationError("planned state has duplicate correlation workers")
    values = _as_object(matches[0].get("values"), "planned worker values")
    environment = _environment_variables(values, label="planned worker")
    if environment.get("VAUTYN_POLICY_PROCESSING") != EXPECTED_POLICY_MODE:
        raise PlanValidationError(
            "planned worker must keep VAUTYN_POLICY_PROCESSING=required"
        )
    if environment.get("VAUTYN_BOUNDARY_PATH") != DEPLOYED_BOUNDARY_PATH:
        raise PlanValidationError(
            "planned worker must keep the packaged operator boundary path"
        )
    code_hash = values.get("source_code_hash") or values.get("code_sha256")
    if code_hash not in {None, EXPECTED_WORKER_CODE_SHA256}:
        raise PlanValidationError(
            "planned worker source_code_hash must stay "
            f"{EXPECTED_WORKER_CODE_SHA256}"
        )
    return environment


def require_preserved_policy_worker_configuration(
    plan: Mapping[str, Any],
) -> dict[str, str]:
    """Require the full-stack worker to keep required policy configuration."""
    if not isinstance(plan, Mapping):
        raise PlanValidationError("plan must be a JSON object")
    environment = _require_preserved_policy_configuration(
        _planned_resources(plan),
        require_worker=True,
    )
    if environment is None:
        raise PlanValidationError("planned state is missing the correlation worker")
    return environment


def _require_inactive_planned_state(resources: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    targets = _planned_processing_targets(resources)
    if targets:
        raise PlanValidationError(
            f"planned state must not include EventBridge SQS processing target {targets}"
        )
    values = _planned_mapping_values(resources)
    _require_mapping_identity(values, label="planned mapping")
    if values["enabled"] is not False:
        raise PlanValidationError("planned mapping enabled must be false for already_inactive")
    return values


def classify_correlation_mapping_plan(plan: Mapping[str, Any]) -> str:
    """Return enable, disable, or already_inactive. Raise on anything else."""
    if not isinstance(plan, Mapping):
        raise PlanValidationError("plan must be a JSON object")
    resources = _planned_resources(plan)
    _require_preserved_policy_configuration(resources, require_worker=False)
    changes = _effective_changes(plan)
    target_changes = [
        item
        for item in changes
        if str(item.get("address") or "").startswith(TARGET_ADDRESS_PREFIX)
    ]
    if target_changes:
        raise PlanValidationError(
            "plan must not create, update, or destroy the EventBridge SQS target"
        )
    if not changes:
        _require_inactive_planned_state(resources)
        return ALREADY_INACTIVE

    if len(changes) != 1:
        addresses = [item.get("address") for item in changes]
        raise PlanValidationError(f"plan must change only the mapping, got {addresses!r}")
    item = changes[0]
    if item.get("address") != MAPPING_ADDRESS:
        raise PlanValidationError(f"unexpected resource address {item.get('address')!r}")
    change = _as_object(item.get("change"), "mapping change")
    actions = _actions(change)
    if actions != ["update"]:
        raise PlanValidationError(f"mapping must update in place, got {actions!r}")
    before = _as_object(change.get("before"), "mapping before")
    after = _as_object(change.get("after"), "mapping after")
    if _is_unknown(change, "enabled") or _is_unknown(change, "uuid"):
        raise PlanValidationError("mapping enabled and uuid must be known after apply")
    _require_mapping_identity(before, label="mapping before")
    _require_mapping_identity(after, label="mapping after")
    _require_stable_configuration(change, before, after)
    previous = before["enabled"]
    nxt = after["enabled"]
    planned_values = _planned_mapping_values(resources)
    _require_mapping_identity(planned_values, label="planned mapping")
    planned_targets = _planned_processing_targets(resources)
    if planned_targets:
        raise PlanValidationError(
            f"planned state must not include EventBridge SQS processing target {planned_targets}"
        )
    if planned_values["enabled"] is not nxt:
        raise PlanValidationError("planned mapping enabled does not match the mapping change")
    if previous is True and nxt is False:
        return DISABLE
    if previous is False and nxt is True:
        return ENABLE
    raise PlanValidationError(
        f"mapping enabled must change false->true or true->false, got {previous!r} -> {nxt!r}"
    )


def expect_classification(actual: str, expected: str) -> None:
    if expected == DISABLE and actual in {DISABLE, ALREADY_INACTIVE}:
        return
    if actual != expected:
        raise PlanValidationError(f"expected {expected}, classified {actual}")


def collect_event_rule_targets(
    list_page: Callable[..., Mapping[str, Any]],
    *,
    rule_name: str = EVENT_RULE_NAME,
) -> list[dict[str, Any]]:
    """Paginate ListTargetsByRule, rejecting malformed or looping tokens."""
    targets: list[dict[str, Any]] = []
    token: str | None = None
    seen: set[str] = set()
    while True:
        kwargs: dict[str, Any] = {"Rule": rule_name}
        if token is not None:
            kwargs["NextToken"] = token
        response = list_page(**kwargs)
        if not isinstance(response, Mapping):
            raise PlanValidationError("list_targets_by_rule must return an object")
        page = response.get("Targets")
        if not isinstance(page, list):
            raise PlanValidationError("list_targets_by_rule Targets must be a list")
        for target in page:
            entry = _as_object(target, "event target")
            if not isinstance(entry.get("Arn"), str):
                raise PlanValidationError("event target Arn must be a string")
            targets.append(entry)
        nxt = response.get("NextToken")
        if nxt is None or nxt == "":
            return targets
        if not isinstance(nxt, str):
            raise PlanValidationError("list_targets_by_rule NextToken must be a string")
        if nxt in seen:
            raise PlanValidationError("list_targets_by_rule NextToken repeated")
        seen.add(nxt)
        token = nxt


def require_live_inactive_before_dlq_receive(
    mapping_state: Any,
    targets: Sequence[Mapping[str, Any]],
    *,
    queue_arn: str = EXPECTED_QUEUE_ARN,
) -> None:
    """DLQ ReceiveMessage is allowed only after Disabled mapping and no SQS target."""
    if mapping_state != DISABLED_MAPPING_STATE:
        raise PlanValidationError(
            f"live mapping state must be exactly {DISABLED_MAPPING_STATE}, got {mapping_state!r}"
        )
    processing = [
        target.get("Arn")
        for target in targets
        if target.get("Arn") == queue_arn
    ]
    if processing:
        raise PlanValidationError(
            "EventBridge SQS processing target is present; refusing DLQ ReceiveMessage"
        )


def _load_plan(path: str) -> dict[str, Any]:
    try:
        loaded = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PlanValidationError(f"unable to read plan JSON: {exc}") from exc
    if not isinstance(loaded, dict):
        raise PlanValidationError("plan JSON must be an object")
    return loaded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, help="terraform show -json output path")
    parser.add_argument(
        "--expect",
        required=True,
        choices=EXPECT_CHOICES,
        help="enable, disable (also accepts already_inactive), or already_inactive",
    )
    parser.add_argument(
        "--require-policy-config",
        action="store_true",
        help="Require planned worker values to keep required policy processing.",
    )
    args = parser.parse_args(argv)
    try:
        plan = _load_plan(args.plan)
        actual = classify_correlation_mapping_plan(plan)
        if args.require_policy_config:
            require_preserved_policy_worker_configuration(plan)
        expect_classification(actual, args.expect)
    except PlanValidationError as exc:
        print(f"mapping plan rejected: {exc}", file=sys.stderr)
        return 1
    print(actual)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
