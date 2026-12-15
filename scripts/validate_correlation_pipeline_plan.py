#!/usr/bin/env python3
"""Classify a Terraform plan that only toggles real CloudTrail processing.

Activation must enable the existing mapping and create the EventBridge SQS
processing target with the full CloudTrail envelope (no input rewrite).
Shutdown must disable that mapping and destroy that target. Payload drift
on the existing target must not block deactivation.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validate_correlation_mapping_plan import (
    ALREADY_INACTIVE,
    DISABLE,
    ENABLE,
    EVENT_RULE_NAME,
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    TARGET_ADDRESS_PREFIX,
    PlanValidationError,
    _actions,
    _as_object,
    _deep_equal,
    _effective_changes,
    _is_unknown,
    _planned_mapping_values,
    _planned_processing_targets,
    _planned_resources,
    _require_mapping_identity,
    _require_stable_configuration,
    expect_classification,
    _load_plan,
)

EXPECTED_TARGET_ID = "vautyn-correlation-queue"
EXPECTED_TARGET_ADDRESS = f"{TARGET_ADDRESS_PREFIX}[0]"
EXPECTED_EVENT_BUS = "default"
EXPECTED_REGION = "us-east-1"
EXPECT_CHOICES = (ENABLE, DISABLE, ALREADY_INACTIVE)

# Configurable arguments and nested blocks from aws_cloudwatch_event_target.
TARGET_CONFIGURABLE_ATTRIBUTES = frozenset(
    {
        "arn",
        "event_bus_name",
        "force_destroy",
        "input",
        "input_path",
        "region",
        "role_arn",
        "rule",
        "target_id",
    }
)
TARGET_CONFIGURABLE_BLOCKS = frozenset(
    {
        "appsync_target",
        "batch_target",
        "dead_letter_config",
        "ecs_target",
        "http_target",
        "input_transformer",
        "kinesis_target",
        "redshift_target",
        "retry_policy",
        "run_command_targets",
        "sagemaker_pipeline_target",
        "sqs_target",
        "timeouts",
    }
)
# Terraform still emits id even though the current provider docs list no
# additional exported attributes. tags_all is provider-computed when tags exist.
TARGET_COMPUTED_FIELDS = frozenset({"id", "tags_all"})
TARGET_PAYLOAD_FIELDS = frozenset({"input", "input_path", "input_transformer"})
TARGET_ALLOWED_KEYS = (
    TARGET_CONFIGURABLE_ATTRIBUTES
    | TARGET_CONFIGURABLE_BLOCKS
    | TARGET_COMPUTED_FIELDS
)
TARGET_IDENTITY_FIELDS = frozenset({"arn", "rule", "target_id"})


def _target_address(item: Mapping[str, Any]) -> str:
    return str(item.get("address") or "")


def _is_processing_target(item: Mapping[str, Any]) -> bool:
    return _target_address(item).startswith(TARGET_ADDRESS_PREFIX)


def _is_unset(value: Any) -> bool:
    return value is None or value == "" or value == [] or value == {}


def _normalize_target_value(field: str, value: Any) -> Any:
    if field == "event_bus_name" and value in {None, "", EXPECTED_EVENT_BUS}:
        return EXPECTED_EVENT_BUS
    if field == "force_destroy" and value in {None, False}:
        return False
    if field == "region" and value in {None, "", EXPECTED_REGION}:
        return EXPECTED_REGION
    if field in (
        (TARGET_PAYLOAD_FIELDS | TARGET_CONFIGURABLE_BLOCKS) - {"input", "input_path"}
    ):
        if _is_unset(value):
            return None
    if field in {"input", "input_path", "role_arn"} and _is_unset(value):
        return None
    return value


def _require_exact_target_address(address: Any, *, label: str) -> None:
    if address != EXPECTED_TARGET_ADDRESS:
        raise PlanValidationError(
            f"{label} must be {EXPECTED_TARGET_ADDRESS}, got {address!r}"
        )


def _require_target_identity(values: Mapping[str, Any], *, label: str) -> None:
    missing = sorted(field for field in TARGET_IDENTITY_FIELDS if field not in values)
    if missing:
        raise PlanValidationError(f"{label} is missing required fields {missing}")
    if values.get("arn") != EXPECTED_QUEUE_ARN:
        raise PlanValidationError(f"{label} has unexpected arn {values.get('arn')!r}")
    if values.get("rule") != EVENT_RULE_NAME:
        raise PlanValidationError(f"{label} has unexpected rule {values.get('rule')!r}")
    if values.get("target_id") != EXPECTED_TARGET_ID:
        raise PlanValidationError(
            f"{label} has unexpected target_id {values.get('target_id')!r}"
        )


def _require_no_unknown_target_keys(values: Mapping[str, Any], *, label: str) -> None:
    unknown = sorted(set(values) - TARGET_ALLOWED_KEYS)
    if unknown:
        raise PlanValidationError(
            f"{label} has unknown EventBridge target configuration {unknown}"
        )


def _require_payload_unset(values: Mapping[str, Any], *, label: str) -> None:
    input_value = values.get("input")
    if not _is_unset(input_value):
        raise PlanValidationError(
            f"{label} must leave input unset so the full CloudTrail envelope "
            f"is delivered, got {input_value!r}"
        )
    input_path = values.get("input_path")
    if not _is_unset(input_path):
        raise PlanValidationError(
            f"{label} must leave input_path unset, got {input_path!r}"
        )
    transformer = values.get("input_transformer")
    if not _is_unset(transformer):
        raise PlanValidationError(
            f"{label} must leave input_transformer unset, got {transformer!r}"
        )


def _require_intended_target_configuration(
    values: Mapping[str, Any], *, label: str
) -> None:
    _require_no_unknown_target_keys(values, label=label)
    _require_target_identity(values, label=label)
    _require_payload_unset(values, label=label)
    event_bus = values.get("event_bus_name")
    if event_bus not in {None, "", EXPECTED_EVENT_BUS}:
        raise PlanValidationError(f"{label} has unexpected event_bus_name {event_bus!r}")
    force_destroy = values.get("force_destroy")
    if force_destroy not in {None, False}:
        raise PlanValidationError(
            f"{label} has unexpected force_destroy {force_destroy!r}"
        )
    role_arn = values.get("role_arn")
    if not _is_unset(role_arn):
        raise PlanValidationError(f"{label} has unexpected role_arn {role_arn!r}")
    region = values.get("region")
    if region not in {None, "", EXPECTED_REGION}:
        raise PlanValidationError(f"{label} has unexpected region {region!r}")
    for block in sorted(TARGET_CONFIGURABLE_BLOCKS - {"input_transformer"}):
        if block in values and not _is_unset(values.get(block)):
            raise PlanValidationError(
                f"{label} has unexpected nested block {block}={values.get(block)!r}"
            )


def _require_known_payload_fields(change: Mapping[str, Any]) -> None:
    for field in TARGET_PAYLOAD_FIELDS | TARGET_IDENTITY_FIELDS:
        if _is_unknown(change, field):
            raise PlanValidationError(
                f"processing target {field} must be known at plan time"
            )


def _require_target_states_match(
    after: Mapping[str, Any], planned: Mapping[str, Any]
) -> None:
    fields = TARGET_CONFIGURABLE_ATTRIBUTES | TARGET_CONFIGURABLE_BLOCKS
    for field in sorted(fields):
        left = _normalize_target_value(field, after.get(field))
        right = _normalize_target_value(field, planned.get(field))
        present = field in after or field in planned
        if present and not _deep_equal(left, right):
            raise PlanValidationError(
                f"processing target {field} differs between change and "
                f"planned state ({after.get(field)!r} -> {planned.get(field)!r})"
            )


def _mapping_toggle(
    change_entry: Mapping[str, Any],
    *,
    planned_enabled: bool,
) -> tuple[bool, bool]:
    if change_entry.get("address") != MAPPING_ADDRESS:
        raise PlanValidationError(
            f"unexpected mapping address {change_entry.get('address')!r}"
        )
    change = _as_object(change_entry.get("change"), "mapping change")
    actions = _actions(change)
    if actions != ["update"]:
        raise PlanValidationError(f"mapping must update in place, got {actions!r}")
    if _is_unknown(change, "enabled") or _is_unknown(change, "uuid"):
        raise PlanValidationError("mapping enabled and uuid must be known after apply")
    before = _as_object(change.get("before"), "mapping before")
    after = _as_object(change.get("after"), "mapping after")
    _require_mapping_identity(before, label="mapping before")
    _require_mapping_identity(after, label="mapping after")
    _require_stable_configuration(change, before, after)
    previous = before["enabled"]
    nxt = after["enabled"]
    if not isinstance(previous, bool) or not isinstance(nxt, bool):
        raise PlanValidationError("mapping enabled must be a boolean")
    if previous == nxt:
        raise PlanValidationError(
            f"mapping enabled must change, got {previous!r} -> {nxt!r}"
        )
    if nxt is not planned_enabled:
        raise PlanValidationError(
            "planned mapping enabled does not match the mapping change"
        )
    return previous, nxt


def _require_inactive_planned_state(resources: Sequence[Mapping[str, Any]]) -> None:
    targets = _planned_processing_targets(resources)
    if targets:
        raise PlanValidationError(
            f"planned state must not include EventBridge SQS processing target {targets}"
        )
    values = _planned_mapping_values(resources)
    _require_mapping_identity(values, label="planned mapping")
    if values["enabled"] is not False:
        raise PlanValidationError("planned mapping enabled must be false for already_inactive")


def _planned_target_values(resources: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    matches = [
        item
        for item in resources
        if str(item.get("address") or "") == EXPECTED_TARGET_ADDRESS
    ]
    extra = [
        item
        for item in resources
        if _is_processing_target(item)
        and str(item.get("address") or "") != EXPECTED_TARGET_ADDRESS
    ]
    if extra:
        raise PlanValidationError(
            "planned state has unexpected EventBridge SQS processing target "
            f"{[item.get('address') for item in extra]!r}"
        )
    if len(matches) != 1:
        raise PlanValidationError(
            "planned state must include exactly one EventBridge SQS processing "
            f"target at {EXPECTED_TARGET_ADDRESS}"
        )
    return _as_object(matches[0].get("values"), "planned processing target values")


def _require_active_planned_state(resources: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    values = _planned_target_values(resources)
    _require_intended_target_configuration(values, label="planned processing target")
    mapping = _planned_mapping_values(resources)
    _require_mapping_identity(mapping, label="planned mapping")
    if mapping["enabled"] is not True:
        raise PlanValidationError("planned mapping enabled must be true for enable")
    return values


def classify_correlation_pipeline_plan(plan: Mapping[str, Any]) -> str:
    """Return enable, disable, or already_inactive. Raise on anything else."""
    if not isinstance(plan, Mapping):
        raise PlanValidationError("plan must be a JSON object")
    resources = _planned_resources(plan)
    changes = _effective_changes(plan)
    mapping_changes = [
        item for item in changes if item.get("address") == MAPPING_ADDRESS
    ]
    target_changes = [item for item in changes if _is_processing_target(item)]
    other = [
        item
        for item in changes
        if item.get("address") != MAPPING_ADDRESS and not _is_processing_target(item)
    ]
    if other:
        addresses = [item.get("address") for item in other]
        raise PlanValidationError(
            f"plan must change only the mapping and EventBridge SQS target, got {addresses!r}"
        )
    if not changes:
        _require_inactive_planned_state(resources)
        return ALREADY_INACTIVE
    if len(mapping_changes) != 1 or len(target_changes) != 1 or len(changes) != 2:
        addresses = [item.get("address") for item in changes]
        raise PlanValidationError(
            "plan must update the mapping and create or destroy the EventBridge "
            f"SQS target together, got {addresses!r}"
        )

    target_entry = target_changes[0]
    _require_exact_target_address(
        target_entry.get("address"), label="processing target address"
    )
    target_change = _as_object(target_entry.get("change"), "processing target change")
    target_actions = _actions(target_change)
    if target_actions == ["create"]:
        _require_known_payload_fields(target_change)
        after = _as_object(target_change.get("after"), "processing target after")
        _require_intended_target_configuration(after, label="processing target after")
        planned = _planned_target_values(resources)
        _require_target_states_match(after, planned)
        _require_active_planned_state(resources)
        previous, nxt = _mapping_toggle(
            mapping_changes[0], planned_enabled=True
        )
        if previous is not False or nxt is not True:
            raise PlanValidationError(
                f"enable must move mapping false->true, got {previous!r} -> {nxt!r}"
            )
        return ENABLE
    if target_actions == ["delete"]:
        before = _as_object(target_change.get("before"), "processing target before")
        _require_target_identity(before, label="processing target before")
        _require_inactive_planned_state(resources)
        previous, nxt = _mapping_toggle(
            mapping_changes[0], planned_enabled=False
        )
        if previous is not True or nxt is not False:
            raise PlanValidationError(
                f"disable must move mapping true->false, got {previous!r} -> {nxt!r}"
            )
        return DISABLE
    raise PlanValidationError(
        f"processing target must be created or deleted, got {target_actions!r}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, help="terraform show -json output path")
    parser.add_argument(
        "--expect",
        required=True,
        choices=EXPECT_CHOICES,
        help="enable, disable (also accepts already_inactive), or already_inactive",
    )
    args = parser.parse_args(argv)
    try:
        actual = classify_correlation_pipeline_plan(_load_plan(args.plan))
        expect_classification(actual, args.expect)
    except PlanValidationError as exc:
        print(f"pipeline plan rejected: {exc}", file=sys.stderr)
        return 1
    print(actual)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
