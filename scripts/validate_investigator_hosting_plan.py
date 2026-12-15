#!/usr/bin/env python3
"""Classify a review-only investigator hosting Terraform plan.

The plan may create the allowlisted investigator hosting resources and
may apply the reviewed collector package-only update. It must not change
processing, EventBridge SQS ingress, collector configuration, or other
existing resources. Mapping identity and disabled state are required in
planned_values even when resource_changes lists a no-op.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_lambda import COLLECTOR_PROFILE, verify_artifact
from scripts.validate_correlation_mapping_plan import (
    EXPECTED_FUNCTION_ARN,
    EXPECTED_FUNCTION_NAME,
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    MAPPING_UUID,
    TARGET_ADDRESS_PREFIX,
)

COLLECTOR_ADDRESS = "aws_lambda_function.collector"
READY = "investigator_hosting_ready"
REJECTED = "rejected"

INVESTIGATOR_CREATE_ADDRESSES = frozenset(
    {
        "aws_apigatewayv2_api.investigator[0]",
        "aws_apigatewayv2_integration.investigator[0]",
        "aws_apigatewayv2_route.investigator_events[0]",
        "aws_apigatewayv2_route.investigator_findings[0]",
        "aws_apigatewayv2_stage.investigator[0]",
        "aws_cloudfront_distribution.investigator_ui[0]",
        "aws_cloudfront_origin_access_control.investigator_ui[0]",
        "aws_cloudwatch_log_group.investigator[0]",
        "aws_cognito_identity_pool.investigator[0]",
        "aws_cognito_identity_pool_roles_attachment.investigator[0]",
        "aws_cognito_user_pool.investigator[0]",
        "aws_cognito_user_pool_client.investigator[0]",
        "aws_cognito_user_pool_domain.investigator[0]",
        "aws_iam_role.investigator[0]",
        "aws_iam_role.investigator_caller[0]",
        "aws_iam_role_policy.investigator[0]",
        "aws_iam_role_policy.investigator_caller_invoke[0]",
        "aws_lambda_function.investigator[0]",
        "aws_lambda_permission.investigator_http_api[0]",
        "aws_lambda_permission.investigator_http_api_findings[0]",
        "aws_s3_bucket.investigator_ui[0]",
        "aws_s3_bucket_policy.investigator_ui[0]",
        "aws_s3_bucket_public_access_block.investigator_ui[0]",
        "aws_s3_bucket_server_side_encryption_configuration.investigator_ui[0]",
        "aws_s3_object.investigator_runtime_config[0]",
        "random_id.investigator_ui_suffix[0]",
    }
)
INVESTIGATOR_UI_OBJECT = re.compile(
    r'^aws_s3_object\.investigator_ui\["[^"]+"\]$'
)
COLLECTOR_REQUIRED_FIELDS = frozenset(
    {
        "environment",
        "function_name",
        "handler",
        "reserved_concurrent_executions",
        "role",
        "runtime",
    }
)
COLLECTOR_COMPUTED_FIELDS = frozenset(
    {
        "arn",
        "code_sha256",
        "id",
        "invoke_arn",
        "last_modified",
        "last_update_status",
        "last_update_status_reason",
        "last_update_status_reason_code",
        "qualified_arn",
        "qualified_invoke_arn",
        "signing_job_arn",
        "signing_profile_version_arn",
        "source_code_size",
        "tags_all",
        "version",
    }
)
MAPPING_REQUIRED_KNOWN = ("enabled", "uuid", "event_source_arn", "function_name")


def filebase64sha256(path: Path) -> str:
    return base64.b64encode(hashlib.sha256(path.read_bytes()).digest()).decode(
        "ascii"
    )


def verified_collector_source_code_hash(root: Path | None = None) -> str:
    checkout = root or ROOT
    artifact = checkout / COLLECTOR_PROFILE.default_output_relative
    verify_artifact(checkout, artifact, COLLECTOR_PROFILE)
    return filebase64sha256(artifact)


def _as_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must be an object")
    return dict(value)


def _as_list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    return value


def _deep_equal(left: Any, right: Any) -> bool:
    return json.dumps(left, sort_keys=True, default=str) == json.dumps(
        right, sort_keys=True, default=str
    )


def _walk_planned_resources(module: Mapping[str, Any], label: str) -> list[dict[str, Any]]:
    resources: list[dict[str, Any]] = []
    raw = module.get("resources")
    if raw is None:
        raw = []
    for index, item in enumerate(_as_list(raw, f"{label}.resources")):
        resources.append(_as_object(item, f"{label}.resources[{index}]"))
    children = module.get("child_modules")
    if children is None:
        children = []
    for index, child in enumerate(_as_list(children, f"{label}.child_modules")):
        resources.extend(
            _walk_planned_resources(
                _as_object(child, f"{label}.child_modules[{index}]"),
                f"{label}.child_modules[{index}]",
            )
        )
    return resources


def _planned_resources(plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    planned = _as_object(plan.get("planned_values"), "planned_values")
    root = _as_object(planned.get("root_module"), "planned_values.root_module")
    return _walk_planned_resources(root, "planned_values.root_module")


def _resource_address(item: Mapping[str, Any], label: str) -> str:
    address = item.get("address")
    if not isinstance(address, str) or not address:
        raise ValueError(f"{label} address must be a non-empty string")
    return address


def _actions(change: Mapping[str, Any], label: str) -> list[str]:
    raw = change.get("actions")
    if not isinstance(raw, list) or not raw or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"{label} actions must be a non-empty string list")
    return list(raw)


def _after_unknown(change: Mapping[str, Any], label: str) -> dict[str, Any]:
    unknown = change.get("after_unknown")
    if unknown is None:
        return {}
    return _as_object(unknown, f"{label}.after_unknown")


def _marker_unknown(marker: Any) -> bool:
    if marker is True:
        return True
    if isinstance(marker, Mapping):
        return any(_marker_unknown(value) for value in marker.values())
    if isinstance(marker, list):
        return any(_marker_unknown(value) for value in marker)
    return False


def _is_unknown(unknown: Mapping[str, Any], field: str) -> bool:
    return _marker_unknown(unknown.get(field))


def _function_identity_ok(value: Any) -> bool:
    return value in {EXPECTED_FUNCTION_NAME, EXPECTED_FUNCTION_ARN}


def _require_mapping_identity(values: Mapping[str, Any], *, label: str) -> None:
    missing = [field for field in MAPPING_REQUIRED_KNOWN if field not in values]
    if missing:
        raise ValueError(f"{label} is missing required fields {missing}")
    enabled = values.get("enabled")
    if not isinstance(enabled, bool):
        raise ValueError(f"{label} enabled must be a boolean")
    if values.get("uuid") != MAPPING_UUID:
        raise ValueError(f"{label} has unexpected mapping uuid {values.get('uuid')!r}")
    identity = values.get("id")
    if identity not in {None, MAPPING_UUID}:
        raise ValueError(f"{label} has unexpected mapping id {identity!r}")
    if values.get("event_source_arn") != EXPECTED_QUEUE_ARN:
        raise ValueError(
            f"{label} has unexpected event_source_arn {values.get('event_source_arn')!r}"
        )
    if not _function_identity_ok(values.get("function_name")):
        raise ValueError(
            f"{label} has unexpected function_name {values.get('function_name')!r}"
        )


def _planned_mapping(resources: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    matches = [
        item
        for item in resources
        if item.get("address") == MAPPING_ADDRESS
    ]
    if not matches:
        raise ValueError("planned state is missing the correlation mapping")
    if len(matches) != 1:
        raise ValueError("planned state has duplicate correlation mappings")
    return _as_object(matches[0].get("values"), "planned mapping values")


def _planned_processing_targets(resources: Sequence[Mapping[str, Any]]) -> list[str]:
    return [
        _resource_address(item, "planned resource")
        for item in resources
        if str(item.get("address") or "").startswith(TARGET_ADDRESS_PREFIX)
    ]


def _allowed_investigator_create(address: str) -> bool:
    return address in INVESTIGATOR_CREATE_ADDRESSES or bool(
        INVESTIGATOR_UI_OBJECT.fullmatch(address)
    )


def _require_collector_package_only(
    change: Mapping[str, Any],
    *,
    expected_hash: str | None,
    label: str,
) -> None:
    if expected_hash is None:
        raise ValueError("collector package update requires a verified source_code_hash")
    before = _as_object(change.get("before"), f"{label}.before")
    after = _as_object(change.get("after"), f"{label}.after")
    unknown = _after_unknown(change, label)
    if _is_unknown(unknown, "source_code_hash"):
        raise ValueError("collector source_code_hash must be known")
    after_hash = after.get("source_code_hash")
    if after_hash != expected_hash:
        raise ValueError(
            f"collector source_code_hash {after_hash!r} does not match the verified ZIP"
        )
    comparable = (
        set(before) | set(after) | COLLECTOR_REQUIRED_FIELDS
    ) - COLLECTOR_COMPUTED_FIELDS - {"source_code_hash"}
    for field in sorted(comparable):
        if _is_unknown(unknown, field):
            raise ValueError(f"collector field {field} must stay known and unchanged")
        if field not in before or field not in after:
            raise ValueError(f"collector field {field} must stay unchanged")
        if not _deep_equal(before[field], after[field]):
            raise ValueError(
                f"collector field {field} must stay unchanged "
                f"({before[field]!r} -> {after[field]!r})"
            )
    for key in unknown:
        if not _is_unknown(unknown, key):
            continue
        if key == "source_code_hash" or key in comparable:
            raise ValueError(f"collector field {key} must stay known and unchanged")
        if key not in COLLECTOR_COMPUTED_FIELDS:
            raise ValueError(
                f"collector after_unknown field {key} is not a computed deployment field"
            )


def classify(
    plan: Mapping[str, Any],
    *,
    collector_source_code_hash: str | None = None,
) -> tuple[str, list[str]]:
    errors: list[str] = []
    try:
        if not isinstance(plan, Mapping):
            raise ValueError("plan must be a JSON object")
        resources = _planned_resources(plan)
        mapping_values = _planned_mapping(resources)
        _require_mapping_identity(mapping_values, label="planned mapping")
        if mapping_values["enabled"] is not False:
            raise ValueError("planned mapping enabled must be false")
        targets = _planned_processing_targets(resources)
        if targets:
            raise ValueError(
                f"planned state must not include EventBridge SQS processing target {targets}"
            )
        raw_changes = plan.get("resource_changes")
        if raw_changes is None:
            raise ValueError("resource_changes is required")
        changes = _as_list(raw_changes, "resource_changes")
        creates = 0
        for index, item in enumerate(changes):
            entry = _as_object(item, f"resource_changes[{index}]")
            address = _resource_address(entry, f"resource_changes[{index}]")
            change = _as_object(entry.get("change"), f"resource_changes[{index}].change")
            actions = _actions(change, f"resource_changes[{index}].change")
            unknown = _after_unknown(change, f"resource_changes[{index}].change")
            if address.startswith(TARGET_ADDRESS_PREFIX):
                raise ValueError(
                    f"plan must not include EventBridge SQS processing target {address}"
                )
            if address == MAPPING_ADDRESS:
                if _is_unknown(unknown, "enabled") or _is_unknown(unknown, "uuid"):
                    raise ValueError("mapping enabled and uuid must be known")
                after = change.get("after")
                if after is not None:
                    after_values = _as_object(after, "mapping after")
                    _require_mapping_identity(after_values, label="mapping after")
                    if after_values["enabled"] is not False:
                        raise ValueError("mapping enabled must be false")
                if actions != ["no-op"]:
                    raise ValueError(f"correlation mapping must remain a no-op, got {actions!r}")
                continue
            if actions == ["no-op"]:
                continue
            if actions == ["read"]:
                if not address.startswith("data."):
                    raise ValueError(f"unexpected read of managed resource {address}")
                continue
            if actions == ["create"] and _allowed_investigator_create(address):
                creates += 1
                continue
            if address == COLLECTOR_ADDRESS and actions == ["update"]:
                _require_collector_package_only(
                    change,
                    expected_hash=collector_source_code_hash,
                    label="collector change",
                )
                continue
            raise ValueError(f"unexpected {actions!r} on {address}")
        if creates == 0:
            raise ValueError("plan creates no allowlisted investigator resources")
    except ValueError as exc:
        errors.append(str(exc))
    return (READY if not errors else REJECTED, errors)


def _load(path: Path) -> Mapping[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"unable to read plan JSON: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise SystemExit("plan JSON must be an object")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", required=True, help="terraform show -json output path")
    args = parser.parse_args()
    status, errors = classify(
        _load(Path(args.plan)),
        collector_source_code_hash=verified_collector_source_code_hash(),
    )
    print(status)
    for error in errors:
        print(error)
    return 0 if status == READY else 1


if __name__ == "__main__":
    raise SystemExit(main())
