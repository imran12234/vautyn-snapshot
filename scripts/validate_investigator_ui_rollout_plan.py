#!/usr/bin/env python3
"""Classify a review-only investigator frontend S3 rollout plan.

Allowed: create or update aws_s3_object.investigator_ui entries.
Rejected: destroys, Lambda, IAM, Cognito, API, queues, processing,
evidence, collector, or config.js changes.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validate_investigator_hosting_plan import (  # noqa: E402
    COLLECTOR_ADDRESS,
    INVESTIGATOR_UI_OBJECT,
    MAPPING_ADDRESS,
    TARGET_ADDRESS_PREFIX,
    _actions,
    _as_list,
    _as_object,
    _load,
    _planned_mapping,
    _planned_processing_targets,
    _planned_resources,
    _require_mapping_identity,
    _resource_address,
)

READY = "investigator_ui_rollout"
REJECTED = "rejected"
RUNTIME_CONFIG = "aws_s3_object.investigator_runtime_config[0]"


def classify(plan: Mapping[str, Any]) -> tuple[str, list[str]]:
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
        ui_changes = 0
        for index, item in enumerate(_as_list(raw_changes, "resource_changes")):
            entry = _as_object(item, f"resource_changes[{index}]")
            address = _resource_address(entry, f"resource_changes[{index}]")
            change = _as_object(entry.get("change"), f"resource_changes[{index}].change")
            actions = _actions(change, f"resource_changes[{index}].change")
            if address.startswith(TARGET_ADDRESS_PREFIX):
                raise ValueError(
                    f"plan must not include EventBridge SQS processing target {address}"
                )
            if address == MAPPING_ADDRESS:
                if actions != ["no-op"]:
                    raise ValueError(f"correlation mapping must remain a no-op, got {actions!r}")
                continue
            if actions == ["no-op"] or actions == ["read"]:
                continue
            if address == COLLECTOR_ADDRESS:
                raise ValueError("collector must remain unchanged")
            if address == RUNTIME_CONFIG:
                raise ValueError("investigator runtime config.js must remain unchanged")
            if "delete" in actions or actions == ["delete"]:
                raise ValueError(
                    f"refusing destroy of {address}; keep previous hashed UI assets"
                )
            if INVESTIGATOR_UI_OBJECT.fullmatch(address) and actions in (
                ["create"],
                ["update"],
            ):
                ui_changes += 1
                continue
            raise ValueError(f"unexpected {actions!r} on {address}")
        if ui_changes == 0:
            raise ValueError("plan does not change any investigator UI objects")
    except ValueError as exc:
        errors.append(str(exc))
    return (READY if not errors else REJECTED, errors)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", required=True, help="terraform show -json output path")
    args = parser.parse_args()
    status, errors = classify(_load(Path(args.plan)))
    print(status)
    for error in errors:
        print(error)
    return 0 if status == READY else 1


if __name__ == "__main__":
    raise SystemExit(main())
