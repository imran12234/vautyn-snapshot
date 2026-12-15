#!/usr/bin/env python3
"""Classify a review-only policy-enabled worker plan that stays inactive.

Allowed updates are limited to the existing correlation worker package,
required policy environment fields, and a reviewed IAM policy change only
when that exact permission change is supplied. The plan must not enable
the SQS mapping or create an EventBridge correlation-queue target.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_lambda import (
    DEFAULT_OPERATOR_BOUNDARY_RELATIVE,
    WORKER_PROFILE,
    verify_artifact,
)
from scripts.validate_correlation_mapping_plan import (
    EXPECTED_FUNCTION_ARN,
    EXPECTED_FUNCTION_NAME,
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    MAPPING_UUID,
    TARGET_ADDRESS_PREFIX,
    PlanValidationError,
)

WORKER_ADDRESS = "aws_lambda_function.correlation_worker"
IAM_ADDRESS = "aws_iam_role_policy.correlation_worker"
READY = "policy_worker_ready"
PACKAGE_ONLY_READY = "policy_worker_package_only_ready"
ALREADY_DEPLOYED = "already_deployed"
OPERATOR_BOUNDARY = ROOT / DEFAULT_OPERATOR_BOUNDARY_RELATIVE
DEPLOYED_BOUNDARY_PATH = "/var/task/boundaries/vautyn-iam-001.json"
EXPECTED_POLICY_MODE = "required"
EXPECTED_ROLE_ARN = (
    "arn:aws:iam::623242866475:role/vautyn-correlation-worker-tf"
)
EXPECTED_TABLE = "vautyn-spans"
EXPECTED_RUNTIME = "python3.12"
EXPECTED_HANDLER = "vautyn.worker.lambda_handler"
EXPECTED_RESERVED_CONCURRENCY = -1
EXPECTED_TIMEOUT = 30
EXPECTED_MEMORY = 256
PACKAGE_ONLY_VARIABLES = {
    "attribution_acceptance_enabled": True,
    "attribution_case_b_enabled": True,
    "collector_ingress_enabled": True,
    "investigator_hosting_enabled": True,
    "correlation_pipeline_enabled": False,
    "correlation_mapping_only_enabled": False,
    "correlation_concurrency_mode": "demo_shared",
    "correlation_policy_processing": "required",
    "correlation_boundary_path": DEPLOYED_BOUNDARY_PATH,
}
WORKER_REQUIRED_KNOWN = (
    "architectures",
    "environment",
    "function_name",
    "handler",
    "memory_size",
    "reserved_concurrent_executions",
    "role",
    "runtime",
    "source_code_hash",
    "timeout",
)
WORKER_STABLE_FIELDS = (
    "architectures",
    "description",
    "function_name",
    "handler",
    "memory_size",
    "reserved_concurrent_executions",
    "role",
    "runtime",
    "timeout",
)
WORKER_COMPUTED_FIELDS = frozenset(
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


def verified_worker_source_code_hash(
    root: Path | None = None,
    *,
    boundary: Path | None = None,
) -> str:
    checkout = root or ROOT
    artifact = checkout / WORKER_PROFILE.default_output_relative
    reviewed = boundary or checkout / DEFAULT_OPERATOR_BOUNDARY_RELATIVE
    verify_artifact(checkout, artifact, WORKER_PROFILE, boundary=reviewed)
    return filebase64sha256(artifact)


def expected_worker_environment() -> dict[str, str]:
    return {
        "VAUTYN_TABLE": EXPECTED_TABLE,
        "VAUTYN_CORRELATION_QUEUE_ARN": EXPECTED_QUEUE_ARN,
        "VAUTYN_POLICY_PROCESSING": EXPECTED_POLICY_MODE,
        "VAUTYN_BOUNDARY_PATH": DEPLOYED_BOUNDARY_PATH,
    }


def _as_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise PlanValidationError(f"{label} must be an object")
    return dict(value)


def _as_list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise PlanValidationError(f"{label} must be a list")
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
        raise PlanValidationError(f"{label} address must be a non-empty string")
    return address


def _actions(change: Mapping[str, Any], label: str) -> list[str]:
    raw = change.get("actions")
    if not isinstance(raw, list) or not raw or not all(isinstance(item, str) for item in raw):
        raise PlanValidationError(f"{label} actions must be a non-empty string list")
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


def _require_mapping_identity(values: Mapping[str, Any], *, label: str) -> None:
    missing = [field for field in MAPPING_REQUIRED_KNOWN if field not in values]
    if missing:
        raise PlanValidationError(f"{label} is missing required fields {missing}")
    enabled = values.get("enabled")
    if not isinstance(enabled, bool):
        raise PlanValidationError(f"{label} enabled must be a boolean")
    if values.get("uuid") != MAPPING_UUID:
        raise PlanValidationError(
            f"{label} has unexpected mapping uuid {values.get('uuid')!r}"
        )
    identity = values.get("id")
    if identity not in {None, MAPPING_UUID}:
        raise PlanValidationError(f"{label} has unexpected mapping id {identity!r}")
    if values.get("event_source_arn") != EXPECTED_QUEUE_ARN:
        raise PlanValidationError(
            f"{label} has unexpected event_source_arn {values.get('event_source_arn')!r}"
        )
    if not _function_identity_ok(values.get("function_name")):
        raise PlanValidationError(
            f"{label} has unexpected function_name {values.get('function_name')!r}"
        )


def _planned_resource(
    resources: Sequence[Mapping[str, Any]],
    address: str,
    *,
    label: str,
) -> dict[str, Any]:
    matches = [item for item in resources if item.get("address") == address]
    if not matches:
        raise PlanValidationError(f"planned state is missing {label}")
    if len(matches) != 1:
        raise PlanValidationError(f"planned state has duplicate {label} resources")
    return _as_object(matches[0].get("values"), f"planned {label} values")


def _planned_processing_targets(resources: Sequence[Mapping[str, Any]]) -> list[str]:
    return [
        _resource_address(item, "planned resource")
        for item in resources
        if str(item.get("address") or "").startswith(TARGET_ADDRESS_PREFIX)
    ]


def _require_inactive_processing(resources: Sequence[Mapping[str, Any]]) -> None:
    mapping = _planned_resource(resources, MAPPING_ADDRESS, label="correlation mapping")
    _require_mapping_identity(mapping, label="planned mapping")
    if mapping["enabled"] is not False:
        raise PlanValidationError("planned mapping enabled must be false")
    targets = _planned_processing_targets(resources)
    if targets:
        raise PlanValidationError(
            f"planned state must not include EventBridge SQS processing target {targets}"
        )


def _require_worker_configuration(
    values: Mapping[str, Any],
    *,
    label: str,
    expected_hash: str,
) -> None:
    missing = [field for field in WORKER_REQUIRED_KNOWN if field not in values]
    if missing:
        raise PlanValidationError(f"{label} is missing required fields {missing}")
    if values.get("function_name") != EXPECTED_FUNCTION_NAME:
        raise PlanValidationError(
            f"{label} function_name must be {EXPECTED_FUNCTION_NAME}"
        )
    if values.get("handler") != EXPECTED_HANDLER:
        raise PlanValidationError(f"{label} handler must stay {EXPECTED_HANDLER}")
    if values.get("runtime") != EXPECTED_RUNTIME:
        raise PlanValidationError(f"{label} runtime must stay {EXPECTED_RUNTIME}")
    if values.get("role") != EXPECTED_ROLE_ARN:
        raise PlanValidationError(f"{label} role must stay {EXPECTED_ROLE_ARN}")
    if values.get("reserved_concurrent_executions") != EXPECTED_RESERVED_CONCURRENCY:
        raise PlanValidationError(
            f"{label} reserved concurrency must stay {EXPECTED_RESERVED_CONCURRENCY}"
        )
    if values.get("timeout") != EXPECTED_TIMEOUT:
        raise PlanValidationError(f"{label} timeout must stay {EXPECTED_TIMEOUT}")
    if values.get("memory_size") != EXPECTED_MEMORY:
        raise PlanValidationError(f"{label} memory_size must stay {EXPECTED_MEMORY}")
    architectures = values.get("architectures")
    if architectures not in (["x86_64"], ("x86_64",)):
        raise PlanValidationError(f"{label} architectures must stay [\"x86_64\"]")
    if values.get("source_code_hash") != expected_hash:
        raise PlanValidationError(
            f"{label} source_code_hash does not match the verified deployment artifact"
        )
    environment = _environment_variables(values, label=label)
    if environment != expected_worker_environment():
        raise PlanValidationError(
            f"{label} environment does not match the reviewed policy-worker configuration"
        )


def _require_known_worker_fields(
    change: Mapping[str, Any],
    *,
    label: str,
) -> None:
    unknown = _after_unknown(change, label)
    for field in WORKER_REQUIRED_KNOWN:
        if _is_unknown(unknown, field):
            raise PlanValidationError(
                f"{label} field {field} must stay known and is safety-critical"
            )
    for field in unknown:
        if not _is_unknown(unknown, field):
            continue
        if field in WORKER_REQUIRED_KNOWN or field in WORKER_STABLE_FIELDS:
            raise PlanValidationError(
                f"{label} field {field} must stay known and unchanged"
            )
        if field not in WORKER_COMPUTED_FIELDS and field != "source_code_hash":
            raise PlanValidationError(
                f"{label} after_unknown field {field} is not a computed deployment field"
            )


def _require_stable_worker_fields(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    label: str,
) -> None:
    for field in WORKER_STABLE_FIELDS:
        if field not in before or field not in after:
            raise PlanValidationError(f"{label} field {field} must stay unchanged")
        if not _deep_equal(before[field], after[field]):
            raise PlanValidationError(
                f"{label} field {field} must stay unchanged "
                f"({before[field]!r} -> {after[field]!r})"
            )


def _require_package_only_worker_change(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    expected_hash: str,
) -> None:
    """Require an already-policy-enabled worker with only new package bytes."""
    old_hash = before.get("source_code_hash")
    if not isinstance(old_hash, str) or not old_hash or old_hash == expected_hash:
        raise PlanValidationError("package-only update requires a different prior hash")
    _require_worker_configuration(before, label="worker before", expected_hash=old_hash)
    comparable = (set(before) | set(after)) - WORKER_COMPUTED_FIELDS - {"source_code_hash"}
    for field in comparable:
        if field not in before or field not in after or not _deep_equal(before[field], after[field]):
            raise PlanValidationError(f"package-only worker field {field} must stay unchanged")


def _require_package_only_variables(plan: Mapping[str, Any]) -> None:
    variables = _as_object(plan.get("variables"), "package-only plan variables")
    for name, expected in PACKAGE_ONLY_VARIABLES.items():
        entry = _as_object(variables.get(name), f"variable {name}")
        actual = entry.get("value")
        if isinstance(expected, bool):
            accepted = (expected, str(expected).lower())
        else:
            accepted = (expected,)
        if actual not in accepted:
            raise PlanValidationError(f"package-only variable {name} must remain {expected!r}")


def _require_package_only_outputs(plan: Mapping[str, Any]) -> None:
    outputs = _as_object(plan.get("output_changes"), "package-only output_changes")
    for name, entry in outputs.items():
        change = _as_object(entry, f"output_changes.{name}")
        if _actions(change, f"output_changes.{name}") != ["no-op"]:
            raise PlanValidationError(f"package-only output {name} must stay unchanged")


def _normalize_iam_policy(value: Any, *, label: str) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            loaded = json.loads(value)
        except json.JSONDecodeError as exc:
            raise PlanValidationError(f"{label} policy is not valid JSON") from exc
    elif isinstance(value, Mapping):
        loaded = dict(value)
    else:
        raise PlanValidationError(f"{label} policy must be a JSON object or string")
    if not isinstance(loaded, Mapping):
        raise PlanValidationError(f"{label} policy must be a JSON object")
    return json.loads(json.dumps(loaded, sort_keys=True))


def _require_iam_policy_change(
    change: Mapping[str, Any],
    *,
    expected_policy: Mapping[str, Any],
    label: str,
) -> None:
    unknown = _after_unknown(change, label)
    if _is_unknown(unknown, "policy"):
        raise PlanValidationError(f"{label} policy must stay known")
    after = _as_object(change.get("after"), f"{label}.after")
    actual = _normalize_iam_policy(after.get("policy"), label=f"{label} after")
    expected = _normalize_iam_policy(expected_policy, label=f"{label} expected")
    if actual != expected:
        raise PlanValidationError(
            f"{label} policy does not match the reviewed permission change"
        )


def classify_policy_worker_plan(
    plan: Mapping[str, Any],
    *,
    expected_source_code_hash: str,
    expected_iam_policy: Mapping[str, Any] | None = None,
    package_only: bool = False,
) -> str:
    if not isinstance(plan, Mapping):
        raise PlanValidationError("plan must be a JSON object")
    if "resource_changes" not in plan:
        raise PlanValidationError("resource_changes is required")
    if package_only:
        _require_package_only_variables(plan)
        _require_package_only_outputs(plan)
    resources = _planned_resources(plan)
    _require_inactive_processing(resources)
    worker = _planned_resource(resources, WORKER_ADDRESS, label="correlation worker")
    _require_worker_configuration(
        worker,
        label="planned worker",
        expected_hash=expected_source_code_hash,
    )

    effective: list[dict[str, Any]] = []
    for index, item in enumerate(_as_list(plan.get("resource_changes"), "resource_changes")):
        entry = _as_object(item, f"resource_changes[{index}]")
        address = _resource_address(entry, f"resource_changes[{index}]")
        change = _as_object(entry.get("change"), f"resource_changes[{index}].change")
        actions = _actions(change, f"resource_changes[{index}].change")
        unknown = _after_unknown(change, f"resource_changes[{index}].change")
        if address.startswith(TARGET_ADDRESS_PREFIX):
            raise PlanValidationError(
                f"plan must not include EventBridge SQS processing target {address}"
            )
        if address == MAPPING_ADDRESS:
            if _is_unknown(unknown, "enabled") or _is_unknown(unknown, "uuid"):
                raise PlanValidationError("mapping enabled and uuid must be known")
            after = change.get("after")
            if after is not None:
                after_values = _as_object(after, "mapping after")
                _require_mapping_identity(after_values, label="mapping after")
                if after_values["enabled"] is not False:
                    raise PlanValidationError("mapping enabled must be false")
            if actions != ["no-op"]:
                raise PlanValidationError(
                    f"correlation mapping must remain a no-op, got {actions!r}"
                )
            continue
        if actions == ["read"]:
            if not address.startswith("data."):
                raise PlanValidationError(f"unexpected read of managed resource {address}")
            continue
        if actions == ["no-op"]:
            continue
        if "delete" in actions or "create" in actions:
            raise PlanValidationError(
                f"plan must not create, replace, or destroy {address}, got {actions!r}"
            )
        if actions != ["update"]:
            raise PlanValidationError(f"unexpected {actions!r} on {address}")
        if address == WORKER_ADDRESS:
            _require_known_worker_fields(change, label="worker change")
            before = _as_object(change.get("before"), "worker before")
            after = _as_object(change.get("after"), "worker after")
            _require_stable_worker_fields(before, after, label="worker change")
            _require_worker_configuration(
                after,
                label="worker after",
                expected_hash=expected_source_code_hash,
            )
            if package_only:
                _require_package_only_worker_change(
                    before, after, expected_hash=expected_source_code_hash
                )
            effective.append(entry)
            continue
        if address == IAM_ADDRESS:
            if package_only:
                raise PlanValidationError("package-only plan must not update IAM")
            if expected_iam_policy is None:
                raise PlanValidationError(
                    "worker IAM policy must remain unchanged; no reviewed permission change was supplied"
                )
            _require_iam_policy_change(
                change,
                expected_policy=expected_iam_policy,
                label="worker IAM change",
            )
            effective.append(entry)
            continue
        raise PlanValidationError(f"unexpected {actions!r} on {address}")

    if not effective:
        if package_only:
            raise PlanValidationError("package-only plan must update the correlation worker")
        return ALREADY_DEPLOYED
    if package_only and (len(effective) != 1 or effective[0].get("address") != WORKER_ADDRESS):
        raise PlanValidationError("package-only plan must contain exactly one worker update")
    addresses = {item.get("address") for item in effective}
    allowed = {WORKER_ADDRESS}
    if expected_iam_policy is not None:
        allowed.add(IAM_ADDRESS)
    if addresses - allowed:
        raise PlanValidationError(f"unexpected resource updates {sorted(addresses)}")
    if WORKER_ADDRESS not in addresses and expected_iam_policy is None:
        raise PlanValidationError("plan does not update the correlation worker")
    return PACKAGE_ONLY_READY if package_only else READY


def _load_plan(path: Path) -> dict[str, Any]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PlanValidationError(f"unable to read plan JSON: {exc}") from exc
    if not isinstance(loaded, dict):
        raise PlanValidationError("plan JSON must be an object")
    return loaded


def _load_iam_policy(path: Path) -> dict[str, Any]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PlanValidationError(f"unable to read expected IAM policy: {exc}") from exc
    if not isinstance(loaded, dict):
        raise PlanValidationError("expected IAM policy must be an object")
    return loaded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, help="terraform show -json output path")
    parser.add_argument(
        "--boundary",
        type=Path,
        default=OPERATOR_BOUNDARY,
        help="reviewed operator boundary used to verify the local worker ZIP",
    )
    parser.add_argument(
        "--expect-iam-policy",
        type=Path,
        default=None,
        help="optional reviewed IAM policy JSON; omit when no IAM change is expected",
    )
    parser.add_argument(
        "--package-only",
        action="store_true",
        help="require an already-required-policy worker with only its package hash updated",
    )
    args = parser.parse_args(argv)
    try:
        expected_hash = verified_worker_source_code_hash(boundary=args.boundary)
        expected_iam = (
            _load_iam_policy(args.expect_iam_policy)
            if args.expect_iam_policy is not None
            else None
        )
        actual = classify_policy_worker_plan(
            _load_plan(Path(args.plan)),
            expected_source_code_hash=expected_hash,
            expected_iam_policy=expected_iam,
            package_only=args.package_only,
        )
    except PlanValidationError as exc:
        print(f"policy worker plan rejected: {exc}", file=sys.stderr)
        return 1
    print(actual)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
