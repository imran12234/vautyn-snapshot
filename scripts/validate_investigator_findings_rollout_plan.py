#!/usr/bin/env python3
"""Classify a review-only investigator findings API + UI rollout plan.

Allowed updates:
- aws_lambda_function.investigator[0] package hash for the verified ZIP
- aws_s3_object.investigator_ui["index.html"] update
- create of reviewed new hashed investigator UI assets

Rejected: destroys of previous hashed assets, config.js, IAM, Cognito,
API routes, collector, worker, queues, processing targets, landing-page
objects, unreviewed UI upload sources or S3 object settings, or any
other unexpected change.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_lambda import INVESTIGATOR_PROFILE, verify_artifact
from scripts.validate_correlation_mapping_plan import (  # noqa: E402
    EXPECTED_FUNCTION_ARN,
    EXPECTED_FUNCTION_NAME,
    MAPPING_ADDRESS,
    TARGET_ADDRESS_PREFIX,
)
from scripts.validate_investigator_hosting_plan import (  # noqa: E402
    COLLECTOR_ADDRESS,
    INVESTIGATOR_UI_OBJECT,
    _actions,
    _after_unknown,
    _as_list,
    _as_object,
    _deep_equal,
    _is_unknown,
    _load,
    _planned_mapping,
    _planned_processing_targets,
    _planned_resources,
    _require_mapping_identity,
    _resource_address,
    filebase64sha256,
)
from scripts.validate_investigator_ui_rollout_plan import RUNTIME_CONFIG  # noqa: E402
from scripts.validate_policy_worker_plan import (  # noqa: E402
    WORKER_ADDRESS,
    _environment_variables,
    expected_worker_environment,
)

READY = "investigator_findings_rollout"
REJECTED = "rejected"
INVESTIGATOR_ADDRESS = "aws_lambda_function.investigator[0]"
INDEX_KEY = "index.html"
EXPECTED_BUCKET = "vautyn-investigator-ui-30258319"
EXPECTED_REGION = "us-east-1"
EXPECTED_WORKER_HASH = "r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w="
TERRAFORM_DIR = ROOT / "infra"
# HashiCorp AWS provider 6.61.0 aws_s3_object arguments used by this repo.
# Optional+computed defaults may be unknown on create; they must stay known
# on index.html updates. Computed-only attributes may remain unknown.
UI_CONFIGURABLE_FIELDS = frozenset(
    {
        "acl",
        "bucket",
        "bucket_key_enabled",
        "cache_control",
        "checksum_algorithm",
        "content",
        "content_base64",
        "content_disposition",
        "content_encoding",
        "content_language",
        "content_type",
        "etag",
        "force_destroy",
        "key",
        "kms_key_id",
        "metadata",
        "object_lock_legal_hold_status",
        "object_lock_mode",
        "object_lock_retain_until_date",
        "override_provider",
        "region",
        "server_side_encryption",
        "source",
        "source_hash",
        "storage_class",
        "tags",
        "website_redirect",
    }
)
UI_COMPUTED_FIELDS = frozenset(
    {
        "arn",
        "checksum_crc32",
        "checksum_crc32c",
        "checksum_crc64nvme",
        "checksum_sha1",
        "checksum_sha256",
        "id",
        "tags_all",
        "version_id",
    }
)
UI_CREATE_OPTIONAL_UNKNOWN = frozenset(
    {
        "acl",
        "bucket_key_enabled",
        "kms_key_id",
        "server_side_encryption",
        "storage_class",
    }
)
UI_UPLOAD_ALTERNATES = ("content", "content_base64")
UI_REQUIRED_KNOWN = frozenset(
    {
        "bucket",
        "cache_control",
        "content_type",
        "etag",
        "key",
        "source",
    }
)
UI_EMPTY_FIELDS = frozenset(
    {
        "checksum_algorithm",
        "content",
        "content_base64",
        "content_disposition",
        "content_encoding",
        "content_language",
        "kms_key_id",
        "metadata",
        "object_lock_legal_hold_status",
        "object_lock_mode",
        "object_lock_retain_until_date",
        "override_provider",
        "source_hash",
        "tags",
        "tags_all",
        "website_redirect",
    }
)
UI_ALLOWED_ACL = frozenset({None, "private"})
UI_ALLOWED_ENCRYPTION = frozenset({None, "AES256"})
UI_ALLOWED_STORAGE_CLASS = frozenset({None, "STANDARD"})
FORBIDDEN_UI_KEYS = frozenset({"landing.html", "config.js"})
LANDING_PREFIX = "assets/landing-"
PRESERVED_UI_KEYS = frozenset(
    {
        "assets/index-B8h7oHod.css",
        "assets/index-BNTCm_9H.css",
        "assets/index-Bdf4ZWXx.js",
        "assets/index-CxHQewOu.js",
    }
)
UI_TYPES = {
    "html": "text/html",
    "js": "application/javascript",
    "css": "text/css",
    "json": "application/json",
    "svg": "image/svg+xml",
    "txt": "text/plain",
    "map": "application/json",
}
INVESTIGATOR_REQUIRED_FIELDS = frozenset(
    {
        "environment",
        "function_name",
        "handler",
        "reserved_concurrent_executions",
        "role",
        "runtime",
        "source_code_hash",
    }
)
INVESTIGATOR_STABLE_FIELDS = (
    "architectures",
    "description",
    "filename",
    "function_name",
    "handler",
    "memory_size",
    "reserved_concurrent_executions",
    "role",
    "runtime",
    "timeout",
)
INVESTIGATOR_COMPUTED_FIELDS = frozenset(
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
EXPECTED_INVESTIGATOR_ENV = {
    "VAUTYN_TABLE": "vautyn-spans",
    "VAUTYN_AWS_ACCOUNT": "623242866475",
    "VAUTYN_SESSION_STORE": "dynamodb",
    "VAUTYN_INVESTIGATOR_AUTH_MODE": "api_gateway_iam",
    "VAUTYN_INVESTIGATOR_API_ID": "4631vxc3yk",
    "VAUTYN_INVESTIGATOR_CALLER_ROLE_ARN": (
        "arn:aws:iam::623242866475:role/vautyn-investigator-role-tf"
    ),
    "VAUTYN_COLLECTOR_CALLER_ROLE_ARN": (
        "arn:aws:iam::623242866475:role/vautyn-agent-role-tf"
    ),
}


def verified_investigator_source_code_hash(root: Path | None = None) -> str:
    checkout = root or ROOT
    artifact = checkout / INVESTIGATOR_PROFILE.default_output_relative
    verify_artifact(checkout, artifact, INVESTIGATOR_PROFILE)
    return filebase64sha256(artifact)


def _ui_key(address: str) -> str:
    prefix = 'aws_s3_object.investigator_ui["'
    suffix = '"]'
    if not address.startswith(prefix) or not address.endswith(suffix):
        raise ValueError(f"not an investigator UI object: {address}")
    return address[len(prefix) : -len(suffix)]


def _content_type_for(key: str) -> str:
    suffix = key.rsplit(".", 1)[-1] if "." in key else ""
    return UI_TYPES.get(suffix, "application/octet-stream")


def _cache_control_for(key: str) -> str:
    if key == INDEX_KEY:
        return "no-store"
    return "public, max-age=31536000, immutable"


def _file_md5(path: Path) -> str:
    return hashlib.md5(path.read_bytes()).hexdigest()


def _is_unset(value: Any) -> bool:
    return value is None or value in ("", {}, [])


def _normalize_ui_value(values: Mapping[str, Any], field: str) -> Any:
    if field not in values:
        return None
    value = values[field]
    if field == "force_destroy" and value is None:
        return False
    if field in UI_EMPTY_FIELDS and _is_unset(value):
        return None
    if field == "acl" and _is_unset(value):
        return None
    if field == "bucket_key_enabled" and value is None:
        return False
    return value


def _concrete_value(
    after: Mapping[str, Any], unknown: Mapping[str, Any], field: str
) -> tuple[bool, Any]:
    """Return (is_known, value). A non-null after value wins over after_unknown."""
    if field in after and after[field] is not None:
        return True, after[field]
    if _is_unknown(unknown, field):
        return False, None
    return True, after.get(field)


def _resolve_terraform_path(raw: str, terraform_dir: Path) -> Path:
    path = Path(raw)
    if path.is_absolute():
        return path.resolve()
    return (terraform_dir / path).resolve()


def _reviewed_dist_file(dist: Path, key: str, *, label: str) -> Path:
    dist_root = dist.resolve()
    reviewed = (dist_root / key).resolve()
    if not reviewed.is_relative_to(dist_root):
        raise ValueError(f"{label} key {key!r} is outside the reviewed dist")
    if not reviewed.is_file():
        raise ValueError(f"{label} missing local file {reviewed}")
    return reviewed


def _require_reviewed_source(
    after: Mapping[str, Any],
    unknown: Mapping[str, Any],
    *,
    key: str,
    dist: Path,
    terraform_dir: Path,
    label: str,
) -> Path:
    known, source = _concrete_value(after, unknown, "source")
    if not known:
        raise ValueError(f"{label} source must be a known string")
    if not isinstance(source, str) or not source:
        raise ValueError(f"{label} source must be a known non-empty string")
    reviewed = _reviewed_dist_file(dist, key, label=label)
    resolved = _resolve_terraform_path(source, terraform_dir)
    dist_root = dist.resolve()
    if not resolved.is_relative_to(dist_root):
        raise ValueError(
            f"{label} source {source!r} is outside the reviewed dist"
        )
    if resolved != reviewed:
        raise ValueError(
            f"{label} source {source!r} does not resolve to the reviewed {key}"
        )
    if not resolved.is_file():
        raise ValueError(f"{label} source {source!r} is not a file")
    return resolved


def _require_no_alternate_upload(
    after: Mapping[str, Any], unknown: Mapping[str, Any], *, label: str
) -> None:
    for field in UI_UPLOAD_ALTERNATES:
        known, value = _concrete_value(after, unknown, field)
        if not known:
            raise ValueError(
                f"{label} field {field} must stay known and unset when source is required"
            )
        if not _is_unset(value):
            raise ValueError(
                f"{label} must not use {field} as an alternate upload input"
            )


def _require_known_configurable(
    after: Mapping[str, Any],
    unknown: Mapping[str, Any],
    field: str,
    *,
    allowed_unknown: frozenset[str],
    label: str,
) -> tuple[bool, Any]:
    known, value = _concrete_value(after, unknown, field)
    if known:
        return True, value
    if field in allowed_unknown:
        return False, None
    raise ValueError(f"{label} field {field} must stay known")


def _require_ui_configurable_value(
    field: str,
    value: Any,
    *,
    key: str,
    expected_bucket: str,
    expected_etag: str,
    label: str,
) -> None:
    if field == "key":
        if value != key:
            raise ValueError(f"{label} key {value!r} does not match {key}")
        return
    if field == "bucket":
        if value != expected_bucket:
            raise ValueError(f"{label} bucket must stay {expected_bucket}")
        return
    if field == "etag":
        if value != expected_etag:
            raise ValueError(
                f"{label} etag {value!r} does not match local md5 {expected_etag}"
            )
        return
    if field == "content_type":
        expected = _content_type_for(key)
        if value != expected:
            raise ValueError(
                f"{label} content_type {value!r} is not the reviewed type"
            )
        return
    if field == "cache_control":
        expected = _cache_control_for(key)
        if value != expected:
            raise ValueError(
                f"{label} cache_control {value!r} is not the reviewed setting"
            )
        return
    if field == "source":
        return
    if field == "region":
        if value not in {None, EXPECTED_REGION}:
            raise ValueError(f"{label} region {value!r} is not {EXPECTED_REGION}")
        return
    if field == "force_destroy":
        if value not in {None, False}:
            raise ValueError(f"{label} force_destroy must stay false")
        return
    if field == "acl":
        if value not in UI_ALLOWED_ACL and not _is_unset(value):
            raise ValueError(f"{label} acl {value!r} is not a reviewed setting")
        return
    if field == "server_side_encryption":
        if value not in UI_ALLOWED_ENCRYPTION:
            raise ValueError(
                f"{label} server_side_encryption {value!r} is not a reviewed setting"
            )
        return
    if field == "storage_class":
        if value not in UI_ALLOWED_STORAGE_CLASS:
            raise ValueError(
                f"{label} storage_class {value!r} is not a reviewed setting"
            )
        return
    if field == "bucket_key_enabled":
        if value not in {None, False}:
            raise ValueError(f"{label} bucket_key_enabled must stay false")
        return
    if field in UI_EMPTY_FIELDS:
        if not _is_unset(value):
            raise ValueError(
                f"{label} field {field} is not a reviewed setting: {value!r}"
            )
        return
    raise ValueError(f"{label} field {field} is not a reviewed configurable field")


def _require_planned_ui_agreement(
    after: Mapping[str, Any],
    unknown: Mapping[str, Any],
    planned: Mapping[str, Any],
    *,
    label: str,
) -> None:
    for field in sorted(UI_CONFIGURABLE_FIELDS):
        known, _value = _concrete_value(after, unknown, field)
        if not known:
            continue
        left = _normalize_ui_value(after, field)
        right = _normalize_ui_value(planned, field)
        if not _deep_equal(left, right):
            raise ValueError(
                f"{label} field {field} does not match planned values "
                f"({left!r} vs {right!r})"
            )


def _planned_resource(
    resources: Sequence[Mapping[str, Any]], address: str, *, label: str
) -> dict[str, Any]:
    matches = [item for item in resources if item.get("address") == address]
    if not matches:
        raise ValueError(f"planned state is missing {label}")
    if len(matches) != 1:
        raise ValueError(f"planned state has duplicate {label}")
    return _as_object(matches[0].get("values"), f"planned {label} values")


def _require_inactive_processing(resources: Sequence[Mapping[str, Any]]) -> None:
    mapping_values = _planned_mapping(resources)
    _require_mapping_identity(mapping_values, label="planned mapping")
    if mapping_values["enabled"] is not False:
        raise ValueError("planned mapping enabled must be false")
    targets = _planned_processing_targets(resources)
    if targets:
        raise ValueError(
            f"planned state must not include EventBridge SQS processing target {targets}"
        )


def _require_worker_unchanged(
    resources: Sequence[Mapping[str, Any]],
    *,
    expected_worker_hash: str,
) -> None:
    worker = _planned_resource(
        resources, WORKER_ADDRESS, label="correlation worker"
    )
    if worker.get("function_name") not in {EXPECTED_FUNCTION_NAME, EXPECTED_FUNCTION_ARN}:
        raise ValueError("planned worker function_name is not the correlation worker")
    if worker.get("source_code_hash") != expected_worker_hash:
        raise ValueError("planned worker source_code_hash must stay the deployed package")
    if worker.get("reserved_concurrent_executions") != -1:
        raise ValueError("planned worker reserved concurrency must stay demo_shared (-1)")
    environment = _environment_variables(worker, label="planned worker")
    if environment != expected_worker_environment():
        raise ValueError("planned worker environment must keep required policy mode")


def _require_investigator_package_only(
    change: Mapping[str, Any],
    *,
    expected_hash: str,
    label: str,
) -> None:
    before = _as_object(change.get("before"), f"{label}.before")
    after = _as_object(change.get("after"), f"{label}.after")
    unknown = _after_unknown(change, label)
    for field in INVESTIGATOR_REQUIRED_FIELDS:
        if _is_unknown(unknown, field):
            raise ValueError(f"{label} field {field} must stay known")
    if after.get("source_code_hash") != expected_hash:
        raise ValueError(
            f"{label} source_code_hash {after.get('source_code_hash')!r} "
            "does not match the verified investigator ZIP"
        )
    if before.get("source_code_hash") == expected_hash:
        raise ValueError(f"{label} does not change the investigator package")
    environment = _environment_variables(after, label=f"{label} after")
    if environment != EXPECTED_INVESTIGATOR_ENV:
        raise ValueError(f"{label} environment must stay the deployed investigator configuration")
    if _environment_variables(before, label=f"{label} before") != environment:
        raise ValueError(f"{label} environment must stay unchanged")
    comparable = (
        set(before) | set(after) | INVESTIGATOR_REQUIRED_FIELDS | set(INVESTIGATOR_STABLE_FIELDS)
    ) - INVESTIGATOR_COMPUTED_FIELDS - {"source_code_hash"}
    for field in sorted(comparable):
        if _is_unknown(unknown, field):
            raise ValueError(f"{label} field {field} must stay known and unchanged")
        if field not in before or field not in after:
            raise ValueError(f"{label} field {field} must stay unchanged")
        if not _deep_equal(before[field], after[field]):
            raise ValueError(
                f"{label} field {field} must stay unchanged "
                f"({before[field]!r} -> {after[field]!r})"
            )
    for key in unknown:
        if not _is_unknown(unknown, key):
            continue
        if key == "source_code_hash" or key in comparable:
            raise ValueError(f"{label} field {key} must stay known and unchanged")
        if key not in INVESTIGATOR_COMPUTED_FIELDS:
            raise ValueError(
                f"{label} after_unknown field {key} is not a computed deployment field"
            )


def _require_ui_object(
    change: Mapping[str, Any],
    *,
    key: str,
    dist: Path,
    expected_bucket: str,
    terraform_dir: Path,
    planned: Mapping[str, Any],
    actions: Sequence[str],
    label: str,
) -> None:
    if key in FORBIDDEN_UI_KEYS or key.startswith(LANDING_PREFIX):
        raise ValueError(f"plan must not manage landing or config object {key}")
    after = _as_object(change.get("after"), f"{label}.after")
    unknown = _after_unknown(change, label)
    creating = actions == ["create"]
    allowed_unknown = UI_COMPUTED_FIELDS | (
        UI_CREATE_OPTIONAL_UNKNOWN if creating else frozenset()
    )
    present_keys = set(after) | set(unknown)
    recognized = UI_CONFIGURABLE_FIELDS | UI_COMPUTED_FIELDS
    unexpected = sorted(present_keys - recognized)
    if unexpected:
        raise ValueError(
            f"{label} has unrecognized configurable field(s) {unexpected}"
        )
    _require_no_alternate_upload(after, unknown, label=label)
    source_path = _require_reviewed_source(
        after,
        unknown,
        key=key,
        dist=dist,
        terraform_dir=terraform_dir,
        label=label,
    )
    expected_etag = _file_md5(source_path)
    configurable_to_check = (
        present_keys | UI_REQUIRED_KNOWN | set(UI_UPLOAD_ALTERNATES)
    ) & UI_CONFIGURABLE_FIELDS
    for field in sorted(configurable_to_check):
        known, value = _require_known_configurable(
            after,
            unknown,
            field,
            allowed_unknown=allowed_unknown,
            label=label,
        )
        if not known:
            continue
        _require_ui_configurable_value(
            field,
            value,
            key=key,
            expected_bucket=expected_bucket,
            expected_etag=expected_etag,
            label=label,
        )
    for field in sorted(present_keys & UI_COMPUTED_FIELDS):
        known, value = _concrete_value(after, unknown, field)
        if not known:
            continue
        if field in UI_EMPTY_FIELDS and not _is_unset(value):
            raise ValueError(
                f"{label} field {field} is not a reviewed setting: {value!r}"
            )
    unknown_keys = [field for field in unknown if _is_unknown(unknown, field)]
    for field in sorted(unknown_keys):
        if field in after and after[field] is not None:
            continue
        if field not in allowed_unknown:
            raise ValueError(
                f"{label} field {field} must stay known; unknown values are not reviewed"
            )
    _require_planned_ui_agreement(after, unknown, planned, label=label)


def classify(
    plan: Mapping[str, Any],
    *,
    expected_investigator_hash: str,
    dist: Path,
    preserved_keys: frozenset[str] = PRESERVED_UI_KEYS,
    expected_bucket: str = EXPECTED_BUCKET,
    expected_worker_hash: str = EXPECTED_WORKER_HASH,
    terraform_dir: Path | None = None,
) -> tuple[str, list[str]]:
    errors: list[str] = []
    try:
        if not isinstance(plan, Mapping):
            raise ValueError("plan must be a JSON object")
        resources = _planned_resources(plan)
        terraform_workdir = terraform_dir or TERRAFORM_DIR
        _require_inactive_processing(resources)
        _require_worker_unchanged(
            resources, expected_worker_hash=expected_worker_hash
        )
        raw_changes = plan.get("resource_changes")
        if raw_changes is None:
            raise ValueError("resource_changes is required")
        lambda_updates = 0
        index_updates = 0
        ui_creates = 0
        seen_preserved: set[str] = set()
        planned_ui_keys = {
            _ui_key(item["address"])
            for item in resources
            if isinstance(item.get("address"), str)
            and INVESTIGATOR_UI_OBJECT.fullmatch(item["address"])
        }
        missing_preserved = preserved_keys - planned_ui_keys
        if missing_preserved:
            raise ValueError(
                f"planned state dropped previous hashed UI assets {sorted(missing_preserved)}"
            )
        for index, item in enumerate(_as_list(raw_changes, "resource_changes")):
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
            if actions == ["read"]:
                if not address.startswith("data."):
                    raise ValueError(f"unexpected read of managed resource {address}")
                continue
            if actions == ["no-op"]:
                if INVESTIGATOR_UI_OBJECT.fullmatch(address):
                    seen_preserved.add(_ui_key(address))
                continue
            if "delete" in actions:
                raise ValueError(
                    f"refusing destroy of {address}; keep previous hashed UI assets"
                )
            if address == COLLECTOR_ADDRESS:
                raise ValueError("collector must remain unchanged")
            if address == WORKER_ADDRESS:
                raise ValueError("correlation worker must remain unchanged")
            if address == RUNTIME_CONFIG:
                raise ValueError("investigator runtime config.js must remain unchanged")
            if address == INVESTIGATOR_ADDRESS:
                if actions != ["update"]:
                    raise ValueError(f"investigator Lambda must update in place, got {actions!r}")
                _require_investigator_package_only(
                    change,
                    expected_hash=expected_investigator_hash,
                    label="investigator change",
                )
                lambda_updates += 1
                continue
            if INVESTIGATOR_UI_OBJECT.fullmatch(address):
                key = _ui_key(address)
                if key in FORBIDDEN_UI_KEYS or key.startswith(LANDING_PREFIX):
                    raise ValueError(
                        f"plan must not manage landing or config object {key}"
                    )
                if key in preserved_keys:
                    raise ValueError(
                        f"previous hashed UI asset {key} must remain a no-op, got {actions!r}"
                    )
                _require_ui_object(
                    change,
                    key=key,
                    dist=dist,
                    expected_bucket=expected_bucket,
                    terraform_dir=terraform_workdir,
                    planned=_planned_resource(
                        resources, address, label=f"planned UI {key}"
                    ),
                    actions=actions,
                    label=f"UI {key}",
                )
                if key == INDEX_KEY and actions == ["update"]:
                    index_updates += 1
                    continue
                if key != INDEX_KEY and actions == ["create"]:
                    ui_creates += 1
                    continue
                raise ValueError(f"unexpected {actions!r} on {address}")
            raise ValueError(f"unexpected {actions!r} on {address}")
        if lambda_updates != 1:
            raise ValueError("plan must update the investigator Lambda package once")
        if index_updates != 1:
            raise ValueError("plan must update investigator index.html once")
        if ui_creates == 0:
            raise ValueError("plan does not create any new hashed investigator UI assets")
        missing_noops = preserved_keys - seen_preserved
        if missing_noops:
            raise ValueError(
                f"previous hashed UI assets must remain no-op {sorted(missing_noops)}"
            )
    except ValueError as exc:
        errors.append(str(exc))
    return (READY if not errors else REJECTED, errors)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", required=True, help="terraform show -json output path")
    parser.add_argument(
        "--dist",
        default=str(ROOT / "web" / "dist"),
        help="local investigator UI dist directory used for source and etag checks",
    )
    args = parser.parse_args()
    status, errors = classify(
        _load(Path(args.plan)),
        expected_investigator_hash=verified_investigator_source_code_hash(),
        dist=Path(args.dist),
    )
    print(status)
    for error in errors:
        print(error)
    return 0 if status == READY else 1


if __name__ == "__main__":
    raise SystemExit(main())
