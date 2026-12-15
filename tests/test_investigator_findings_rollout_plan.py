from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from scripts.validate_correlation_mapping_plan import (
    EXPECTED_FUNCTION_NAME,
    EXPECTED_QUEUE_ARN,
    MAPPING_ADDRESS,
    MAPPING_UUID,
    TARGET_ADDRESS_PREFIX,
)
from scripts.validate_investigator_findings_rollout_plan import (
    EXPECTED_BUCKET,
    EXPECTED_INVESTIGATOR_ENV,
    EXPECTED_WORKER_HASH,
    INDEX_KEY,
    INVESTIGATOR_ADDRESS,
    PRESERVED_UI_KEYS,
    READY,
    REJECTED,
    TERRAFORM_DIR,
    classify,
    verified_investigator_source_code_hash,
)
from scripts.validate_investigator_ui_rollout_plan import RUNTIME_CONFIG
from scripts.validate_policy_worker_plan import WORKER_ADDRESS, expected_worker_environment

ROOT = Path(__file__).resolve().parents[1]
SAVED_PLAN_JSON = (
    ROOT / "build/terraform/alpha01-part5-3-investigator-findings-20260916.json"
)
NEW_JS = "assets/investigator-ETc5TxCX.js"
NEW_CSS = "assets/investigator-DCpLJ32X.css"
NEW_CLIENT = "assets/client-BW4HFQ8H.js"
OLD_HASH = "SpH+6KsCVQcYSOtdVZoa7ldV8FeH+U1pzYL1vGqS7N4="
NEW_HASH = "7wxnPfwzhb+3lNc3fX7/kjAtWB+giz2UwSE7Hi6IPVE="
CREATE_UNKNOWN = {
    "acl": True,
    "arn": True,
    "bucket_key_enabled": True,
    "checksum_crc32": True,
    "checksum_crc32c": True,
    "checksum_crc64nvme": True,
    "checksum_sha1": True,
    "checksum_sha256": True,
    "id": True,
    "kms_key_id": True,
    "server_side_encryption": True,
    "storage_class": True,
    "tags_all": True,
    "version_id": True,
}


def _mapping_values() -> dict[str, Any]:
    return {
        "enabled": False,
        "uuid": MAPPING_UUID,
        "id": MAPPING_UUID,
        "event_source_arn": EXPECTED_QUEUE_ARN,
        "function_name": EXPECTED_FUNCTION_NAME,
    }


def _worker_values() -> dict[str, Any]:
    return {
        "function_name": EXPECTED_FUNCTION_NAME,
        "source_code_hash": EXPECTED_WORKER_HASH,
        "reserved_concurrent_executions": -1,
        "environment": {"variables": expected_worker_environment()},
    }


def _investigator_values(source_code_hash: str) -> dict[str, Any]:
    return {
        "architectures": ["x86_64"],
        "description": "Vautyn FastAPI investigator session reads",
        "filename": "./../build/lambda/vautyn-investigator.zip",
        "function_name": "vautyn-investigator",
        "handler": "vautyn.investigator_handler.handler",
        "memory_size": 512,
        "reserved_concurrent_executions": -1,
        "role": "arn:aws:iam::623242866475:role/vautyn-investigator-tf",
        "runtime": "python3.12",
        "timeout": 30,
        "source_code_hash": source_code_hash,
        "environment": {"variables": dict(EXPECTED_INVESTIGATOR_ENV)},
    }


def _ui_values(key: str, etag: str, *, update: bool = False) -> dict[str, Any]:
    suffix = key.rsplit(".", 1)[-1]
    content_type = {
        "html": "text/html",
        "js": "application/javascript",
        "css": "text/css",
    }[suffix]
    empty = "" if update else None
    values: dict[str, Any] = {
        "key": key,
        "etag": etag,
        "content_type": content_type,
        "cache_control": "no-store" if key == INDEX_KEY else "public, max-age=31536000, immutable",
        "bucket": EXPECTED_BUCKET,
        "source": f"./../web/dist/{key}",
        "content": None,
        "content_base64": None,
        "checksum_algorithm": None,
        "source_hash": None,
        "force_destroy": False,
        "content_disposition": empty,
        "content_encoding": empty,
        "content_language": empty,
        "metadata": {} if update else None,
        "tags": {} if update else None,
        "website_redirect": empty,
        "object_lock_legal_hold_status": empty,
        "object_lock_mode": empty,
        "object_lock_retain_until_date": empty,
        "override_provider": [],
        "region": "us-east-1",
    }
    if update:
        values.update(
            {
                "acl": None,
                "bucket_key_enabled": False,
                "kms_key_id": None,
                "server_side_encryption": "AES256",
                "storage_class": "STANDARD",
                "tags_all": {},
            }
        )
    return values


def _change(address: str, actions: list[str], **change: Any) -> dict[str, Any]:
    payload = {"actions": actions}
    payload.update(change)
    return {"address": address, "change": payload}


def _ui_address(key: str) -> str:
    return f'aws_s3_object.investigator_ui["{key}"]'


def _write(dist: Path, key: str, body: bytes) -> str:
    path = dist / key
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    return hashlib.md5(body).hexdigest()


def _ready(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    terraform_dir = tmp_path / "infra"
    terraform_dir.mkdir()
    dist = tmp_path / "web" / "dist"
    etags = {
        INDEX_KEY: _write(dist, INDEX_KEY, b"<html>new</html>"),
        NEW_JS: _write(dist, NEW_JS, b"js-new"),
        NEW_CSS: _write(dist, NEW_CSS, b"css-new"),
        NEW_CLIENT: _write(dist, NEW_CLIENT, b"client-new"),
    }
    for key in PRESERVED_UI_KEYS:
        etags[key] = _write(dist, key, f"old-{key}".encode())
    return terraform_dir, dist, etags


def _plan(dist: Path, etags: dict[str, str], extra_changes: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    ui_keys = [INDEX_KEY, NEW_JS, NEW_CSS, NEW_CLIENT, *sorted(PRESERVED_UI_KEYS)]
    resources = [
        {"address": MAPPING_ADDRESS, "values": _mapping_values()},
        {"address": WORKER_ADDRESS, "values": _worker_values()},
        {"address": INVESTIGATOR_ADDRESS, "values": _investigator_values(NEW_HASH)},
    ]
    for key in ui_keys:
        resources.append(
            {
                "address": _ui_address(key),
                "values": _ui_values(key, etags[key], update=key == INDEX_KEY),
            }
        )
    changes = [
        _change(MAPPING_ADDRESS, ["no-op"], after=_mapping_values(), after_unknown={}),
        _change(WORKER_ADDRESS, ["no-op"]),
        _change("aws_lambda_function.collector", ["no-op"]),
        _change(RUNTIME_CONFIG, ["no-op"]),
        _change(
            INVESTIGATOR_ADDRESS,
            ["update"],
            before=_investigator_values(OLD_HASH),
            after=_investigator_values(NEW_HASH),
            after_unknown={"code_sha256": True, "last_modified": True, "version": True},
        ),
        _change(
            _ui_address(INDEX_KEY),
            ["update"],
            after=_ui_values(INDEX_KEY, etags[INDEX_KEY], update=True),
            after_unknown={"version_id": True},
        ),
        _change(
            _ui_address(NEW_JS),
            ["create"],
            after=_ui_values(NEW_JS, etags[NEW_JS]),
            after_unknown=dict(CREATE_UNKNOWN),
        ),
        _change(
            _ui_address(NEW_CSS),
            ["create"],
            after=_ui_values(NEW_CSS, etags[NEW_CSS]),
            after_unknown=dict(CREATE_UNKNOWN),
        ),
        _change(
            _ui_address(NEW_CLIENT),
            ["create"],
            after=_ui_values(NEW_CLIENT, etags[NEW_CLIENT]),
            after_unknown=dict(CREATE_UNKNOWN),
        ),
    ]
    for key in sorted(PRESERVED_UI_KEYS):
        changes.append(_change(_ui_address(key), ["no-op"]))
    if extra_changes:
        changes.extend(extra_changes)
    return {
        "resource_changes": changes,
        "planned_values": {"root_module": {"resources": resources, "child_modules": []}},
    }


def _classify(
    terraform_dir: Path,
    dist: Path,
    plan: dict[str, Any],
    *,
    expected_investigator_hash: str = NEW_HASH,
):
    return classify(
        plan,
        expected_investigator_hash=expected_investigator_hash,
        dist=dist,
        terraform_dir=terraform_dir,
    )


def _ui_change_and_planned(plan: dict[str, Any], key: str) -> tuple[dict[str, Any], dict[str, Any]]:
    address = _ui_address(key)
    change = next(item["change"] for item in plan["resource_changes"] if item["address"] == address)
    planned = next(
        item["values"]
        for item in plan["planned_values"]["root_module"]["resources"]
        if item["address"] == address
    )
    return change, planned


def _set_ui_field(plan: dict[str, Any], key: str, field: str, value: Any, *, planned: bool = True) -> None:
    change, planned_values = _ui_change_and_planned(plan, key)
    change["after"][field] = value
    if planned:
        planned_values[field] = value


def test_findings_rollout_allows_lambda_hash_and_new_ui(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    status, errors = _classify(terraform_dir, dist, _plan(dist, etags))
    assert errors == []
    assert status == READY


def test_findings_rollout_rejects_destroying_previous_hashed_assets(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    old = sorted(PRESERVED_UI_KEYS)[0]
    plan = _plan(dist, etags)
    plan["resource_changes"] = [
        item
        for item in plan["resource_changes"]
        if item["address"] != _ui_address(old)
    ] + [_change(_ui_address(old), ["delete"])]
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("destroy" in error for error in errors)


def test_findings_rollout_rejects_config_worker_and_landing(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    for extra in (
        [_change(RUNTIME_CONFIG, ["update"])],
        [_change(WORKER_ADDRESS, ["update"])],
        [_change("aws_lambda_function.collector", ["update"])],
        [
            _change(
                'aws_s3_object.investigator_ui["landing.html"]',
                ["create"],
                after=_ui_values("landing.html", "abc"),
                after_unknown={},
            )
        ],
        [_change("aws_iam_role.investigator[0]", ["update"])],
        [_change("aws_apigatewayv2_route.investigator_events[0]", ["update"])],
        [_change(f"{TARGET_ADDRESS_PREFIX}[0]", ["create"])],
    ):
        status, errors = _classify(
            terraform_dir, dist, _plan(dist, etags, extra_changes=extra)
        )
        assert status == REJECTED, extra
        assert errors


def test_findings_rollout_rejects_environment_or_wrong_package_hash(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    for item in plan["resource_changes"]:
        if item["address"] == INVESTIGATOR_ADDRESS:
            after = dict(item["change"]["after"])
            env = dict(after["environment"]["variables"])
            env["VAUTYN_SESSION_STORE"] = "fixtures"
            after["environment"] = {"variables": env}
            item["change"]["after"] = after
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("environment" in error for error in errors)

    plan = _plan(dist, etags)
    status, errors = _classify(
        terraform_dir, dist, plan, expected_investigator_hash="not-the-zip"
    )
    assert status == REJECTED
    assert any("verified investigator ZIP" in error for error in errors)


def test_findings_rollout_rejects_enabled_mapping(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    for resource in plan["planned_values"]["root_module"]["resources"]:
        if resource["address"] == MAPPING_ADDRESS:
            resource["values"]["enabled"] = True
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("enabled must be false" in error for error in errors)


def test_findings_rollout_rejects_wrong_source(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    _set_ui_field(plan, INDEX_KEY, "source", f"./../web/dist/{NEW_JS}")
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("does not resolve to the reviewed" in error for error in errors)


def test_findings_rollout_rejects_source_outside_dist(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    landing = tmp_path / "web" / "landing.html"
    landing.write_bytes(b"<html>landing</html>")
    plan = _plan(dist, etags)
    _set_ui_field(plan, INDEX_KEY, "source", "./../web/landing.html")
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("outside the reviewed dist" in error for error in errors)


def test_findings_rollout_rejects_missing_asset_file(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    (dist / NEW_JS).unlink()
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("missing local file" in error and NEW_JS in error for error in errors)


def test_findings_rollout_rejects_missing_source(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    change, planned = _ui_change_and_planned(plan, INDEX_KEY)
    change["after"].pop("source")
    planned.pop("source")
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("source must be a known" in error for error in errors)


def test_findings_rollout_rejects_unknown_source(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    change, planned = _ui_change_and_planned(plan, INDEX_KEY)
    change["after"]["source"] = None
    change["after_unknown"]["source"] = True
    planned["source"] = None
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("source must be a known" in error for error in errors)


@pytest.mark.parametrize("field", ["content", "content_base64"])
def test_findings_rollout_rejects_alternate_upload_content(
    tmp_path: Path, field: str
) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    payload = "<html>inline</html>" if field == "content" else "PGh0bWw+aW5saW5lPC9odG1sPg=="
    _set_ui_field(plan, INDEX_KEY, field, payload)
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("alternate upload input" in error for error in errors)


def test_findings_rollout_rejects_etag_with_wrong_upload_source(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    landing = tmp_path / "web" / "landing.html"
    landing.write_bytes(b"<html>not-the-reviewed-index</html>")
    plan = _plan(dist, etags)
    _set_ui_field(plan, INDEX_KEY, "source", "./../web/landing.html")
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("source" in error for error in errors)
    assert not any("etag" in error for error in errors)


def test_findings_rollout_rejects_unreviewed_acl(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    change, planned = _ui_change_and_planned(plan, INDEX_KEY)
    change["after"]["acl"] = "public-read"
    planned["acl"] = "public-read"
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("acl" in error for error in errors)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("metadata", {"cache-control": "public"}),
        ("website_redirect", "/landing.html"),
        ("tags", {"public": "true"}),
        ("server_side_encryption", "aws:kms"),
        ("kms_key_id", "arn:aws:kms:us-east-1:623242866475:key/unreviewed"),
        ("storage_class", "INTELLIGENT_TIERING"),
        ("checksum_algorithm", "SHA256"),
        ("source_hash", "not-reviewed"),
        ("force_destroy", True),
        ("content_disposition", "attachment"),
        ("object_lock_mode", "GOVERNANCE"),
        (
            "override_provider",
            [{"default_tags": [{"tags": {"env": "prod"}}]}],
        ),
    ],
)
def test_findings_rollout_rejects_unreviewed_configurable_fields(
    tmp_path: Path, field: str, value: Any
) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    _set_ui_field(plan, INDEX_KEY, field, value)
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any(field in error for error in errors)


def test_findings_rollout_rejects_unknown_configurable_field(tmp_path: Path) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    change, planned = _ui_change_and_planned(plan, INDEX_KEY)
    change["after"]["grant"] = [{"permission": "READ", "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}]
    planned["grant"] = change["after"]["grant"]
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("unrecognized configurable field" in error for error in errors)


def test_findings_rollout_rejects_unknown_configurable_value_on_update(
    tmp_path: Path,
) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    change, _planned = _ui_change_and_planned(plan, INDEX_KEY)
    change["after"]["acl"] = None
    change["after_unknown"]["acl"] = True
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("acl" in error and "must stay known" in error for error in errors)


def test_findings_rollout_allows_provider_computed_unknowns_on_create(
    tmp_path: Path,
) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    status, errors = _classify(terraform_dir, dist, plan)
    assert errors == []
    assert status == READY
    change, _planned = _ui_change_and_planned(plan, NEW_JS)
    assert change["after_unknown"]["acl"] is True
    assert change["after_unknown"]["server_side_encryption"] is True
    assert "acl" not in change["after"] or change["after"]["acl"] is None


def test_findings_rollout_rejects_change_after_planned_values_disagreement(
    tmp_path: Path,
) -> None:
    terraform_dir, dist, etags = _ready(tmp_path)
    plan = _plan(dist, etags)
    _set_ui_field(
        plan,
        INDEX_KEY,
        "source",
        "./../web/landing.html",
        planned=True,
    )
    change, planned = _ui_change_and_planned(plan, INDEX_KEY)
    change["after"]["source"] = f"./../web/dist/{INDEX_KEY}"
    assert planned["source"] != change["after"]["source"]
    status, errors = _classify(terraform_dir, dist, plan)
    assert status == REJECTED
    assert any("does not match planned values" in error for error in errors)


@pytest.mark.skipif(not SAVED_PLAN_JSON.is_file(), reason="reviewed Part 5.3 JSON is local-only")
def test_reviewed_saved_plan_still_classifies() -> None:
    plan = copy.deepcopy(json.loads(SAVED_PLAN_JSON.read_text()))
    # This optional historical check requires the exact build reviewed then.
    # Do not change classify(): a new deployment must still reject missing files.
    dist = (ROOT / "web" / "dist").resolve()
    missing = []
    for resource in plan["resource_changes"]:
        if not resource["address"].startswith("aws_s3_object.investigator_ui["):
            continue
        source = (resource["change"].get("after") or {}).get("source")
        if not isinstance(source, str):
            continue  # Malformed sources remain the classifier's responsibility.
        path = (TERRAFORM_DIR / source).resolve()
        if path.is_relative_to(dist) and not path.is_file():
            missing.append(str(path.relative_to(ROOT)))
    if missing:
        pytest.skip("historical Part 5.3 assets unavailable: " + ", ".join(sorted(missing)))
    status, errors = classify(
        plan,
        expected_investigator_hash=verified_investigator_source_code_hash(),
        dist=ROOT / "web" / "dist",
        terraform_dir=TERRAFORM_DIR,
    )
    assert errors == []
    assert status == READY
