"""Operator inspection snapshot for Part 6 Case B.

Separate from the Part 3.2 approved-policy acceptance context so that
context cannot authorize the wrong policy pair.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from independent_agent.live_orchestrate import LiveAcceptanceError
from independent_agent.live_scope import (
    ACCOUNT,
    AGENT_ROLE_ARN,
    CASE_B_POLICY_ARN,
    COLLECTOR_URL,
    POLICY_ARN,
    REGION,
    TARGET_ROLE,
    WHEEL_SHA256,
)
from independent_agent.sanitize import contains_forbidden

CONTEXT_KIND = "independent-agent/case-b-acceptance-context"
CONTEXT_SCHEMA_VERSION = 1
REQUIRED_FIELDS = (
    "schema_version",
    "kind",
    "run_id",
    "account",
    "region",
    "target_role",
    "policy_arn",
    "agent_role_arn",
    "collector_url",
    "baseline_attachment",
    "wheel_sha256",
)


def _require_str(value: object, field: str) -> str:
    if not isinstance(value, str) or isinstance(value, bool) or not value.strip():
        raise LiveAcceptanceError(f"acceptance context {field} is missing or malformed")
    return value


def validate_case_b_acceptance_context(payload: object) -> dict[str, Any]:
    if contains_forbidden(payload):
        raise LiveAcceptanceError("acceptance context contains forbidden secret fields")
    if not isinstance(payload, Mapping) or isinstance(payload, (str, bytes)):
        raise LiveAcceptanceError("acceptance context must be an object")
    missing = [name for name in REQUIRED_FIELDS if name not in payload]
    if missing:
        raise LiveAcceptanceError("acceptance context is missing required fields")
    if payload.get("schema_version") != CONTEXT_SCHEMA_VERSION:
        raise LiveAcceptanceError("acceptance context schema_version is not supported")
    if payload.get("kind") != CONTEXT_KIND:
        raise LiveAcceptanceError("acceptance context kind does not match")
    run_id = _require_str(payload.get("run_id"), "run_id")
    account = _require_str(payload.get("account"), "account")
    region = _require_str(payload.get("region"), "region")
    target_role = _require_str(payload.get("target_role"), "target_role")
    policy_arn = _require_str(payload.get("policy_arn"), "policy_arn")
    agent_role_arn = _require_str(payload.get("agent_role_arn"), "agent_role_arn")
    collector_url = _require_str(payload.get("collector_url"), "collector_url")
    wheel_sha256 = _require_str(payload.get("wheel_sha256"), "wheel_sha256")
    if account != ACCOUNT or region != REGION:
        raise LiveAcceptanceError("acceptance context account or region does not match")
    if target_role != TARGET_ROLE or policy_arn != CASE_B_POLICY_ARN:
        raise LiveAcceptanceError("acceptance context target or policy is not the Case B pair")
    if policy_arn == POLICY_ARN:
        raise LiveAcceptanceError("Case B context must not use the allowlisted policy")
    if agent_role_arn != AGENT_ROLE_ARN:
        raise LiveAcceptanceError("acceptance context agent role does not match")
    if collector_url.rstrip("/") != COLLECTOR_URL:
        raise LiveAcceptanceError("acceptance context collector URL does not match")
    if wheel_sha256 != WHEEL_SHA256:
        raise LiveAcceptanceError("acceptance context wheel hash does not match")
    baseline = payload.get("baseline_attachment")
    if not isinstance(baseline, list) or isinstance(baseline, (str, bytes)):
        raise LiveAcceptanceError("acceptance context baseline_attachment must be a list")
    attached: list[str] = []
    for item in baseline:
        if not isinstance(item, str) or isinstance(item, bool) or not item:
            raise LiveAcceptanceError("acceptance context baseline_attachment is malformed")
        attached.append(item)
    imports = payload.get("imports", {})
    if imports is None:
        imports = {}
    if not isinstance(imports, Mapping) or isinstance(imports, (str, bytes)):
        raise LiveAcceptanceError("acceptance context imports must be an object")
    for key, value in imports.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise LiveAcceptanceError("acceptance context imports are malformed")
    existing = CASE_B_POLICY_ARN in attached
    claimed = payload.get("existing_attachment")
    if claimed is not None and claimed is not existing:
        raise LiveAcceptanceError("acceptance context existing_attachment does not match baseline")
    return {
        "schema_version": CONTEXT_SCHEMA_VERSION,
        "kind": CONTEXT_KIND,
        "run_id": run_id,
        "account": account,
        "region": region,
        "target_role": target_role,
        "policy_arn": policy_arn,
        "agent_role_arn": agent_role_arn,
        "collector_url": collector_url,
        "baseline_attachment": attached,
        "existing_attachment": existing,
        "wheel_sha256": wheel_sha256,
        "imports": {str(key): str(value) for key, value in imports.items()},
        "context_path": payload.get("context_path"),
    }


def load_case_b_acceptance_context(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LiveAcceptanceError("acceptance context could not be read") from exc
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise LiveAcceptanceError("acceptance context is malformed JSON") from exc
    loaded = validate_case_b_acceptance_context(payload)
    loaded["context_path"] = str(path)
    return loaded
