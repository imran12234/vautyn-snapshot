"""Shared S3 policy identity contract for telemetry and independent AWS evidence."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any


def validate_bucket_name(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", value):
        raise ValueError("Bucket must be a valid S3 bucket name")
    if ".." in value or ".-" in value or "-." in value or value.startswith(("xn--", "sthree-", "amzn-s3-demo-")) or value.endswith(("-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3")):
        raise ValueError("Bucket must be a valid S3 bucket name")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("Bucket must not be an IP address")


def canonicalize_bucket_policy(value: Any) -> str:
    """Return the exact v2 canonical JSON of a complete JSON object.

    Accept parsed objects or JSON text, preserving JSON types and array order.
    Reject non-JSON values, duplicate keys and nonfinite numbers rather than
    assigning identity to incomplete or lossy policy content.
    """
    def object_pairs(pairs):
        obj = {}
        for key, item in pairs:
            if key in obj:
                raise ValueError("Policy contains duplicate object keys")
            obj[key] = item
        return obj

    def invalid_constant(_):
        raise ValueError("Policy must contain finite JSON numbers")

    if isinstance(value, str):
        try:
            value = json.loads(value, object_pairs_hook=object_pairs, parse_constant=invalid_constant)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError("Policy must be a complete JSON object") from exc
    if not isinstance(value, dict):
        raise ValueError("Policy must be a complete JSON object")

    def check(item):
        if item is None or type(item) in (str, bool, int, float):
            return
        if type(item) is list:
            for child in item:
                check(child)
            return
        if type(item) is dict and all(type(key) is str for key in item):
            for child in item.values():
                check(child)
            return
        raise ValueError("Policy must contain only JSON values")

    try:
        check(value)
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("Policy must be a complete JSON object") from exc


def bucket_policy_sha256(value: Any) -> str:
    return hashlib.sha256(canonicalize_bucket_policy(value).encode("utf-8")).hexdigest()
