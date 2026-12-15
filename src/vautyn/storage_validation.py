"""Preflight checks for the JSON-derived DynamoDB span projection."""

from __future__ import annotations

from decimal import Decimal, DecimalException
from typing import Any

from boto3.dynamodb.types import TypeSerializer

MAX_ITEM_BYTES = 400 * 1024
MAX_DOCUMENT_DEPTH = 32
# S3-generated version IDs are opaque UTF-8 strings up to 1024 bytes long.
MAX_VERSION_ID_BYTES = 1024


def _utf8_size(value: str) -> int:
    return len(value.encode("utf-8"))


def _attribute_size(attribute: dict[str, Any], depth: int) -> int:
    kind, value = next(iter(attribute.items()))
    if kind == "S":
        return _utf8_size(value)
    if kind in ("BOOL", "NULL"):
        return 1
    if kind == "N":
        number = Decimal(value)
        # TypeSerializer checks precision, but accepts some numbers outside
        # DynamoDB's service range (and even negative infinity).
        if not number.is_finite() or (
            number != 0 and not -130 <= number.adjusted() <= 125
        ):
            raise ValueError("span contains a number outside DynamoDB's range")
        # AWS documents numeric size as approximate. Reserve the maximum for
        # 38 digits, including sign, rather than underestimate a boundary item.
        return 21
    if kind in ("M", "L"):
        if depth > MAX_DOCUMENT_DEPTH:
            raise ValueError("span exceeds DynamoDB's 32-level nesting limit")
        if kind == "M":
            return 3 + sum(
                _name_size(name) + 1 + _attribute_size(child, depth + 1)
                for name, child in value.items()
            )
        return 3 + sum(1 + _attribute_size(child, depth + 1) for child in value)
    raise ValueError("span contains an unsupported non-JSON DynamoDB type")


def _name_size(name: str) -> int:
    if not isinstance(name, str) or not name:
        raise ValueError("DynamoDB attribute names must be nonempty strings")
    size = _utf8_size(name)
    if size >= 64 * 1024:
        raise ValueError("DynamoDB attribute name is too long")
    return size


def validate_span_item(
    item: dict[str, Any], *, reserve_version_id: bool = False
) -> None:
    """Check serialization, service constraints and a conservative byte bound.

    Count UTF-8 names/values and nested container overhead, not JSON character
    count. The top-level item is not a nested map. A pre-evidence projection
    reserves the version ID attribute that S3 will supply later.

    References: AWS DynamoDB CapacityUnitCalculations and
    HowItWorks.NamingRulesDataTypes in the DynamoDB Developer Guide.
    """
    try:
        attributes = TypeSerializer().serialize(item)["M"]
        size = sum(
            _name_size(name) + _attribute_size(value, 1)
            for name, value in attributes.items()
        )
        if reserve_version_id and "raw_s3_version_id" not in item:
            size += _utf8_size("raw_s3_version_id") + MAX_VERSION_ID_BYTES
        if size > MAX_ITEM_BYTES:
            raise ValueError("span exceeds DynamoDB's 400 KiB item size budget")
    except (DecimalException, TypeError, RecursionError, UnicodeError) as exc:
        raise ValueError("span cannot be represented safely in DynamoDB") from exc
