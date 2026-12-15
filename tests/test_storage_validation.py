from decimal import Decimal

import pytest

from vautyn.storage_validation import MAX_ITEM_BYTES, validate_span_item


def test_string_size_boundary_counts_utf8_names_and_values():
    validate_span_item({"a": "x" * (MAX_ITEM_BYTES - 1)})
    with pytest.raises(ValueError, match="size budget"):
        validate_span_item({"a": "x" * MAX_ITEM_BYTES})
    # Fewer characters than the limit, but too many UTF-8 bytes.
    with pytest.raises(ValueError, match="size budget"):
        validate_span_item({"a": "😀" * (MAX_ITEM_BYTES // 4)})


def test_size_includes_nested_names_and_container_overhead():
    # root name 1 + map overhead 3 + entry overhead 1 + nested name 1
    validate_span_item({"a": {"b": "x" * (MAX_ITEM_BYTES - 6)}})
    with pytest.raises(ValueError, match="size budget"):
        validate_span_item({"a": {"b": "x" * (MAX_ITEM_BYTES - 5)}})
    # root name 1 + list overhead 3 + entry overhead 1
    validate_span_item({"a": ["x" * (MAX_ITEM_BYTES - 5)]})
    with pytest.raises(ValueError, match="size budget"):
        validate_span_item({"a": ["x" * (MAX_ITEM_BYTES - 4)]})


def test_preflight_reserves_maximum_s3_version_id():
    reserve = len("raw_s3_version_id") + 1024
    item = {"a": "x" * (MAX_ITEM_BYTES - 1 - reserve)}
    validate_span_item(item, reserve_version_id=True)
    validate_span_item({**item, "raw_s3_version_id": "x" * 1024})
    item["a"] += "x"
    validate_span_item(item)
    with pytest.raises(ValueError, match="size budget"):
        validate_span_item(item, reserve_version_id=True)


@pytest.mark.parametrize("number", [
    10**39, Decimal("1e126"), Decimal("1e-131"), Decimal("NaN"),
    Decimal("Infinity"), Decimal("-Infinity"),
])
def test_unsupported_numbers_rejected_in_nested_values(number):
    with pytest.raises(ValueError):
        validate_span_item({"arguments": {"values": [number]}})


@pytest.mark.parametrize("number", [
    Decimal("1e-130"), Decimal("-1e-130"),
    Decimal("9.9999999999999999999999999999999999999e125"),
    Decimal("-9.9999999999999999999999999999999999999e125"),
    Decimal("0"), 10**38 - 1,
])
def test_supported_numeric_boundaries(number):
    validate_span_item({"number": number})


def test_document_depth_boundary():
    nested = "leaf"
    for _ in range(32):
        nested = [nested]
    validate_span_item({"a": nested})
    with pytest.raises(ValueError, match="32-level"):
        validate_span_item({"a": [nested]})


def test_invalid_unicode_rejected():
    with pytest.raises(ValueError, match="represented safely"):
        validate_span_item({"instruction": "\ud800"})
