"""Ingest path: validate, write immutable evidence, then the derived span.

S3 is written first. If DynamoDB then fails, the evidence object is left in
place. Orphaned WORM evidence is acceptable; a span that points at missing
evidence is not.
"""

from __future__ import annotations

from typing import Any, Mapping

from vautyn.evidence import read_evidence, write_evidence
from vautyn.spans import (
    Span, SpanAlreadyExistsError, SpanConflictError, find_existing_span,
    prepare_span_item, span_from_inbound, write_span,
)


def _replay(span: Span, existing: Mapping[str, Any], bucket: str) -> Span:
    if any(existing.get(key) != getattr(span, key) for key in ("session_id", "span_id", "aws_account")):
        raise SpanConflictError("span identity belongs to a different account or request")
    version_id = existing.get("raw_s3_version_id")
    if (existing.get("raw_s3_key") != span.raw_s3_key
            or not isinstance(version_id, str) or not version_id or version_id == "null"):
        raise RuntimeError("existing span has no valid immutable evidence reference")
    digest = existing.get("request_sha256")
    if digest is None:
        # Old projections may be truncated; compare their full pinned evidence.
        read_evidence(span, bucket, version_id)
    elif digest != span.request_sha256:
        raise SpanConflictError("span identity already belongs to different content")
    span.raw_s3_version_id = version_id
    span.ingested_at = existing["ingested_at"]
    span.replayed = True
    return span


def ingest(
    raw_payload: Mapping[str, Any],
    aws_account: str,
    table_name: str,
    bucket: str,
) -> Span:
    span = span_from_inbound(raw_payload, aws_account)
    item = prepare_span_item(span)
    existing = find_existing_span(span, table_name)
    if existing is not None:
        return _replay(span, existing, bucket)
    version_id = write_evidence(raw_payload, span, bucket)
    span.raw_s3_version_id = version_id
    item["raw_s3_version_id"] = version_id
    item["ingested_at"] = span.ingested_at
    try:
        write_span(span, table_name, prepared_item=item)
    except SpanAlreadyExistsError:
        existing = find_existing_span(span, table_name)
        if existing is None:
            raise RuntimeError("conditional write failed but existing span is unavailable") from None
        return _replay(span, existing, bucket)
    return span
