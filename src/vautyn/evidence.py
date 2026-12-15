"""Immutable S3 evidence write path.

The object body stores the agent's raw payload alongside collector
normalization so an investigator can see both halves separately.
"""

from __future__ import annotations

import json
from typing import Any, Mapping

import boto3
from botocore.exceptions import ClientError

from vautyn.spans import Span, SpanConflictError, request_fingerprint


class EvidenceWriteError(RuntimeError):
    """Evidence cannot be safely written or recovered."""


def read_evidence(span: Span, bucket: str, version_id: str | None = None) -> tuple[dict[str, Any], str]:
    """Read and verify existing full evidence, optionally pinned to a version."""
    params = {"Bucket": bucket, "Key": span.raw_s3_key}
    if version_id is not None:
        params["VersionId"] = version_id
    response = boto3.client("s3").get_object(**params)
    stored_version = response.get("VersionId")
    if not isinstance(stored_version, str) or not stored_version or stored_version == "null":
        raise EvidenceWriteError("existing evidence has no immutable version")
    if version_id is not None and stored_version != version_id:
        raise EvidenceWriteError("S3 returned an unexpected evidence version")
    stream = response["Body"]
    try:
        body = json.loads(stream.read())
        if not isinstance(body, dict):
            raise ValueError("invalid evidence body")
        stored_hash = request_fingerprint(body["raw_payload"], body["aws_account"])
        ingested_at = body["ingested_at"]
        if not isinstance(ingested_at, str) or not ingested_at:
            raise ValueError("invalid evidence ingestion time")
    except (KeyError, TypeError, ValueError, RecursionError, AttributeError) as exc:
        raise EvidenceWriteError("existing evidence is malformed") from exc
    finally:
        stream.close()
    if (
        body.get("session_id") != span.session_id
        or body.get("span_id") != span.span_id
        or body.get("aws_account") != span.aws_account
        or stored_hash != span.request_sha256
    ):
        raise SpanConflictError("span identity already belongs to different content")
    if body.get("request_sha256", stored_hash) != stored_hash:
        raise EvidenceWriteError("existing evidence fingerprint does not match its payload")
    return body, stored_version


def write_evidence(
    raw_payload: Mapping[str, Any], span: Span, bucket: str
) -> str:
    """Create evidence once, or recover an identical prior write's VersionId.

    Does not set ObjectLockMode or ObjectLockRetainUntilDate; the bucket
    default retention applies.
    """
    body = {
        "raw_payload": raw_payload,
        "ingested_at": span.ingested_at,
        "normalization": {
            "canonical_service": span.canonical_service,
            "canonical_action": span.canonical_action,
            "primary_resource": span.primary_resource,
            "normalizer_version": span.normalizer_version,
        },
        "span_id": span.span_id,
        "session_id": span.session_id,
        "aws_account": span.aws_account,
        "request_sha256": span.request_sha256,
    }
    if span.bucket_policy_sha256 is not None:
        body["normalization"]["bucket_policy_sha256"] = span.bucket_policy_sha256
    if span.policy_arn is not None:
        body["normalization"]["policy_arn"] = span.policy_arn
    client = boto3.client("s3")
    try:
        response = client.put_object(
            Bucket=bucket,
            Key=span.raw_s3_key,
            Body=json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"),
            ContentType="application/json",
            IfNoneMatch="*",
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in {"PreconditionFailed", "412"}:
            # In particular, S3 ConditionalRequestConflict is a retryable storage
            # failure, not proof that this request's content conflicts.
            raise
        stored, version_id = read_evidence(span, bucket)
        if stored.get("normalization") != body["normalization"]:
            raise EvidenceWriteError("orphan evidence requires its original normalizer to recover")
        span.ingested_at = stored["ingested_at"]
        return version_id
    version_id = response.get("VersionId")
    if not isinstance(version_id, str) or not version_id or version_id == "null":
        raise EvidenceWriteError(
            f"S3 put_object returned invalid VersionId={version_id!r} for key={span.raw_s3_key}; "
            "bucket versioning must be enabled for immutable evidence"
        )
    return str(version_id)
