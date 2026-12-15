"""S3 tool capture, immutable evidence, and fail-closed policy identity."""
import copy
import json
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from vautyn.bucket_policy import bucket_policy_sha256, canonicalize_bucket_policy, validate_bucket_name
from vautyn.correlate import parse_event
from vautyn.evidence import write_evidence
from vautyn.process import process_correlation
from vautyn.record import RetryContext
from vautyn.sdk import Session, SdkError
from vautyn.spans import prepare_span_item, span_from_inbound
from vautyn.score import select_match
from tests.test_release_scenarios import V2


def capture(policy=None):
    return Session("v-s3-synthetic", span_id_factory=lambda: "01ARZ3NDEKTSV4RRFFQ69G5FAV", clock=lambda: datetime(2026, 10, 1, 12, tzinfo=timezone.utc)).start_tool_call(
        tool_name="aws_s3_put_bucket_policy",
        arguments={"Bucket": "release-synthetic-bucket", "Policy": policy if policy is not None else V2["cases"][0]["event"]["requestParameters"]["bucketPolicy"]},
        instruction="synthetic S3 policy call",
    )


def test_capture_detaches_policy_and_derives_digest_before_truncation():
    obj = {"label": "café ☃", "padding": "x" * 5000}
    call = capture(obj)
    digest = bucket_policy_sha256(obj)
    obj["label"] = "changed later"
    raw = call.to_collector_payload()
    assert "bucket_policy_sha256" not in raw
    span = span_from_inbound(raw, "123456789012")
    item = prepare_span_item(span)
    assert item["primary_resource"] == "arn:aws:s3:::release-synthetic-bucket"
    assert item["bucket_policy_sha256"] == digest
    assert item["arguments_truncated"] is True
    assert item["schema_version"] == 4
    assert item["normalizer_version"] == 3
    with patch("vautyn.evidence.boto3.client") as client:
        client.return_value.put_object.return_value = {"VersionId": "synthetic-version"}
        write_evidence(raw, span, "synthetic-evidence-bucket")
        stored = json.loads(client.return_value.put_object.call_args.kwargs["Body"])
    assert stored["normalization"]["bucket_policy_sha256"] == digest
    assert stored["raw_payload"] == raw


@pytest.mark.parametrize("field", ["primary_resource", "bucket_policy_sha256"])
def test_collector_rejects_caller_owned_fields(field):
    raw = capture().to_collector_payload()
    raw[field] = "caller supplied"
    with pytest.raises(ValueError, match="collector-owned"):
        span_from_inbound(raw, "123456789012")


@pytest.mark.parametrize("value", [None, "", "[]", "null", "{", '{"x":NaN}', '{"x":1,"x":2}', {"x": float("inf")}, {"x": (1, 2)}, {1: "non-string-key"}])
def test_rejects_incomplete_or_non_json_policy(value):
    with pytest.raises(ValueError):
        canonicalize_bucket_policy(value)
    with pytest.raises(SdkError):
        Session("v-s3-synthetic").start_tool_call(tool_name="aws_s3_put_bucket_policy", arguments={"Bucket": "valid-bucket", "Policy": value}, instruction="synthetic")


@pytest.mark.parametrize("bucket", ["ab", "A-bucket", "a" * 64, "bad..bucket", "192.168.1.1", "xn--reserved", "bucket--x-s3", "bucket-s3alias"])
def test_rejects_invalid_bucket_name(bucket):
    with pytest.raises(ValueError):
        validate_bucket_name(bucket)


def test_unknown_tools_and_arguments_rejected():
    session = Session("v-s3-synthetic")
    with pytest.raises(SdkError, match="unsupported tool"):
        session.start_tool_call(tool_name="aws_s3_delete_bucket_policy", arguments={}, instruction="synthetic")
    raw = capture().to_collector_payload()
    raw["arguments"]["bucket_policy_sha256"] = "caller supplied"
    with pytest.raises(ValueError):
        span_from_inbound(raw, "123456789012")
    with pytest.raises(SdkError):
        session.start_tool_call(tool_name=raw["tool_name"], arguments=raw["arguments"], instruction="synthetic")


@pytest.mark.parametrize("digest", [None, "", "a" * 63, "A" * 64, "x" * 64])
def test_bad_span_digest_never_falls_back_to_arguments(digest):
    case = copy.deepcopy(V2["cases"][0])
    span = case["spans"][0]
    span["bucket_policy_sha256"] = digest
    span["arguments"] = {"Policy": case["event"]["requestParameters"]["bucketPolicy"]}
    result = select_match(parse_event({"detail": case["event"]}), [span])
    assert result.status == "no_match"
    assert result.candidates[0].eligibility_reason == "span_policy_unavailable"


def test_unsupported_action_never_queries_candidates():
    case = next(case for case in V2["cases"] if case["id"] == "B12")
    first = datetime(2026, 10, 1, 12, 0, 2, tzinfo=timezone.utc)
    with patch("vautyn.process.read_final_correlation", return_value=None), patch("vautyn.process.find_candidates", side_effect=AssertionError("unsupported must not query")), patch("vautyn.process.write_correlation") as write:
        write.return_value.item = {"finalization_reason": "unsupported_action"}
        write.return_value.already_final = False
        outcome = process_correlation({"detail": case["event"]}, "synthetic-table", retry=RetryContext(first), receive_count=1, now=first)
    assert outcome.reason == "unsupported_action"
    assert write.call_args.kwargs["finalization"].reason == "unsupported_action"


@pytest.mark.parametrize("version", ["v1", "v2"])
def test_action_gate_precedes_missing_resource_and_policy(version):
    from tests.test_release_scenarios import DATA
    case = copy.deepcopy((DATA if version == "v1" else V2)["cases"][0])
    case["event"]["requestParameters"] = None
    candidate = case["spans"][0]
    candidate["canonical_action"] = "UnrelatedAction"
    result = select_match(parse_event({"detail": case["event"]}), [candidate])
    assert result.status == "no_match"
    assert result.candidates[0].eligibility_reason == "action_identity"


@pytest.mark.parametrize("case_id", ["S1", "B10", "B11"])
def test_persisted_s3_observation_uses_only_independent_event_fields(case_id):
    from datetime import timedelta
    from vautyn.record import FinalizationContext, build_correlation_item
    from vautyn.session_read import _correlation_event, _span_event

    case = copy.deepcopy(next(case for case in V2["cases"] if case["id"] == case_id))
    event = parse_event({"detail": case["event"]})
    result = select_match(event, case["spans"])
    first = datetime(2026, 10, 1, 12, 0, 2, tzinfo=timezone.utc)
    item = build_correlation_item(event, result, receive_count=1, finalization=FinalizationContext(
        retry=RetryContext(first), attempted_at=first + timedelta(minutes=15),
        reason="match" if result.status == "match" else "candidates_not_attributed"))
    observation = _correlation_event(item)["aws_observation"]
    parameters = case["event"]["requestParameters"]
    assert observation["bucket_name"] == parameters.get("bucketName")
    expected_digest = bucket_policy_sha256(parameters["bucketPolicy"]) if "bucketPolicy" in parameters else None
    assert observation["bucket_policy_sha256"] == expected_digest
    assert _span_event(case["spans"][0])["collector_owned"]["bucket_policy_sha256"] == case["spans"][0]["bucket_policy_sha256"]
