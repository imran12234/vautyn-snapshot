"""Exercise conditional storage with stateful fakes, including real threads."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from io import BytesIO
import hashlib
import json
from threading import Barrier, Lock
from unittest.mock import MagicMock

from botocore.exceptions import ClientError
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from fastapi.testclient import TestClient
import pytest

from vautyn.api import app
from vautyn.evidence import EvidenceWriteError
from vautyn.ingest import ingest
from vautyn.spans import (
    SpanConflictError, find_existing_span, generate_span_id, span_from_inbound,
)

ACCOUNT = "123456789012"
TABLE = "spans"
BUCKET = "evidence"


def payload():
    return {
        "session_id": "session-123",
        "span_id": generate_span_id(),
        "tool_name": "aws_iam_attach_policy",
        "arguments": {
            "RoleName": "target-role",
            "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
        },
        "instruction": "attach read only",
        "tool_call_time": "2026-08-26T06:20:34.000000Z",
    }


def error(code, operation):
    return ClientError({"Error": {"Code": code}}, operation)


class Storage:
    """Atomic conditional creates; hooks emulate failures before/after commit."""

    def __init__(self):
        self.lock = Lock()
        self.objects = {}
        self.items = {}
        self.put_attempts = 0
        self.get_requests = []
        self.failure = None
        self.s3_barrier = None
        self.ddb_barrier = None

    def fail_once(self, stage):
        if self.failure == stage:
            self.failure = None
            raise RuntimeError(f"lost response: {stage}")

    def put_object(self, **kwargs):
        assert kwargs["IfNoneMatch"] == "*"
        if self.s3_barrier:
            self.s3_barrier.wait(timeout=5)
        with self.lock:
            self.put_attempts += 1
            self.fail_once("s3-before")
            key = kwargs["Key"]
            if key in self.objects:
                raise error("PreconditionFailed", "PutObject")
            version = "version-1"
            self.objects[key] = {version: kwargs["Body"]}
            self.fail_once("s3-after")
            return {"VersionId": version}

    def get_object(self, **kwargs):
        with self.lock:
            self.get_requests.append(kwargs)
            versions = self.objects[kwargs["Key"]]
            version = kwargs.get("VersionId", list(versions)[-1])
            return {"VersionId": version, "Body": BytesIO(versions[version])}

    def get_item(self, **kwargs):
        assert kwargs["ConsistentRead"] is True
        with self.lock:
            key = kwargs["Key"]
            item = self.items.get((key["PK"], key["SK"]))
            return {"Item": deepcopy(item)} if item else {}

    def query(self, **kwargs):
        # This fake holds stable records only. Legacy pagination is tested below.
        assert kwargs["ConsistentRead"] is True
        return {"Items": []}

    def put_item(self, **kwargs):
        assert kwargs["ConditionExpression"] == "attribute_not_exists(SK)"
        if self.ddb_barrier:
            self.ddb_barrier.wait(timeout=5)
        with self.lock:
            self.fail_once("ddb-before")
            item = kwargs["Item"]
            key = (item["PK"], item["SK"])
            if key in self.items:
                raise error("ConditionalCheckFailedException", "PutItem")
            self.items[key] = deepcopy(item)
            self.fail_once("ddb-after")
            return {}


@pytest.fixture
def storage(monkeypatch):
    backend = Storage()
    monkeypatch.setattr("boto3.client", lambda service: backend)
    resource = MagicMock()
    resource.Table.return_value = backend
    monkeypatch.setattr("boto3.resource", lambda service: resource)
    return backend


def submit(raw, account=ACCOUNT):
    return ingest(raw, account, TABLE, BUCKET)


def test_identical_retry_returns_original_metadata_without_writes(storage):
    raw = payload()
    first = submit(raw)
    original = deepcopy(storage.items)
    second = submit(raw)
    assert not first.replayed and second.replayed
    assert second.raw_s3_version_id == first.raw_s3_version_id
    assert second.raw_s3_key == first.raw_s3_key
    assert second.ingested_at == first.ingested_at
    assert storage.put_attempts == 1
    assert storage.items == original
    item = next(iter(storage.items.values()))
    assert item["SK"] == f"SPAN#{raw['span_id']}"
    assert item["GSI1SK"] == first.tool_call_time
    assert item["request_sha256"] == first.request_sha256


@pytest.mark.parametrize("change", ["timestamp", "role", "policy", "instruction", "arguments", "account"])
def test_changed_content_conflicts_even_beyond_projection_caps(storage, change):
    raw = payload()
    raw["instruction"] = "x" * 5000
    raw["arguments"]["extra"] = "x" * 5000
    submit(raw)
    original = deepcopy(storage.items)
    changed = deepcopy(raw)
    account = ACCOUNT
    if change == "timestamp":
        changed["tool_call_time"] = "2026-08-26T06:20:35Z"
    elif change == "role":
        changed["arguments"]["RoleName"] = "other-role"
    elif change == "policy":
        changed["arguments"]["PolicyArn"] = "arn:aws:iam::aws:policy/AdministratorAccess"
    elif change == "instruction":
        changed["instruction"] += "changed"
    elif change == "arguments":
        changed["arguments"]["extra"] += "changed"
    else:
        account = "999999999999"
    with pytest.raises(SpanConflictError):
        submit(changed, account)
    assert storage.items == original
    assert storage.put_attempts == 1


def test_equivalent_timestamp_and_object_order_are_replays(storage):
    raw = payload()
    first = submit(raw)
    changed = dict(reversed(list(raw.items())))
    changed["arguments"] = dict(reversed(list(raw["arguments"].items())))
    changed["tool_call_time"] = "2026-08-26T01:20:34-05:00"
    assert submit(changed).raw_s3_version_id == first.raw_s3_version_id
    assert storage.put_attempts == 1


def test_same_span_id_in_different_sessions_is_independent(storage):
    raw = payload()
    submit(raw)
    submit({**raw, "session_id": "session-other"})
    assert len(storage.items) == len(storage.objects) == 2


def test_concurrent_identical_submissions_commit_once(storage):
    storage.s3_barrier = Barrier(2)
    storage.ddb_barrier = Barrier(2)
    raw = payload()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, [raw, deepcopy(raw)]))
    assert sorted(span.replayed for span in results) == [False, True]
    assert results[0].raw_s3_version_id == results[1].raw_s3_version_id
    assert results[0].ingested_at == results[1].ingested_at
    assert len(storage.items) == len(storage.objects) == 1
    assert len(next(iter(storage.objects.values()))) == 1


def test_concurrent_conflicting_submissions_only_persist_winner(storage):
    storage.s3_barrier = Barrier(2)
    raw = payload()
    changed = {**raw, "tool_call_time": "2026-08-26T07:20:34Z"}

    def attempt(request):
        try:
            return submit(request)
        except SpanConflictError as exc:
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, [raw, changed]))
    assert sum(isinstance(result, SpanConflictError) for result in results) == 1
    item = next(iter(storage.items.values()))
    body = json.loads(next(iter(next(iter(storage.objects.values())).values())))
    assert item["request_sha256"] == body["request_sha256"]
    assert len(storage.items) == len(storage.objects) == 1


@pytest.mark.parametrize("stage", ["s3-before", "s3-after", "ddb-before", "ddb-after"])
def test_retry_recovers_partial_failures_and_lost_responses(storage, stage):
    raw = payload()
    storage.failure = stage
    with pytest.raises(RuntimeError, match="lost response"):
        submit(raw)
    result = submit(raw)
    assert result.replayed is (stage == "ddb-after")
    assert len(storage.items) == len(storage.objects) == 1
    versions = storage.objects[result.raw_s3_key]
    assert len(versions) == 1
    body = json.loads(versions[result.raw_s3_version_id])
    item = next(iter(storage.items.values()))
    assert item["ingested_at"] == body["ingested_at"] == result.ingested_at
    assert item["request_sha256"] == body["request_sha256"]


def test_conflicting_retry_cannot_take_over_orphaned_evidence(storage):
    raw = payload()
    storage.failure = "ddb-before"
    with pytest.raises(RuntimeError):
        submit(raw)
    with pytest.raises(SpanConflictError):
        submit({**raw, "instruction": "different"})
    assert not storage.items
    assert len(next(iter(storage.objects.values()))) == 1
    assert not submit(raw).replayed


def test_orphan_with_different_normalization_requires_explicit_recovery(storage):
    raw = payload()
    storage.failure = "ddb-before"
    with pytest.raises(RuntimeError):
        submit(raw)
    versions = next(iter(storage.objects.values()))
    body = json.loads(versions["version-1"])
    body["normalization"]["normalizer_version"] = 1
    versions["version-1"] = json.dumps(body).encode()
    with pytest.raises(EvidenceWriteError, match="original normalizer"):
        submit(raw)
    assert not storage.items


def legacy_record(storage, raw):
    first = submit(raw)
    stored = storage.items.pop((f"SESSION#{first.session_id}", f"SPAN#{first.span_id}"))
    stored["SK"] = f"SPAN#{first.tool_call_time}#{first.span_id}"
    stored["schema_version"] = 2
    del stored["request_sha256"]
    versions = storage.objects[first.raw_s3_key]
    body = json.loads(versions[first.raw_s3_version_id])
    del body["request_sha256"]
    versions[first.raw_s3_version_id] = json.dumps(body).encode()
    storage.query = MagicMock(return_value={"Items": [stored]})
    return first, stored


def test_legacy_retry_reads_original_pinned_version_and_does_not_backfill(storage):
    raw = payload()
    raw["instruction"] = "x" * 5000
    first, stored = legacy_record(storage, raw)
    # A historical unconditional retry may have created a different latest version.
    storage.objects[first.raw_s3_key]["later-version"] = b'{"different":true}'
    second = submit(raw)
    assert second.replayed
    assert second.raw_s3_version_id == first.raw_s3_version_id
    assert storage.get_requests[-1]["VersionId"] == first.raw_s3_version_id
    assert storage.put_attempts == 1
    assert not storage.items  # No new stable-key copy of the legacy row.
    assert "request_sha256" not in stored
    with pytest.raises(SpanConflictError):
        submit({**raw, "instruction": raw["instruction"] + "changed"})


def test_legacy_scan_paginates_empty_filtered_pages(storage):
    raw = payload()
    _, stored = legacy_record(storage, raw)
    cursor = {"PK": stored["PK"], "SK": "SPAN#earlier"}
    storage.query.side_effect = [
        {"Items": [], "LastEvaluatedKey": cursor}, {"Items": [stored]},
    ]
    assert find_existing_span(span_from_inbound(raw, ACCOUNT), TABLE) == stored
    assert storage.query.call_args_list[1].kwargs["ExclusiveStartKey"] == cursor


def test_multiple_legacy_records_fail_closed_without_writes(storage):
    raw = payload()
    _, stored = legacy_record(storage, raw)
    storage.query.return_value = {"Items": [stored, {**stored, "SK": "SPAN#other"}]}
    with pytest.raises(SpanConflictError, match="multiple legacy"):
        submit(raw)
    assert storage.put_attempts == 1
    assert not storage.items


def test_s3_conditional_race_is_backend_failure_not_content_conflict(storage):
    storage.put_object = MagicMock(side_effect=error("ConditionalRequestConflict", "PutObject"))
    with pytest.raises(ClientError):
        submit(payload())
    assert not storage.items
    assert not storage.get_requests


def test_authenticated_api_create_replay_conflict_and_recovery(storage, monkeypatch):
    env = {
        "VAUTYN_AUTH_MODE": "local_shared",
        "VAUTYN_ACCESS_KEY_ID": "test-key",
        "VAUTYN_SECRET_ACCESS_KEY": "test-secret",
        "VAUTYN_SIGV4_REGION": "us-east-1",
        "VAUTYN_SIGV4_SERVICE": "execute-api",
        "VAUTYN_AWS_ACCOUNT": ACCOUNT,
        "VAUTYN_TABLE": TABLE,
        "VAUTYN_BUCKET": BUCKET,
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)

    with TestClient(app) as client:
        def post(raw):
            body = json.dumps(raw).encode()
            request = AWSRequest(method="POST", url="http://testserver/spans", data=body,
                                 headers={"Content-Type": "application/json",
                                          "X-Amz-Content-Sha256": hashlib.sha256(body).hexdigest()})
            SigV4Auth(Credentials("test-key", "test-secret"), "execute-api", "us-east-1").add_auth(request)
            return client.post("/spans", content=body, headers=dict(request.headers))

        raw = payload()
        first = post(raw)
        assert first.status_code == 201
        second = post(raw)
        assert second.status_code == 200
        assert second.json() == first.json()
        conflict = post({**raw, "tool_call_time": "2026-08-26T07:20:34Z"})
        assert conflict.status_code == 409
        assert "raw_s3_version_id" not in conflict.json()
        assert storage.put_attempts == 1

        other = payload()
        storage.failure = "ddb-after"
        assert post(other).status_code == 500
        recovered = post(other)
        assert recovered.status_code == 200
        assert recovered.json()["raw_s3_version_id"] == "version-1"
