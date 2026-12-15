from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from fastapi.testclient import TestClient

from vautyn.api import app
from vautyn.spans import Span, generate_span_id

ACCESS_KEY = "AKIDEXAMPLE"
SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
REGION = "us-east-1"
SERVICE = "execute-api"
ACCOUNT = "123456789012"
TABLE = "vautyn-spans"
BUCKET = "vautyn-evidence"
URL = "http://testserver/spans"


@pytest.fixture(autouse=True)
def collector_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VAUTYN_AUTH_MODE", "local_shared")
    monkeypatch.setenv("VAUTYN_ACCESS_KEY_ID", ACCESS_KEY)
    monkeypatch.setenv("VAUTYN_SECRET_ACCESS_KEY", SECRET)
    monkeypatch.setenv("VAUTYN_SIGV4_REGION", REGION)
    monkeypatch.setenv("VAUTYN_SIGV4_SERVICE", SERVICE)
    monkeypatch.setenv("VAUTYN_AWS_ACCOUNT", ACCOUNT)
    monkeypatch.setenv("VAUTYN_TABLE", TABLE)
    monkeypatch.setenv("VAUTYN_BUCKET", BUCKET)


@pytest.fixture(autouse=True)
def mock_boto3() -> Any:
    with (
        patch("boto3.client", MagicMock()),
        patch("boto3.resource", MagicMock()),
    ):
        yield


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def sample_payload() -> dict[str, Any]:
    return {
        "session_id": "v" + "a" * 32,
        "tool_name": "aws_iam_attach_policy",
        "arguments": {
            "RoleName": "target-role",
            "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
        "instruction": "attach",
        "tool_call_time": "2026-08-26T06:20:34.000000Z",
        "span_id": "01K3N0EXAMPLEULID000000000",
    }


def sign(
    body: bytes,
    *,
    access_key: str = ACCESS_KEY,
    secret: str = SECRET,
    region: str = REGION,
    service: str = SERVICE,
    method: str = "POST",
    url: str = URL,
) -> dict[str, str]:
    digest = hashlib.sha256(body).hexdigest()
    headers = {
        "Content-Type": "application/json",
        "Host": "testserver",
        "X-Amz-Content-Sha256": digest,
    }
    aws_request = AWSRequest(
        method=method, url=url, data=body, headers=headers
    )
    credentials = Credentials(access_key, secret)
    SigV4Auth(credentials, service, region).add_auth(aws_request)
    signed = {
        key: value.decode("latin-1") if isinstance(value, bytes) else str(value)
        for key, value in aws_request.headers.items()
    }
    assert "x-amz-content-sha256" in signed["Authorization"].lower()
    return signed


class FakeSpan:
    replayed = False
    span_id = "01K3N0EXAMPLEULID000000000"
    raw_s3_key = "spans/session/01K3N0EXAMPLEULID000000000.json"
    raw_s3_version_id = "3N4N"


def _post(client: TestClient, body: bytes, headers: dict[str, str]) -> Any:
    return client.post("/spans", content=body, headers=headers)


def test_authenticated_health_does_not_write_storage(client: TestClient) -> None:
    headers = sign(b"", method="GET", url="http://testserver/health")
    with patch("vautyn.api.ingest") as ingest:
        with patch("boto3.client") as aws_client, patch("boto3.resource") as aws_resource:
            response = client.get("/health", headers=headers)
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    ingest.assert_not_called()
    aws_client.assert_not_called()
    aws_resource.assert_not_called()


def test_health_rejects_bad_signature(client: TestClient) -> None:
    headers = sign(
        b"",
        secret="not-the-collector-secret",
        method="GET",
        url="http://testserver/health",
    )
    with patch("vautyn.api.ingest") as ingest:
        response = client.get("/health", headers=headers)
    assert response.status_code == 403
    ingest.assert_not_called()


def test_valid_signature(client: TestClient) -> None:
    payload = sample_payload()
    body = json.dumps(payload).encode("utf-8")
    headers = sign(body)
    with patch("vautyn.api.ingest") as ingest:
        ingest.return_value = FakeSpan()
        response = _post(client, body, headers)
    assert response.status_code == 201
    data = response.json()
    assert data["span_id"] == FakeSpan.span_id
    assert data["raw_s3_key"] == FakeSpan.raw_s3_key
    assert data["raw_s3_version_id"] == FakeSpan.raw_s3_version_id
    ingest.assert_called_once()
    args = ingest.call_args.args
    assert args[0] == payload
    assert args[1] == ACCOUNT
    assert args[2] == TABLE
    assert args[3] == BUCKET


@pytest.mark.parametrize("role", [
    None, "", 123, True, {}, [], "x" * 65, "x" * 410000,
    "bad role", "path/role", "role\n", "rôle",
])
def test_invalid_role_returns_400_before_storage(client: TestClient, role: Any) -> None:
    payload = sample_payload()
    payload["span_id"] = generate_span_id()
    payload["arguments"]["RoleName"] = role
    body = json.dumps(payload).encode()
    with patch("boto3.client") as aws_client, patch("boto3.resource") as aws_resource:
        response = _post(client, body, sign(body))
        assert response.status_code == 400
        assert "RoleName" in response.json()["detail"]
        aws_client.assert_not_called()
        aws_resource.assert_not_called()


@pytest.mark.parametrize("number", [10**39, 1e126, 1e-131, float("nan"), float("inf"), -float("inf")])
def test_invalid_number_returns_400_before_storage(client: TestClient, number: Any) -> None:
    payload = sample_payload()
    payload["span_id"] = generate_span_id()
    payload["arguments"]["nested"] = {"values": [number]}
    body = json.dumps(payload).encode()
    with patch("boto3.client") as aws_client, patch("boto3.resource") as aws_resource:
        response = _post(client, body, sign(body))
        assert response.status_code == 400
        aws_client.assert_not_called()
        aws_resource.assert_not_called()


def test_projection_overflow_returns_400_before_storage(client: TestClient) -> None:
    payload = sample_payload()
    payload["span_id"] = generate_span_id()
    body = json.dumps(payload).encode()
    original = Span.to_item

    def oversized_projection(span: Span) -> dict[str, Any]:
        # Simulate a future collector field escaping per-field caps. The
        # preflight must validate the complete projection, not just arguments.
        return {**original(span), "extra_collector_field": "x" * (400 * 1024)}

    with (
        patch.object(Span, "to_item", oversized_projection),
        patch("boto3.client") as aws_client,
        patch("boto3.resource") as aws_resource,
    ):
        response = _post(client, body, sign(body))
        assert response.status_code == 400
        assert "size budget" in response.json()["detail"]
        aws_client.assert_not_called()
        aws_resource.assert_not_called()


@pytest.mark.parametrize("literal", ["1e-400", "-1e-400", "1e400"])
def test_json_numeric_magnitude_is_not_silently_lost(client: TestClient, literal: str) -> None:
    payload = sample_payload()
    payload["span_id"] = generate_span_id()
    payload["arguments"]["number"] = "NUMBER_LITERAL"
    body = json.dumps(payload).replace('"NUMBER_LITERAL"', literal).encode()
    with patch("boto3.client") as aws_client, patch("boto3.resource") as aws_resource:
        response = _post(client, body, sign(body))
        assert response.status_code == 400
        aws_client.assert_not_called()
        aws_resource.assert_not_called()


@pytest.mark.parametrize("role", ["a", "x" * 64, "AZaz09_+=,.@-"])
def test_valid_ingestion_keeps_evidence_first(client: TestClient, role: str) -> None:
    payload = sample_payload()
    payload["span_id"] = generate_span_id()
    payload["arguments"].update(RoleName=role, values=[1.25, True, None, 42])
    body = json.dumps(payload).encode()
    order = []
    with patch("boto3.client") as aws_client, patch("boto3.resource") as aws_resource:
        s3 = aws_client.return_value
        table = aws_resource.return_value.Table.return_value
        table.get_item.return_value = {}
        table.query.return_value = {}

        def evidence(**kwargs: Any) -> dict[str, str]:
            order.append("s3")
            return {"VersionId": "version-123"}

        def derived(**kwargs: Any) -> None:
            order.append("dynamodb")
            assert kwargs["Item"]["raw_s3_version_id"] == "version-123"
            assert kwargs["Item"]["arguments"]["RoleName"] == role

        s3.put_object.side_effect = evidence
        table.put_item.side_effect = derived
        response = _post(client, body, sign(body))
        assert response.status_code == 201
        assert order == ["s3", "dynamodb"]


def test_body_modified_after_signing(client: TestClient) -> None:
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body)
    tampered = json.dumps({**sample_payload(), "instruction": "tampered"}).encode(
        "utf-8"
    )
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, tampered, headers)
    assert response.status_code == 403
    ingest.assert_not_called()


def test_content_type_modified_after_signing(client: TestClient) -> None:
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body)
    headers["Content-Type"] = "text/plain"
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, headers)
    assert response.status_code == 403
    ingest.assert_not_called()


def test_wrong_secret(client: TestClient) -> None:
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body, secret="not-the-collector-secret")
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, headers)
    assert response.status_code == 403
    ingest.assert_not_called()


def test_wrong_access_key_id(client: TestClient) -> None:
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body, access_key="AKIDWRONG")
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, headers)
    assert response.status_code == 403
    ingest.assert_not_called()


def test_stale_x_amz_date(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    stale = datetime.now(timezone.utc) - timedelta(minutes=10)

    def _stale_now(remove_tzinfo: bool = True) -> datetime:
        dt = stale
        if remove_tzinfo:
            return dt.replace(tzinfo=None)
        return dt

    monkeypatch.setattr("botocore.auth.get_current_datetime", _stale_now)
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body)
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, headers)
    assert response.status_code == 403
    ingest.assert_not_called()


def test_wrong_region_scope(client: TestClient) -> None:
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body, region="us-west-2")
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, headers)
    assert response.status_code == 403
    ingest.assert_not_called()


def test_wrong_service_scope(client: TestClient) -> None:
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body, service="s3")
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, headers)
    assert response.status_code == 403
    ingest.assert_not_called()


def test_missing_x_amz_content_sha256(client: TestClient) -> None:
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body)
    removed = {
        key: value
        for key, value in headers.items()
        if key.lower() != "x-amz-content-sha256"
    }
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, removed)
    assert response.status_code == 403
    ingest.assert_not_called()


def test_unsorted_or_duplicate_signed_headers(client: TestClient) -> None:
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body)
    auth = headers["Authorization"]
    before, sep, after = auth.partition("SignedHeaders=")
    signed_value, comma, rest = after.partition(", ")
    names = signed_value.split(";")
    headers["Authorization"] = (
        before + sep + ";".join(reversed(names)) + comma + rest
    )
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, headers)
    assert response.status_code == 403
    ingest.assert_not_called()

    auth = headers["Authorization"]
    before, sep, after = auth.partition("SignedHeaders=")
    signed_value, comma, rest = after.partition(", ")
    names = signed_value.split(";")
    headers["Authorization"] = (
        before + sep + names[0] + ";" + signed_value + comma + rest
    )
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, headers)
    assert response.status_code == 403
    ingest.assert_not_called()


def test_malformed_authorization_header(client: TestClient) -> None:
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body)
    headers["Authorization"] = "Bearer not-sigv4"
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, headers)
    assert response.status_code == 401
    ingest.assert_not_called()


def test_missing_authorization_header(client: TestClient) -> None:
    body = json.dumps(sample_payload()).encode("utf-8")
    headers = sign(body)
    headers.pop("Authorization")
    with patch("vautyn.api.ingest") as ingest:
        response = _post(client, body, headers)
    assert response.status_code == 401
    ingest.assert_not_called()
