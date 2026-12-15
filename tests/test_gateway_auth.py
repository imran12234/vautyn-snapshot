"""Exercise the deployed Mangum -> FastAPI boundary, without any AWS writes."""

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from vautyn.api import app
from vautyn.collector_handler import handler

ACCOUNT = "123456789012"
ROLE = "vautyn-agent-role-tf"
SESSION = "v" + "a" * 32


@pytest.fixture(autouse=True)
def gateway_env(monkeypatch):
    monkeypatch.setenv("VAUTYN_AUTH_MODE", "api_gateway_iam")
    monkeypatch.setenv("VAUTYN_AWS_ACCOUNT", ACCOUNT)
    monkeypatch.setenv("VAUTYN_COLLECTOR_API_ID", "testapi")
    monkeypatch.setenv("VAUTYN_COLLECTOR_CALLER_ROLE_ARN", f"arn:aws:iam::{ACCOUNT}:role/{ROLE}")
    monkeypatch.setenv("VAUTYN_TABLE", "spans")
    monkeypatch.setenv("VAUTYN_BUCKET", "evidence")
    monkeypatch.delenv("VAUTYN_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("VAUTYN_SECRET_ACCESS_KEY", raising=False)


@pytest.fixture(autouse=True)
def lambda_event_loop():
    # Mangum's sync handler requires an event loop in the invocation thread.
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    yield
    loop.close()
    asyncio.set_event_loop(None)


@pytest.fixture
def ingest(monkeypatch):
    mock = MagicMock(return_value=SimpleNamespace(
        span_id="test-span", raw_s3_key="test-key",
        raw_s3_version_id="test-version", replayed=False,
    ))
    monkeypatch.setattr("vautyn.api.ingest", mock)
    return mock


def event(path="/spans"):
    method = "GET" if path == "/health" else "POST"
    route = f"{method} {path}"
    return {
        "version": "2.0", "routeKey": route, "rawPath": path,
        "rawQueryString": "", "isBase64Encoded": False,
        "headers": {"host": "testapi.execute-api.us-east-1.amazonaws.com"},
        "body": json.dumps({"session_id": SESSION}),
        "requestContext": {
            "apiId": "testapi", "accountId": ACCOUNT, "stage": "$default",
            "routeKey": route,
            "http": {"method": method, "path": path, "sourceIp": "127.0.0.1", "protocol": "HTTP/1.1"},
            "authorizer": {"iam": {
                "accountId": ACCOUNT,
                "userArn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/{SESSION}",
            }},
        },
    }


def test_gateway_identity_authenticates_without_shared_secret(ingest):
    response = handler(event(), SimpleNamespace())
    assert response["statusCode"] == 201
    ingest.assert_called_once_with({"session_id": SESSION}, ACCOUNT, "spans", "evidence")


def test_gateway_health_is_authenticated_without_storage_writes(ingest):
    assert handler(event("/health"), SimpleNamespace())["statusCode"] == 200
    ingest.assert_not_called()


@pytest.mark.parametrize("change", [
    lambda e: e["requestContext"].pop("authorizer"),
    lambda e: e["requestContext"].update(authorizer={"jwt": {"claims": {}}}),
    lambda e: e["requestContext"].update(apiId="anotherapi"),
    lambda e: e["requestContext"].update(accountId="999999999999"),
    lambda e: e["requestContext"].update(stage="other-stage"),
    lambda e: e["requestContext"].update(routeKey="$default"),
    lambda e: e["requestContext"]["authorizer"].update(iam=None),
    lambda e: e["requestContext"]["authorizer"]["iam"].update(accountId="999999999999"),
    lambda e: e["requestContext"]["authorizer"]["iam"].update(userArn=f"arn:aws:sts::{ACCOUNT}:assumed-role/other-role/{SESSION}"),
    lambda e: e["requestContext"]["authorizer"]["iam"].update(userArn=f"arn:aws:iam::{ACCOUNT}:user/operator"),
    lambda e: e["requestContext"]["authorizer"]["iam"].update(userArn=None),
    lambda e: e.update(body=json.dumps({"session_id": "v" + "b" * 32})),
])
def test_untrusted_or_mismatched_identity_writes_nothing(change, ingest):
    request = event()
    change(request)
    request["headers"]["x-vautyn-principal-arn"] = f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/{SESSION}"
    request["headers"]["authorization"] = "forged-identity"
    assert handler(request, SimpleNamespace())["statusCode"] == 403
    ingest.assert_not_called()


@pytest.mark.parametrize("name,value", [
    ("VAUTYN_COLLECTOR_API_ID", ""),
    ("VAUTYN_COLLECTOR_CALLER_ROLE_ARN", ""),
    ("VAUTYN_AUTH_MODE", "local_shared"),
    ("VAUTYN_AUTH_MODE", "disabled"),
])
def test_inactive_or_misconfigured_lambda_fails_closed(monkeypatch, ingest, name, value):
    monkeypatch.setenv(name, value)
    assert handler(event(), SimpleNamespace())["statusCode"] == 403
    ingest.assert_not_called()


def test_default_mode_rejects_plain_http_identity_claims(monkeypatch, ingest):
    monkeypatch.delenv("VAUTYN_AUTH_MODE")
    with TestClient(app) as client:
        response = client.post("/spans", json=event(), headers={
            "x-vautyn-principal-arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/{SESSION}",
            "x-amzn-request-context": json.dumps(event()["requestContext"]),
        })
    assert response.status_code == 403
    ingest.assert_not_called()
