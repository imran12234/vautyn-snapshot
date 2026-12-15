"""Local tests for Alpha 0.1 Part 2B collector transport.

Fake credentials and mocked HTTP only. No live collector or AWS calls.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from scripts.build_lambda import (
    APPLICATION_MODULES,
    COLLECTOR_APPLICATION_MODULES,
    INVESTIGATOR_APPLICATION_MODULES,
)
from vautyn.api import app
from vautyn.sdk import Session, SUPPORTED_TOOL, ToolCall
from vautyn.spans import SpanConflictError
from vautyn.transport import (
    CollectorTransport,
    TransportError,
    _credential_snapshot,
    _signed_headers,
)

ACCOUNT = "123456789012"
SESSION_ID = "vsdkpart2blocaltransport00000001"
SPAN_A = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
WHEN = datetime(2026, 9, 15, 12, 0, 1, 234567, tzinfo=timezone.utc)
ROLE_NAME = "example-target-role"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a"
INSTRUCTION = "attach the deny-only test policy"
SECRET = "VAUTYN_SDK_SECRET_TOKEN_not_for_errors"
COLLECTOR_URL = "https://collector.example.test"
REGION = "us-east-1"
ACCESS_KEY = "ASIATESTACCESSKEYEXAMP"
SECRET_KEY = "test-secret-not-real"
SESSION_TOKEN = "test-session-token-not-real"
S3_KEY = f"spans/{SESSION_ID}/{SPAN_A}.json"
S3_VERSION = "3N4NEXAMPLEVERSION"
SIGN_TIME = datetime(2026, 9, 15, 12, 0, 0)


def fake_credentials() -> dict[str, str]:
    return {
        "AccessKeyId": ACCESS_KEY,
        "SecretAccessKey": SECRET_KEY,
        "SessionToken": SESSION_TOKEN,
    }


def make_call() -> ToolCall:
    return Session(
        SESSION_ID,
        span_id_factory=lambda: SPAN_A,
        clock=lambda: WHEN,
    ).start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments={"RoleName": ROLE_NAME, "PolicyArn": POLICY_ARN},
        instruction=INSTRUCTION,
    )


def expected_body(call: ToolCall) -> bytes:
    return json.dumps(
        call.to_collector_payload(),
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")


def success_body(*, replayed: bool = False) -> bytes:
    return json.dumps(
        {
            "span_id": SPAN_A,
            "raw_s3_key": S3_KEY,
            "raw_s3_version_id": S3_VERSION,
        }
    ).encode("utf-8")


def recording_transport(
    handler,
) -> tuple[httpx.BaseTransport, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def wrap(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    return httpx.MockTransport(wrap), seen


def transport_for(
    http_transport: httpx.BaseTransport, credentials=fake_credentials
) -> CollectorTransport:
    return CollectorTransport(
        collector_url=COLLECTOR_URL,
        region=REGION,
        credentials=credentials,
        http_transport=http_transport,
    )


def test_constructor_and_import_do_not_lookup_credentials_or_network():
    def boom() -> dict[str, str]:
        raise AssertionError("credentials must not be read at construction")

    def fail_client(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("AWS client must not be created")

    with (
        patch("boto3.client", side_effect=fail_client),
        patch("boto3.resource", side_effect=fail_client),
        patch("boto3.Session", side_effect=fail_client),
        patch("httpx.Client", side_effect=fail_client),
    ):
        CollectorTransport(
            collector_url=COLLECTOR_URL,
            region=REGION,
            credentials=boom,
        )


def test_signed_post_uses_execute_api_and_exact_body():
    call = make_call()
    expected = json.dumps(
        call.to_collector_payload(),
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, content=success_body())

    client, seen = recording_transport(handler)
    result = transport_for(client).send(call)
    assert result.outcome == "accepted"
    assert result.reason == "accepted"
    assert result.raw_s3_key == S3_KEY
    assert result.raw_s3_version_id == S3_VERSION
    assert len(seen) == 1
    request = seen[0]
    assert request.method == "POST"
    assert str(request.url) == f"{COLLECTOR_URL}/spans"
    assert request.content == expected
    headers = {key.lower(): value for key, value in request.headers.items()}
    assert headers["content-type"] == "application/json"
    assert headers["x-amz-security-token"] == SESSION_TOKEN
    assert headers["x-amz-content-sha256"]
    authorization = headers["authorization"]
    assert "execute-api" in authorization
    assert f"/{REGION}/execute-api/" in authorization
    assert "aws4_request" in authorization


def test_one_post_per_send_and_repeat_preserves_payload():
    call = make_call()
    original = call.to_collector_payload()
    bodies: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(request.content)
        return httpx.Response(201, content=success_body())

    mock, seen = recording_transport(handler)
    sender = transport_for(mock)
    first = sender.send(call)
    second = sender.send(call)
    assert first.outcome == "accepted"
    assert second.outcome == "accepted"
    assert len(seen) == 2
    assert bodies[0] == bodies[1]
    assert json.loads(bodies[0].decode()) == original
    assert call.span_id == SPAN_A
    assert call.span_id == original["span_id"]
    assert call.tool_call_time == original["tool_call_time"]
    assert call.to_collector_payload() == original
    assert original["instruction"] == INSTRUCTION


def test_replayed_success_is_accepted():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=success_body())

    client, _ = recording_transport(handler)
    result = transport_for(client).send(make_call())
    assert result.outcome == "accepted"
    assert result.reason == "replayed"
    assert result.status_code == 200
    assert result.raw_s3_key == S3_KEY


def test_validation_and_auth_and_conflict_are_rejected():
    cases = [
        (400, "invalid_payload"),
        (401, "authentication_rejected"),
        (403, "authentication_rejected"),
        (409, "identity_conflict"),
    ]
    for status, reason in cases:
        def handler(request: httpx.Request, status=status) -> httpx.Response:
            return httpx.Response(status, json={"detail": "no"})

        client, seen = recording_transport(handler)
        result = transport_for(client).send(make_call())
        assert result.outcome == "rejected"
        assert result.reason == reason
        assert result.status_code == status
        assert result.raw_s3_key is None
        assert len(seen) == 1


def _receipt(
    *,
    span_id: object = SPAN_A,
    raw_s3_key: object = S3_KEY,
    raw_s3_version_id: object = S3_VERSION,
    omit: tuple[str, ...] = (),
) -> bytes:
    body = {
        "span_id": span_id,
        "raw_s3_key": raw_s3_key,
        "raw_s3_version_id": raw_s3_version_id,
    }
    for name in omit:
        body.pop(name, None)
    return json.dumps(body).encode()


def test_malformed_and_contradictory_success_are_uncertain():
    payloads = [
        (b"not-json", "malformed_receipt"),
        (json.dumps(["span"]).encode(), "malformed_receipt"),
        (json.dumps({"span_id": SPAN_A}).encode(), "malformed_receipt"),
        (
            _receipt(span_id="01ARZ3NDEKTSV4RRFFQ69G5FAW"),
            "contradictory_receipt",
        ),
        (_receipt(raw_s3_key=""), "malformed_receipt"),
    ]
    for content, reason in payloads:
        def handler(request: httpx.Request, content=content) -> httpx.Response:
            return httpx.Response(201, content=content)

        client, _ = recording_transport(handler)
        result = transport_for(client).send(make_call())
        assert result.outcome == "uncertain"
        assert result.reason == reason
        assert result.raw_s3_key is None


def test_server_error_timeout_interrupt_redirect_unknown_are_uncertain():
    def server(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"detail": "Internal server error"})

    client, seen = recording_transport(server)
    failed = transport_for(client).send(make_call())
    assert failed.outcome == "uncertain"
    assert failed.reason == "server_error"
    assert failed.raw_s3_key is None
    assert len(seen) == 1

    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("read")

    client, seen = recording_transport(timeout)
    timed = transport_for(client).send(make_call())
    assert timed.outcome == "uncertain"
    assert timed.reason == "timeout"
    assert len(seen) == 1

    def interrupted(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom")

    client, seen = recording_transport(interrupted)
    cut = transport_for(client).send(make_call())
    assert cut.outcome == "uncertain"
    assert cut.reason == "transport_interrupted"
    assert len(seen) == 1

    def redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://other.example/spans"})

    client, seen = recording_transport(redirect)
    redirected = transport_for(client).send(make_call())
    assert redirected.outcome == "uncertain"
    assert redirected.reason == "redirect"
    assert len(seen) == 1

    def unknown(request: httpx.Request) -> httpx.Response:
        return httpx.Response(418, json={"detail": "teapot"})

    client, _ = recording_transport(unknown)
    odd = transport_for(client).send(make_call())
    assert odd.outcome == "uncertain"
    assert odd.reason == "unexpected_status"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"collector_url": "http://collector.example.test", "region": REGION},
        {"collector_url": "https://user:pass@collector.example.test", "region": REGION},
        {"collector_url": "https://collector.example.test/spans#frag", "region": REGION},
        {"collector_url": "https://collector.example.test/spans?x=1", "region": REGION},
        {"collector_url": COLLECTOR_URL, "region": "US-EAST-1"},
        {"collector_url": COLLECTOR_URL, "region": REGION, "timeout": True},
        {"collector_url": COLLECTOR_URL, "region": REGION, "timeout": 0},
        {"collector_url": COLLECTOR_URL, "region": REGION, "timeout": float("inf")},
        {"collector_url": COLLECTOR_URL, "region": REGION, "timeout": float("nan")},
        {"collector_url": COLLECTOR_URL, "region": REGION, "timeout": math.nan},
    ],
)
def test_invalid_configuration_is_preparation_error(kwargs: dict[str, object]):
    with pytest.raises(TransportError) as caught:
        CollectorTransport(credentials=fake_credentials, **kwargs)  # type: ignore[arg-type]
    assert SECRET not in str(caught.value)
    assert SECRET_KEY not in str(caught.value)


def test_credential_and_signing_failures_do_not_post():
    call = make_call()
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, content=success_body())

    client, _ = recording_transport(handler)

    def missing() -> dict[str, str]:
        return {"AccessKeyId": ACCESS_KEY, "SecretAccessKey": SECRET_KEY}

    with pytest.raises(TransportError, match="credentials:"):
        transport_for(client, credentials=missing).send(call)

    def boom() -> dict[str, str]:
        raise RuntimeError(SECRET)

    with pytest.raises(TransportError, match="credentials: provider failed") as caught:
        transport_for(client, credentials=boom).send(call)
    assert SECRET not in str(caught.value)

    with patch("vautyn.transport.SigV4Auth") as auth:
        auth.return_value.add_auth.side_effect = ValueError(SECRET)
        with pytest.raises(TransportError, match="signing:") as sign_error:
            transport_for(client).send(call)
    assert SECRET not in str(sign_error.value)
    assert seen == []


def test_results_and_errors_omit_secrets_and_payload():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, content=success_body())

    client, _ = recording_transport(handler)
    result = transport_for(client).send(make_call())
    encoded = json.dumps(result.to_dict()) + repr(result)
    assert SECRET_KEY not in encoded
    assert SESSION_TOKEN not in encoded
    assert INSTRUCTION not in encoded
    assert "Authorization" not in encoded
    assert result.to_dict()["raw_s3_key"] == S3_KEY


def test_rejects_arbitrary_http_client_injection():
    with pytest.raises(TypeError):
        CollectorTransport(
            collector_url=COLLECTOR_URL,
            region=REGION,
            credentials=fake_credentials,
            http_client=httpx.Client(auth=httpx.BasicAuth("user", "pass")),
        )


def test_digest_challenge_does_not_trigger_another_post():
    challenge = {
        "WWW-Authenticate": 'Digest realm="test", nonce="abc", algorithm=MD5, qop="auth"'
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, headers=challenge, json={"detail": "no"})

    mock, seen = recording_transport(handler)
    result = transport_for(mock).send(make_call())
    assert result.outcome == "rejected"
    assert result.reason == "authentication_rejected"
    assert result.status_code == 401
    assert len(seen) == 1
    authorization = seen[0].headers.get("authorization", "")
    assert authorization.startswith("AWS4-HMAC-SHA256")
    assert not authorization.lower().startswith("digest")

    contrast, contrast_seen = recording_transport(handler)
    with httpx.Client(
        auth=httpx.DigestAuth("user", "pass"),
        transport=contrast,
        follow_redirects=False,
    ) as client:
        response = client.post(f"{COLLECTOR_URL}/spans", content=b"{}")
    assert response.status_code == 401
    assert len(contrast_seen) == 2


def test_inherited_http_auth_cannot_replace_sigv4_authorization():
    def handler(request: httpx.Request) -> httpx.Response:
        authorization = request.headers["authorization"]
        assert authorization.startswith("AWS4-HMAC-SHA256 Credential=")
        assert "execute-api" in authorization
        assert not authorization.lower().startswith("basic")
        assert not authorization.lower().startswith("digest")
        return httpx.Response(201, content=success_body())

    mock, seen = recording_transport(handler)
    captured: dict[str, object] = {}
    real_client = httpx.Client

    def spy(*args: object, **kwargs: object) -> httpx.Client:
        captured.update(kwargs)
        return real_client(*args, **kwargs)

    with patch("vautyn.transport.httpx.Client", side_effect=spy):
        result = transport_for(mock).send(make_call())
    assert result.outcome == "accepted"
    assert captured.get("auth") is None
    assert captured.get("follow_redirects") is False
    assert captured.get("trust_env") is False
    assert len(seen) == 1


def test_production_http_transport_disables_connection_retries():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, content=success_body())

    mock, seen = recording_transport(handler)
    with patch("vautyn.transport.httpx.HTTPTransport", return_value=mock) as factory:
        result = CollectorTransport(
            collector_url=COLLECTOR_URL,
            region=REGION,
            credentials=fake_credentials,
        ).send(make_call())
    factory.assert_called_once_with(retries=0)
    assert result.outcome == "accepted"
    assert len(seen) == 1


ACCEPTED_ENDPOINTS = (
    (COLLECTOR_URL, "https://collector.example.test/spans"),
    (f"{COLLECTOR_URL}/", "https://collector.example.test/spans"),
    (f"{COLLECTOR_URL}/spans", "https://collector.example.test/spans"),
    (f"{COLLECTOR_URL}:443", "https://collector.example.test/spans"),
    (f"{COLLECTOR_URL}:443/spans", "https://collector.example.test/spans"),
    (f"{COLLECTOR_URL}:8443", "https://collector.example.test:8443/spans"),
    (f"{COLLECTOR_URL}:8443/spans", "https://collector.example.test:8443/spans"),
    (f"{COLLECTOR_URL}/prod", "https://collector.example.test/prod/spans"),
    (f"{COLLECTOR_URL}/prod/", "https://collector.example.test/prod/spans"),
    (f"{COLLECTOR_URL}/prod/spans", "https://collector.example.test/prod/spans"),
    ("https://[::1]", "https://[::1]/spans"),
    ("https://[::1]/spans", "https://[::1]/spans"),
    ("https://[::1]:443/spans", "https://[::1]/spans"),
    ("https://[::1]:8443/spans", "https://[::1]:8443/spans"),
    ("https://[2001:db8::1]/spans", "https://[2001:db8::1]/spans"),
    (
        "https://collector.example.test/é",
        "https://collector.example.test/%C3%A9/spans",
    ),
    (
        "https://collector.example.test/é/spans",
        "https://collector.example.test/%C3%A9/spans",
    ),
    (
        "https://collector.example.test/%C3%A9",
        "https://collector.example.test/%C3%A9/spans",
    ),
    (
        "https://collector.example.test/%C3%A9/spans",
        "https://collector.example.test/%C3%A9/spans",
    ),
    (
        "https://collector.example.test/%c3%a9/spans",
        "https://collector.example.test/%c3%a9/spans",
    ),
)


def test_signed_url_matches_dispatched_url():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, content=success_body())

    mock, seen = recording_transport(handler)
    for collector_url in (
        COLLECTOR_URL,
        f"{COLLECTOR_URL}/",
        f"{COLLECTOR_URL}/spans",
        f"{COLLECTOR_URL}:8443",
    ):
        seen.clear()
        sender = CollectorTransport(
            collector_url=collector_url,
            region=REGION,
            credentials=fake_credentials,
            http_transport=mock,
        )
        result = sender.send(make_call())
        assert result.outcome == "accepted"
        assert len(seen) == 1
        assert str(seen[0].url) == sender._spans_url
        if collector_url.endswith(":8443"):
            assert str(seen[0].url) == "https://collector.example.test:8443/spans"
        else:
            assert str(seen[0].url) == "https://collector.example.test/spans"


@pytest.mark.parametrize("collector_url, expected_url", ACCEPTED_ENDPOINTS)
def test_prepared_endpoint_is_signed_and_dispatched(
    collector_url: str, expected_url: str
):
    signed_urls: list[str] = []
    real_signed = _signed_headers

    def spy(*, url: str, body: bytes, region: str, credentials) -> dict[str, str]:
        signed_urls.append(url)
        return real_signed(
            url=url, body=body, region=region, credentials=credentials
        )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, content=success_body())

    mock, seen = recording_transport(handler)
    credential_calls: list[int] = []

    def credentials() -> dict[str, str]:
        credential_calls.append(1)
        return fake_credentials()

    call = make_call()
    body = expected_body(call)
    with (
        patch("botocore.auth.get_current_datetime", return_value=SIGN_TIME),
        patch("vautyn.transport._signed_headers", side_effect=spy),
    ):
        sender = CollectorTransport(
            collector_url=collector_url,
            region=REGION,
            credentials=credentials,
            http_transport=mock,
        )
        assert credential_calls == []
        result = sender.send(call)
    assert result.outcome == "accepted"
    assert credential_calls == [1]
    assert len(seen) == 1
    assert signed_urls == [expected_url]
    assert str(seen[0].url) == expected_url
    assert str(seen[0].url) == sender._spans_url
    assert seen[0].content == body
    assert call.to_collector_payload()["span_id"] == SPAN_A
    with patch("botocore.auth.get_current_datetime", return_value=SIGN_TIME):
        expected_headers = real_signed(
            url=str(seen[0].url),
            body=seen[0].content,
            region=REGION,
            credentials=_credential_snapshot(fake_credentials),
        )
    headers = {key.lower(): value for key, value in seen[0].headers.items()}
    assert headers["authorization"] == expected_headers["Authorization"]
    assert headers["x-amz-date"] == expected_headers["X-Amz-Date"]
    assert headers["host"] == httpx.URL(expected_url).netloc.decode("ascii")


@pytest.mark.parametrize("status", [200, 201])
@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (_receipt(raw_s3_key=f"spans/OTHER_SESSION/{SPAN_A}.json"), "contradictory_receipt"),
        (
            _receipt(raw_s3_key=f"spans/{SESSION_ID}/01ARZ3NDEKTSV4RRFFQ69G5FAW.json"),
            "contradictory_receipt",
        ),
        (
            _receipt(raw_s3_key=f"span/{SESSION_ID}/{SPAN_A}.json"),
            "contradictory_receipt",
        ),
        (
            _receipt(raw_s3_key=f"spans/{SESSION_ID}/{SPAN_A}.json.backup"),
            "contradictory_receipt",
        ),
        (
            _receipt(raw_s3_key="spans/OTHER_SESSION/OTHER_SPAN.json"),
            "contradictory_receipt",
        ),
        (_receipt(omit=("raw_s3_key",)), "malformed_receipt"),
        (_receipt(raw_s3_key=""), "malformed_receipt"),
        (_receipt(raw_s3_key=None), "malformed_receipt"),
        (_receipt(raw_s3_key=123), "malformed_receipt"),
        (_receipt(raw_s3_version_id=""), "malformed_receipt"),
        (_receipt(raw_s3_version_id=None), "malformed_receipt"),
        (_receipt(omit=("raw_s3_version_id",)), "malformed_receipt"),
        (_receipt(span_id=""), "malformed_receipt"),
        (_receipt(span_id=None), "malformed_receipt"),
    ],
)
def test_receipt_key_must_match_submitted_identity(
    status: int, body: bytes, reason: str
):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, content=body)

    mock, seen = recording_transport(handler)
    result = transport_for(mock).send(make_call())
    assert result.outcome == "uncertain"
    assert result.reason == reason
    assert result.raw_s3_key is None
    assert result.raw_s3_version_id is None
    assert len(seen) == 1


@pytest.mark.parametrize("status, reason", [(200, "replayed"), (201, "accepted")])
def test_valid_receipt_is_accepted_for_create_and_replay(status: int, reason: str):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, content=_receipt())

    mock, seen = recording_transport(handler)
    result = transport_for(mock).send(make_call())
    assert result.outcome == "accepted"
    assert result.reason == reason
    assert result.raw_s3_key == S3_KEY
    assert result.raw_s3_version_id == S3_VERSION
    assert len(seen) == 1


INVALID_ENDPOINTS = (
    "https://[broken",
    "https://[::1",
    "https://[broken]",
    "https://[::1]junk",
    "https://[::1]junk/spans",
    "https://[::1]:443junk",
    "https://[::1]:8443junk",
    "https://[::1]:abc",
    "https://[::1]:",
    "https://[::1]:0",
    "https://[::1]:65536",
    "https://collector.example.test:abc",
    "https://collector.example.test:0",
    "https://collector.example.test:65536",
    "https://collector.example.test:99999",
    "https://collector.example.test:-1",
    "https://collector.example.test /spans",
    "https://collector.example.test\n/spans",
    "https://collector.example.test\t",
    "https:// collector.example.test",
    "https://collector.example.test\x00",
    "https://collector.example.test\x7f",
    f"https://user:{SECRET}@collector.example.test",
    "http://collector.example.test",
    "https://collector.example.test/spans#frag",
    "https://collector.example.test/spans?x=1",
)


@pytest.mark.parametrize("collector_url", INVALID_ENDPOINTS)
def test_invalid_endpoint_is_transport_error_without_credentials_or_http(
    collector_url: str,
):
    credential_calls: list[int] = []

    def boom() -> dict[str, str]:
        credential_calls.append(1)
        raise AssertionError("credentials must not be resolved")

    http_calls: list[str] = []

    def fail_http(*_args: object, **_kwargs: object) -> None:
        http_calls.append("client")
        raise AssertionError("HTTP client must not be created")

    def fail_dispatch(request: httpx.Request) -> httpx.Response:
        http_calls.append("dispatch")
        raise AssertionError("HTTP must not be dispatched")

    mock = httpx.MockTransport(fail_dispatch)
    with (
        patch("vautyn.transport.httpx.Client", side_effect=fail_http),
        patch("boto3.client", side_effect=fail_http),
        pytest.raises(TransportError) as caught,
    ):
        CollectorTransport(
            collector_url=collector_url,
            region=REGION,
            credentials=boom,
            http_transport=mock,
        )
    message = str(caught.value)
    formatted = f"{caught.value!r}{message}{caught.value.args!r}"
    assert isinstance(caught.value, TransportError)
    assert caught.value.__cause__ is None
    assert credential_calls == []
    assert http_calls == []
    assert collector_url not in formatted
    assert SECRET not in formatted
    assert SECRET_KEY not in formatted
    assert "broken" not in formatted
    assert "junk" not in formatted
    assert "user:" not in formatted


def test_transport_not_in_lambda_modules():
    for modules in (
        APPLICATION_MODULES,
        COLLECTOR_APPLICATION_MODULES,
        INVESTIGATOR_APPLICATION_MODULES,
    ):
        assert "transport.py" not in modules
        assert "sdk.py" not in modules


class _CollectorAppTransport(httpx.BaseTransport):
    """Drive the real FastAPI collector through a sync httpx transport."""

    def __init__(self, client: TestClient) -> None:
        self._client = client

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        response = self._client.request(
            request.method,
            request.url.path,
            content=request.content,
            headers=request.headers,
        )
        return httpx.Response(
            status_code=response.status_code,
            headers=dict(response.headers),
            content=response.content,
            request=request,
        )


class FakeSpan:
    def __init__(self, *, replayed: bool = False) -> None:
        self.replayed = replayed
        self.span_id = SPAN_A
        self.raw_s3_key = S3_KEY
        self.raw_s3_version_id = S3_VERSION


@pytest.fixture
def collector_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VAUTYN_AUTH_MODE", "local_shared")
    monkeypatch.setenv("VAUTYN_ACCESS_KEY_ID", ACCESS_KEY)
    monkeypatch.setenv("VAUTYN_SECRET_ACCESS_KEY", SECRET_KEY)
    monkeypatch.setenv("VAUTYN_SIGV4_REGION", REGION)
    monkeypatch.setenv("VAUTYN_SIGV4_SERVICE", "execute-api")
    monkeypatch.setenv("VAUTYN_AWS_ACCOUNT", ACCOUNT)
    monkeypatch.setenv("VAUTYN_TABLE", "vautyn-spans")
    monkeypatch.setenv("VAUTYN_BUCKET", "vautyn-evidence")


def test_live_collector_app_acceptance_and_rejections(collector_env: None) -> None:
    call = make_call()
    test_client = TestClient(
        app, base_url=COLLECTOR_URL, follow_redirects=False
    )
    adapter = _CollectorAppTransport(test_client)
    sender = CollectorTransport(
        collector_url=COLLECTOR_URL,
        region=REGION,
        credentials=fake_credentials,
        http_transport=adapter,
    )
    with (
        patch("boto3.client", MagicMock()),
        patch("boto3.resource", MagicMock()),
        patch("vautyn.api.ingest") as ingest,
    ):
        ingest.return_value = FakeSpan()
        created = sender.send(call)
        assert created.outcome == "accepted"
        assert created.reason == "accepted"
        assert created.status_code == 201
        assert ingest.call_args.args[0]["span_id"] == SPAN_A
        assert ingest.call_args.args[0]["session_id"] == SESSION_ID

        ingest.return_value = FakeSpan(replayed=True)
        replayed = sender.send(call)
        assert replayed.outcome == "accepted"
        assert replayed.reason == "replayed"
        assert replayed.status_code == 200

        ingest.side_effect = ValueError("payload missing required fields: instruction")
        invalid = sender.send(call)
        assert invalid.outcome == "rejected"
        assert invalid.reason == "invalid_payload"
        assert invalid.status_code == 400

        ingest.side_effect = SpanConflictError("span identity already belongs to different content")
        conflict = sender.send(call)
        assert conflict.outcome == "rejected"
        assert conflict.reason == "identity_conflict"
        assert conflict.status_code == 409

        ingest.side_effect = RuntimeError("dynamodb failed after s3")
        server = sender.send(call)
        assert server.outcome == "uncertain"
        assert server.reason == "server_error"
        assert server.status_code == 500
        assert server.raw_s3_key is None

    wrong = CollectorTransport(
        collector_url=COLLECTOR_URL,
        region=REGION,
        credentials=lambda: {
            "AccessKeyId": ACCESS_KEY,
            "SecretAccessKey": "not-the-collector-secret",
            "SessionToken": SESSION_TOKEN,
        },
        http_transport=adapter,
    )
    with patch("vautyn.api.ingest") as ingest:
        denied = wrong.send(call)
    assert denied.outcome == "rejected"
    assert denied.reason == "authentication_rejected"
    assert denied.status_code == 403
    ingest.assert_not_called()
