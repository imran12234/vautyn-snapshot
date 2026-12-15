"""CloudTrail event lookup contract, storage validation, and authorization."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
from types import SimpleNamespace
from typing import Any

import pytest
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from mangum import Mangum

from tests.test_policy_finding import (
    ACCOUNT,
    EVENT_ID,
    SOURCE_IDENTITY,
    detail_event,
    record_for,
    valid_boundary_doc,
    without_source_identity,
)
from vautyn.api import app as collector_app
from vautyn.event_read import EventInspectionError, EventReadError, read_event
from vautyn.investigator_api import app as investigator_app
from vautyn.session_findings import FindingLookupError

COLLECTOR_KEY = "AKIDEXAMPLE"
COLLECTOR_SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
INVESTIGATOR_KEY = "AKIDINVESTIGATOREXAMPLE"
INVESTIGATOR_SECRET = "investigatorSecretExample0123456789"
REGION = "us-east-1"
SERVICE = "execute-api"
FIXTURE_EVENT = "ba924586-edb6-41d5-9c80-ae534cd3fe3f"


class FakeQuery:
    def __init__(self, pages: list[dict[str, Any]]) -> None:
        self.pages = list(pages)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        return self.pages.pop(0) if self.pages else {"Items": []}


class FakeGet:
    def __init__(self, response: Any) -> None:
        self.response = response
        self.calls: list[dict[str, Any]] = []

    def __call__(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def _finding(*, source_identity: bool = True) -> dict[str, Any]:
    event = detail_event()
    if not source_identity:
        event = without_source_identity(event)
    return record_for(event).to_item()


def _correlation(**overrides: Any) -> dict[str, Any]:
    item = {
        "PK": f"SESSION#{SOURCE_IDENTITY}",
        "SK": f"CORRELATION#{EVENT_ID}",
        "record_type": "correlation",
        "terminal": True,
        "aws_account": ACCOUNT,
        "event_id": EVENT_ID,
        "session_id": SOURCE_IDENTITY,
    }
    item.update(overrides)
    return item


def _read(query: FakeQuery, getter: FakeGet) -> dict[str, Any]:
    return read_event(
        EVENT_ID,
        account=ACCOUNT,
        table_name="vautyn-spans",
        store="dynamodb",
        query_page=query,
        get_item=getter,
    )


def test_event_lookup_reads_one_exact_correlation_consistently() -> None:
    query = FakeQuery([{"Items": [_finding()]}])
    getter = FakeGet({"Item": _correlation()})
    payload = _read(query, getter)
    assert payload["found"] is True
    assert payload["aws_account"] == ACCOUNT
    assert payload["policy_findings"]["status"] == "stored"
    assert payload["session_link"] == {
        "status": "linked",
        "message": "Final correlation linked to this event.",
        "session_id": SOURCE_IDENTITY,
        "events_path": f"/sessions/{SOURCE_IDENTITY}/events",
    }
    assert len(query.calls) == 1
    assert query.calls[0]["ConsistentRead"] is True
    assert getter.calls == [
        {
            "Key": {
                "PK": f"SESSION#{SOURCE_IDENTITY}",
                "SK": f"CORRELATION#{EVENT_ID}",
            },
            "ConsistentRead": True,
        }
    ]


def test_missing_source_identity_is_explicit_and_does_not_read_correlation() -> None:
    query = FakeQuery([{"Items": [_finding(source_identity=False)]}])
    getter = FakeGet(AssertionError("get_item must not be called"))
    payload = _read(query, getter)
    assert payload["session_link"]["status"] == "no_session_identity_recorded"
    assert payload["session_link"]["message"] == "No session identity recorded."
    assert getter.calls == []
    assert "skipped" not in json.dumps(payload).lower()


def test_missing_correlation_is_a_distinct_non_error_state() -> None:
    payload = _read(FakeQuery([{"Items": [_finding()]}]), FakeGet({}))
    assert payload["session_link"]["status"] == "correlation_not_found"
    assert payload["session_link"]["session_id"] == SOURCE_IDENTITY
    assert payload["session_link"]["events_path"] is None


def test_complete_miss_states_policy_processing_coverage() -> None:
    getter = FakeGet(AssertionError("get_item must not be called"))
    payload = _read(FakeQuery([{"Items": []}]), getter)
    assert payload["found"] is False
    assert payload["session_link"]["status"] == "finding_not_found"
    assert payload["coverage"]["policy_processing_required"] is True
    assert "disabled" in payload["coverage"]["message"]
    assert getter.calls == []


def test_exhausted_finding_page_budget_is_explicitly_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("vautyn.session_findings.MAX_FINDING_QUERY_PAGES", 1)
    continuation = {
        "PK": f"ACCOUNT#{ACCOUNT}",
        "SK": f"FINDING#{EVENT_ID}#us-east-1",
    }
    getter = FakeGet(AssertionError("get_item must not be called"))
    payload = _read(
        FakeQuery([{"Items": [], "LastEvaluatedKey": continuation}]), getter
    )
    assert payload["found"] is False
    assert payload["policy_findings"]["status"] == "incomplete"
    assert payload["session_link"]["status"] == "finding_lookup_incomplete"
    assert getter.calls == []


@pytest.mark.parametrize(
    "response",
    [
        [],
        {"Item": None},
        {"Item": "not-a-record"},
        {"Item": _correlation(PK="SESSION#foreign")},
        {"Item": _correlation(SK="CORRELATION#foreign")},
        {"Item": _correlation(record_type="span")},
        {"Item": _correlation(terminal=False)},
        {"Item": _correlation(aws_account="210987654321")},
        {"Item": _correlation(event_id="foreign")},
        {"Item": _correlation(session_id="foreign")},
    ],
)
def test_malformed_or_mismatched_correlation_preserves_findings(
    response: Any, caplog: pytest.LogCaptureFixture,
) -> None:
    payload = _read(FakeQuery([{"Items": [_finding()]}]), FakeGet(response))
    assert payload["policy_findings"]["findings"]
    assert payload["session_link"]["status"] == "correlation_unreadable"
    assert payload["session_link"]["session_id"] is None
    assert payload["session_link"]["events_path"] is None
    assert "event correlation link unreadable" in caplog.text


def test_correlation_service_failure_preserves_findings() -> None:
    error = ClientError(
        {"Error": {"Code": "InternalServerError", "Message": "boom"}},
        "GetItem",
    )
    payload = _read(FakeQuery([{"Items": [_finding()]}]), FakeGet(error))
    assert payload["session_link"]["status"] == "correlation_unreadable"


def test_foreign_finding_key_from_account_query_is_inspection_failure() -> None:
    foreign = _finding()
    foreign["PK"] = "ACCOUNT#210987654321"
    with pytest.raises(FindingLookupError, match="foreign item"):
        _read(FakeQuery([{"Items": [foreign]}]), FakeGet({}))


def test_finding_revisions_with_different_source_identity_are_rejected() -> None:
    other_event = copy.deepcopy(detail_event())
    session = other_event["userIdentity"]["sessionContext"]
    session["sourceIdentity"] = "v-other-session-00000000000001"
    other = record_for(
        other_event,
        valid_boundary_doc(boundary_version=2),
    ).to_item()
    payload = _read(FakeQuery([{"Items": [_finding(), other]}]), FakeGet({}))
    assert payload["session_link"]["status"] == "correlation_unreadable"


@pytest.mark.parametrize("event_id", ["", "contains#hash", "contains/slash", "a" * 129])
def test_invalid_event_id_is_rejected(event_id: str) -> None:
    with pytest.raises(EventReadError):
        read_event(
            event_id,
            account=ACCOUNT,
            table_name="vautyn-spans",
            store="dynamodb",
            query_page=FakeQuery([]),
            get_item=FakeGet({}),
        )


@pytest.fixture(autouse=True)
def investigator_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VAUTYN_INVESTIGATOR_AUTH_MODE", "local_shared")
    monkeypatch.setenv("VAUTYN_INVESTIGATOR_ACCESS_KEY_ID", INVESTIGATOR_KEY)
    monkeypatch.setenv("VAUTYN_INVESTIGATOR_SECRET_ACCESS_KEY", INVESTIGATOR_SECRET)
    monkeypatch.setenv("VAUTYN_INVESTIGATOR_SIGV4_REGION", REGION)
    monkeypatch.setenv("VAUTYN_INVESTIGATOR_SIGV4_SERVICE", SERVICE)
    monkeypatch.setenv("VAUTYN_ACCESS_KEY_ID", COLLECTOR_KEY)
    monkeypatch.setenv("VAUTYN_SECRET_ACCESS_KEY", COLLECTOR_SECRET)
    monkeypatch.setenv("VAUTYN_SIGV4_REGION", REGION)
    monkeypatch.setenv("VAUTYN_SIGV4_SERVICE", SERVICE)
    monkeypatch.setenv("VAUTYN_AUTH_MODE", "local_shared")
    monkeypatch.setenv("VAUTYN_AWS_ACCOUNT", ACCOUNT)
    monkeypatch.setenv("VAUTYN_SESSION_STORE", "fixtures")
    monkeypatch.setenv("VAUTYN_TABLE", "vautyn-spans")


def _sign(
    url: str,
    *,
    access_key: str = INVESTIGATOR_KEY,
    secret: str = INVESTIGATOR_SECRET,
) -> dict[str, str]:
    headers = {
        "Host": "testserver",
        "X-Amz-Content-Sha256": hashlib.sha256(b"").hexdigest(),
    }
    request = AWSRequest(method="GET", url=url, data=b"", headers=headers)
    SigV4Auth(Credentials(access_key, secret), SERVICE, REGION).add_auth(request)
    return {key: str(value) for key, value in request.headers.items()}


def _get_event(
    client: TestClient,
    event_id: str,
    *,
    access_key: str = INVESTIGATOR_KEY,
    secret: str = INVESTIGATOR_SECRET,
) -> Any:
    path = f"/events/{event_id}/findings"
    return client.get(
        path,
        headers=_sign(
            f"http://testserver{path}", access_key=access_key, secret=secret
        ),
    )


def test_event_route_returns_findings_and_verified_session_link() -> None:
    with TestClient(investigator_app) as client:
        response = _get_event(client, FIXTURE_EVENT)
    assert response.status_code == 200
    payload = response.json()
    assert payload["event_id"] == FIXTURE_EVENT
    assert payload["aws_account"] == ACCOUNT
    assert payload["session_link"]["status"] == "linked"
    assert payload["session_link"]["events_path"].startswith("/sessions/")
    assert payload["policy_findings"]["findings"]


def test_event_route_miss_explains_policy_processing_coverage() -> None:
    with TestClient(investigator_app) as client:
        response = _get_event(client, "00000000-0000-0000-0000-000000000000")
    assert response.status_code == 404
    assert "policy processing was disabled" in response.json()["detail"]


@pytest.mark.parametrize("error_type", [EventInspectionError, FindingLookupError])
def test_event_route_inspection_failure_is_500_not_404(
    monkeypatch: pytest.MonkeyPatch, error_type: type[Exception],
) -> None:
    def fail(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise error_type("stored evidence is malformed")

    monkeypatch.setattr("vautyn.investigator_api.read_event", fail)
    with TestClient(investigator_app) as client:
        response = _get_event(client, FIXTURE_EVENT)
    assert response.status_code == 500
    assert response.json()["detail"] == "Internal server error"
    assert response.status_code != 404


def test_collector_credentials_cannot_read_event_findings() -> None:
    with TestClient(investigator_app) as client:
        response = _get_event(
            client,
            FIXTURE_EVENT,
            access_key=COLLECTOR_KEY,
            secret=COLLECTOR_SECRET,
        )
    assert response.status_code == 403


def test_collector_app_has_no_event_findings_route() -> None:
    path = f"/events/{FIXTURE_EVENT}/findings"
    with TestClient(collector_app) as client:
        response = client.get(path, headers=_sign(f"http://testserver{path}"))
    assert response.status_code == 404


def _gateway_event(
    event_id: str,
    *,
    role: str = "vautyn-investigator-role-tf",
    account: str = ACCOUNT,
) -> dict[str, Any]:
    path = f"/events/{event_id}/findings"
    route_key = "GET /events/{event_id}/findings"
    return {
        "version": "2.0",
        "routeKey": route_key,
        "rawPath": path,
        "rawQueryString": "",
        "isBase64Encoded": False,
        "headers": {"host": "investapi.execute-api.us-east-1.amazonaws.com"},
        "requestContext": {
            "apiId": "investapi",
            "accountId": account,
            "stage": "$default",
            "routeKey": route_key,
            "http": {
                "method": "GET",
                "path": path,
                "sourceIp": "127.0.0.1",
                "protocol": "HTTP/1.1",
            },
            "authorizer": {
                "iam": {
                    "accountId": account,
                    "userArn": f"arn:aws:sts::{account}:assumed-role/{role}/operator",
                }
            },
        },
    }


def _invoke_gateway(monkeypatch: pytest.MonkeyPatch, event: dict[str, Any]) -> Any:
    monkeypatch.setenv("VAUTYN_INVESTIGATOR_AUTH_MODE", "api_gateway_iam")
    monkeypatch.setenv("VAUTYN_INVESTIGATOR_API_ID", "investapi")
    monkeypatch.setenv(
        "VAUTYN_INVESTIGATOR_CALLER_ROLE_ARN",
        f"arn:aws:iam::{ACCOUNT}:role/vautyn-investigator-role-tf",
    )
    monkeypatch.setenv(
        "VAUTYN_COLLECTOR_CALLER_ROLE_ARN",
        f"arn:aws:iam::{ACCOUNT}:role/vautyn-agent-role-tf",
    )
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        return Mangum(investigator_app, lifespan="off")(event, SimpleNamespace())
    finally:
        loop.close()
        asyncio.set_event_loop(None)


def test_gateway_investigator_role_can_read_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    response = _invoke_gateway(monkeypatch, _gateway_event(FIXTURE_EVENT))
    assert response["statusCode"] == 200


def test_gateway_agent_role_cannot_read_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    response = _invoke_gateway(
        monkeypatch,
        _gateway_event(FIXTURE_EVENT, role="vautyn-agent-role-tf"),
    )
    assert response["statusCode"] == 403


def test_gateway_foreign_account_cannot_read_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    response = _invoke_gateway(
        monkeypatch,
        _gateway_event(FIXTURE_EVENT, account="210987654321"),
    )
    assert response["statusCode"] == 403


@pytest.mark.parametrize("path", [f"/events/{FIXTURE_EVENT}/findings", "/sessions/v" + "a" * 32 + "/events"])
def test_missing_authorized_identity_binding_fails_closed(path: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from vautyn.auth import verify_investigator_auth

    def fail_read(*args: Any, **kwargs: Any) -> None:
        pytest.fail("storage must not be read without an authorized identity binding")

    monkeypatch.setattr("vautyn.investigator_api.read_event", fail_read)
    monkeypatch.setattr("vautyn.investigator_api.read_session", fail_read)
    investigator_app.dependency_overrides[verify_investigator_auth] = lambda: b""
    try:
        with TestClient(investigator_app) as client:
            response = client.get(path)
        assert response.status_code == 403
    finally:
        investigator_app.dependency_overrides.pop(verify_investigator_auth, None)


def test_correlation_unreadable_log_includes_safe_validation_reason(caplog):
    payload = _read(FakeQuery([{"Items": [_finding()]}]), FakeGet({"Item": _correlation(terminal=False)}))
    assert payload["session_link"]["status"] == "correlation_unreadable"
    assert "reason=linked correlation is not final" in caplog.text


def test_correlation_unreadable_log_does_not_expose_exception_bodies(caplog):
    raw_body = "synthetic_private_error_body"
    payload = _read(FakeQuery([{"Items": [_finding()]}]), FakeGet(EventInspectionError(raw_body)))
    assert payload["session_link"]["status"] == "correlation_unreadable"
    assert "reason=EventInspectionError" in caplog.text
    assert raw_body not in caplog.text
