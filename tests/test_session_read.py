"""Investigator session-read authorization and response contract."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from vautyn.api import app as collector_app
from vautyn.investigator_api import app as investigator_app
from vautyn.session_read import (
    SessionInspectionError,
    SessionReadError,
    decode_cursor,
    encode_cursor,
    load_finding_fixtures,
    paginate_items,
    present_item,
    query_session_partition,
)

COLLECTOR_KEY = "AKIDEXAMPLE"
COLLECTOR_SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
INVESTIGATOR_KEY = "AKIDINVESTIGATOREXAMPLE"
INVESTIGATOR_SECRET = "investigatorSecretExample0123456789"
REGION = "us-east-1"
SERVICE = "execute-api"
ACCOUNT = "123456789012"
POSITIVE = "v6275e6533ee24722955c7e185bd11a06"
DENIED = "v3e7e83aec4da47cc8f7856f3f961628d"
DELAYED = "vsyntheticdelayedtelemetry00000001"
AMBIGUOUS = "vlocaltestambiguity00000000000001"
LIVE_AMBIGUOUS = "v8cc00d1ab7dd4f119b6ebf48ac53e646"
PAGED = "vlocaltestpagination000000000001"
PENDING = "vlocaltestpending000000000000001"
FOREIGN = "vlocaltestotheraccount0000000001"
VIOLATION = "vlocaltestpolicyviolation000001"
REVISIONS = "vlocaltestpolicyrevisions0000001"
CATALOG = (
    Path(__file__).resolve().parent / "fixtures" / "session_read" / "catalog.json"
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


@pytest.fixture
def client() -> TestClient:
    return TestClient(investigator_app)


@pytest.fixture
def collector() -> TestClient:
    return TestClient(collector_app)


def sign(
    *,
    method: str,
    url: str,
    access_key: str = INVESTIGATOR_KEY,
    secret: str = INVESTIGATOR_SECRET,
    body: bytes = b"",
) -> dict[str, str]:
    digest = hashlib.sha256(body).hexdigest()
    headers = {
        "Host": "testserver",
        "X-Amz-Content-Sha256": digest,
    }
    aws_request = AWSRequest(method=method, url=url, data=body, headers=headers)
    SigV4Auth(Credentials(access_key, secret), SERVICE, REGION).add_auth(aws_request)
    return {
        key: value.decode("latin-1") if isinstance(value, bytes) else str(value)
        for key, value in aws_request.headers.items()
    }


def get_events(
    client: TestClient,
    session_id: str,
    *,
    limit: str | None = None,
    cursor: str | None = None,
    access_key: str = INVESTIGATOR_KEY,
    secret: str = INVESTIGATOR_SECRET,
) -> Any:
    query = []
    if limit is not None:
        query.append(f"limit={limit}")
    if cursor is not None:
        query.append(f"cursor={cursor}")
    suffix = ("?" + "&".join(query)) if query else ""
    url = f"http://testserver/sessions/{session_id}/events{suffix}"
    headers = sign(method="GET", url=url, access_key=access_key, secret=secret)
    return client.get(f"/sessions/{session_id}/events{suffix}", headers=headers)


def test_missing_authorization_is_rejected(client: TestClient) -> None:
    response = client.get(f"/sessions/{POSITIVE}/events")
    assert response.status_code in (401, 403)
    assert "accessKey" not in response.text
    assert "Secret" not in response.text


def test_collector_credentials_cannot_read_sessions(client: TestClient) -> None:
    response = get_events(
        client, POSITIVE, access_key=COLLECTOR_KEY, secret=COLLECTOR_SECRET
    )
    assert response.status_code == 403


def test_session_id_alone_is_not_authorization(client: TestClient) -> None:
    response = client.get(
        f"/sessions/{POSITIVE}/events",
        headers={"X-Session-Id": POSITIVE},
    )
    assert response.status_code in (401, 403)


def test_collector_app_has_no_session_route(collector: TestClient) -> None:
    url = f"http://testserver/sessions/{POSITIVE}/events"
    headers = sign(method="GET", url=url)
    response = collector.get(f"/sessions/{POSITIVE}/events", headers=headers)
    assert response.status_code == 404


def test_foreign_account_session_is_not_found(client: TestClient) -> None:
    response = get_events(client, FOREIGN)
    assert response.status_code == 404
    assert "hidden" not in response.text


def test_unknown_session_is_not_found(client: TestClient) -> None:
    response = get_events(client, "vdoesnotexist0000000000000000001")
    assert response.status_code == 404


def test_invalid_session_id_is_bad_request(client: TestClient) -> None:
    response = get_events(client, "aws:not-allowed")
    assert response.status_code in (400, 403)


def test_positive_attribution_response(client: TestClient) -> None:
    response = get_events(client, POSITIVE)
    assert response.status_code == 200
    payload = response.json()
    assert payload["numeric_representation"] == "dynamodb_n_as_string"
    assert payload["processing_status"] == "terminal"
    assert payload["aws_account"] == ACCOUNT
    kinds = [item["kind"] for item in payload["items"]]
    assert kinds == ["correlation", "span"] or "span" in kinds
    span = next(item for item in payload["items"] if item["kind"] == "span")
    corr = next(item for item in payload["items"] if item["kind"] == "correlation")
    assert span["provenance"] == "agent_telemetry"
    assert span["evidence_reference"]["presigned_url"] is None
    assert "ASIA" not in json.dumps(payload)
    assert corr["provenance"] == "vautyn_attribution"
    assert corr["attribution"]["status"] == "match"
    assert corr["attribution"]["matched_span_id"] == "01M27G17HS8TB9GWX03BT7ETA8"
    assert span["collector_owned"]["policy_arn"].endswith("vautyn-attribution-deny-only")
    assert corr["receive_count"]["retry_history_inferred"] is False
    assert corr["receive_count"]["value"] == "1"
    assert isinstance(corr["attribution"]["candidates"][0]["total"], str)
    assert corr["policy_findings"]["status"] == "stored"
    finding = corr["policy_findings"]["findings"][0]
    assert len(corr["policy_findings"]["findings"]) == 1
    assert finding["outcome"] == "within_boundary"
    assert finding["reason"] == "approved_tuple"
    assert finding["aws_observation"]["event_id"] == "ba924586-edb6-41d5-9c80-ae534cd3fe3f"
    assert finding["aws_observation"]["region"] == "us-east-1"
    assert "policy_findings" not in span


def test_denied_missing_request_parameters(client: TestClient) -> None:
    response = get_events(client, DENIED)
    assert response.status_code == 200
    corr = next(item for item in response.json()["items"] if item["kind"] == "correlation")
    assert corr["attribution"]["status"] == "no_match"
    assert corr["attribution"]["finalization_reason"] == "candidates_not_attributed"
    assert corr["attribution"]["matched_span_id"] is None
    assert corr["aws_observation"]["error_code"] == "AccessDenied"
    assert "cloudtrail_request_parameters" in corr["unavailable"]
    assert corr["attribution"]["candidates"][0]["eligibility_reason"] == (
        "event_resource_unavailable"
    )
    assert corr["attribution"]["candidates"][0]["eligible"] is False
    findings = corr["policy_findings"]
    assert findings["status"] == "stored"
    assert findings["findings"][0]["outcome"] == "cannot_evaluate"
    assert findings["findings"][0]["reason"] == "required_aws_resource_missing"
    assert corr["attribution"]["status"] == "no_match"


def test_delayed_telemetry_clock_not_retry_log(client: TestClient) -> None:
    response = get_events(client, DELAYED)
    payload = response.json()
    span = next(item for item in payload["items"] if item["kind"] == "span")
    corr = next(item for item in payload["items"] if item["kind"] == "correlation")
    assert span["ingested_at"] > corr["retry_clock"]["first_received_at"]
    assert corr["receive_count"]["value"] == "2"
    assert corr["receive_count"]["meaning"] == "diagnostic_metadata"
    assert "retry_1" not in json.dumps(payload)
    assert corr["policy_findings"]["status"] == "not_evaluated"
    assert corr["policy_findings"]["findings"] == []
    assert corr["policy_findings"]["incomplete_reason"] is None


def test_live_ambiguity_fixture_has_no_winner(client: TestClient) -> None:
    response = get_events(client, LIVE_AMBIGUOUS)
    assert response.status_code == 200
    payload = response.json()
    correlations = [item for item in payload["items"] if item["kind"] == "correlation"]
    assert len(correlations) == 2
    event_ids = {item["event_id"] for item in correlations}
    assert event_ids == {
        "ad23ab3b-b82b-4869-9db7-74d6500f0836",
        "bf18ddd2-33fa-47cf-b9cd-78503dcdc31c",
    }
    for corr in correlations:
        assert corr["attribution"]["status"] == "ambiguous"
        assert corr["attribution"]["matched_span_id"] is None
        assert corr["attribution"]["finalization_reason"] == "ambiguous"
        assert len(corr["attribution"]["candidates"]) == 2
        assert all(candidate["eligible"] is True for candidate in corr["attribution"]["candidates"])
        totals = {candidate["total"] for candidate in corr["attribution"]["candidates"]}
        assert "99.98688528888889" in totals
        assert "99.91559664444445" in totals


def test_local_ambiguity_has_no_winner(client: TestClient) -> None:
    response = get_events(client, AMBIGUOUS)
    corr = next(item for item in response.json()["items"] if item["kind"] == "correlation")
    assert corr["attribution"]["status"] == "ambiguous"
    assert corr["attribution"]["matched_span_id"] is None
    assert len(corr["attribution"]["candidates"]) == 2
    assert all(candidate["eligible"] is True for candidate in corr["attribution"]["candidates"])


def test_pending_has_no_terminal_correlation(client: TestClient) -> None:
    response = get_events(client, PENDING)
    payload = response.json()
    assert payload["processing_status"] == "pending"
    assert all(item["kind"] == "span" for item in payload["items"])
    assert all("policy_findings" not in item for item in payload["items"])


def test_pagination_is_stable_and_non_overlapping(client: TestClient) -> None:
    first = get_events(client, PAGED, limit="1")
    assert first.status_code == 200
    page1 = first.json()
    assert len(page1["items"]) == 1
    assert page1["next_cursor"]
    second = get_events(client, PAGED, limit="1", cursor=page1["next_cursor"])
    page2 = second.json()
    assert len(page2["items"]) == 1
    assert page1["items"][0]["span_id"] != page2["items"][0]["span_id"]
    third = get_events(client, PAGED, limit="1", cursor=page2["next_cursor"])
    page3 = third.json()
    assert page3["next_cursor"] is None
    ids = [
        page1["items"][0]["span_id"],
        page2["items"][0]["span_id"],
        page3["items"][0]["span_id"],
    ]
    assert ids == sorted(ids) or len(set(ids)) == 3


def _encoded_cursor_payload(payload: Any) -> str:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _span_item(sk: str, tool_call_time: str, span_id: str | None = None) -> dict[str, Any]:
    return {
        "PK": "SESSION#vlocaltestsort00000000000000001",
        "SK": sk,
        "span_id": span_id or sk.removeprefix("SPAN#"),
        "session_id": "vlocaltestsort00000000000000001",
        "aws_account": ACCOUNT,
        "tool_name": "aws_iam_attach_policy",
        "canonical_service": "iam",
        "canonical_action": "AttachRolePolicy",
        "primary_resource": "arn:aws:iam::123456789012:role/vautyn-attribution-target-tf",
        "policy_arn": "arn:aws:iam::123456789012:policy/vautyn-attribution-deny-only",
        "arguments": {},
        "instruction": "sort fixture",
        "tool_call_time": tool_call_time,
        "ingested_at": "2026-09-11T13:00:00.100000Z",
        "raw_s3_key": "spans/example.json",
        "raw_s3_version_id": "v1",
    }


def test_invalid_cursor_is_bad_request(client: TestClient) -> None:
    response = get_events(client, PAGED, cursor="%%%")
    assert response.status_code == 400


@pytest.mark.parametrize("payload", [[], None, 1])
def test_non_object_cursor_is_bad_request(client: TestClient, payload: Any) -> None:
    response = get_events(client, PAGED, cursor=_encoded_cursor_payload(payload))
    assert response.status_code == 400


@pytest.mark.parametrize("payload", [[], None, 1])
def test_decode_cursor_rejects_non_object_json(payload: Any) -> None:
    with pytest.raises(SessionReadError, match="invalid cursor"):
        decode_cursor(_encoded_cursor_payload(payload))


def test_event_time_order_places_earlier_span_first(client: TestClient) -> None:
    response = get_events(client, AMBIGUOUS, limit="10")
    times = [item["sort_time"] for item in response.json()["items"]]
    assert times == sorted(times)


def test_sort_uses_parsed_utc_not_lexicographic_strings() -> None:
    earlier = _span_item("SPAN#01LOCALSORTEARLIER000000001", "2026-09-11T09:00:00Z")
    later = _span_item("SPAN#01LOCALSORTLATER00000000001", "2026-09-11T10:00:00+00:00")
    page, _ = paginate_items([later, earlier], limit=10, cursor=None)
    assert [item["SK"] for item in page] == [earlier["SK"], later["SK"]]
    presented = [present_item(item) for item in page]
    assert presented[0]["tool_call_time"] == "2026-09-11T09:00:00Z"
    assert presented[1]["tool_call_time"] == "2026-09-11T10:00:00+00:00"
    assert presented[0]["sort_time"] == "2026-09-11T09:00:00Z"
    assert presented[1]["sort_time"] == "2026-09-11T10:00:00+00:00"


def test_equal_instants_use_stable_sk_tie_breaker_and_original_timestamps() -> None:
    first = _span_item(
        "SPAN#01LOCALTIEA0000000000000001",
        "2026-09-11T12:00:00Z",
        "01LOCALTIEA0000000000000001",
    )
    second = _span_item(
        "SPAN#01LOCALTIEB0000000000000001",
        "2026-09-11T12:00:00.000000Z",
        "01LOCALTIEB0000000000000001",
    )
    page1, cursor = paginate_items([second, first], limit=1, cursor=None)
    assert page1[0]["SK"] == first["SK"]
    assert present_item(page1[0])["tool_call_time"] == "2026-09-11T12:00:00Z"
    assert cursor is not None
    page2, next_cursor = paginate_items([second, first], limit=1, cursor=cursor)
    assert page2[0]["SK"] == second["SK"]
    assert present_item(page2[0])["tool_call_time"] == "2026-09-11T12:00:00.000000Z"
    assert next_cursor is None
    decoded = decode_cursor(encode_cursor(page1[0]))
    assert decoded == decode_cursor(cursor)


def test_dynamodb_store_uses_consistent_query(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VAUTYN_SESSION_STORE", "dynamodb")
    table = MagicMock()
    table.query.return_value = {
        "Items": [
            {
                "PK": f"SESSION#{POSITIVE}",
                "SK": "SPAN#01M27G17HS8TB9GWX03BT7ETA8",
                "span_id": "01M27G17HS8TB9GWX03BT7ETA8",
                "session_id": POSITIVE,
                "aws_account": ACCOUNT,
                "tool_name": "aws_iam_attach_policy",
                "canonical_service": "iam",
                "canonical_action": "AttachRolePolicy",
                "primary_resource": "arn:aws:iam::123456789012:role/vautyn-attribution-target-tf",
                "policy_arn": "arn:aws:iam::123456789012:policy/vautyn-attribution-deny-only",
                "arguments": {},
                "instruction": "x",
                "tool_call_time": "2026-09-11T05:46:21.128144Z",
                "ingested_at": "2026-09-11T05:46:21.400000Z",
                "raw_s3_key": "spans/example.json",
                "raw_s3_version_id": "v1",
            }
        ]
    }
    resource = MagicMock()
    resource.Table.return_value = table
    with patch("vautyn.session_read.boto3.resource", return_value=resource):
        response = get_events(client, POSITIVE)
    assert response.status_code == 200
    assert table.query.call_args.kwargs["ConsistentRead"] is True
    assert response.json()["processing_status"] == "pending"


def _partition_item(sk: str, *, session_id: str = POSITIVE) -> dict[str, str]:
    return {"PK": f"SESSION#{session_id}", "SK": sk}


def test_missing_session_items_is_internal_error_not_not_found(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VAUTYN_SESSION_STORE", "dynamodb")
    table = MagicMock()
    table.query.return_value = {}
    resource = MagicMock()
    resource.Table.return_value = table
    with patch("vautyn.session_read.boto3.resource", return_value=resource):
        response = get_events(client, POSITIVE)
    assert response.status_code == 500
    assert response.json()["detail"] == "Internal server error"
    assert response.status_code != 404


@pytest.mark.parametrize(
    "response",
    [[], {"Items": "not-a-list"}, {"Items": ["not-an-item"]}],
)
def test_session_query_rejects_malformed_response(response: Any) -> None:
    table = MagicMock()
    table.query.return_value = response
    resource = MagicMock()
    resource.Table.return_value = table
    with (
        patch("vautyn.session_read.boto3.resource", return_value=resource),
        pytest.raises(SessionInspectionError),
    ):
        query_session_partition("table", POSITIVE)


def test_session_query_rejects_foreign_item() -> None:
    table = MagicMock()
    table.query.return_value = {
        "Items": [_partition_item("SPAN#one", session_id="foreign")]
    }
    resource = MagicMock()
    resource.Table.return_value = table
    with (
        patch("vautyn.session_read.boto3.resource", return_value=resource),
        pytest.raises(SessionInspectionError, match="foreign item"),
    ):
        query_session_partition("table", POSITIVE)


def test_session_query_rejects_foreign_continuation() -> None:
    table = MagicMock()
    table.query.return_value = {
        "Items": [],
        "LastEvaluatedKey": _partition_item(
            "SPAN#one", session_id="foreign"
        ),
    }
    resource = MagicMock()
    resource.Table.return_value = table
    with (
        patch("vautyn.session_read.boto3.resource", return_value=resource),
        pytest.raises(SessionInspectionError, match="continuation"),
    ):
        query_session_partition("table", POSITIVE)


def test_session_query_rejects_repeated_continuation() -> None:
    key = _partition_item("SPAN#one")
    table = MagicMock()
    table.query.side_effect = [
        {"Items": [], "LastEvaluatedKey": key},
        {"Items": [], "LastEvaluatedKey": key},
    ]
    resource = MagicMock()
    resource.Table.return_value = table
    with (
        patch("vautyn.session_read.boto3.resource", return_value=resource),
        pytest.raises(SessionInspectionError, match="repeated"),
    ):
        query_session_partition("table", POSITIVE)
    assert table.query.call_count == 2


def test_session_query_rejects_page_budget_exhaustion() -> None:
    table = MagicMock()
    table.query.side_effect = [
        {
            "Items": [],
            "LastEvaluatedKey": _partition_item(f"SPAN#{index}"),
        }
        for index in range(2)
    ]
    resource = MagicMock()
    resource.Table.return_value = table
    with (
        patch("vautyn.session_read.MAX_SESSION_QUERY_PAGES", 2),
        patch("vautyn.session_read.boto3.resource", return_value=resource),
        pytest.raises(SessionInspectionError, match="page budget"),
    ):
        query_session_partition("table", POSITIVE)
    assert table.query.call_count == 2


def test_session_query_rejects_time_budget_exhaustion() -> None:
    ticks = iter([0.0, 6.0])
    table = MagicMock()
    table.query.return_value = {"Items": []}
    resource = MagicMock()
    resource.Table.return_value = table
    with (
        patch("vautyn.session_read.boto3.resource", return_value=resource),
        pytest.raises(SessionInspectionError, match="time budget"),
    ):
        query_session_partition("table", POSITIVE, clock=lambda: next(ticks))


def test_session_query_item_cap_is_explicitly_truncated() -> None:
    table = MagicMock()
    table.query.return_value = {
        "Items": [_partition_item("SPAN#one"), _partition_item("SPAN#two")]
    }
    resource = MagicMock()
    resource.Table.return_value = table
    with (
        patch("vautyn.session_read.MAX_PARTITION_ITEMS", 1),
        patch("vautyn.session_read.boto3.resource", return_value=resource),
    ):
        items, truncated = query_session_partition("table", POSITIVE)
    assert items == [_partition_item("SPAN#one")]
    assert truncated is True


def _investigator_event(session_id: str, role: str = "vautyn-investigator-role-tf") -> dict[str, Any]:
    path = f"/sessions/{session_id}/events"
    route_key = "GET /sessions/{session_id}/events"
    return {
        "version": "2.0",
        "routeKey": route_key,
        "rawPath": path,
        "rawQueryString": "",
        "isBase64Encoded": False,
        "headers": {"host": "investapi.execute-api.us-east-1.amazonaws.com"},
        "requestContext": {
            "apiId": "investapi",
            "accountId": ACCOUNT,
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
                    "accountId": ACCOUNT,
                    "userArn": (
                        f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/operator"
                    ),
                }
            },
        },
    }


def test_gateway_investigator_role_can_read(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    from types import SimpleNamespace

    from mangum import Mangum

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
        handler = Mangum(investigator_app, lifespan="off")
        response = handler(_investigator_event(POSITIVE), SimpleNamespace())
    finally:
        loop.close()
        asyncio.set_event_loop(None)
    assert response["statusCode"] == 200
    body = json.loads(response["body"])
    assert body["session_id"] == POSITIVE


def test_gateway_agent_role_cannot_read(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    from types import SimpleNamespace

    from mangum import Mangum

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
        handler = Mangum(investigator_app, lifespan="off")
        response = handler(
            _investigator_event(POSITIVE, role="vautyn-agent-role-tf"),
            SimpleNamespace(),
        )
    finally:
        loop.close()
        asyncio.set_event_loop(None)
    assert response["statusCode"] == 403


def _correlation_from_payload(payload: dict[str, Any]) -> dict[str, Any]:
    return next(item for item in payload["items"] if item["kind"] == "correlation")


def test_violation_finding_is_independent_of_match(client: TestClient) -> None:
    response = get_events(client, VIOLATION)
    assert response.status_code == 200
    corr = _correlation_from_payload(response.json())
    assert corr["attribution"]["status"] == "match"
    assert corr["policy_findings"]["status"] == "stored"
    finding = corr["policy_findings"]["findings"][0]
    assert finding["outcome"] == "violation"
    assert finding["reason"] == "unapproved_tuple"
    assert finding["severity"] == "medium"
    assert finding["aws_observation"]["event_id"] == (
        "bbbbbbbb-cccc-dddd-eeee-policyviol0001"
    )


def test_all_persisted_revisions_are_returned(client: TestClient) -> None:
    response = get_events(client, REVISIONS)
    assert response.status_code == 200
    corr = _correlation_from_payload(response.json())
    findings = corr["policy_findings"]["findings"]
    assert corr["policy_findings"]["status"] == "stored"
    assert [item["boundary_version"] for item in findings] == ["1", "2"]
    assert findings[0]["boundary_digest"] != findings[1]["boundary_digest"]
    assert findings[0]["finding_id"] != findings[1]["finding_id"]


def test_malformed_stored_finding_is_internal_error(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    items = load_finding_fixtures()
    items.append(
        {
            "PK": f"ACCOUNT#{ACCOUNT}",
            "SK": "FINDING#ba924586-edb6-41d5-9c80-ae534cd3fe3f#us-east-1#VAUTYN-IAM-001#1#1#00",
            "record_type": "policy_finding",
        }
    )
    monkeypatch.setattr(
        "vautyn.session_read.load_finding_fixtures", lambda path=None: items
    )
    response = get_events(client, POSITIVE)
    assert response.status_code == 500
    assert response.json()["detail"] == "Internal server error"
    assert "not_evaluated" not in response.text
    assert "within_boundary" not in response.text


def test_finding_query_failure_is_internal_error(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VAUTYN_SESSION_STORE", "dynamodb")
    session_items = json.loads(CATALOG.read_text(encoding="utf-8"))["sessions"][
        POSITIVE
    ]["items"]
    table = MagicMock()
    table.query.side_effect = [
        {"Items": session_items},
        ClientError(
            {"Error": {"Code": "InternalServerError", "Message": "boom"}},
            "Query",
        ),
    ]
    resource = MagicMock()
    resource.Table.return_value = table
    with patch("vautyn.session_read.boto3.resource", return_value=resource):
        response = get_events(client, POSITIVE)
    assert response.status_code == 500
    assert response.json()["detail"] == "Internal server error"
    assert table.query.call_count == 2


def test_looping_finding_continuation_is_internal_error(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VAUTYN_SESSION_STORE", "dynamodb")
    session_items = json.loads(CATALOG.read_text(encoding="utf-8"))["sessions"][
        POSITIVE
    ]["items"]
    looping_key = {
        "PK": f"ACCOUNT#{ACCOUNT}",
        "SK": "FINDING#ba924586-edb6-41d5-9c80-ae534cd3fe3f#us-east-1",
    }
    table = MagicMock()
    table.query.side_effect = [
        {"Items": session_items},
        {"Items": [], "LastEvaluatedKey": looping_key},
        {"Items": [], "LastEvaluatedKey": looping_key},
    ]
    resource = MagicMock()
    resource.Table.return_value = table
    with patch("vautyn.session_read.boto3.resource", return_value=resource):
        response = get_events(client, POSITIVE)
    assert response.status_code == 500
    assert response.json()["detail"] == "Internal server error"


def test_missing_finding_items_is_internal_error_not_not_evaluated(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VAUTYN_SESSION_STORE", "dynamodb")
    session_items = json.loads(CATALOG.read_text(encoding="utf-8"))["sessions"][
        POSITIVE
    ]["items"]
    table = MagicMock()
    table.query.side_effect = [
        {"Items": session_items},
        {},
    ]
    resource = MagicMock()
    resource.Table.return_value = table
    with patch("vautyn.session_read.boto3.resource", return_value=resource):
        response = get_events(client, POSITIVE)
    assert response.status_code == 500
    assert response.json()["detail"] == "Internal server error"
    assert "not_evaluated" not in response.text
    assert table.query.call_count == 2


def test_malformed_finding_continuation_is_internal_error_not_not_evaluated(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VAUTYN_SESSION_STORE", "dynamodb")
    session_items = json.loads(CATALOG.read_text(encoding="utf-8"))["sessions"][
        POSITIVE
    ]["items"]
    table = MagicMock()
    table.query.side_effect = [
        {"Items": session_items},
        {"Items": [], "LastEvaluatedKey": {"unexpected": "value"}},
        {"Items": [{"should": "not-be-queried"}]},
    ]
    resource = MagicMock()
    resource.Table.return_value = table
    with patch("vautyn.session_read.boto3.resource", return_value=resource):
        response = get_events(client, POSITIVE)
    assert response.status_code == 500
    assert response.json()["detail"] == "Internal server error"
    assert "not_evaluated" not in response.text
    assert table.query.call_count == 2


def test_additive_policy_findings_preserve_existing_session_shape(
    client: TestClient,
) -> None:
    response = get_events(client, POSITIVE)
    payload = response.json()
    corr = _correlation_from_payload(payload)
    required = {
        "kind",
        "provenance",
        "sort_time",
        "event_id",
        "session_id",
        "aws_observation",
        "attribution",
        "retry_clock",
        "receive_count",
        "unavailable",
        "policy_findings",
    }
    assert required <= set(corr)
    assert set(payload) >= {
        "session_id",
        "aws_account",
        "found",
        "processing_status",
        "numeric_representation",
        "items",
        "next_cursor",
        "truncated_scan",
    }
    assert payload["truncated_scan"] is False
    assert payload["next_cursor"] is None or isinstance(payload["next_cursor"], str)
