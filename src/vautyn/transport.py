"""Authenticated collector transport for prepared ToolCall records.

This module signs and POSTs an existing Part 2A payload. It does not
capture telemetry, assume a role, execute a tool, or claim that
session_id equals AWS SourceIdentity. The collector enforces identity
binding.

Delivery outcomes are accepted, rejected, or uncertain. Local
preparation failures raise TransportError before any HTTP POST.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

import httpx
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from vautyn.sdk import SdkError, ToolCall

SIGV4_SERVICE = "execute-api"
DEFAULT_TIMEOUT_SECONDS = 10.0
REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
CREDENTIAL_FIELDS = ("AccessKeyId", "SecretAccessKey", "SessionToken")
SUCCESS_STATUSES = frozenset({200, 201})
AUTH_REJECT_STATUSES = frozenset({401, 403})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
Outcome = Literal["accepted", "rejected", "uncertain"]


class TransportError(SdkError):
    """Local transport preparation failed; no HTTP POST was attempted."""


@dataclass(frozen=True, slots=True)
class TemporaryCredentials:
    access_key_id: str
    secret_access_key: str
    session_token: str

    def __repr__(self) -> str:
        return "TemporaryCredentials(access_key_id=..., session_token=...)"


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    outcome: Outcome
    reason: str
    session_id: str
    span_id: str
    status_code: int | None = None
    raw_s3_key: str | None = None
    raw_s3_version_id: str | None = None
    request_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "session_id": self.session_id,
            "span_id": self.span_id,
            "status_code": self.status_code,
            "raw_s3_key": self.raw_s3_key,
            "raw_s3_version_id": self.raw_s3_version_id,
            "request_id": self.request_id,
        }

    def __repr__(self) -> str:
        return (
            f"DeliveryResult(outcome={self.outcome!r}, reason={self.reason!r}, "
            f"session_id={self.session_id!r}, span_id={self.span_id!r}, "
            f"status_code={self.status_code!r})"
        )


class CollectorTransport:
    """IAM SigV4 POST of a validated ToolCall to POST /spans.

    The SDK constructs the HTTP client. Tests may inject an
    httpx.BaseTransport through http_transport; that seam is trusted not
    to perform extra I/O. Arbitrary httpx.Client objects are not accepted.
    """

    def __init__(
        self,
        *,
        collector_url: str,
        region: str,
        credentials: Callable[[], object],
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        http_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._spans_url = _spans_url(collector_url)
        self._region = _region(region)
        if not callable(credentials):
            raise TransportError("credentials: must be a provider called at send()")
        self._credentials = credentials
        self._timeout = httpx.Timeout(_timeout_seconds(timeout))
        if http_transport is not None and not isinstance(
            http_transport, httpx.BaseTransport
        ):
            raise TransportError("http_transport: must be an httpx.BaseTransport")
        self._http_transport = http_transport

    def send(self, call: ToolCall) -> DeliveryResult:
        if not isinstance(call, ToolCall):
            raise TransportError("call: must be a validated ToolCall")
        body = _payload_bytes(call)
        snapshot = _credential_snapshot(self._credentials)
        headers = _signed_headers(
            url=self._spans_url,
            body=body,
            region=self._region,
            credentials=snapshot,
        )
        transport = self._http_transport
        if transport is None:
            transport = httpx.HTTPTransport(retries=0)
        client = httpx.Client(
            auth=None,
            follow_redirects=False,
            timeout=self._timeout,
            transport=transport,
            trust_env=False,
        )
        try:
            response = client.post(
                self._spans_url,
                content=body,
                headers=headers,
                timeout=self._timeout,
                follow_redirects=False,
                auth=None,
            )
            return _classify_response(call, response)
        except httpx.TimeoutException:
            return _result(call, "uncertain", "timeout")
        except httpx.RequestError:
            return _result(call, "uncertain", "transport_interrupted")
        finally:
            client.close()


def _spans_url(value: object) -> str:
    if not isinstance(value, str) or isinstance(value, bool):
        raise TransportError("collector_url: must be a string")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise TransportError("collector_url: invalid")
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        raise TransportError("collector_url: invalid") from None
    if parts.scheme != "https":
        raise TransportError("collector_url: must be HTTPS")
    if parts.username is not None or parts.password is not None:
        raise TransportError("collector_url: must not contain credentials")
    if parts.fragment:
        raise TransportError("collector_url: must not contain a fragment")
    if parts.query:
        raise TransportError("collector_url: must not contain a query string")
    if not hostname:
        raise TransportError("collector_url: host is required")
    if port is not None and not 1 <= port <= 65535:
        raise TransportError("collector_url: invalid")
    _validate_authority(parts.netloc)
    path = parts.path or ""
    if "//" in path or ".." in path.split("/"):
        raise TransportError("collector_url: unsupported path")
    trimmed = path.rstrip("/")
    if trimmed in ("",):
        path = "/spans"
    elif trimmed.endswith("/spans"):
        path = trimmed
    else:
        path = f"{trimmed}/spans"
    if path.endswith("/spans/spans"):
        raise TransportError("collector_url: unsupported path")
    candidate = urlunsplit(("https", parts.netloc, path, "", ""))
    return _httpx_url(candidate)


def _validate_authority(netloc: str) -> None:
    """Reject incomplete or junk-suffixed bracketed IPv6 authorities."""
    if "[" not in netloc and "]" not in netloc:
        return
    close = netloc.find("]")
    if not netloc.startswith("[") or close < 2:
        raise TransportError("collector_url: invalid")
    if "]" in netloc[close + 1 :]:
        raise TransportError("collector_url: invalid")
    rest = netloc[close + 1 :]
    if rest == "":
        return
    if not rest.startswith(":"):
        raise TransportError("collector_url: invalid")
    port_text = rest[1:]
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise TransportError("collector_url: invalid")


def _httpx_url(candidate: str) -> str:
    """Return HTTPX's final URL string, used for both signing and dispatch."""
    try:
        prepared = httpx.URL(candidate)
    except (httpx.InvalidURL, ValueError):
        raise TransportError("collector_url: invalid") from None
    if (
        prepared.scheme != "https"
        or prepared.userinfo
        or prepared.query
        or prepared.fragment
        or not prepared.host
    ):
        raise TransportError("collector_url: invalid")
    if prepared.port is not None and not 1 <= prepared.port <= 65535:
        raise TransportError("collector_url: invalid")
    final = str(prepared)
    try:
        if str(httpx.URL(final)) != final:
            raise TransportError("collector_url: invalid")
    except (httpx.InvalidURL, ValueError):
        raise TransportError("collector_url: invalid") from None
    return final


def _region(value: object) -> str:
    if not isinstance(value, str) or isinstance(value, bool):
        raise TransportError("region: must be a string")
    if not REGION_RE.fullmatch(value):
        raise TransportError("region: must be an AWS region identifier")
    return value


def _timeout_seconds(value: object) -> float:
    if isinstance(value, bool) or type(value) not in (int, float):
        raise TransportError("timeout: must be a finite positive number")
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise TransportError("timeout: must be a finite positive number")
    return seconds


def _payload_bytes(call: ToolCall) -> bytes:
    try:
        payload = call.to_collector_payload()
        return json.dumps(
            payload,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, SdkError) as exc:
        raise TransportError("payload: cannot serialize collector body") from exc


def _credential_snapshot(
    provider: Callable[[], object],
) -> TemporaryCredentials:
    try:
        raw = provider()
    except TransportError:
        raise
    except Exception as exc:
        raise TransportError("credentials: provider failed") from exc
    if isinstance(raw, TemporaryCredentials):
        mapping = {
            "AccessKeyId": raw.access_key_id,
            "SecretAccessKey": raw.secret_access_key,
            "SessionToken": raw.session_token,
        }
    elif isinstance(raw, Mapping):
        mapping = dict(raw)
    else:
        raise TransportError("credentials: must be a mapping")
    values: dict[str, str] = {}
    missing = False
    for name in CREDENTIAL_FIELDS:
        value = mapping.get(name)
        if not isinstance(value, str) or not value:
            missing = True
            continue
        values[name] = value
    if missing:
        raise TransportError("credentials: missing required fields")
    return TemporaryCredentials(
        access_key_id=values["AccessKeyId"],
        secret_access_key=values["SecretAccessKey"],
        session_token=values["SessionToken"],
    )


def _signed_headers(
    *,
    url: str,
    body: bytes,
    region: str,
    credentials: TemporaryCredentials,
) -> dict[str, str]:
    digest = hashlib.sha256(body).hexdigest()
    aws_request = AWSRequest(
        method="POST",
        url=url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Amz-Content-Sha256": digest,
        },
    )
    signing = Credentials(
        credentials.access_key_id,
        credentials.secret_access_key,
        credentials.session_token,
    )
    try:
        SigV4Auth(signing, SIGV4_SERVICE, region).add_auth(aws_request)
    except Exception as exc:
        raise TransportError("signing: failed") from exc
    return {
        key: value.decode("latin-1") if isinstance(value, bytes) else str(value)
        for key, value in aws_request.headers.items()
    }


def _classify_response(call: ToolCall, response: httpx.Response) -> DeliveryResult:
    status = response.status_code
    request_id = _optional_request_id(response)
    if status in REDIRECT_STATUSES:
        return _result(call, "uncertain", "redirect", status, request_id=request_id)
    if status in SUCCESS_STATUSES:
        return _classify_success(call, response, status, request_id)
    if status == 400:
        return _result(call, "rejected", "invalid_payload", status, request_id=request_id)
    if status in AUTH_REJECT_STATUSES:
        return _result(
            call, "rejected", "authentication_rejected", status, request_id=request_id
        )
    if status == 409:
        return _result(call, "rejected", "identity_conflict", status, request_id=request_id)
    if 500 <= status <= 599:
        return _result(call, "uncertain", "server_error", status, request_id=request_id)
    return _result(call, "uncertain", "unexpected_status", status, request_id=request_id)


def _classify_success(
    call: ToolCall,
    response: httpx.Response,
    status: int,
    request_id: str | None,
) -> DeliveryResult:
    try:
        data = json.loads(response.content)
    except (ValueError, UnicodeError):
        return _result(call, "uncertain", "malformed_receipt", status, request_id=request_id)
    if not isinstance(data, dict):
        return _result(call, "uncertain", "malformed_receipt", status, request_id=request_id)
    echoed = data.get("span_id")
    raw_s3_key = data.get("raw_s3_key")
    raw_s3_version_id = data.get("raw_s3_version_id")
    if (
        not isinstance(echoed, str)
        or echoed == ""
        or not isinstance(raw_s3_key, str)
        or raw_s3_key == ""
        or not isinstance(raw_s3_version_id, str)
        or raw_s3_version_id == ""
    ):
        return _result(call, "uncertain", "malformed_receipt", status, request_id=request_id)
    expected_key = f"spans/{call.session_id}/{call.span_id}.json"
    if echoed != call.span_id or raw_s3_key != expected_key:
        return _result(
            call, "uncertain", "contradictory_receipt", status, request_id=request_id
        )
    reason = "replayed" if status == 200 else "accepted"
    return _result(
        call,
        "accepted",
        reason,
        status,
        raw_s3_key=raw_s3_key,
        raw_s3_version_id=raw_s3_version_id,
        request_id=request_id,
    )


def _optional_request_id(response: httpx.Response) -> str | None:
    for name in ("x-amzn-requestid", "x-amz-request-id"):
        value = response.headers.get(name)
        if isinstance(value, str) and value:
            return value
    return None


def _result(
    call: ToolCall,
    outcome: Outcome,
    reason: str,
    status_code: int | None = None,
    *,
    raw_s3_key: str | None = None,
    raw_s3_version_id: str | None = None,
    request_id: str | None = None,
) -> DeliveryResult:
    return DeliveryResult(
        outcome=outcome,
        reason=reason,
        session_id=call.session_id,
        span_id=call.span_id,
        status_code=status_code,
        raw_s3_key=raw_s3_key,
        raw_s3_version_id=raw_s3_version_id,
        request_id=request_id,
    )
