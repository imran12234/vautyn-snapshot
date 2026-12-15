"""Collector authentication: API Gateway IAM by default.

AWS validates deployed requests. Only the Lambda event's gateway context is
trusted, never HTTP headers or JSON identity claims. The legacy shared SigV4
verifier is available through explicit local_shared mode outside Lambda only.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
from dataclasses import dataclass
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlsplit

from fastapi import HTTPException, Request

logger = logging.getLogger("vautyn.auth")

ALGORITHM = "AWS4-HMAC-SHA256"
SIGV4_TIMESTAMP = "%Y%m%dT%H%M%SZ"
SKEW = timedelta(minutes=5)
SIGNATURE_RE = re.compile(r"^[a-f0-9]{64}$")
CREDENTIAL_AKID_RE = re.compile(r"Credential=([^/,\s]+)/")
GENERIC_AUTH_FAILURE = "Request authentication failed"


def _same_text(left: str, right: str) -> bool:
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)
REQUIRED_SIGNED_HEADERS = ("host", "x-amz-date", "x-amz-content-sha256")


class SigV4Error(Exception):
    def __init__(self, status_code: int, reason: str) -> None:
        self.status_code = status_code
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class SigV4Config:
    access_key_id: str
    secret_access_key: str
    region: str
    service: str


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def load_sigv4_config() -> SigV4Config:
    return SigV4Config(
        access_key_id=_require_env("VAUTYN_ACCESS_KEY_ID"),
        secret_access_key=_require_env("VAUTYN_SECRET_ACCESS_KEY"),
        region=_require_env("VAUTYN_SIGV4_REGION"),
        service=_require_env("VAUTYN_SIGV4_SERVICE"),
    )


def _caller_from_authorization(header: str | None) -> str:
    """Extract the claimed access key ID for logging only.

    Parses the Credential field independently of the strict parser, so a
    request rejected for a bad signature or malformed SignedHeaders still
    records the access key ID it claimed rather than "unknown".
    """
    if not header:
        return "unknown"
    match = CREDENTIAL_AKID_RE.search(header)
    return match.group(1) if match else "unknown"


@dataclass(frozen=True)
class ParsedAuthorization:
    access_key_id: str
    cred_date: str
    region: str
    service: str
    signed_headers: tuple[str, ...]
    signature: str


def _parse_authorization(header: str) -> ParsedAuthorization:
    if not header.startswith(ALGORITHM + " "):
        raise SigV4Error(401, "unsupported algorithm or malformed Authorization")
    rest = header[len(ALGORITHM) + 1 :]
    parts = rest.split(", ")
    attrs: dict[str, str] = {}
    for part in parts:
        key, sep, value = part.partition("=")
        if sep != "=" or not key or not value:
            raise SigV4Error(401, "malformed Authorization")
        if key in attrs:
            raise SigV4Error(401, "duplicate authorization attribute")
        attrs[key] = value
    required = ("Credential", "SignedHeaders", "Signature")
    if set(attrs) != set(required):
        raise SigV4Error(401, "malformed Authorization")

    cred_parts = attrs["Credential"].split("/")
    if len(cred_parts) != 5 or cred_parts[4] != "aws4_request":
        raise SigV4Error(401, "credential scope not terminating in aws4_request")
    access_key_id, cred_date, region, service, _terminator = cred_parts

    signature = attrs["Signature"]
    if SIGNATURE_RE.fullmatch(signature) is None:
        raise SigV4Error(401, "malformed signature")

    signed = attrs["SignedHeaders"].split(";")
    if not signed or any(not item for item in signed):
        raise SigV4Error(401, "malformed SignedHeaders")
    if len(signed) != len(set(signed)):
        raise SigV4Error(403, "duplicate SignedHeaders entries")
    if signed != [item.lower() for item in signed] or signed != sorted(signed):
        raise SigV4Error(403, "SignedHeaders not lowercase and sorted")

    return ParsedAuthorization(
        access_key_id=access_key_id,
        cred_date=cred_date,
        region=region,
        service=service,
        signed_headers=tuple(signed),
        signature=signature,
    )


def _header_names(request: Request) -> list[str]:
    return [name.decode("latin-1").lower() for name, _ in request.scope["headers"]]


def _header_value(request: Request, name: str) -> str:
    value = request.headers.get(name)
    if value is None:
        raise SigV4Error(403, f"missing signed header {name}")
    return " ".join(value.split())


def _remove_dot_segments(url: str) -> str:
    if not url:
        return ""
    output_list: list[str] = []
    for segment in url.split("/"):
        if segment and segment != ".":
            if segment == "..":
                if output_list:
                    output_list.pop()
            else:
                output_list.append(segment)
    first = "/" if url[0] == "/" else ""
    last = "/" if url[-1] == "/" and output_list else ""
    return first + "/".join(output_list) + last


def _canonical_uri(request: Request) -> str:
    path = urlsplit(str(request.url)).path
    if not path:
        path = "/"
    return quote(_remove_dot_segments(path), safe="/~")


def _canonical_query_string(request: Request) -> str:
    """Sort already-encoded query pairs.

    Deliberately does not use parse_qsl: it decodes '+' as a space, which
    diverges from botocore's SigV4Auth canonicalization for URL-embedded
    queries and would reject a correctly signed request.
    """
    raw_query = request.scope.get("query_string", b"")
    if not raw_query:
        return ""
    query = raw_query.decode("latin-1")
    pairs: list[tuple[str, str]] = []
    for pair in query.split("&"):
        key, _sep, value = pair.partition("=")
        pairs.append((key, value))
    pairs.sort()
    return "&".join(f"{key}={value}" for key, value in pairs)


def _canonical_headers(request: Request, signed_headers: tuple[str, ...]) -> str:
    lines = [f"{name}:{_header_value(request, name)}" for name in signed_headers]
    return "\n".join(lines) + "\n"


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret: str, cred_date: str, region: str, service: str) -> bytes:
    k_date = _hmac(f"AWS4{secret}".encode("utf-8"), cred_date)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    return _hmac(k_service, "aws4_request")


def verify_request(request: Request, body: bytes, config: SigV4Config) -> str:
    """Verify SigV4. Returns the access key ID on success. Raises SigV4Error."""
    authorization = request.headers.get("authorization")
    if not authorization:
        raise SigV4Error(401, "missing Authorization")

    parsed = _parse_authorization(authorization)

    for required in REQUIRED_SIGNED_HEADERS:
        if required not in parsed.signed_headers:
            raise SigV4Error(403, f"SignedHeaders missing {required}")

    header_names = _header_names(request)
    for name in parsed.signed_headers:
        if header_names.count(name) > 1:
            raise SigV4Error(403, f"duplicate signed header {name}")
        if name not in header_names:
            raise SigV4Error(403, f"missing signed header {name}")

    amz_date = request.headers.get("x-amz-date")
    if not amz_date:
        raise SigV4Error(403, "missing X-Amz-Date")
    try:
        signed_at = datetime.strptime(amz_date, SIGV4_TIMESTAMP).replace(
            tzinfo=timezone.utc
        )
    except ValueError as exc:
        raise SigV4Error(403, "malformed X-Amz-Date") from exc
    now = datetime.now(timezone.utc)
    if abs(now - signed_at) > SKEW:
        raise SigV4Error(403, "X-Amz-Date outside skew window")

    if parsed.access_key_id != config.access_key_id:
        raise SigV4Error(403, "access key ID mismatch")

    if parsed.cred_date != amz_date[:8]:
        raise SigV4Error(403, "credential date does not match X-Amz-Date")
    if parsed.region != config.region:
        raise SigV4Error(403, "credential region mismatch")
    if parsed.service != config.service:
        raise SigV4Error(403, "credential service mismatch")

    content_sha = request.headers.get("x-amz-content-sha256")
    if content_sha is None:
        raise SigV4Error(403, "missing X-Amz-Content-Sha256")
    payload_hash = hashlib.sha256(body).hexdigest()
    if not hmac.compare_digest(content_sha, payload_hash):
        raise SigV4Error(403, "X-Amz-Content-Sha256 mismatch")

    canonical_request = "\n".join(
        [
            request.method.upper(),
            _canonical_uri(request),
            _canonical_query_string(request),
            _canonical_headers(request, parsed.signed_headers),
            ";".join(parsed.signed_headers),
            payload_hash,
        ]
    )
    string_to_sign = "\n".join(
        [
            ALGORITHM,
            amz_date,
            f"{parsed.cred_date}/{parsed.region}/{parsed.service}/aws4_request",
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    key = _signing_key(
        config.secret_access_key, parsed.cred_date, parsed.region, parsed.service
    )
    computed = hmac.new(
        key, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(computed, parsed.signature):
        raise SigV4Error(403, "signature mismatch")
    return parsed.access_key_id


async def verify_sigv4(request: Request) -> bytes:
    """FastAPI dependency: verify SigV4 and return the authenticated body."""
    body = await request.body()
    authorization = request.headers.get("authorization")
    caller = _caller_from_authorization(authorization)
    try:
        config = load_sigv4_config()
        access_key_id = verify_request(request, body, config)
    except SigV4Error as exc:
        logger.warning("sigv4 rejected caller=%s reason=%s", caller, exc.reason)
        raise HTTPException(
            status_code=exc.status_code, detail=GENERIC_AUTH_FAILURE
        ) from None
    request.state.vautyn_access_key_id = access_key_id
    return body


async def verify_collector_auth(request: Request) -> bytes:
    """Authenticate before parsing or persisting the request body.

The Lambda invoke permission is part of this trust boundary: callers granted
direct lambda:InvokeFunction can fabricate event context and must be trusted
operators. The agent receives only execute-api:Invoke, never direct invocation.
"""
    mode = os.environ.get("VAUTYN_AUTH_MODE", "api_gateway_iam")
    if mode == "local_shared" and "aws.event" not in request.scope:
        return await verify_sigv4(request)
    if mode != "api_gateway_iam":
        raise HTTPException(status_code=403, detail=GENERIC_AUTH_FAILURE)

    def reject() -> None:
        raise HTTPException(status_code=403, detail=GENERIC_AUTH_FAILURE)

    account = os.environ.get("VAUTYN_AWS_ACCOUNT", "")
    api_id = os.environ.get("VAUTYN_COLLECTOR_API_ID", "")
    role_arn = os.environ.get("VAUTYN_COLLECTOR_CALLER_ROLE_ARN", "")
    role = re.fullmatch(r"arn:([a-z0-9-]+):iam::([0-9]{12}):role/(.+)", role_arn)
    if not api_id or not role or role.group(2) != account:
        reject()
    event = request.scope.get("aws.event")
    if not isinstance(event, Mapping) or event.get("version") != "2.0":
        reject()
    context = event.get("requestContext")
    if not isinstance(context, Mapping):
        reject()
    route = f"{request.method} {request.url.path}"
    if (
        context.get("accountId") != account
        or context.get("apiId") != api_id
        or context.get("stage") != "$default"
        or context.get("routeKey") != route
        or event.get("routeKey") != route
        or route not in ("POST /spans", "GET /health")
    ):
        reject()
    authorizer = context.get("authorizer")
    iam = authorizer.get("iam") if isinstance(authorizer, Mapping) else None
    if not isinstance(iam, Mapping) or iam.get("accountId") != account:
        reject()
    caller = iam.get("userArn")
    # STS assumed-role ARNs contain the role name, without the IAM role path.
    prefix = f"arn:{role.group(1)}:sts::{account}:assumed-role/{role.group(3).rsplit('/', 1)[-1]}/"
    if not isinstance(caller, str) or not caller.startswith(prefix):
        reject()
    session = caller[len(prefix):]
    if re.fullmatch(r"[\w+=,.@-]{2,64}", session, flags=re.ASCII) is None:
        reject()
    request.state.vautyn_principal_arn = caller
    request.state.vautyn_role_session = session
    return await request.body()


INVESTIGATOR_SESSION_ROUTE_KEY = "GET /sessions/{session_id}/events"
INVESTIGATOR_EVENT_ROUTE_KEY = "GET /events/{event_id}/findings"
INVESTIGATOR_ROUTES = {
    INVESTIGATOR_SESSION_ROUTE_KEY: (
        "session",
        re.compile(r"^/sessions/([A-Za-z0-9_+=,.@-]{2,64})/events$"),
    ),
    INVESTIGATOR_EVENT_ROUTE_KEY: (
        "event",
        re.compile(r"^/events/([A-Za-z0-9_+=,.@-]{1,128})/findings$"),
    ),
}


def load_investigator_sigv4_config() -> SigV4Config:
    config = SigV4Config(
        access_key_id=_require_env("VAUTYN_INVESTIGATOR_ACCESS_KEY_ID"),
        secret_access_key=_require_env("VAUTYN_INVESTIGATOR_SECRET_ACCESS_KEY"),
        region=_require_env("VAUTYN_INVESTIGATOR_SIGV4_REGION"),
        service=_require_env("VAUTYN_INVESTIGATOR_SIGV4_SERVICE"),
    )
    collector_key = os.environ.get("VAUTYN_ACCESS_KEY_ID")
    if collector_key and _same_text(config.access_key_id, collector_key):
        raise RuntimeError(
            "investigator access key must differ from collector ingestion key"
        )
    return config


async def verify_investigator_sigv4(request: Request) -> bytes:
    body = await request.body()
    authorization = request.headers.get("authorization")
    caller = _caller_from_authorization(authorization)
    try:
        config = load_investigator_sigv4_config()
        access_key_id = verify_request(request, body, config)
    except SigV4Error as exc:
        logger.warning(
            "investigator sigv4 rejected caller=%s reason=%s", caller, exc.reason
        )
        raise HTTPException(
            status_code=exc.status_code, detail=GENERIC_AUTH_FAILURE
        ) from None
    request.state.vautyn_access_key_id = access_key_id
    request.state.vautyn_principal_kind = "investigator"
    return body


def _investigator_route_identity(path: str) -> tuple[str, str, str] | None:
    for route_key, (kind, pattern) in INVESTIGATOR_ROUTES.items():
        match = pattern.fullmatch(path)
        if match:
            return route_key, kind, match.group(1)
    return None


async def verify_investigator_auth(request: Request) -> bytes:
    """Authenticate investigator reads. Knowledge of a session ID is not access.

    Agent ingestion credentials and the collector caller role cannot satisfy
    this dependency. Session IDs in the path are identity, not authorization.
    """
    mode = os.environ.get("VAUTYN_INVESTIGATOR_AUTH_MODE", "api_gateway_iam")
    route_identity = _investigator_route_identity(request.url.path)
    if request.method.upper() != "GET" or route_identity is None:
        raise HTTPException(status_code=403, detail=GENERIC_AUTH_FAILURE)
    expected_route_key, identity_kind, requested_identity = route_identity

    if mode == "local_shared" and "aws.event" not in request.scope:
        body = await verify_investigator_sigv4(request)
        setattr(
            request.state,
            f"vautyn_requested_{identity_kind}",
            requested_identity,
        )
        return body
    if mode != "api_gateway_iam":
        raise HTTPException(status_code=403, detail=GENERIC_AUTH_FAILURE)

    def reject() -> None:
        raise HTTPException(status_code=403, detail=GENERIC_AUTH_FAILURE)

    account = os.environ.get("VAUTYN_AWS_ACCOUNT", "")
    api_id = os.environ.get("VAUTYN_INVESTIGATOR_API_ID", "")
    role_arn = os.environ.get("VAUTYN_INVESTIGATOR_CALLER_ROLE_ARN", "")
    collector_role = os.environ.get("VAUTYN_COLLECTOR_CALLER_ROLE_ARN", "")
    role = re.fullmatch(r"arn:([a-z0-9-]+):iam::([0-9]{12}):role/(.+)", role_arn)
    if not api_id or not role or role.group(2) != account:
        reject()
    if collector_role and _same_text(role_arn, collector_role):
        reject()
    event = request.scope.get("aws.event")
    if not isinstance(event, Mapping) or event.get("version") != "2.0":
        reject()
    context = event.get("requestContext")
    if not isinstance(context, Mapping):
        reject()
    route = f"{request.method} {request.url.path}"
    if (
        context.get("accountId") != account
        or context.get("apiId") != api_id
        or context.get("stage") != "$default"
        or context.get("routeKey") != expected_route_key
        or event.get("routeKey") != expected_route_key
        or route != f"GET {request.url.path}"
    ):
        reject()
    authorizer = context.get("authorizer")
    iam = authorizer.get("iam") if isinstance(authorizer, Mapping) else None
    if not isinstance(iam, Mapping) or iam.get("accountId") != account:
        reject()
    caller = iam.get("userArn")
    prefix = (
        f"arn:{role.group(1)}:sts::{account}:assumed-role/"
        f"{role.group(3).rsplit('/', 1)[-1]}/"
    )
    if not isinstance(caller, str) or not caller.startswith(prefix):
        reject()
    caller_session = caller[len(prefix):]
    if re.fullmatch(r"[\w+=,.@-]{2,64}", caller_session, flags=re.ASCII) is None:
        reject()
    request.state.vautyn_principal_arn = caller
    request.state.vautyn_principal_kind = "investigator"
    setattr(
        request.state,
        f"vautyn_requested_{identity_kind}",
        requested_identity,
    )
    return await request.body()
