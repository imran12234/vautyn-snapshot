"""FastAPI collector: authentication first, then ingest.

Authentication and input validation failures produce no storage writes.
Valid requests retain S3 evidence if the subsequent DynamoDB write fails.
"""

from __future__ import annotations

import json
import logging
import math
import os
from decimal import Decimal
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from vautyn.auth import verify_collector_auth
from vautyn.ingest import ingest
from vautyn.spans import SpanConflictError, UnknownToolError

logger = logging.getLogger("vautyn.api")

app = FastAPI()


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def _caller_id(request: Request) -> str:
    return getattr(request.state, "vautyn_principal_arn", None) or getattr(
        request.state, "vautyn_access_key_id", "unknown"
    )


def _parse_json_float(value: str) -> float:
    parsed = float(value)
    # Reject overflow/underflow before float parsing erases the original
    # magnitude and could let an unsupported number pass preflight as zero.
    if not math.isfinite(parsed) or (parsed == 0 and Decimal(value) != 0):
        raise ValueError("JSON number cannot be represented safely")
    return parsed


def _reject_json_constant(value: str) -> None:
    raise ValueError("Non-finite JSON numbers are not supported")


@app.get("/health")
async def get_health(
    request: Request, body: bytes = Depends(verify_collector_auth)
) -> JSONResponse:
    caller = _caller_id(request)
    logger.info("collector health caller=%s", caller)
    return JSONResponse(status_code=200, content={"status": "ok"})


@app.post("/spans")
async def post_spans(
    request: Request, body: bytes = Depends(verify_collector_auth)
) -> JSONResponse:
    caller = _caller_id(request)
    try:
        payload: Any = json.loads(
            body, parse_float=_parse_json_float, parse_constant=_reject_json_constant
        )
    except (ValueError, RecursionError):
        logger.warning("rejected write caller=%s reason=invalid JSON", caller)
        raise HTTPException(status_code=400, detail="Invalid JSON") from None
    if not isinstance(payload, dict):
        logger.warning("rejected write caller=%s reason=JSON must be an object", caller)
        raise HTTPException(status_code=400, detail="JSON must be an object")

    # Scenario 1 uses the same value for RoleSessionName and SourceIdentity.
    # Bind submitted telemetry to that authenticated session, not a body claim.
    role_session = getattr(request.state, "vautyn_role_session", None)
    if role_session is not None and payload.get("session_id") != role_session:
        raise HTTPException(status_code=403, detail="Session identity mismatch")

    try:
        span = ingest(
            payload,
            _require_env("VAUTYN_AWS_ACCOUNT"),
            _require_env("VAUTYN_TABLE"),
            _require_env("VAUTYN_BUCKET"),
        )
    except SpanConflictError:
        span_id = payload.get("span_id")
        logger.warning("rejected write caller=%s reason=conflicting span", caller)
        return JSONResponse(status_code=409, content={"span_id": span_id, "detail": "Span identity conflicts with existing evidence"})
    except (ValueError, UnknownToolError) as exc:
        logger.warning("rejected write caller=%s reason=%s", caller, exc)
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except Exception:
        logger.exception("rejected write caller=%s reason=internal error", caller)
        raise HTTPException(status_code=500, detail="Internal server error") from None

    return JSONResponse(
        status_code=200 if span.replayed else 201,
        content={
            "span_id": span.span_id,
            "raw_s3_key": span.raw_s3_key,
            "raw_s3_version_id": span.raw_s3_version_id,
        },
    )
