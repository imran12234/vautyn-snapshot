"""Investigator session-read HTTP API.

Separate from collector ingestion. Agent credentials cannot call these
routes. This module is not packaged into the collector Lambda.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from vautyn.auth import GENERIC_AUTH_FAILURE, verify_investigator_auth
from vautyn.event_read import (
    POLICY_PROCESSING_COVERAGE,
    EventInspectionError,
    EventReadError,
    read_event,
)
from vautyn.session_findings import FindingLookupError
from vautyn.session_read import (
    SessionInspectionError,
    SessionReadError,
    parse_limit,
    read_session,
)
from vautyn.spans import validate_session_id

logger = logging.getLogger("vautyn.investigator")

app = FastAPI()


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def _caller(request: Request) -> str:
    return getattr(request.state, "vautyn_principal_arn", None) or getattr(
        request.state, "vautyn_access_key_id", "unknown"
    )


@app.get("/events/{event_id}/findings")
async def get_event_findings(
    event_id: str,
    request: Request,
    _body: bytes = Depends(verify_investigator_auth),
) -> JSONResponse:
    caller = _caller(request)
    requested = getattr(request.state, "vautyn_requested_event", None)
    if requested != event_id:
        raise HTTPException(status_code=403, detail=GENERIC_AUTH_FAILURE)
    try:
        payload: dict[str, Any] = read_event(
            event_id,
            account=_require_env("VAUTYN_AWS_ACCOUNT"),
            table_name=os.environ.get("VAUTYN_TABLE"),
            store=os.environ.get("VAUTYN_SESSION_STORE", "dynamodb"),
        )
    except EventReadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except (EventInspectionError, FindingLookupError):
        logger.exception("event inspection failed caller=%s", caller)
        raise HTTPException(status_code=500, detail="Internal server error") from None
    except Exception:
        logger.exception("event read failed caller=%s", caller)
        raise HTTPException(status_code=500, detail="Internal server error") from None

    if payload.get("policy_findings", {}).get("status") == "not_evaluated":
        logger.info("event read miss caller=%s event=%s", caller, event_id)
        raise HTTPException(
            status_code=404,
            detail=f"Event not found. {POLICY_PROCESSING_COVERAGE}",
        )
    logger.info(
        "event read caller=%s event=%s findings=%s link_status=%s",
        caller,
        event_id,
        len(payload.get("policy_findings", {}).get("findings") or []),
        payload.get("session_link", {}).get("status"),
    )
    return JSONResponse(status_code=200, content=payload)


@app.get("/sessions/{session_id}/events")
async def get_session_events(
    session_id: str,
    request: Request,
    limit: str | None = Query(default=None),
    cursor: str | None = Query(default=None),
    _body: bytes = Depends(verify_investigator_auth),
) -> JSONResponse:
    caller = _caller(request)
    requested = getattr(request.state, "vautyn_requested_session", None)
    if requested != session_id:
        raise HTTPException(status_code=403, detail=GENERIC_AUTH_FAILURE)
    try:
        validate_session_id(session_id)
        parsed_limit = parse_limit(limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except SessionReadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    store = os.environ.get("VAUTYN_SESSION_STORE", "dynamodb")
    try:
        payload: dict[str, Any] = read_session(
            session_id,
            account=_require_env("VAUTYN_AWS_ACCOUNT"),
            limit=parsed_limit,
            cursor=cursor,
            table_name=os.environ.get("VAUTYN_TABLE"),
            store=store,
        )
    except SessionReadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except SessionInspectionError:
        logger.exception("session inspection failed caller=%s", caller)
        raise HTTPException(status_code=500, detail="Internal server error") from None
    except FindingLookupError:
        logger.exception("session finding lookup failed caller=%s", caller)
        raise HTTPException(status_code=500, detail="Internal server error") from None
    except Exception:
        logger.exception("session read failed caller=%s", caller)
        raise HTTPException(status_code=500, detail="Internal server error") from None

    if not payload.get("found"):
        logger.info("session read miss caller=%s session=%s", caller, session_id)
        raise HTTPException(status_code=404, detail="Session not found")

    logger.info(
        "session read caller=%s session=%s status=%s items=%s",
        caller,
        session_id,
        payload.get("processing_status"),
        len(payload.get("items") or []),
    )
    return JSONResponse(status_code=200, content=payload)
