#!/usr/bin/env python3
"""Look up the CloudTrail AttachRolePolicy event for a spike session.

IAM is a global service; its management events are delivered in us-east-1.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import boto3

RESULTS_DIR = Path(__file__).resolve().parent / "results"
LOOKBACK = timedelta(hours=2)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def isoformat_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value)


def latest_spike_record() -> dict[str, Any] | None:
    if not RESULTS_DIR.is_dir():
        return None
    files = sorted(RESULTS_DIR.glob("spike-*.json"))
    if not files:
        return None
    return json.loads(files[-1].read_text())


def source_identity_of(detail: dict[str, Any]) -> str | None:
    session_context = detail.get("userIdentity", {}).get("sessionContext") or {}
    value = session_context.get("sourceIdentity")
    return value if isinstance(value, str) and value else None


def find_event(session_id: str, start_time: datetime | None) -> dict[str, Any] | None:
    client = boto3.client("cloudtrail", region_name="us-east-1")
    paginator = client.get_paginator("lookup_events")
    kwargs: dict[str, Any] = {
        "LookupAttributes": [
            {"AttributeKey": "EventName", "AttributeValue": "AttachRolePolicy"}
        ],
        "StartTime": start_time or (utc_now() - LOOKBACK),
        "EndTime": utc_now() + timedelta(minutes=5),
    }
    for page in paginator.paginate(**kwargs):
        for event in page.get("Events", []):
            raw = event.get("CloudTrailEvent")
            if not raw:
                continue
            detail = json.loads(raw)
            if source_identity_of(detail) == session_id:
                return event
    return None


def main() -> int:
    session_id = os.environ.get("SESSION_ID", "").strip()
    t1: datetime | None = None
    record = latest_spike_record()
    if record:
        record_session = str(record.get("session_id", "")).strip()
        if not session_id:
            session_id = record_session
        if session_id == record_session and record.get("T1"):
            t1 = parse_iso(str(record["T1"])) - timedelta(minutes=2)

    if not session_id:
        print(
            "SESSION_ID is required (env or a spike-*.json result file).",
            file=sys.stderr,
        )
        return 1

    print(f"looking up AttachRolePolicy in us-east-1 for session_id={session_id}")
    event = find_event(session_id, t1)
    t3 = utc_now()

    if event is None:
        print("sourceIdentity present: False (no matching event yet)")
        print("errorCode: (none)")
        print("T2 eventTime: (none)")
        print(f"T3 now: {isoformat_z(t3)}")
        print(
            "CloudTrail may still be delivering. Re-run after a short wait "
            "(T3-T2 is delivery latency once the event appears)."
        )
        return 2

    detail = json.loads(event["CloudTrailEvent"])
    identity = source_identity_of(detail)
    error_code = detail.get("errorCode")
    event_time = detail.get("eventTime") or event.get("EventTime")
    if isinstance(event_time, datetime):
        t2_str = isoformat_z(event_time)
    else:
        t2_str = str(event_time)

    print(f"sourceIdentity present: {bool(identity)}")
    print(f"sourceIdentity: {identity}")
    print(f"errorCode: {error_code}")
    print(f"T2 eventTime: {t2_str}")
    print(f"T3 now: {isoformat_z(t3)}")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = t3.strftime("%Y%m%dT%H%M%S%fZ")
    out_path = RESULTS_DIR / f"cloudtrail-{session_id}-{stamp}.json"
    out_path.write_text(json.dumps(detail, indent=2) + "\n")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
