"""Local tests for Alpha 0.1 Part 2A SDK capture.

Synthetic values only. No collector POST, AWS calls, or credential lookup.
"""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts.build_lambda import (
    APPLICATION_MODULES,
    COLLECTOR_APPLICATION_MODULES,
    INVESTIGATOR_APPLICATION_MODULES,
)
from vautyn.sdk import SdkError, Session, SUPPORTED_TOOL, ToolCall
from vautyn.spans import (
    COLLECTOR_OWNED_FIELDS,
    INBOUND_FIELDS,
    generate_session_id,
    span_from_inbound,
    validate_session_id,
)

ACCOUNT = "123456789012"
SESSION_ID = "vsdkpart2alocalcapture00000000001"
SPAN_A = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
SPAN_B = "01M27HCMP0VP7GNRAPQJMJN5RE"
WHEN = datetime(2026, 9, 15, 12, 0, 1, 234567, tzinfo=timezone.utc)
WHEN_TEXT = "2026-09-15T12:00:01.234567Z"
ROLE_NAME = "example-target-role"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a"
INSTRUCTION = "attach the deny-only test policy"
SECRET = "VAUTYN_SDK_SECRET_TOKEN_not_for_errors"


def arguments(role: str = ROLE_NAME, policy: str = POLICY_ARN) -> dict[str, str]:
    return {"RoleName": role, "PolicyArn": policy}


def session_with(
    *,
    session_id: str | None = SESSION_ID,
    span_ids: list[str] | None = None,
    times: list[datetime] | None = None,
) -> Session:
    ids = iter(span_ids or [SPAN_A, SPAN_B])
    clock_times = iter(times or [WHEN, WHEN + timedelta(seconds=1)])
    return Session(
        session_id,
        span_id_factory=lambda: next(ids),
        clock=lambda: next(clock_times),
    )


def test_valid_session_creation_generates_compatible_id():
    session = Session()
    assert validate_session_id(session.session_id) == session.session_id
    assert session.session_id != Session().session_id
    assert generate_session_id() != session.session_id


def test_valid_supplied_session_id():
    session = Session(SESSION_ID)
    assert session.session_id == SESSION_ID


@pytest.mark.parametrize(
    "value",
    ["x", "aws:session", "has space", "v" + "a" * 64, 123],
)
def test_invalid_session_id_is_rejected(value: object):
    with pytest.raises(SdkError, match="session_id:"):
        Session(value)  # type: ignore[arg-type]


def test_supplied_session_id_does_not_claim_aws_identity():
    session = Session(SESSION_ID)
    source = Path(__file__).resolve().parents[1] / "src" / "vautyn" / "sdk.py"
    text = source.read_text()
    assert "does not prove AWS" in text
    assert session.session_id == SESSION_ID


def test_attach_role_policy_capture_is_stable():
    call = session_with().start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction=INSTRUCTION,
    )
    first = call.to_collector_payload()
    second = call.to_collector_payload()
    assert first == second
    assert first["session_id"] == SESSION_ID
    assert first["span_id"] == SPAN_A
    assert first["tool_name"] == SUPPORTED_TOOL
    assert first["tool_call_time"] == WHEN_TEXT
    assert first["arguments"] == arguments()
    assert first["instruction"] == INSTRUCTION
    assert set(first) == INBOUND_FIELDS


def test_repeated_serialization_does_not_mint_new_ids():
    ids: list[str] = []
    times: list[datetime] = []

    def factory() -> str:
        ids.append(SPAN_A if not ids else SPAN_B)
        return ids[-1]

    def clock() -> datetime:
        times.append(WHEN if not times else WHEN + timedelta(seconds=5))
        return times[-1]

    session = Session(SESSION_ID, span_id_factory=factory, clock=clock)
    call = session.start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction=INSTRUCTION,
    )
    assert call.to_collector_payload()["span_id"] == SPAN_A
    assert call.to_collector_payload()["tool_call_time"] == WHEN_TEXT
    assert len(ids) == 1
    assert len(times) == 1


def test_unique_ids_across_calls_and_sessions():
    first = session_with(session_id="vsdkcallsessionaaaaaaaaaaaaaa01").start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction=INSTRUCTION,
    )
    second = session_with(
        session_id="vsdkcallsessionaaaaaaaaaaaaaa02",
        span_ids=[SPAN_B],
        times=[WHEN + timedelta(seconds=2)],
    ).start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction=INSTRUCTION,
    )
    assert first.session_id != second.session_id
    assert first.span_id != second.span_id
    same_session = session_with()
    same = same_session.start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction=INSTRUCTION,
    )
    other = same_session.start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(role="other-target-role"),
        instruction=INSTRUCTION,
    )
    assert same.span_id != other.span_id
    assert same.session_id == other.session_id


def test_timestamp_is_aware_utc_fixed_width():
    offset = datetime(2026, 9, 15, 8, 0, 1, 234567, tzinfo=timezone(timedelta(hours=-4)))
    call = session_with(times=[offset]).start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction=INSTRUCTION,
    )
    assert call.tool_call_time == WHEN_TEXT
    assert call.tool_call_time.endswith("Z")
    assert "T" in call.tool_call_time


def test_naive_clock_is_rejected():
    naive = datetime(2026, 9, 15, 12, 0, 1)
    session = Session(
        SESSION_ID,
        span_id_factory=lambda: SPAN_A,
        clock=lambda: naive,
    )
    with pytest.raises(SdkError, match="clock:"):
        session.start_tool_call(
            tool_name=SUPPORTED_TOOL,
            arguments=arguments(),
            instruction=INSTRUCTION,
        )
    with pytest.raises(SdkError, match="tool_call_time:"):
        valid_call(tool_call_time=naive)


def test_missing_and_unsupported_fields():
    session = Session(
        SESSION_ID,
        span_id_factory=lambda: SPAN_A,
        clock=lambda: WHEN,
    )
    with pytest.raises(SdkError, match="arguments.RoleName: missing"):
        session.start_tool_call(
            tool_name=SUPPORTED_TOOL,
            arguments={"PolicyArn": POLICY_ARN},
            instruction=INSTRUCTION,
        )
    with pytest.raises(SdkError, match="arguments.SecretAccessKey: unsupported field"):
        session.start_tool_call(
            tool_name=SUPPORTED_TOOL,
            arguments={**arguments(), "SecretAccessKey": SECRET},
            instruction=INSTRUCTION,
        )
    with pytest.raises(SdkError, match="tool_name: unsupported tool"):
        session.start_tool_call(
            tool_name="aws_iam_create_user",
            arguments=arguments(),
            instruction=INSTRUCTION,
        )
    with pytest.raises(SdkError, match="instruction: must be a string"):
        session.start_tool_call(
            tool_name=SUPPORTED_TOOL,
            arguments=arguments(),
            instruction=None,  # type: ignore[arg-type]
        )


def test_invalid_role_and_policy_values():
    session = Session(
        SESSION_ID,
        span_id_factory=lambda: SPAN_A,
        clock=lambda: WHEN,
    )
    with pytest.raises(SdkError, match="arguments.RoleName:"):
        session.start_tool_call(
            tool_name=SUPPORTED_TOOL,
            arguments=arguments(role="path/role"),
            instruction=INSTRUCTION,
        )
    with pytest.raises(SdkError, match="arguments.PolicyArn:") as caught:
        session.start_tool_call(
            tool_name=SUPPORTED_TOOL,
            arguments=arguments(policy=SECRET),
            instruction=SECRET,
        )
    message = str(caught.value)
    assert SECRET not in message
    assert "arguments.PolicyArn" in message


def test_argument_and_payload_mutation_isolation():
    supplied = arguments()
    call = session_with().start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=supplied,
        instruction=INSTRUCTION,
    )
    supplied["RoleName"] = "mutated-after-capture"
    payload = call.to_collector_payload()
    payload["arguments"]["RoleName"] = "mutated-payload"
    payload["instruction"] = SECRET
    payload["span_id"] = "mutated"
    again = call.to_collector_payload()
    assert again["arguments"]["RoleName"] == ROLE_NAME
    assert again["instruction"] == INSTRUCTION
    assert again["span_id"] == SPAN_A
    assert SECRET not in repr(call)


def test_overlapping_calls_do_not_leak_fields():
    session = session_with()
    first = session.start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction="first instruction",
    )
    second = session.start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(
            role="other-target-role",
            policy=f"arn:aws:iam::{ACCOUNT}:policy/other",
        ),
        instruction="second instruction",
    )
    assert first.to_collector_payload()["arguments"]["RoleName"] == ROLE_NAME
    assert second.to_collector_payload()["arguments"]["RoleName"] == "other-target-role"
    assert first.span_id != second.span_id
    assert first.to_collector_payload()["instruction"] == "first instruction"
    assert second.to_collector_payload()["instruction"] == "second instruction"


def test_payload_omits_collector_owned_and_credential_fields():
    payload = session_with().start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction=INSTRUCTION,
    ).to_collector_payload()
    encoded = json.dumps(payload)
    for field in COLLECTOR_OWNED_FIELDS | {
        "aws_account",
        "PK",
        "SK",
        "GSI1PK",
        "GSI1SK",
        "matched_span_id",
        "AccessKeyId",
        "SecretAccessKey",
        "SessionToken",
        "Authorization",
    }:
        assert field not in payload
        assert f'"{field}"' not in encoded


def test_collector_compatibility_and_local_normalization():
    payload = session_with().start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction=INSTRUCTION,
    ).to_collector_payload()
    assert set(payload) == INBOUND_FIELDS
    span = span_from_inbound(payload, ACCOUNT)
    assert span.session_id == SESSION_ID
    assert span.span_id == SPAN_A
    assert span.tool_name == SUPPORTED_TOOL
    assert span.tool_call_time == WHEN_TEXT
    assert span.arguments["RoleName"] == ROLE_NAME
    assert span.arguments["PolicyArn"] == POLICY_ARN
    assert span.canonical_service == "iam"
    assert span.canonical_action == "AttachRolePolicy"
    assert span.primary_resource == f"arn:aws:iam::{ACCOUNT}:role/{ROLE_NAME}"
    assert span.policy_arn == POLICY_ARN
    assert "aws_account" not in payload["arguments"]


def test_does_not_trim_role_or_policy():
    role = "Example_Role-Name+=,.@"
    policy = f"arn:aws:iam::{ACCOUNT}:policy/team/Example-Deny"
    call = session_with().start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(role=role, policy=policy),
        instruction=INSTRUCTION,
    )
    payload = call.to_collector_payload()
    assert payload["arguments"]["RoleName"] == role
    assert payload["arguments"]["PolicyArn"] == policy


def test_no_network_or_credential_lookup_during_import_or_use():
    source = (
        Path(__file__).resolve().parents[1] / "src" / "vautyn" / "sdk.py"
    ).read_text()
    for forbidden in (
        "httpx",
        "fastapi",
        "urllib",
        "from vautyn.ingest",
        "from vautyn.api",
    ):
        assert forbidden not in source

    def fail_client(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("AWS client must not be created")

    with (
        patch("boto3.client", side_effect=fail_client),
        patch("boto3.resource", side_effect=fail_client),
        patch("boto3.Session", side_effect=fail_client),
    ):
        session = Session(
            SESSION_ID,
            span_id_factory=lambda: SPAN_A,
            clock=lambda: WHEN,
        )
        payload = session.start_tool_call(
            tool_name=SUPPORTED_TOOL,
            arguments=arguments(),
            instruction=INSTRUCTION,
        ).to_collector_payload()
    assert payload["span_id"] == SPAN_A


def test_sdk_is_not_in_lambda_module_lists():
    for modules in (
        APPLICATION_MODULES,
        COLLECTOR_APPLICATION_MODULES,
        INVESTIGATOR_APPLICATION_MODULES,
    ):
        assert "sdk.py" not in modules


class _OffsetlessTz(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return "OFFSETLESS"


class _RaisingOffsetTz(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        raise ValueError(SECRET)

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return "RAISING"


def valid_call(**overrides: object) -> ToolCall:
    values: dict[str, object] = {
        "session_id": SESSION_ID,
        "span_id": SPAN_A,
        "tool_name": SUPPORTED_TOOL,
        "arguments": arguments(),
        "instruction": INSTRUCTION,
        "tool_call_time": WHEN_TEXT,
    }
    values.update(overrides)
    return ToolCall(**values)  # type: ignore[arg-type]


def test_valid_direct_toolcall_matches_session_payload():
    session_payload = session_with().start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction=INSTRUCTION,
    ).to_collector_payload()
    direct = valid_call()
    assert direct.to_collector_payload() == session_payload
    from_datetime = valid_call(tool_call_time=WHEN)
    assert from_datetime.to_collector_payload()["tool_call_time"] == WHEN_TEXT


def test_invalid_direct_toolcall_cannot_produce_payload():
    cases = {
        "session_id": "x",
        "span_id": "not-a-ulid",
        "tool_name": "aws_iam_create_user",
        "arguments": {"PolicyArn": POLICY_ARN},
        "instruction": None,
        "tool_call_time": "2026-09-15T12:00:01",
    }
    for field, value in cases.items():
        with pytest.raises(SdkError) as caught:
            valid_call(**{field: value})
        message = str(caught.value)
        if field == "arguments":
            assert "arguments.RoleName" in message
        else:
            assert field in message
        assert SECRET not in message
        if isinstance(value, str) and field != "tool_name":
            assert value not in message


def test_ordinary_reassignment_cannot_change_captured_record():
    call = valid_call()
    original = call.to_collector_payload()
    with pytest.raises((FrozenInstanceError, AttributeError)):
        call.session_id = "vsdkmutatedsessionid000000000001"  # type: ignore[misc]
    with pytest.raises((FrozenInstanceError, AttributeError, TypeError)):
        call.arguments["RoleName"] = "mutated"  # type: ignore[index]
    assert call.to_collector_payload() == original


def test_offsetless_tzinfo_is_rejected_from_clock_and_toolcall():
    offsetless = datetime(2026, 9, 15, 12, 0, 1, tzinfo=_OffsetlessTz())
    session = Session(
        SESSION_ID,
        span_id_factory=lambda: SPAN_A,
        clock=lambda: offsetless,
    )
    with pytest.raises(SdkError, match="clock:") as clock_error:
        session.start_tool_call(
            tool_name=SUPPORTED_TOOL,
            arguments=arguments(),
            instruction=INSTRUCTION,
        )
    assert SECRET not in str(clock_error.value)
    with pytest.raises(SdkError, match="tool_call_time:") as call_error:
        valid_call(tool_call_time=offsetless)
    assert SECRET not in str(call_error.value)


def test_invalid_offset_conversion_is_sdk_error():
    broken = datetime(2026, 9, 15, 12, 0, 1, tzinfo=_RaisingOffsetTz())
    with pytest.raises(SdkError, match="clock:") as clock_error:
        Session(
            SESSION_ID,
            span_id_factory=lambda: SPAN_A,
            clock=lambda: broken,
        ).start_tool_call(
            tool_name=SUPPORTED_TOOL,
            arguments=arguments(),
            instruction=INSTRUCTION,
        )
    assert SECRET not in str(clock_error.value)
    with pytest.raises(SdkError, match="tool_call_time:") as call_error:
        valid_call(tool_call_time=broken)
    assert SECRET not in str(call_error.value)


def test_non_string_argument_keys_are_rejected_before_sorting():
    session = Session(
        SESSION_ID,
        span_id_factory=lambda: SPAN_A,
        clock=lambda: WHEN,
    )
    cases = [
        {1: ROLE_NAME, "PolicyArn": POLICY_ARN},
        {1: "x", "Unknown": "y", "RoleName": ROLE_NAME},
        {(0, 1): ROLE_NAME, "PolicyArn": POLICY_ARN},
    ]
    for invalid in cases:
        with pytest.raises(SdkError, match="arguments: field names must be strings") as caught:
            session.start_tool_call(
                tool_name=SUPPORTED_TOOL,
                arguments=invalid,  # type: ignore[arg-type]
                instruction=SECRET,
            )
        message = str(caught.value)
        assert SECRET not in message
        assert "Unknown" not in message
        assert "1" not in message or "field names must be strings" in message
        with pytest.raises(SdkError, match="arguments: field names must be strings"):
            valid_call(arguments=invalid)


def test_oversized_instruction_is_still_inbound_compatible():
    instruction = "x" * 5000
    payload = session_with().start_tool_call(
        tool_name=SUPPORTED_TOOL,
        arguments=arguments(),
        instruction=instruction,
    ).to_collector_payload()
    span = span_from_inbound(payload, ACCOUNT)
    assert span.instruction == instruction
    item = span.to_item()
    assert item["instruction_truncated"] is True
    assert len(item["instruction"]) == 4000
