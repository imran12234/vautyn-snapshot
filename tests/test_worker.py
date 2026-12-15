from __future__ import annotations

import inspect
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import Mock

from botocore.exceptions import ClientError, EndpointConnectionError
import pytest

from vautyn.correlate import CandidateRetrievalError, MissingSourceIdentity
from vautyn.process import ProcessingOutcome, ProcessingState
from vautyn.record import CorrelationRecoveryError
from vautyn.worker import (
    MINIMUM_REMAINING_TIME_MS,
    ConfigurationError,
    InvocationValidationError,
    handle_sqs_batch,
)

QUEUE_ARN = "arn:aws:sqs:us-east-1:123456789012:vautyn-correlation"
NOW = datetime(2026, 9, 10, 20, 0, tzinfo=timezone.utc)
FIRST = NOW - timedelta(minutes=1)
FIRST_MS = str(int(FIRST.timestamp() * 1000))
DEADLINE = FIRST + timedelta(minutes=15)
SECRET_INSTRUCTION = "DO-NOT-LOG-INSTRUCTION"
SECRET_ROLE = "do-not-log-role"
SECRET_POLICY = "arn:aws:iam::aws:policy/DoNotLogPolicy"
SECRET_RECEIPT = "DO-NOT-LOG-RECEIPT"


class Context:
    def __init__(self, remaining: int = 30_000) -> None:
        self.remaining = remaining

    def get_remaining_time_in_millis(self) -> int:
        return self.remaining


@pytest.fixture(autouse=True)
def configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VAUTYN_TABLE", "vautyn-spans")
    monkeypatch.setenv("VAUTYN_CORRELATION_QUEUE_ARN", QUEUE_ARN)


def eventbridge_event(event_id: str = "event-1") -> dict[str, Any]:
    return {
        "version": "0",
        "id": "eventbridge-id",
        "detail-type": "AWS API Call via CloudTrail",
        "source": "aws.iam",
        "account": "123456789012",
        "time": "2026-09-10T19:59:00Z",
        "region": "us-east-1",
        "detail": {
            "eventID": event_id,
            "eventName": "AttachRolePolicy",
            "eventSource": "iam.amazonaws.com",
            "eventTime": "2026-09-10T19:59:00Z",
            "recipientAccountId": "123456789012",
            "errorCode": "AccessDenied",
            "requestParameters": {
                "roleName": SECRET_ROLE,
                "policyArn": SECRET_POLICY,
                "instruction": SECRET_INSTRUCTION,
            },
            "userIdentity": {
                "sessionContext": {"sourceIdentity": "v-session"}
            },
        },
    }


def sqs_record(
    message_id: str,
    *,
    body: str | None = None,
    first_receive: Any = FIRST_MS,
    receive_count: Any = "1",
    event_source: Any = "aws:sqs",
    queue_arn: Any = QUEUE_ARN,
) -> dict[str, Any]:
    return {
        "messageId": message_id,
        "receiptHandle": SECRET_RECEIPT,
        "body": body if body is not None else json.dumps(eventbridge_event(message_id)),
        "attributes": {
            "ApproximateFirstReceiveTimestamp": first_receive,
            "ApproximateReceiveCount": receive_count,
        },
        "messageAttributes": {},
        "eventSource": event_source,
        "eventSourceARN": queue_arn,
        "awsRegion": "us-east-1",
    }


def outcome(state: ProcessingState, reason: str | None = None) -> ProcessingOutcome:
    return ProcessingOutcome(
        state=state,
        reason=reason or state.value,
        deadline=DEADLINE,
        record=None if state is ProcessingState.RETRY else {"status": state.value},
    )


def run_batch(records: list[Any], process: Mock) -> dict[str, Any]:
    with pytest.MonkeyPatch.context() as patcher:
        patcher.setattr("vautyn.worker.process_correlation", process)
        return handle_sqs_batch(
            {"Records": records},
            Context(),
            clock=lambda: NOW,
        )


def test_empty_valid_batch_returns_no_failures() -> None:
    response = handle_sqs_batch({"Records": []}, Context(), clock=lambda: NOW)
    assert response == {"batchItemFailures": []}


@pytest.mark.parametrize(
    "state",
    [ProcessingState.FINALIZED, ProcessingState.ALREADY_FINAL],
)
def test_final_outcomes_are_acknowledged(state: ProcessingState) -> None:
    process = Mock(return_value=outcome(state))
    assert run_batch([sqs_record("ok")], process) == {"batchItemFailures": []}


def test_retry_returns_original_message_id() -> None:
    process = Mock(return_value=outcome(ProcessingState.RETRY, "no_candidates"))
    response = run_batch([sqs_record("retry")], process)
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "retry"}]
    }
    assert SECRET_RECEIPT not in str(response)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda record: record.pop("attributes"),
        lambda record: record.__setitem__("attributes", []),
        lambda record: record.pop("body"),
        lambda record: record.__setitem__("body", {}),
    ],
)
def test_missing_or_invalid_record_content_is_record_failure(
    mutation: Any,
) -> None:
    record = sqs_record("malformed")
    mutation(record)
    process = Mock()
    response = run_batch([record], process)
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "malformed"}]
    }
    process.assert_not_called()


def test_mixed_batch_returns_only_failures_in_input_order() -> None:
    service_error = ClientError(
        {"Error": {"Code": "ProvisionedThroughputExceededException"}},
        "Query",
    )
    process = Mock(
        side_effect=[
            outcome(ProcessingState.FINALIZED),
            outcome(ProcessingState.RETRY, "no_candidates"),
            outcome(ProcessingState.ALREADY_FINAL),
            service_error,
        ]
    )
    records = [
        sqs_record("final"),
        sqs_record("retry"),
        sqs_record("bad-json", body="{"),
        sqs_record("duplicate"),
        sqs_record("infra"),
    ]
    response = run_batch(records, process)
    assert response == {
        "batchItemFailures": [
            {"itemIdentifier": "retry"},
            {"itemIdentifier": "bad-json"},
            {"itemIdentifier": "infra"},
        ]
    }
    assert process.call_count == 4


def test_early_failure_does_not_stop_later_standard_queue_record() -> None:
    process = Mock(
        side_effect=[
            RuntimeError("first failed"),
            outcome(ProcessingState.FINALIZED),
        ]
    )
    response = run_batch(
        [sqs_record("failed"), sqs_record("later")],
        process,
    )
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "failed"}]
    }
    assert process.call_count == 2


def test_invalid_processing_outcome_fails_only_its_record() -> None:
    process = Mock(
        side_effect=[
            object(),
            outcome(ProcessingState.FINALIZED),
        ]
    )
    response = run_batch(
        [sqs_record("invalid"), sqs_record("later")],
        process,
    )
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "invalid"}]
    }
    assert process.call_count == 2


def test_full_envelope_and_retry_metadata_reach_process() -> None:
    envelope = eventbridge_event("preserved-event")
    process = Mock(return_value=outcome(ProcessingState.FINALIZED))
    record = sqs_record(
        "message",
        body=json.dumps(envelope),
        receive_count="7",
    )
    run_batch([record], process)
    args, kwargs = process.call_args
    assert args == (envelope, "vautyn-spans")
    assert kwargs["retry"].first_received_at == FIRST
    assert kwargs["retry"].deadline == DEADLINE
    assert kwargs["receive_count"] == 7
    assert kwargs["now"] == NOW


def test_redeliveries_keep_retry_clock_while_receive_count_changes() -> None:
    process = Mock(return_value=outcome(ProcessingState.RETRY))
    run_batch([sqs_record("first", receive_count="1")], process)
    run_batch([sqs_record("second", receive_count="9")], process)
    first = process.call_args_list[0].kwargs
    second = process.call_args_list[1].kwargs
    assert first["retry"].first_received_at == second["retry"].first_received_at
    assert first["retry"].deadline == second["retry"].deadline == DEADLINE
    assert (first["receive_count"], second["receive_count"]) == (1, 9)


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        123,
        "0",
        "+1",
        "-1",
        "1.0",
        " 1",
        "1 ",
        "abc",
        "999999999999999",
        "1" * 16,
    ],
)
def test_invalid_first_receive_timestamp_fails_record(value: Any) -> None:
    process = Mock()
    response = run_batch(
        [sqs_record("bad-time", first_receive=value)],
        process,
    )
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "bad-time"}]
    }
    process.assert_not_called()


@pytest.mark.parametrize(
    "value",
    [None, True, 1, "0", "+1", "-1", "1.0", " 1", "1 ", "abc", "1" * 11],
)
def test_invalid_receive_count_fails_record(value: Any) -> None:
    process = Mock()
    response = run_batch(
        [sqs_record("bad-count", receive_count=value)],
        process,
    )
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "bad-count"}]
    }
    process.assert_not_called()


def test_current_time_before_first_receive_fails_record() -> None:
    future = NOW + timedelta(seconds=1)
    process = Mock()
    response = run_batch(
        [
            sqs_record(
                "future",
                first_receive=str(int(future.timestamp() * 1000)),
            )
        ],
        process,
    )
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "future"}]
    }
    process.assert_not_called()


def _nested_body(depth: int) -> str:
    value: Any = "leaf"
    for _ in range(depth):
        value = {"nested": value}
    return json.dumps(value)


@pytest.mark.parametrize(
    "body",
    [
        "{",
        "[]",
        "null",
        "NaN",
        "Infinity",
        "-Infinity",
        _nested_body(65),
    ],
)
def test_invalid_json_and_excessive_depth_fail_record(body: str) -> None:
    process = Mock()
    response = run_batch([sqs_record("bad-body", body=body)], process)
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "bad-body"}]
    }
    process.assert_not_called()


@pytest.mark.parametrize(
    ("error", "category"),
    [
        (KeyError("detail"), "malformed_message"),
        (AttributeError("detail must be a mapping"), "malformed_message"),
        (MissingSourceIdentity("missing"), "missing_source_identity"),
        (
            CorrelationRecoveryError("recovery"),
            "correlation_recovery",
        ),
        (
            ClientError(
                {"Error": {"Code": "ProvisionedThroughputExceededException"}},
                "Query",
            ),
            "infrastructure_failure",
        ),
        (
            EndpointConnectionError(endpoint_url="https://dynamodb.invalid"),
            "infrastructure_failure",
        ),
        (CandidateRetrievalError("malformed page"), "infrastructure_failure"),
    ],
)
def test_processing_failures_return_message_id_and_category(
    error: Exception,
    category: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    response = run_batch([sqs_record("failed")], Mock(side_effect=error))
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "failed"}]
    }
    assert any(getattr(record, "category", None) == category for record in caplog.records)


def test_unexpected_exception_is_redacted_and_later_record_runs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    secret_error = (
        f"{SECRET_INSTRUCTION} {SECRET_ROLE} {SECRET_POLICY} {SECRET_RECEIPT}"
    )
    process = Mock(
        side_effect=[
            RuntimeError(secret_error),
            outcome(ProcessingState.FINALIZED),
        ]
    )
    response = run_batch(
        [sqs_record("failed"), sqs_record("later")],
        process,
    )
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "failed"}]
    }
    logs = "\n".join(
        f"{record.getMessage()} {getattr(record, 'exc_text', '')}"
        for record in caplog.records
    )
    for secret in (
        SECRET_INSTRUCTION,
        SECRET_ROLE,
        SECRET_POLICY,
        SECRET_RECEIPT,
    ):
        assert secret not in logs
    assert process.call_count == 2


def test_low_time_budget_defers_current_and_remaining_records(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="vautyn.worker")
    process = Mock()
    with pytest.MonkeyPatch.context() as patcher:
        patcher.setattr("vautyn.worker.process_correlation", process)
        response = handle_sqs_batch(
            {"Records": [sqs_record("one"), sqs_record("two")]},
            Context(MINIMUM_REMAINING_TIME_MS - 1),
            clock=lambda: NOW,
        )
    assert response == {
        "batchItemFailures": [
            {"itemIdentifier": "one"},
            {"itemIdentifier": "two"},
        ]
    }
    process.assert_not_called()
    assert [
        getattr(record, "message_id", None)
        for record in caplog.records
        if getattr(record, "category", None) == "time_budget_exhausted"
    ] == ["one", "two"]


def test_time_budget_is_rechecked_before_each_record() -> None:
    class FallingContext:
        values = iter([30_000, MINIMUM_REMAINING_TIME_MS - 1])

        def get_remaining_time_in_millis(self) -> int:
            return next(self.values)

    process = Mock(return_value=outcome(ProcessingState.FINALIZED))
    with pytest.MonkeyPatch.context() as patcher:
        patcher.setattr("vautyn.worker.process_correlation", process)
        response = handle_sqs_batch(
            {"Records": [sqs_record("first"), sqs_record("deferred")]},
            FallingContext(),
            clock=lambda: NOW,
        )
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "deferred"}]
    }
    process.assert_called_once()


@pytest.mark.parametrize(
    "context",
    [
        object(),
        type("BadContext", (), {"get_remaining_time_in_millis": "not-callable"})(),
        type("BadContext", (), {"get_remaining_time_in_millis": lambda self: None})(),
        type("BadContext", (), {"get_remaining_time_in_millis": lambda self: True})(),
        type("BadContext", (), {"get_remaining_time_in_millis": lambda self: -1})(),
        type("BadContext", (), {"get_remaining_time_in_millis": lambda self: 1.5})(),
    ],
)
def test_invalid_lambda_context_fails_invocation(context: Any) -> None:
    with pytest.raises(InvocationValidationError):
        handle_sqs_batch({"Records": []}, context, clock=lambda: NOW)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("VAUTYN_TABLE", ""),
        ("VAUTYN_TABLE", "bad table"),
        ("VAUTYN_CORRELATION_QUEUE_ARN", ""),
        ("VAUTYN_CORRELATION_QUEUE_ARN", "not-an-arn"),
    ],
)
def test_invalid_configuration_fails_before_processing(
    name: str,
    value: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigurationError):
        handle_sqs_batch(
            {"Records": [sqs_record("message")]},
            Context(),
            clock=lambda: NOW,
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"event_source": "aws:sns"},
        {"queue_arn": "arn:aws:sqs:us-east-1:123456789012:other"},
    ],
)
def test_wrong_source_or_queue_is_record_failure(overrides: dict[str, Any]) -> None:
    process = Mock()
    response = run_batch([sqs_record("wrong", **overrides)], process)
    assert response == {
        "batchItemFailures": [{"itemIdentifier": "wrong"}]
    }
    process.assert_not_called()


@pytest.mark.parametrize(
    "event",
    [
        None,
        {},
        {"Records": "not-a-list"},
        {"Records": ["not-a-record"]},
        {"Records": [{}]},
        {"Records": [{"messageId": ""}]},
        {"Records": [{"messageId": 1}]},
        {
            "Records": [
                {"messageId": "duplicate"},
                {"messageId": "duplicate"},
            ]
        },
    ],
)
def test_invalid_outer_event_or_message_identity_fails_invocation(
    event: Any,
) -> None:
    with pytest.raises(InvocationValidationError):
        handle_sqs_batch(event, Context(), clock=lambda: NOW)


def test_worker_source_never_calls_sqs_message_mutation_apis() -> None:
    source = inspect.getsource(
        __import__("vautyn.worker", fromlist=["worker"])
    )
    assert "delete_message" not in source
    assert "change_message_visibility" not in source
