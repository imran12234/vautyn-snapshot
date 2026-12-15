"""SQS partial-batch adapter for Vautyn correlation processing."""

from __future__ import annotations

import json
import logging
import math
import os
import re
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from vautyn.correlate import CandidateRetrievalError, MissingSourceIdentity
from vautyn.evaluate import (
    REASON_APPROVED_TUPLE,
    REASON_MALFORMED_RESOURCE,
    REASON_NO_APPLICABLE_BOUNDARY,
    REASON_RESOURCE_MISSING,
    REASON_ROLE_COMPARISON_UNSUPPORTED,
    REASON_UNAPPROVED_TUPLE,
    REASON_UNSUPPORTED_ACTION,
)
from vautyn.policy_finding import (
    PolicyFindingIdentityError,
    PolicyFindingRecordError,
)
from vautyn.policy_finding_store import (
    DynamoPolicyFindingStore,
    PolicyFindingConflictError,
    PolicyFindingPersistenceError,
    PolicyFindingRecoveryError,
    PolicyFindingWriteRejected,
    PolicyFindingWriteUncertain,
    PolicyFindingWriteResult,
)
from vautyn.policy_process import (
    PolicyProcessingConfigurationError,
    PolicyProcessingContext,
    load_policy_processing_context,
    persist_operator_policy_finding,
)
from vautyn.process import ProcessingOutcome, ProcessingState, process_correlation
from vautyn.record import CorrelationRecoveryError, RetryContext

logger = logging.getLogger("vautyn.worker")

EXPECTED_EVENT_SOURCE = "aws:sqs"
MINIMUM_REMAINING_TIME_MS = 5_000
MAX_JSON_DEPTH = 64
MAX_FIRST_RECEIVE_DIGITS = 15
MAX_RECEIVE_COUNT_DIGITS = 10
POSITIVE_DECIMAL_RE = re.compile(r"^[1-9][0-9]*$")
TABLE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,255}$")
QUEUE_ARN_RE = re.compile(
    r"^arn:[A-Za-z0-9-]+:sqs:[A-Za-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,80}$"
)
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class InvocationValidationError(ValueError):
    """The invocation cannot produce a safe partial-batch response."""


class ConfigurationError(InvocationValidationError):
    """Required Lambda configuration is missing or malformed."""


class MessageValidationError(ValueError):
    """One identifiable SQS message is malformed."""


class LogCategory(str, Enum):
    ATTRIBUTION_RETRY = "attribution_retry"
    ATTRIBUTION_SKIPPED = "attribution_skipped"
    MALFORMED_MESSAGE = "malformed_message"
    MISSING_SOURCE_IDENTITY = "missing_source_identity"
    CORRELATION_RECOVERY = "correlation_recovery"
    POLICY_FINDING_REJECTED = "policy_finding_rejected"
    POLICY_FINDING_UNCERTAIN = "policy_finding_uncertain"
    POLICY_FINDING_CONFLICT = "policy_finding_conflict"
    POLICY_FINDING_RECOVERY = "policy_finding_recovery"
    INFRASTRUCTURE_FAILURE = "infrastructure_failure"
    UNEXPECTED_FAILURE = "unexpected_failure"
    TIME_BUDGET_EXHAUSTED = "time_budget_exhausted"
    FINALIZED = "finalized"
    ALREADY_FINAL = "already_final"


# These evaluator reasons establish a usable assumed-role identity and a
# supported action. Resource completeness and policy applicability are separate.
SKIPPABLE_IDENTITY_REASONS = frozenset({
    REASON_APPROVED_TUPLE,
    REASON_UNAPPROVED_TUPLE,
    REASON_NO_APPLICABLE_BOUNDARY,
    REASON_RESOURCE_MISSING,
    REASON_MALFORMED_RESOURCE,
    REASON_ROLE_COMPARISON_UNSUPPORTED,
})
MISSING_SOURCE_IDENTITY_SKIP_REASON = "source_identity_absent"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


FINDING_STORE_CLIENT_CONFIG = Config(
    retries={
        "total_max_attempts": 1,
        "mode": "standard",
    }
)


def _default_finding_store(table_name: str) -> DynamoPolicyFindingStore:
    import boto3

    return DynamoPolicyFindingStore(
        boto3.resource(
            "dynamodb",
            config=FINDING_STORE_CLIENT_CONFIG,
        ).Table(table_name)
    )


def _configuration(
    *,
    policy_context: PolicyProcessingContext | None = None,
    finding_store: DynamoPolicyFindingStore | None = None,
) -> tuple[str, str, PolicyProcessingContext]:
    table_name = os.environ.get("VAUTYN_TABLE")
    if not isinstance(table_name, str) or not TABLE_NAME_RE.fullmatch(table_name):
        raise ConfigurationError("VAUTYN_TABLE is missing or invalid")
    queue_arn = os.environ.get("VAUTYN_CORRELATION_QUEUE_ARN")
    if not isinstance(queue_arn, str) or not QUEUE_ARN_RE.fullmatch(queue_arn):
        raise ConfigurationError(
            "VAUTYN_CORRELATION_QUEUE_ARN is missing or invalid"
        )
    if policy_context is not None:
        return table_name, queue_arn, policy_context
    try:
        context = load_policy_processing_context(
            store=finding_store,
            store_factory=(
                None
                if finding_store is not None
                else lambda: _default_finding_store(table_name)
            ),
        )
    except PolicyProcessingConfigurationError as exc:
        raise ConfigurationError(str(exc)) from exc
    return table_name, queue_arn, context


def _records(event: Any) -> list[Mapping[str, Any]]:
    if not isinstance(event, Mapping):
        raise InvocationValidationError("Lambda event must be a mapping")
    records = event.get("Records")
    if not isinstance(records, list):
        raise InvocationValidationError("Lambda event Records must be a list")

    validated: list[Mapping[str, Any]] = []
    message_ids: set[str] = set()
    for record in records:
        if not isinstance(record, Mapping):
            raise InvocationValidationError("every SQS record must be a mapping")
        message_id = record.get("messageId")
        if not isinstance(message_id, str) or not message_id:
            raise InvocationValidationError(
                "every SQS record requires a nonempty messageId"
            )
        if message_id in message_ids:
            raise InvocationValidationError("SQS messageId values must be unique")
        message_ids.add(message_id)
        validated.append(record)
    return validated


def _remaining_time(context: Any) -> int:
    method = getattr(context, "get_remaining_time_in_millis", None)
    if not callable(method):
        raise InvocationValidationError(
            "Lambda context must provide get_remaining_time_in_millis"
        )
    value = method()
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise InvocationValidationError(
            "Lambda context returned invalid remaining time"
        )
    return value


def _strict_positive_decimal(
    value: Any,
    *,
    name: str,
    max_digits: int,
) -> int:
    if (
        not isinstance(value, str)
        or len(value) > max_digits
        or POSITIVE_DECIMAL_RE.fullmatch(value) is None
    ):
        raise MessageValidationError(f"{name} must be a strict positive integer")
    return int(value)


def _first_received_at(value: Any) -> datetime:
    milliseconds = _strict_positive_decimal(
        value,
        name="ApproximateFirstReceiveTimestamp",
        max_digits=MAX_FIRST_RECEIVE_DIGITS,
    )
    try:
        return EPOCH + timedelta(milliseconds=milliseconds)
    except OverflowError as exc:
        raise MessageValidationError(
            "ApproximateFirstReceiveTimestamp is outside datetime range"
        ) from exc


def _receive_count(value: Any) -> int:
    return _strict_positive_decimal(
        value,
        name="ApproximateReceiveCount",
        max_digits=MAX_RECEIVE_COUNT_DIGITS,
    )


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _parse_json_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("non-finite JSON number")
    return parsed


def _validate_json_depth(value: Any) -> None:
    pending: list[tuple[Any, int]] = [(value, 1)]
    while pending:
        current, depth = pending.pop()
        if depth > MAX_JSON_DEPTH:
            raise MessageValidationError("SQS body exceeds maximum JSON depth")
        if isinstance(current, Mapping):
            pending.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            pending.extend((item, depth + 1) for item in current)


def _eventbridge_body(body: Any) -> Mapping[str, Any]:
    if not isinstance(body, str):
        raise MessageValidationError("SQS record body must be a string")
    try:
        parsed = json.loads(
            body,
            parse_constant=_reject_json_constant,
            parse_float=_parse_json_float,
        )
    except (ValueError, RecursionError) as exc:
        raise MessageValidationError("SQS record body must be strict JSON") from exc
    if not isinstance(parsed, dict):
        raise MessageValidationError(
            "SQS record body must contain an EventBridge object"
        )
    _validate_json_depth(parsed)
    return parsed


def _event_id(event: Mapping[str, Any]) -> str | None:
    detail = event.get("detail")
    if not isinstance(detail, Mapping):
        return None
    value = detail.get("eventID")
    return value if isinstance(value, str) and value else None


def _validated_record(
    record: Mapping[str, Any],
    expected_queue_arn: str,
) -> tuple[Mapping[str, Any], RetryContext, int, str | None]:
    if record.get("eventSource") != EXPECTED_EVENT_SOURCE:
        raise MessageValidationError("record is not from the expected SQS source")
    if record.get("eventSourceARN") != expected_queue_arn:
        raise MessageValidationError("record is not from the configured SQS queue")
    attributes = record.get("attributes")
    if not isinstance(attributes, Mapping):
        raise MessageValidationError("SQS record attributes must be a mapping")
    retry = RetryContext(
        _first_received_at(attributes.get("ApproximateFirstReceiveTimestamp"))
    )
    receive_count = _receive_count(attributes.get("ApproximateReceiveCount"))
    event = _eventbridge_body(record.get("body"))
    return event, retry, receive_count, _event_id(event)


def _log(
    level: int,
    category: LogCategory,
    *,
    message_id: str,
    **fields: Any,
) -> None:
    logger.log(
        level,
        "correlation worker record outcome",
        extra={
            "category": category.value,
            "message_id": message_id,
            **{key: value for key, value in fields.items() if value is not None},
        },
    )


def _log_exception(
    category: LogCategory,
    exc: Exception,
    *,
    message_id: str,
    receive_count: int | None,
    cloudtrail_event_id: str | None,
) -> None:
    # Keep the traceback for diagnosis but redact exception text, which is not
    # trusted and could contain request data.
    logger.error(
        "correlation worker record processing failed",
        extra={
            "category": category.value,
            "message_id": message_id,
            "receive_count": receive_count,
            "cloudtrail_event_id": cloudtrail_event_id,
            "exception_class": type(exc).__name__,
        },
        exc_info=(
            RuntimeError,
            RuntimeError("exception details redacted"),
            exc.__traceback__,
        ),
    )


def _finding_log_fields(
    policy: PolicyProcessingContext,
    finding: PolicyFindingWriteResult | None,
) -> dict[str, Any]:
    fields: dict[str, Any] = {"policy_processing": policy.mode}
    if not policy.enabled or finding is None or policy.boundary is None:
        return fields
    item = finding.item
    fields["finding_status"] = finding.status
    fields["policy_outcome"] = item.get("outcome")
    fields["policy_reason"] = item.get("reason")
    fields["boundary_version"] = item.get("considered_boundary_version")
    fields["boundary_digest"] = item.get("considered_boundary_digest")
    return fields


def _can_skip_missing_source_identity(
    policy: PolicyProcessingContext,
    finding: PolicyFindingWriteResult | None,
    event: Mapping[str, Any],
) -> bool:
    """Acknowledge a supported event only after its validated finding is durable."""
    if (
        not policy.enabled
        or finding is None
        or finding.status not in {"created", "already_present"}
        or finding.item.get("source_identity") is not None
    ):
        return False
    action, reason = finding.item.get("action"), finding.item.get("reason")
    detail = event.get("detail")
    s3_event = (
        isinstance(detail, Mapping)
        and detail.get("eventSource") == "s3.amazonaws.com"
        and detail.get("eventName") == "PutBucketPolicy"
        and finding.item.get("event_source") == "s3.amazonaws.com"
    )
    return (
        action == "iam:AttachRolePolicy" and reason in SKIPPABLE_IDENTITY_REASONS
    ) or (s3_event and reason == REASON_UNSUPPORTED_ACTION)


def handle_sqs_batch(
    event: Any,
    context: Any,
    *,
    clock: Callable[[], datetime] = _utc_now,
    policy_context: PolicyProcessingContext | None = None,
    finding_store: DynamoPolicyFindingStore | None = None,
) -> dict[str, list[dict[str, str]]]:
    """Process a standard SQS batch and return Lambda partial failures."""
    table_name, expected_queue_arn, policy = _configuration(
        policy_context=policy_context,
        finding_store=finding_store,
    )
    records = _records(event)
    remaining = _remaining_time(context)
    failures: list[dict[str, str]] = []

    for index, record in enumerate(records):
        message_id = record["messageId"]
        if index > 0:
            remaining = _remaining_time(context)
        if remaining < MINIMUM_REMAINING_TIME_MS:
            for unprocessed in records[index:]:
                unprocessed_id = unprocessed["messageId"]
                _log(
                    logging.WARNING,
                    LogCategory.TIME_BUDGET_EXHAUSTED,
                    message_id=unprocessed_id,
                    remaining_time_ms=remaining,
                )
                failures.append({"itemIdentifier": unprocessed_id})
            break

        receive_count: int | None = None
        cloudtrail_event_id: str | None = None
        finding_write: PolicyFindingWriteResult | None = None
        try:
            eventbridge, retry, receive_count, cloudtrail_event_id = (
                _validated_record(record, expected_queue_arn)
            )
            now = clock()
            if (
                not isinstance(now, datetime)
                or now.tzinfo is None
                or now.utcoffset() != timedelta(0)
            ):
                raise MessageValidationError(
                    "worker clock must return an aware UTC datetime"
                )
            if now < retry.first_received_at:
                raise MessageValidationError(
                    "current time precedes first receive timestamp"
                )
            if policy.enabled:
                if policy.boundary is None or policy.store is None:
                    raise ConfigurationError(
                        "required policy processing needs an operator boundary"
                    )
                finding_write = persist_operator_policy_finding(
                    eventbridge,
                    boundary=policy.boundary,
                    store=policy.store,
                    evaluated_at=now,
                )
            outcome = process_correlation(
                eventbridge,
                table_name,
                retry=retry,
                receive_count=receive_count,
                now=now,
            )
            if not isinstance(outcome, ProcessingOutcome):
                raise RuntimeError("process_correlation returned invalid outcome")
            extras = _finding_log_fields(policy, finding_write)
            extras["attribution_state"] = outcome.state.value
            if outcome.state is ProcessingState.RETRY:
                extras["message_completed"] = False
                _log(
                    logging.WARNING,
                    LogCategory.ATTRIBUTION_RETRY,
                    message_id=message_id,
                    receive_count=receive_count,
                    processing_state=outcome.state.value,
                    retry_reason=outcome.reason,
                    retry_deadline=outcome.deadline.isoformat(),
                    cloudtrail_event_id=cloudtrail_event_id,
                    **extras,
                )
                failures.append({"itemIdentifier": message_id})
            elif outcome.state is ProcessingState.FINALIZED:
                extras["message_completed"] = True
                _log(
                    logging.INFO,
                    LogCategory.FINALIZED,
                    message_id=message_id,
                    receive_count=receive_count,
                    processing_state=outcome.state.value,
                    cloudtrail_event_id=cloudtrail_event_id,
                    **extras,
                )
            elif outcome.state is ProcessingState.ALREADY_FINAL:
                extras["message_completed"] = True
                _log(
                    logging.INFO,
                    LogCategory.ALREADY_FINAL,
                    message_id=message_id,
                    receive_count=receive_count,
                    processing_state=outcome.state.value,
                    cloudtrail_event_id=cloudtrail_event_id,
                    **extras,
                )
            else:
                raise RuntimeError(
                    f"unsupported processing state: {outcome.state!r}"
                )
        except PolicyFindingWriteRejected as exc:
            _log(
                logging.ERROR,
                LogCategory.POLICY_FINDING_REJECTED,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
                exception_class=type(exc).__name__,
                finding_write_outcome=exc.outcome,
                error_code=exc.error_code,
                request_id=exc.request_id,
                policy_processing=policy.mode,
                message_completed=False,
            )
            failures.append({"itemIdentifier": message_id})
        except PolicyFindingWriteUncertain as exc:
            _log(
                logging.ERROR,
                LogCategory.POLICY_FINDING_UNCERTAIN,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
                exception_class=type(exc).__name__,
                finding_write_outcome=exc.outcome,
                error_code=exc.error_code,
                request_id=exc.request_id,
                policy_processing=policy.mode,
                message_completed=False,
            )
            failures.append({"itemIdentifier": message_id})
        except PolicyFindingConflictError as exc:
            _log(
                logging.ERROR,
                LogCategory.POLICY_FINDING_CONFLICT,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
                exception_class=type(exc).__name__,
                policy_processing=policy.mode,
                message_completed=False,
            )
            failures.append({"itemIdentifier": message_id})
        except PolicyFindingRecoveryError as exc:
            _log(
                logging.ERROR,
                LogCategory.POLICY_FINDING_RECOVERY,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
                exception_class=type(exc).__name__,
                policy_processing=policy.mode,
                message_completed=False,
            )
            failures.append({"itemIdentifier": message_id})
        except PolicyFindingPersistenceError as exc:
            _log(
                logging.ERROR,
                LogCategory.POLICY_FINDING_UNCERTAIN,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
                exception_class=type(exc).__name__,
                finding_write_outcome=exc.outcome,
                error_code=exc.error_code,
                request_id=exc.request_id,
                policy_processing=policy.mode,
                message_completed=False,
            )
            failures.append({"itemIdentifier": message_id})
        except (PolicyFindingIdentityError, PolicyFindingRecordError) as exc:
            _log(
                logging.WARNING,
                LogCategory.MALFORMED_MESSAGE,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
                exception_class=type(exc).__name__,
                policy_processing=policy.mode,
                message_completed=False,
            )
            failures.append({"itemIdentifier": message_id})
        except MissingSourceIdentity as exc:
            extras = _finding_log_fields(policy, finding_write)
            if _can_skip_missing_source_identity(policy, finding_write, eventbridge):
                _log(
                    logging.INFO,
                    LogCategory.ATTRIBUTION_SKIPPED,
                    message_id=message_id,
                    receive_count=receive_count,
                    cloudtrail_event_id=cloudtrail_event_id,
                    attribution_state="skipped",
                    attribution_reason=MISSING_SOURCE_IDENTITY_SKIP_REASON,
                    message_completed=True,
                    **extras,
                )
            else:
                _log(
                    logging.WARNING,
                    LogCategory.MISSING_SOURCE_IDENTITY,
                    message_id=message_id,
                    receive_count=receive_count,
                    cloudtrail_event_id=cloudtrail_event_id,
                    exception_class=type(exc).__name__,
                    message_completed=False,
                    **extras,
                )
                failures.append({"itemIdentifier": message_id})
        except MessageValidationError as exc:
            _log(
                logging.WARNING,
                LogCategory.MALFORMED_MESSAGE,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
                exception_class=type(exc).__name__,
            )
            failures.append({"itemIdentifier": message_id})
        except CorrelationRecoveryError as exc:
            _log(
                logging.ERROR,
                LogCategory.CORRELATION_RECOVERY,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
                exception_class=type(exc).__name__,
            )
            failures.append({"itemIdentifier": message_id})
        except (CandidateRetrievalError, ClientError, BotoCoreError) as exc:
            _log_exception(
                LogCategory.INFRASTRUCTURE_FAILURE,
                exc,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
            )
            failures.append({"itemIdentifier": message_id})
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            _log(
                logging.WARNING,
                LogCategory.MALFORMED_MESSAGE,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
                exception_class=type(exc).__name__,
            )
            failures.append({"itemIdentifier": message_id})
        except Exception as exc:
            _log_exception(
                LogCategory.UNEXPECTED_FAILURE,
                exc,
                message_id=message_id,
                receive_count=receive_count,
                cloudtrail_event_id=cloudtrail_event_id,
            )
            failures.append({"itemIdentifier": message_id})

    return {"batchItemFailures": failures}


def lambda_handler(
    event: Any,
    context: Any,
) -> dict[str, list[dict[str, str]]]:
    return handle_sqs_batch(event, context)
