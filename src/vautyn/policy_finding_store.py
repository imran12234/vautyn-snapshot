"""Conditional persistence for policy findings. Table resource is injected.

Importing this module does not resolve AWS credentials. The adapter never
retries writes or reconciles an uncertain outcome. SQS redrive is the
retry mechanism after the worker is wired.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Mapping, Protocol

from botocore.exceptions import BotoCoreError, ClientError

from vautyn.policy_finding import (
    PolicyFindingRecordError,
    StoredPolicyFinding,
    parse_stored_finding_item,
    require_valid_policy_finding_record,
)

WriteStatus = Literal["created", "already_present"]
WriteFailureOutcome = Literal["confirmed_rejected", "uncertain"]

# Conservative: only treat known authorization/authentication refusals as
# confirmed non-writes. Unknown codes stay uncertain after dispatch.
CONFIRMED_REJECTION_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "AuthFailure",
        "IncompleteSignature",
        "InvalidClientTokenId",
        "InvalidSignatureException",
        "MissingAuthenticationToken",
        "UnrecognizedClientException",
        "UnauthorizedOperation",
    }
)


class PolicyFindingConflictError(RuntimeError):
    """Same finding identity already stores different semantic content."""

    def __init__(self, message: str, stored: Mapping[str, Any]) -> None:
        super().__init__(message)
        self.stored = dict(stored)


class PolicyFindingPersistenceError(RuntimeError):
    """A DynamoDB write did not complete successfully.

    This is not a claim that the item is absent. ``outcome`` is
    ``confirmed_rejected`` when the service explicitly refused the write, or
    ``uncertain`` when the request may already have committed. Local
    validation failures are ``PolicyFindingRecordError`` and never reach
    this type.
    """

    def __init__(
        self,
        message: str,
        *,
        outcome: WriteFailureOutcome,
        error_code: str | None = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(message)
        if outcome not in ("confirmed_rejected", "uncertain"):
            raise ValueError("unsupported policy finding write outcome")
        self._outcome = outcome
        self._error_code = error_code
        self._request_id = request_id

    @property
    def outcome(self) -> WriteFailureOutcome:
        return self._outcome

    @property
    def error_code(self) -> str | None:
        return self._error_code

    @property
    def request_id(self) -> str | None:
        return self._request_id


class PolicyFindingWriteRejected(PolicyFindingPersistenceError):
    """The service confirmed that this write was not stored."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(
            message,
            outcome="confirmed_rejected",
            error_code=error_code,
            request_id=request_id,
        )


class PolicyFindingWriteUncertain(PolicyFindingPersistenceError):
    """The write request was dispatched; it may already have committed.

    A later caller-initiated retry may use the same conditional write. If
    the earlier request committed, collision handling can return
    ``already_present``. This adapter does not issue a second write.
    """

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(
            message,
            outcome="uncertain",
            error_code=error_code,
            request_id=request_id,
        )


class PolicyFindingRecoveryError(RuntimeError):
    """A conditional collision could not be resolved to a valid stored finding."""


class PolicyFindingTable(Protocol):
    def put_item(self, **kwargs: Any) -> Any: ...

    def get_item(self, **kwargs: Any) -> Mapping[str, Any]: ...


@dataclass(frozen=True)
class PolicyFindingWriteResult:
    status: WriteStatus
    item: dict[str, Any]


class DynamoPolicyFindingStore:
    """First-write-wins adapter over an injected DynamoDB table resource."""

    def __init__(self, table: PolicyFindingTable) -> None:
        self._table = table

    def write(self, record: StoredPolicyFinding) -> PolicyFindingWriteResult:
        if not isinstance(record, StoredPolicyFinding):
            raise TypeError("record must be a StoredPolicyFinding")
        item = require_valid_policy_finding_record(record)
        try:
            self._table.put_item(
                Item=item,
                ConditionExpression="attribute_not_exists(SK)",
            )
        except ClientError as exc:
            return self._handle_put_client_error(record, item, exc)
        except BotoCoreError as exc:
            raise PolicyFindingWriteUncertain(
                f"policy finding write outcome is uncertain ({exc.__class__.__name__})",
                error_code=exc.__class__.__name__,
            ) from exc
        return PolicyFindingWriteResult(status="created", item=item)

    def _handle_put_client_error(
        self,
        record: StoredPolicyFinding,
        item: Mapping[str, Any],
        exc: ClientError,
    ) -> PolicyFindingWriteResult:
        code = _error_code(exc)
        request_id = _request_id(exc)
        if code == "ConditionalCheckFailedException":
            return self._resolve_collision(record, item, cause=exc)
        if code in CONFIRMED_REJECTION_CODES:
            raise PolicyFindingWriteRejected(
                f"policy finding write rejected ({code})",
                error_code=code,
                request_id=request_id,
            ) from exc
        raise PolicyFindingWriteUncertain(
            f"policy finding write outcome is uncertain ({code})",
            error_code=code,
            request_id=request_id,
        ) from exc

    def _resolve_collision(
        self,
        record: StoredPolicyFinding,
        proposed: Mapping[str, Any],
        *,
        cause: BaseException,
    ) -> PolicyFindingWriteResult:
        try:
            response = self._table.get_item(
                Key={"PK": record.pk, "SK": record.sk},
                ConsistentRead=True,
            )
        except ClientError as exc:
            raise PolicyFindingRecoveryError(
                "conditional conflict but existing policy finding could not be read"
            ) from exc
        except BotoCoreError as exc:
            raise PolicyFindingRecoveryError(
                "conditional conflict but existing policy finding could not be read"
            ) from exc
        if not isinstance(response, Mapping):
            raise PolicyFindingRecoveryError(
                "conditional conflict but existing policy finding is unavailable"
            ) from cause
        existing = response.get("Item")
        if existing is None:
            raise PolicyFindingRecoveryError(
                "conditional conflict but existing policy finding is unavailable"
            ) from cause
        try:
            stored = parse_stored_finding_item(
                existing,
                expected_pk=record.pk,
                expected_sk=record.sk,
            )
        except PolicyFindingRecordError as exc:
            raise PolicyFindingRecoveryError(
                "conditional conflict but existing policy finding is unusable"
            ) from exc
        if stored.get("PK") != record.pk or stored.get("SK") != record.sk:
            raise PolicyFindingRecoveryError(
                "conditional conflict but existing policy finding identity does not match"
            ) from cause
        if stored.get("semantic_digest") == proposed.get("semantic_digest"):
            return PolicyFindingWriteResult(status="already_present", item=stored)
        raise PolicyFindingConflictError(
            "policy finding identity already stores different semantic content",
            stored,
        )


def _error_code(exc: ClientError) -> str:
    response = exc.response
    if not isinstance(response, Mapping):
        return "unknown"
    error = response.get("Error")
    if not isinstance(error, Mapping):
        return "unknown"
    code = error.get("Code")
    if not isinstance(code, str) or not code:
        return "unknown"
    return code


def _request_id(exc: ClientError) -> str | None:
    response = exc.response
    if not isinstance(response, Mapping):
        return None
    metadata = response.get("ResponseMetadata")
    if not isinstance(metadata, Mapping):
        return None
    value = metadata.get("RequestId")
    if not isinstance(value, str) or not value or len(value) > 128:
        return None
    if any(character in value for character in "\r\n\t"):
        return None
    return value
