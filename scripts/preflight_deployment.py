#!/usr/bin/env python3
"""Read-only deployment preflight for the Vautyn correlation worker."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from typing import Any, Mapping

import boto3
from botocore.exceptions import BotoCoreError, ClientError

LAMBDA_SERVICE_CODE = "lambda"
CONCURRENCY_QUOTA_NAME = "Concurrent executions"
STANDARD_UNRESERVED_FLOOR = 100
EXPECTED_RESERVED_CONCURRENCY = 5
EXPECTED_QUEUE_CONCURRENCY = 5
RESERVED_MODE = "reserved"
DEMO_SHARED_MODE = "demo_shared"
CONCURRENCY_MODES = frozenset({RESERVED_MODE, DEMO_SHARED_MODE})


class PreflightInspectionError(RuntimeError):
    """AWS data was unavailable or unsafe to interpret."""

    def __init__(self, operation: str, category: str) -> None:
        super().__init__(f"{operation} failed ({category})")
        self.operation = operation
        self.category = category


@dataclass(frozen=True)
class PreflightConfig:
    expected_account_id: str
    expected_region: str
    concurrency_mode: str = RESERVED_MODE
    function_name: str = "vautyn-correlation-worker"
    event_rule_name: str = "vautyn-iam-attach-role-policy"
    reserved_concurrency: int = EXPECTED_RESERVED_CONCURRENCY
    queue_maximum_concurrency: int = EXPECTED_QUEUE_CONCURRENCY


@dataclass(frozen=True)
class PreflightReport:
    account_id: str
    region: str
    caller: str
    concurrency_mode: str
    quota_code: str
    applied_quota: int
    default_quota: int
    lambda_account_limit: int
    unreserved_concurrency: int
    existing_reserved_concurrency: int | None
    intended_reserved_concurrency: int | None
    intended_queue_concurrency: int
    event_source_mapping_states: tuple[str, ...]
    processing_target_count: int
    quota_request_history: tuple[dict[str, Any], ...]
    status: str
    errors: tuple[str, ...]
    warnings: tuple[str, ...]


def _integer(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PreflightInspectionError(name, "malformed_response")
    result = int(value)
    if value != result or result < 0:
        raise PreflightInspectionError(name, "malformed_response")
    return result


def _call(operation: str, function: Any, **kwargs: Any) -> Mapping[str, Any]:
    try:
        response = function(**kwargs)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", "unknown"))
        category = (
            "permission_denied"
            if code
            in {
                "AccessDenied",
                "AccessDeniedException",
                "UnauthorizedOperation",
            }
            else "unavailable"
        )
        raise PreflightInspectionError(operation, category) from exc
    except BotoCoreError as exc:
        raise PreflightInspectionError(operation, "unavailable") from exc
    if not isinstance(response, Mapping):
        raise PreflightInspectionError(operation, "malformed_response")
    return response


def _redacted_caller(arn: Any) -> str:
    if not isinstance(arn, str):
        raise PreflightInspectionError("sts.get_caller_identity", "malformed_response")
    parts = arn.split(":", 5)
    if len(parts) != 6 or "/" not in parts[5]:
        return "<redacted>"
    kind = parts[5].split("/", 1)[0]
    return ":".join((*parts[:5], f"{kind}/<redacted>"))


def _page_token(
    response: Mapping[str, Any],
    operation: str,
    *,
    key: str,
    seen: set[str],
) -> str | None:
    if key not in response or response[key] is None:
        return None
    raw = response[key]
    if not isinstance(raw, str) or not raw:
        raise PreflightInspectionError(operation, "malformed_response")
    if raw in seen:
        raise PreflightInspectionError(operation, "malformed_response")
    seen.add(raw)
    return raw


def _quota_history(
    service_quotas: Any,
    quota_code: str,
) -> tuple[tuple[dict[str, Any], ...], list[str]]:
    operation = (
        "servicequotas.list_requested_service_quota_change_history_by_quota"
    )
    items: list[dict[str, Any]] = []
    token: str | None = None
    seen: set[str] = set()
    try:
        while True:
            kwargs: dict[str, Any] = {
                "ServiceCode": LAMBDA_SERVICE_CODE,
                "QuotaCode": quota_code,
            }
            if token is not None:
                kwargs["NextToken"] = token
            response = _call(
                operation,
                service_quotas.list_requested_service_quota_change_history_by_quota,
                **kwargs,
            )
            raw_history = response.get("RequestedQuotas", [])
            if not isinstance(raw_history, list):
                raise PreflightInspectionError(operation, "malformed_response")
            for item in raw_history:
                if not isinstance(item, Mapping):
                    raise PreflightInspectionError(operation, "malformed_response")
                items.append(
                    {
                        "status": item.get("Status"),
                        "desired_value": item.get("DesiredValue"),
                        "id": item.get("Id"),
                    }
                )
            token = _page_token(response, operation, key="NextToken", seen=seen)
            if token is None:
                return tuple(items), []
    except PreflightInspectionError as exc:
        return (), [
            "quota request history could not be read completely "
            f"({exc.category}); core quota checks continued"
        ]


def _quota(
    service_quotas: Any,
) -> tuple[str, int, int, tuple[dict[str, Any], ...], list[str]]:
    matches: list[Mapping[str, Any]] = []
    token: str | None = None
    seen: set[str] = set()
    while True:
        kwargs: dict[str, Any] = {
            "ServiceCode": LAMBDA_SERVICE_CODE,
            "QuotaAppliedAtLevel": "ACCOUNT",
        }
        if token is not None:
            kwargs["NextToken"] = token
        response = _call(
            "servicequotas.list_service_quotas",
            service_quotas.list_service_quotas,
            **kwargs,
        )
        quotas = response.get("Quotas")
        if not isinstance(quotas, list):
            raise PreflightInspectionError(
                "servicequotas.list_service_quotas", "malformed_response"
            )
        matches.extend(
            quota
            for quota in quotas
            if isinstance(quota, Mapping)
            and quota.get("QuotaName") == CONCURRENCY_QUOTA_NAME
            and quota.get("ServiceCode") == LAMBDA_SERVICE_CODE
        )
        token = _page_token(
            response,
            "servicequotas.list_service_quotas",
            key="NextToken",
            seen=seen,
        )
        if token is None:
            break
    if len(matches) != 1 or not isinstance(matches[0].get("QuotaCode"), str):
        raise PreflightInspectionError(
            "servicequotas.list_service_quotas", "malformed_response"
        )

    quota = matches[0]
    quota_code = quota["QuotaCode"]
    applied = _integer(quota.get("Value"), "applied_service_quota")
    default_response = _call(
        "servicequotas.get_aws_default_service_quota",
        service_quotas.get_aws_default_service_quota,
        ServiceCode=LAMBDA_SERVICE_CODE,
        QuotaCode=quota_code,
    )
    default_quota = default_response.get("Quota")
    if not isinstance(default_quota, Mapping):
        raise PreflightInspectionError(
            "servicequotas.get_aws_default_service_quota", "malformed_response"
        )
    default = _integer(default_quota.get("Value"), "default_service_quota")
    history, warnings = _quota_history(service_quotas, quota_code)
    return quota_code, applied, default, history, warnings


def _existing_reservation(lambda_client: Any, function_name: str) -> int | None:
    try:
        response = _call(
            "lambda.get_function_concurrency",
            lambda_client.get_function_concurrency,
            FunctionName=function_name,
        )
    except PreflightInspectionError as exc:
        cause = exc.__cause__
        if isinstance(cause, ClientError) and cause.response.get("Error", {}).get(
            "Code"
        ) == "ResourceNotFoundException":
            return None
        raise
    value = response.get("ReservedConcurrentExecutions")
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool) and value == -1:
        return None
    return _integer(value, "reserved_concurrency")


def _mapping_states(lambda_client: Any, function_name: str) -> tuple[str, ...]:
    states: list[str] = []
    marker: str | None = None
    seen: set[str] = set()
    first_page = True
    while True:
        kwargs: dict[str, Any] = {"FunctionName": function_name}
        if marker is not None:
            kwargs["Marker"] = marker
        try:
            response = _call(
                "lambda.list_event_source_mappings",
                lambda_client.list_event_source_mappings,
                **kwargs,
            )
        except PreflightInspectionError as exc:
            cause = exc.__cause__
            if (
                first_page
                and isinstance(cause, ClientError)
                and cause.response.get("Error", {}).get("Code")
                == "ResourceNotFoundException"
            ):
                return ()
            raise
        mappings = response.get("EventSourceMappings")
        if not isinstance(mappings, list):
            raise PreflightInspectionError(
                "lambda.list_event_source_mappings", "malformed_response"
            )
        for mapping in mappings:
            if not isinstance(mapping, Mapping):
                raise PreflightInspectionError(
                    "lambda.list_event_source_mappings", "malformed_response"
                )
            state = mapping.get("State")
            if not isinstance(state, str) or not state:
                raise PreflightInspectionError(
                    "lambda.list_event_source_mappings", "malformed_response"
                )
            states.append(state)
        first_page = False
        marker = _page_token(
            response,
            "lambda.list_event_source_mappings",
            key="NextMarker",
            seen=seen,
        )
        if marker is None:
            return tuple(states)


def _processing_target_count(events: Any, rule_name: str) -> int:
    count = 0
    token: str | None = None
    seen: set[str] = set()
    while True:
        kwargs: dict[str, Any] = {"Rule": rule_name}
        if token is not None:
            kwargs["NextToken"] = token
        response = _call(
            "events.list_targets_by_rule",
            events.list_targets_by_rule,
            **kwargs,
        )
        targets = response.get("Targets")
        if not isinstance(targets, list):
            raise PreflightInspectionError(
                "events.list_targets_by_rule", "malformed_response"
            )
        for target in targets:
            if not isinstance(target, Mapping) or not isinstance(
                target.get("Arn"), str
            ):
                raise PreflightInspectionError(
                    "events.list_targets_by_rule", "malformed_response"
                )
            if ":sqs:" in target["Arn"]:
                count += 1
        token = _page_token(
            response,
            "events.list_targets_by_rule",
            key="NextToken",
            seen=seen,
        )
        if token is None:
            return count


def _validate_concurrency_mode(mode: Any) -> str:
    if not isinstance(mode, str) or mode not in CONCURRENCY_MODES:
        raise PreflightInspectionError("concurrency_mode", "malformed_response")
    return mode


def _concurrency_errors(
    config: PreflightConfig,
    *,
    applied: int,
    default: int,
    unreserved: int,
    existing: int | None,
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if config.concurrency_mode == RESERVED_MODE:
        if applied < default:
            errors.append(
                "reduced-quota profile requires AWS confirmation before reserved "
                "concurrency can be established"
            )
        else:
            additional = (
                0
                if existing == config.reserved_concurrency
                else config.reserved_concurrency
            )
            if unreserved - additional < STANDARD_UNRESERVED_FLOOR:
                errors.append(
                    "insufficient unreserved concurrency for the intended reservation"
                )
        if existing not in {None, config.reserved_concurrency}:
            errors.append("worker has unexpected reserved concurrency")
        return errors, warnings

    if existing is not None:
        errors.append(
            "demo_shared mode requires the worker to have no reserved concurrency"
        )
    if unreserved < config.queue_maximum_concurrency:
        errors.append(
            "insufficient unreserved concurrency for the intended queue concurrency"
        )
    warnings.append(
        "demo_shared uses shared unreserved capacity and is not guaranteed; "
        "other functions can throttle the worker, and the SQS maximum "
        "concurrency does not cap other invocation paths"
    )
    return errors, warnings


def _mapping_state_errors(states: tuple[str, ...]) -> list[str]:
    blocking = [state for state in states if state != "Disabled"]
    if not blocking:
        return []
    observed: list[str] = []
    for state in blocking:
        if state not in observed:
            observed.append(state)
    return [
        "worker event-source mapping is not Disabled; observed states: "
        + ", ".join(observed)
    ]


def inspect_preflight(
    *,
    config: PreflightConfig,
    session_region: str | None,
    sts: Any,
    lambda_client: Any,
    service_quotas: Any,
    events: Any,
) -> PreflightReport:
    if not session_region:
        raise PreflightInspectionError("boto3.session.region_name", "unavailable")
    mode = _validate_concurrency_mode(config.concurrency_mode)
    identity = _call("sts.get_caller_identity", sts.get_caller_identity)
    account_id = identity.get("Account")
    if not isinstance(account_id, str) or not account_id.isdecimal():
        raise PreflightInspectionError("sts.get_caller_identity", "malformed_response")

    errors: list[str] = []
    warnings: list[str] = []
    if account_id != config.expected_account_id:
        errors.append("authenticated account does not match expected demo account")
    if session_region != config.expected_region:
        errors.append("configured region does not match expected demo region")

    settings = _call(
        "lambda.get_account_settings", lambda_client.get_account_settings
    )
    limits = settings.get("AccountLimit")
    if not isinstance(limits, Mapping):
        raise PreflightInspectionError(
            "lambda.get_account_settings", "malformed_response"
        )
    account_limit = _integer(
        limits.get("ConcurrentExecutions"), "lambda_account_limit"
    )
    unreserved = _integer(
        limits.get("UnreservedConcurrentExecutions"),
        "lambda_unreserved_concurrency",
    )
    if unreserved > account_limit:
        raise PreflightInspectionError(
            "lambda.get_account_settings", "malformed_response"
        )

    quota_code, applied, default, history, quota_warnings = _quota(service_quotas)
    warnings.extend(quota_warnings)
    existing = _existing_reservation(lambda_client, config.function_name)
    mapping_states = _mapping_states(lambda_client, config.function_name)
    processing_targets = _processing_target_count(
        events, config.event_rule_name
    )

    if applied != account_limit:
        errors.append(
            "Service Quotas applied value differs from Lambda account settings"
        )
    concurrency_errors, concurrency_warnings = _concurrency_errors(
        config,
        applied=applied,
        default=default,
        unreserved=unreserved,
        existing=existing,
    )
    errors.extend(concurrency_errors)
    warnings.extend(concurrency_warnings)
    errors.extend(_mapping_state_errors(mapping_states))
    if processing_targets:
        errors.append("EventBridge processing target is unexpectedly active")

    return PreflightReport(
        account_id=account_id,
        region=session_region,
        caller=_redacted_caller(identity.get("Arn")),
        concurrency_mode=mode,
        quota_code=quota_code,
        applied_quota=applied,
        default_quota=default,
        lambda_account_limit=account_limit,
        unreserved_concurrency=unreserved,
        existing_reserved_concurrency=existing,
        intended_reserved_concurrency=(
            config.reserved_concurrency if mode == RESERVED_MODE else None
        ),
        intended_queue_concurrency=config.queue_maximum_concurrency,
        event_source_mapping_states=mapping_states,
        processing_target_count=processing_targets,
        quota_request_history=history,
        status="blocked" if errors else "ready",
        errors=tuple(errors),
        warnings=tuple(warnings),
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only Vautyn correlation deployment preflight"
    )
    parser.add_argument("--expected-account-id", required=True)
    parser.add_argument("--expected-region", required=True)
    parser.add_argument(
        "--concurrency-mode",
        choices=sorted(CONCURRENCY_MODES),
        default=RESERVED_MODE,
        help="reserved keeps a five-unit function reservation; "
        "demo_shared uses shared unreserved capacity",
    )
    args = parser.parse_args()
    if not args.expected_account_id.isdecimal():
        parser.error("expected account must be decimal")

    session = boto3.Session()
    config = PreflightConfig(
        expected_account_id=args.expected_account_id,
        expected_region=args.expected_region,
        concurrency_mode=args.concurrency_mode,
    )
    try:
        report = inspect_preflight(
            config=config,
            session_region=session.region_name,
            sts=session.client("sts", region_name=args.expected_region),
            lambda_client=session.client(
                "lambda", region_name=args.expected_region
            ),
            service_quotas=session.client(
                "service-quotas", region_name=args.expected_region
            ),
            events=session.client("events", region_name=args.expected_region),
        )
    except PreflightInspectionError as exc:
        print(
            json.dumps(
                {
                    "status": "inspection_error",
                    "operation": exc.operation,
                    "category": exc.category,
                },
                sort_keys=True,
            )
        )
        return 2
    print(json.dumps(asdict(report), indent=2, sort_keys=True))
    return 0 if report.status == "ready" else 1


if __name__ == "__main__":
    sys.exit(main())
