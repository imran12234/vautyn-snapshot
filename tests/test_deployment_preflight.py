import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "preflight_deployment.py"
SPEC = importlib.util.spec_from_file_location("preflight_deployment", SCRIPT)
preflight = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = preflight
SPEC.loader.exec_module(preflight)

FUNCTION_NAME = "vautyn-correlation-worker"
RULE_NAME = "vautyn-iam-attach-role-policy"
TRANSITIONAL_STATES = (
    "Enabled",
    "Enabling",
    "Disabling",
    "Updating",
    "Creating",
    "Deleting",
)


def client_error(code: str, operation: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "redacted"}}, operation)


def logs_target(account: str = "123456789012") -> dict[str, str]:
    return {
        "Id": "probe",
        "Arn": (
            f"arn:aws:logs:us-east-1:{account}:log-group:/vautyn/eventbridge-probe"
        ),
    }


def sqs_target(account: str = "123456789012") -> dict[str, str]:
    return {
        "Id": "correlation",
        "Arn": f"arn:aws:sqs:us-east-1:{account}:vautyn-correlation",
    }


def clients(
    *,
    total: int = 1000,
    unreserved: int = 1000,
    applied: int = 1000,
    default: int = 1000,
    current_reservation: int | None = None,
    account: str = "123456789012",
    mapping_states: tuple[str, ...] = (),
):
    lambda_client = SimpleNamespace(
        get_account_settings=MagicMock(
            return_value={
                "AccountLimit": {
                    "ConcurrentExecutions": total,
                    "UnreservedConcurrentExecutions": unreserved,
                }
            }
        ),
        get_function_concurrency=MagicMock(
            return_value=(
                {}
                if current_reservation is None
                else {"ReservedConcurrentExecutions": current_reservation}
            )
        ),
        list_event_source_mappings=MagicMock(
            return_value={
                "EventSourceMappings": [
                    {"State": state} for state in mapping_states
                ]
            }
        ),
    )
    service_quotas = SimpleNamespace(
        list_service_quotas=MagicMock(
            return_value={
                "Quotas": [
                    {
                        "QuotaName": "Concurrent executions",
                        "ServiceCode": "lambda",
                        "QuotaCode": "resolved-code",
                        "Value": applied,
                    }
                ]
            }
        ),
        get_aws_default_service_quota=MagicMock(
            return_value={"Quota": {"Value": default}}
        ),
        list_requested_service_quota_change_history_by_quota=MagicMock(
            return_value={"RequestedQuotas": []}
        ),
    )
    return {
        "sts": SimpleNamespace(
            get_caller_identity=MagicMock(
                return_value={
                    "Account": account,
                    "Arn": f"arn:aws:iam::{account}:user/test-user",
                }
            )
        ),
        "lambda_client": lambda_client,
        "service_quotas": service_quotas,
        "events": SimpleNamespace(
            list_targets_by_rule=MagicMock(
                return_value={"Targets": [logs_target(account)]}
            )
        ),
    }


def inspect(
    mock_clients,
    *,
    account="123456789012",
    region="us-east-1",
    concurrency_mode=preflight.RESERVED_MODE,
):
    return preflight.inspect_preflight(
        config=preflight.PreflightConfig(
            expected_account_id=account,
            expected_region="us-east-1",
            concurrency_mode=concurrency_mode,
        ),
        session_region=region,
        **mock_clients,
    )


def test_reduced_quota_mismatch_requires_aws_confirmation() -> None:
    report = inspect(
        clients(total=10, unreserved=10, applied=10, default=1000)
    )

    assert report.status == "blocked"
    assert report.concurrency_mode == preflight.RESERVED_MODE
    assert report.quota_code == "resolved-code"
    assert report.applied_quota == 10
    assert report.default_quota == 1000
    assert report.intended_reserved_concurrency == 5
    assert any("requires AWS confirmation" in error for error in report.errors)


def test_sufficient_standard_capacity_is_ready() -> None:
    report = inspect(clients(total=1000, unreserved=105))

    assert report.status == "ready"
    assert report.errors == ()


def test_existing_reservations_can_leave_insufficient_capacity() -> None:
    report = inspect(clients(total=1000, unreserved=104))

    assert report.status == "blocked"
    assert any("insufficient unreserved" in error for error in report.errors)


def test_current_function_reservation_is_accounted_for() -> None:
    report = inspect(
        clients(total=1000, unreserved=100, current_reservation=5)
    )

    assert report.status == "ready"
    assert report.existing_reserved_concurrency == 5


def test_access_denied_is_distinguished_from_quota_failure() -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].get_account_settings.side_effect = client_error(
        "AccessDeniedException", "GetAccountSettings"
    )

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == "permission_denied"
    assert raised.value.operation == "lambda.get_account_settings"


@pytest.mark.parametrize(
    "settings",
    [
        {},
        {"AccountLimit": {"ConcurrentExecutions": 1000}},
        {
            "AccountLimit": {
                "ConcurrentExecutions": 1000,
                "UnreservedConcurrentExecutions": "1000",
            }
        },
    ],
)
def test_missing_or_malformed_account_settings_fail_safely(settings) -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].get_account_settings.return_value = settings

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == "malformed_response"


def test_account_and_region_mismatches_are_blocking() -> None:
    report = inspect(
        clients(account="999999999999"),
        account="123456789012",
        region="us-west-2",
    )

    assert report.status == "blocked"
    assert any("account does not match" in error for error in report.errors)
    assert any("region does not match" in error for error in report.errors)


def test_first_mapping_page_disabled_second_enabled_is_blocked() -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].list_event_source_mappings.side_effect = [
        {
            "EventSourceMappings": [{"State": "Disabled"}],
            "NextMarker": "page-2",
        },
        {"EventSourceMappings": [{"State": "Enabled"}]},
    ]

    report = inspect(mock_clients)

    assert report.status == "blocked"
    assert report.event_source_mapping_states == ("Disabled", "Enabled")
    assert any(
        "not Disabled" in error and "Enabled" in error for error in report.errors
    )


def test_later_target_page_sqs_is_blocked() -> None:
    mock_clients = clients()
    mock_clients["events"].list_targets_by_rule.side_effect = [
        {"Targets": [logs_target()], "NextToken": "page-2"},
        {"Targets": [sqs_target()]},
    ]

    report = inspect(mock_clients)

    assert report.status == "blocked"
    assert report.processing_target_count == 1
    assert any("processing target" in error for error in report.errors)


def test_empty_first_page_with_token_fetches_next_mapping_page() -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].list_event_source_mappings.side_effect = [
        {"EventSourceMappings": [], "NextMarker": "page-2"},
        {"EventSourceMappings": [{"State": "Enabled"}]},
    ]

    report = inspect(mock_clients)

    assert (
        mock_clients["lambda_client"].list_event_source_mappings.call_count == 2
    )
    assert report.status == "blocked"
    assert report.event_source_mapping_states == ("Enabled",)


def test_empty_first_target_page_with_token_fetches_next_page() -> None:
    mock_clients = clients()
    mock_clients["events"].list_targets_by_rule.side_effect = [
        {"Targets": [], "NextToken": "page-2"},
        {"Targets": [sqs_target()]},
    ]

    report = inspect(mock_clients)

    assert mock_clients["events"].list_targets_by_rule.call_count == 2
    assert report.status == "blocked"
    assert report.processing_target_count == 1


def test_multiple_disabled_mapping_pages_are_accepted() -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].list_event_source_mappings.side_effect = [
        {
            "EventSourceMappings": [{"State": "Disabled"}],
            "NextMarker": "page-2",
        },
        {"EventSourceMappings": [{"State": "Disabled"}]},
    ]

    report = inspect(mock_clients)

    assert report.status == "ready"
    assert report.event_source_mapping_states == ("Disabled", "Disabled")


def test_pagination_passes_function_name_rule_and_continuation_tokens() -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].list_event_source_mappings.side_effect = [
        {
            "EventSourceMappings": [{"State": "Disabled"}],
            "NextMarker": "map-2",
        },
        {"EventSourceMappings": [{"State": "Disabled"}]},
    ]
    mock_clients["events"].list_targets_by_rule.side_effect = [
        {"Targets": [logs_target()], "NextToken": "tgt-2"},
        {"Targets": [logs_target()]},
    ]

    report = inspect(mock_clients)

    assert report.status == "ready"
    mapping_calls = mock_clients[
        "lambda_client"
    ].list_event_source_mappings.call_args_list
    assert mapping_calls[0].kwargs == {"FunctionName": FUNCTION_NAME}
    assert mapping_calls[1].kwargs == {
        "FunctionName": FUNCTION_NAME,
        "Marker": "map-2",
    }
    target_calls = mock_clients["events"].list_targets_by_rule.call_args_list
    assert target_calls[0].kwargs == {"Rule": RULE_NAME}
    assert target_calls[1].kwargs == {"Rule": RULE_NAME, "NextToken": "tgt-2"}


@pytest.mark.parametrize(
    ("side_effect", "category"),
    [
        (
            [
                {
                    "EventSourceMappings": [{"State": "Disabled"}],
                    "NextMarker": "page-2",
                },
                client_error("AccessDeniedException", "ListEventSourceMappings"),
            ],
            "permission_denied",
        ),
        (
            [
                {
                    "EventSourceMappings": [{"State": "Disabled"}],
                    "NextMarker": "page-2",
                },
                EndpointConnectionError(endpoint_url="https://lambda.invalid"),
            ],
            "unavailable",
        ),
    ],
)
def test_later_mapping_page_failure_cannot_produce_ready(
    side_effect, category
) -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].list_event_source_mappings.side_effect = (
        side_effect
    )

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == category
    assert raised.value.operation == "lambda.list_event_source_mappings"


@pytest.mark.parametrize(
    ("side_effect", "category"),
    [
        (
            [
                {"Targets": [logs_target()], "NextToken": "page-2"},
                client_error("AccessDeniedException", "ListTargetsByRule"),
            ],
            "permission_denied",
        ),
        (
            [
                {"Targets": [logs_target()], "NextToken": "page-2"},
                EndpointConnectionError(endpoint_url="https://events.invalid"),
            ],
            "unavailable",
        ),
    ],
)
def test_later_target_page_failure_cannot_produce_ready(
    side_effect, category
) -> None:
    mock_clients = clients()
    mock_clients["events"].list_targets_by_rule.side_effect = side_effect

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == category
    assert raised.value.operation == "events.list_targets_by_rule"


@pytest.mark.parametrize(
    ("response_key", "value", "client_attr", "operation"),
    [
        ("NextMarker", "", "lambda_client", "lambda.list_event_source_mappings"),
        ("NextMarker", 2, "lambda_client", "lambda.list_event_source_mappings"),
        ("NextToken", "", "events", "events.list_targets_by_rule"),
        ("NextToken", 2, "events", "events.list_targets_by_rule"),
    ],
)
def test_malformed_continuation_tokens_fail_clearly(
    response_key, value, client_attr, operation
) -> None:
    mock_clients = clients()
    if client_attr == "lambda_client":
        mock_clients["lambda_client"].list_event_source_mappings.return_value = {
            "EventSourceMappings": [{"State": "Disabled"}],
            response_key: value,
        }
    else:
        mock_clients["events"].list_targets_by_rule.return_value = {
            "Targets": [logs_target()],
            response_key: value,
        }

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == "malformed_response"
    assert raised.value.operation == operation


def test_repeated_mapping_marker_terminates() -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].list_event_source_mappings.side_effect = [
        {
            "EventSourceMappings": [{"State": "Disabled"}],
            "NextMarker": "loop",
        },
        {
            "EventSourceMappings": [{"State": "Disabled"}],
            "NextMarker": "loop",
        },
    ]

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == "malformed_response"
    assert raised.value.operation == "lambda.list_event_source_mappings"
    assert (
        mock_clients["lambda_client"].list_event_source_mappings.call_count == 2
    )


def test_repeated_target_token_terminates() -> None:
    mock_clients = clients()
    mock_clients["events"].list_targets_by_rule.side_effect = [
        {"Targets": [logs_target()], "NextToken": "loop"},
        {"Targets": [logs_target()], "NextToken": "loop"},
    ]

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == "malformed_response"
    assert raised.value.operation == "events.list_targets_by_rule"


def test_malformed_later_mapping_record_is_not_skipped() -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].list_event_source_mappings.side_effect = [
        {
            "EventSourceMappings": [{"State": "Disabled"}],
            "NextMarker": "page-2",
        },
        {"EventSourceMappings": ["not-a-mapping"]},
    ]

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == "malformed_response"
    assert raised.value.operation == "lambda.list_event_source_mappings"


def test_malformed_later_target_record_is_not_skipped() -> None:
    mock_clients = clients()
    mock_clients["events"].list_targets_by_rule.side_effect = [
        {"Targets": [logs_target()], "NextToken": "page-2"},
        {"Targets": [{"Id": "broken"}]},
    ]

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == "malformed_response"
    assert raised.value.operation == "events.list_targets_by_rule"


def test_quota_history_includes_every_page() -> None:
    mock_clients = clients()
    mock_clients[
        "service_quotas"
    ].list_requested_service_quota_change_history_by_quota.side_effect = [
        {
            "RequestedQuotas": [
                {"Status": "CASE_CLOSED", "DesiredValue": 15.0, "Id": "req-1"}
            ],
            "NextToken": "hist-2",
        },
        {
            "RequestedQuotas": [
                {"Status": "PENDING", "DesiredValue": 20.0, "Id": "req-2"}
            ]
        },
    ]

    report = inspect(mock_clients)

    history_calls = mock_clients[
        "service_quotas"
    ].list_requested_service_quota_change_history_by_quota.call_args_list
    assert history_calls[0].kwargs == {
        "ServiceCode": "lambda",
        "QuotaCode": "resolved-code",
    }
    assert history_calls[1].kwargs == {
        "ServiceCode": "lambda",
        "QuotaCode": "resolved-code",
        "NextToken": "hist-2",
    }
    assert report.quota_request_history == (
        {"status": "CASE_CLOSED", "desired_value": 15.0, "id": "req-1"},
        {"status": "PENDING", "desired_value": 20.0, "id": "req-2"},
    )
    assert report.warnings == ()
    assert report.status == "ready"


def test_incomplete_quota_history_is_reported_and_not_treated_as_complete() -> None:
    mock_clients = clients()
    mock_clients[
        "service_quotas"
    ].list_requested_service_quota_change_history_by_quota.side_effect = [
        {
            "RequestedQuotas": [
                {"Status": "CASE_CLOSED", "DesiredValue": 15.0, "Id": "req-1"}
            ],
            "NextToken": "hist-2",
        },
        client_error(
            "AccessDeniedException",
            "ListRequestedServiceQuotaChangeHistoryByQuota",
        ),
    ]

    report = inspect(mock_clients)

    assert report.quota_request_history == ()
    assert any(
        "could not be read completely" in warning
        and "permission_denied" in warning
        for warning in report.warnings
    )
    assert report.status == "ready"


def test_disabled_mapping_is_accepted() -> None:
    report = inspect(clients(mapping_states=("Disabled",)))

    assert report.status == "ready"
    assert report.event_source_mapping_states == ("Disabled",)
    assert report.errors == ()


@pytest.mark.parametrize("state", TRANSITIONAL_STATES)
def test_transitional_mapping_state_is_blocked(state: str) -> None:
    report = inspect(clients(mapping_states=(state,)))

    assert report.status == "blocked"
    assert any(
        "not Disabled" in error and state in error for error in report.errors
    )


def test_unknown_nonempty_mapping_state_is_blocked() -> None:
    report = inspect(clients(mapping_states=("Created",)))

    assert report.status == "blocked"
    assert any(
        "not Disabled" in error and "Created" in error for error in report.errors
    )


@pytest.mark.parametrize("state", [None, "", 1])
def test_missing_empty_or_nonstring_mapping_state_is_inspection_error(
    state,
) -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].list_event_source_mappings.return_value = {
        "EventSourceMappings": [{} if state is None else {"State": state}]
    }

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == "malformed_response"
    assert raised.value.operation == "lambda.list_event_source_mappings"


def test_mixed_disabled_and_non_disabled_mappings_are_blocked() -> None:
    report = inspect(clients(mapping_states=("Disabled", "Disabling")))

    assert report.status == "blocked"
    assert any(
        "not Disabled" in error and "Disabling" in error
        for error in report.errors
    )
    assert all("Disabled, Disabling" not in error for error in report.errors)


def test_invalid_concurrency_mode_is_an_inspection_error() -> None:
    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(clients(), concurrency_mode="unreserved")

    assert raised.value.operation == "concurrency_mode"
    assert raised.value.category == "malformed_response"


def test_demo_shared_accepts_reduced_quota_without_reservation() -> None:
    report = inspect(
        clients(total=10, unreserved=10, applied=10, default=1000),
        concurrency_mode=preflight.DEMO_SHARED_MODE,
    )

    assert report.status == "ready"
    assert report.concurrency_mode == preflight.DEMO_SHARED_MODE
    assert report.existing_reserved_concurrency is None
    assert report.intended_reserved_concurrency is None
    assert report.intended_queue_concurrency == 5
    assert any("not guaranteed" in warning for warning in report.warnings)
    assert all("requires AWS confirmation" not in error for error in report.errors)


def test_demo_shared_blocks_insufficient_unreserved_capacity() -> None:
    report = inspect(
        clients(total=4, unreserved=4, applied=4, default=1000),
        concurrency_mode=preflight.DEMO_SHARED_MODE,
    )

    assert report.status == "blocked"
    assert any(
        "insufficient unreserved concurrency for the intended queue concurrency"
        in error
        for error in report.errors
    )


def test_demo_shared_blocks_unexpected_reservation() -> None:
    report = inspect(
        clients(
            total=10,
            unreserved=10,
            applied=10,
            default=1000,
            current_reservation=5,
        ),
        concurrency_mode=preflight.DEMO_SHARED_MODE,
    )

    assert report.status == "blocked"
    assert any("no reserved concurrency" in error for error in report.errors)


def test_demo_shared_treats_reserved_zero_as_unexpected() -> None:
    report = inspect(
        clients(
            total=10,
            unreserved=10,
            applied=10,
            default=1000,
            current_reservation=0,
        ),
        concurrency_mode=preflight.DEMO_SHARED_MODE,
    )

    assert report.status == "blocked"
    assert report.existing_reserved_concurrency == 0
    assert any("no reserved concurrency" in error for error in report.errors)


def test_demo_shared_treats_minus_one_as_unreserved() -> None:
    report = inspect(
        clients(
            total=10,
            unreserved=10,
            applied=10,
            default=1000,
            current_reservation=-1,
        ),
        concurrency_mode=preflight.DEMO_SHARED_MODE,
    )

    assert report.status == "ready"
    assert report.existing_reserved_concurrency is None


def test_demo_shared_still_blocks_active_mapping() -> None:
    report = inspect(
        clients(
            total=10,
            unreserved=10,
            applied=10,
            default=1000,
            mapping_states=("Enabled",),
        ),
        concurrency_mode=preflight.DEMO_SHARED_MODE,
    )

    assert report.status == "blocked"
    assert any("not Disabled" in error for error in report.errors)


def test_reserved_mode_treats_reserved_zero_as_unexpected() -> None:
    report = inspect(clients(current_reservation=0))

    assert report.status == "blocked"
    assert any("unexpected reserved concurrency" in error for error in report.errors)


def _missing_function(mock_clients) -> None:
    missing = client_error("ResourceNotFoundException", "GetFunctionConcurrency")
    mock_clients["lambda_client"].get_function_concurrency.side_effect = missing
    mock_clients["lambda_client"].list_event_source_mappings.side_effect = (
        client_error("ResourceNotFoundException", "ListEventSourceMappings")
    )


def test_missing_function_is_ready_in_reserved_mode_with_standard_capacity() -> None:
    mock_clients = clients(total=1000, unreserved=105)
    _missing_function(mock_clients)

    report = inspect(mock_clients)

    assert report.status == "ready"
    assert report.concurrency_mode == preflight.RESERVED_MODE
    assert report.existing_reserved_concurrency is None
    assert report.event_source_mapping_states == ()
    assert report.errors == ()


def test_missing_function_is_ready_in_demo_shared_mode() -> None:
    mock_clients = clients(total=10, unreserved=10, applied=10, default=1000)
    _missing_function(mock_clients)

    report = inspect(
        mock_clients, concurrency_mode=preflight.DEMO_SHARED_MODE
    )

    assert report.status == "ready"
    assert report.existing_reserved_concurrency is None
    assert report.event_source_mapping_states == ()
    assert any("not guaranteed" in warning for warning in report.warnings)
    assert all("requires AWS confirmation" not in error for error in report.errors)


def test_missing_function_still_blocks_reduced_quota_in_reserved_mode() -> None:
    mock_clients = clients(total=10, unreserved=10, applied=10, default=1000)
    _missing_function(mock_clients)

    report = inspect(mock_clients)

    assert report.status == "blocked"
    assert report.existing_reserved_concurrency is None
    assert any("requires AWS confirmation" in error for error in report.errors)


def test_function_concurrency_access_denied_remains_an_inspection_error() -> None:
    mock_clients = clients()
    mock_clients["lambda_client"].get_function_concurrency.side_effect = (
        client_error("AccessDeniedException", "GetFunctionConcurrency")
    )

    with pytest.raises(preflight.PreflightInspectionError) as raised:
        inspect(mock_clients)

    assert raised.value.category == "permission_denied"
    assert raised.value.operation == "lambda.get_function_concurrency"
