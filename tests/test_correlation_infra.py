from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
WORKER_TF = (ROOT / "infra" / "correlation_worker.tf").read_text()
VARIABLES_TF = (ROOT / "infra" / "variables.tf").read_text()


def _bool_default(name: str) -> str:
    block = VARIABLES_TF.split(f'variable "{name}"', 1)[1]
    return block.split("default", 1)[1].split("\n", 1)[0]


def test_pipeline_is_disabled_by_default_at_ingress_and_consumer() -> None:
    assert 'variable "correlation_pipeline_enabled"' in VARIABLES_TF
    assert "false" in _bool_default("correlation_pipeline_enabled")
    assert "false" in _bool_default("correlation_mapping_only_enabled")
    assert (
        "correlation_eventbridge_target_enabled = var.correlation_pipeline_enabled"
        in WORKER_TF
    )
    assert (
        "correlation_mapping_enabled            = "
        "var.correlation_pipeline_enabled || var.correlation_mapping_only_enabled"
        in WORKER_TF
    )
    assert (
        "count = local.correlation_eventbridge_target_enabled ? 1 : 0" in WORKER_TF
    )
    assert "enabled          = local.correlation_mapping_enabled" in WORKER_TF
    assert "count = var.correlation_pipeline_enabled ? 1 : 0" not in WORKER_TF
    assert "enabled          = var.correlation_pipeline_enabled" not in WORKER_TF


def test_mapping_only_combinations_preserve_pipeline_and_leave_target_off() -> None:
    """Mapping-only is opt-in; EventBridge SQS target still follows the pipeline flag."""

    def target_enabled(pipeline: bool, mapping_only: bool) -> bool:
        del mapping_only
        return pipeline

    def mapping_enabled(pipeline: bool, mapping_only: bool) -> bool:
        return pipeline or mapping_only

    cases = (
        # pipeline, mapping_only, expect_target, expect_mapping
        (False, False, False, False),
        (True, False, True, True),
        (False, True, False, True),
        (True, True, True, True),
    )
    for pipeline, mapping_only, expect_target, expect_mapping in cases:
        assert target_enabled(pipeline, mapping_only) is expect_target
        assert mapping_enabled(pipeline, mapping_only) is expect_mapping

    target = WORKER_TF.split(
        'resource "aws_cloudwatch_event_target" '
        '"iam_attach_role_policy_correlation"',
        1,
    )[1].split(
        'data "aws_iam_policy_document" "correlation_worker_assume_role"',
        1,
    )[0]
    assert "correlation_mapping_only_enabled" not in target
    mapping = WORKER_TF.split(
        'resource "aws_lambda_event_source_mapping" "correlation"',
        1,
    )[1].split("output ", 1)[0]
    assert "local.correlation_mapping_enabled" in mapping
    assert "correlation_pipeline_enabled" not in mapping


def test_eventbridge_target_preserves_complete_event_envelope() -> None:
    target = WORKER_TF.split(
        'resource "aws_cloudwatch_event_target" '
        '"iam_attach_role_policy_correlation"',
        1,
    )[1].split(
        'data "aws_iam_policy_document" "correlation_worker_assume_role"',
        1,
    )[0]
    assert "input =" not in target
    assert "input_transformer" not in target


def test_sqs_mapping_has_partial_failures_and_bounded_concurrency() -> None:
    expected_assignments = {
        "function_response_types": r'\["ReportBatchItemFailures"\]',
        "reserved_concurrent_executions": "local.correlation_reserved_concurrency",
        "maximum_concurrency": "5",
        "correlation_lambda_timeout_seconds": "30",
        "correlation_batch_window_seconds": "1",
        "correlation_visibility_timeout_seconds": "210",
    }
    for name, value in expected_assignments.items():
        assert re.search(rf"^\s*{name}\s*=\s*{value}\s*$", WORKER_TF, re.MULTILINE)


def test_concurrency_mode_defaults_to_reserved_and_demo_is_unreserved() -> None:
    variable = VARIABLES_TF.split(
        'variable "correlation_concurrency_mode"', 1
    )[1]
    assert 'default     = "reserved"' in variable
    assert "demo_shared" in variable
    assert "var.correlation_concurrency_mode == \"reserved\" ? 5 : -1" in WORKER_TF
    assert "reserved_concurrent_executions = 0" not in WORKER_TF
    assert re.search(
        r"^\s*maximum_concurrency\s*=\s*5\s*$", WORKER_TF, re.MULTILINE
    )


def test_worker_receives_exact_table_name_and_processing_queue_arn() -> None:
    assert "VAUTYN_TABLE                 = aws_dynamodb_table.spans.name" in WORKER_TF
    assert (
        "VAUTYN_CORRELATION_QUEUE_ARN = aws_sqs_queue.correlation.arn"
        in WORKER_TF
    )


def test_policy_processing_is_opt_in_and_does_not_enable_the_mapping() -> None:
    policy = VARIABLES_TF.split('variable "correlation_policy_processing"', 1)[1]
    assert 'default     = "disabled"' in policy
    assert "required" in policy
    assert 'variable "correlation_boundary_path"' in VARIABLES_TF
    assert 'default     = ""' in VARIABLES_TF.split(
        'variable "correlation_boundary_path"', 1
    )[1]
    assert (
        "VAUTYN_POLICY_PROCESSING = \"required\"" in WORKER_TF
        or 'VAUTYN_POLICY_PROCESSING = "required"' in WORKER_TF
    )
    assert "VAUTYN_BOUNDARY_PATH     = var.correlation_boundary_path" in WORKER_TF
    assert "correlation_policy_processing" not in WORKER_TF.split(
        'resource "aws_lambda_event_source_mapping" "correlation"', 1
    )[1].split("output ", 1)[0]
    assert "correlation_policy_processing" not in WORKER_TF.split(
        'resource "aws_cloudwatch_event_target" '
        '"iam_attach_role_policy_correlation"',
        1,
    )[1].split(
        'data "aws_iam_policy_document" "correlation_worker_assume_role"',
        1,
    )[0]
