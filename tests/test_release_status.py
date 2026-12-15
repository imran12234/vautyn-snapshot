"""Read-only status checks use strict mock clients; no AWS calls."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock
import pytest
from scripts import release_harness as harness

NOW = datetime(2026, 10, 1, 12, tzinfo=timezone.utc)
ARN = "arn:aws:sqs:us-east-1:123456789012:vautyn-correlation"

def clients():
    sqs = Mock(spec=["get_queue_url", "get_queue_attributes"])
    sqs.get_queue_url.return_value = {"QueueUrl": "https://sqs.example.test/queue"}
    sqs.get_queue_attributes.return_value = {"Attributes": {"QueueArn": ARN,
        "ApproximateNumberOfMessages": "7", "ApproximateNumberOfMessagesNotVisible": "2", "ApproximateNumberOfMessagesDelayed": "1"}}
    worker = Mock(spec=["list_event_source_mappings", "get_function_configuration"])
    worker.list_event_source_mappings.return_value = {"EventSourceMappings": [{"EventSourceArn": ARN, "State": "Disabled"}]}
    worker.get_function_configuration.return_value = {"Environment": {"Variables": {}}}
    events = Mock(spec=["list_targets_by_rule"])
    events.list_targets_by_rule.return_value = {"Targets": []}
    cw = Mock(spec=["get_metric_data"])
    times = [NOW-timedelta(minutes=10), NOW-timedelta(minutes=1)]
    cw.get_metric_data.return_value = {"MetricDataResults": [
        {"Id": key, "StatusCode": "Complete", "Timestamps": times, "Values": values}
        for key, values in [("age", [100, 160]), ("visible", [4, 8]), ("inflight", [2, 1]), ("delayed", [0, 0])]]}
    return dict(sqs=sqs, lambda_client=worker, events=events, cloudwatch=cw)

def read(c):
    return harness.read_status(**c, now=NOW)

def test_disabled_and_observed_baseline_not_zero():
    c = clients(); result = read(c)
    assert result["processing"] == "Disabled"
    assert result["policy_mode"] == "disabled"
    assert result["eventbridge_queue_target_present"] is False
    assert result["dlq"]["approximate_current_backlog"] == 10
    assert result["dlq_observed_net_growth"]["baseline_backlog"] == 6
    assert result["dlq_observed_net_growth"]["latest_backlog"] == 9
    assert result["dlq_observed_net_growth"]["net_change"] == 3
    assert result["dlq_observed_net_growth"]["baseline_at"] == (NOW-timedelta(minutes=10)).isoformat()
    assert result["dlq_gross_new_arrivals"] is None
    assert result["queue_age"]["seconds"] == 160
    queries = c["cloudwatch"].get_metric_data.call_args.kwargs["MetricDataQueries"]
    assert all(q["MetricStat"]["Metric"]["MetricName"] != "NumberOfMessagesSent" for q in queries)
    assert result["metric_window"]["start"] == (NOW-timedelta(minutes=15)).isoformat()

@pytest.mark.parametrize("failure", ["missing", "partial", "unaligned", "single", "invalid", "duplicate"])
def test_missing_or_invalid_growth_is_unknown(failure):
    c = clients(); rows = c["cloudwatch"].get_metric_data.return_value["MetricDataResults"]
    if failure == "missing": rows.pop()
    elif failure == "partial": rows[-1]["StatusCode"] = "PartialData"
    elif failure == "unaligned": rows[-1]["Timestamps"] = [NOW-timedelta(minutes=9), NOW-timedelta(minutes=2)]
    elif failure == "single":
        for row in rows: row["Timestamps"] = row["Timestamps"][:1]; row["Values"] = row["Values"][:1]
    elif failure == "invalid": rows[-1]["Values"][0] = float("nan")
    else: rows.append(dict(rows[-1], Values=[100, 200]))
    assert read(c)["dlq_observed_net_growth"] is None

def test_negative_growth_and_explicit_zero_are_observations():
    c = clients(); rows = c["cloudwatch"].get_metric_data.return_value["MetricDataResults"]
    for row in rows: row["Values"] = [3, 0]
    result = read(c)
    assert result["queue_age"]["seconds"] == 0
    assert result["dlq_observed_net_growth"]["net_change"] == -9

@pytest.mark.parametrize("mode,expected", [("required", "required"), ("bogus", "unknown"), ("disabled", "disabled")])
def test_policy_mode_does_not_imply_processing(mode, expected):
    c = clients(); c["lambda_client"].get_function_configuration.return_value = {"Environment": {"Variables": {"VAUTYN_POLICY_PROCESSING": mode}}}
    result = read(c)
    assert result["policy_mode"] == expected
    assert result["processing"] == "Disabled"

def test_environment_error_and_incomplete_queue_attributes_are_unknown():
    c = clients(); c["lambda_client"].get_function_configuration.return_value = {"Environment": {"Error": {"ErrorCode": "AccessDenied"}}}
    del c["sqs"].get_queue_attributes.return_value["Attributes"]["ApproximateNumberOfMessagesDelayed"]
    result = read(c)
    assert result["policy_mode"] == "unknown"
    assert result["dlq"]["approximate_current_backlog"] is None

def test_pagination_and_no_mapping_are_truthful():
    c = clients(); c["lambda_client"].list_event_source_mappings.side_effect = [
        {"EventSourceMappings": [], "NextMarker": "next"},
        {"EventSourceMappings": [{"EventSourceArn": ARN, "State": "Enabled"}]}]
    c["events"].list_targets_by_rule.side_effect = [{"Targets": [], "NextToken": "next"},
        {"Targets": [{"Arn": ARN, "Id": "vautyn-correlation-queue"}]}]
    result = read(c)
    assert result["processing"] == "Enabled"
    assert result["eventbridge_queue_target_present"] is True
    assert c["lambda_client"].list_event_source_mappings.call_args.kwargs["Marker"] == "next"
    c = clients(); c["lambda_client"].list_event_source_mappings.return_value = {}
    assert read(c)["processing"] == "Unknown"

def test_metric_pagination_and_repeat_token_fail_closed():
    c = clients(); rows = c["cloudwatch"].get_metric_data.return_value["MetricDataResults"]
    c["cloudwatch"].get_metric_data.side_effect = [{"MetricDataResults": rows[:2], "NextToken": "next"}, {"MetricDataResults": rows[2:]}]
    assert read(c)["dlq_observed_net_growth"]["net_change"] == 3
    c = clients(); c["cloudwatch"].get_metric_data.side_effect = [{"NextToken": "same"}, {"NextToken": "same"}]
    with pytest.raises(harness.HarnessError): read(c)

def test_cli_status_failure_logs_only_exception_type(monkeypatch, capsys):
    def fail(**kwargs): raise RuntimeError("credential-body-must-not-appear")
    monkeypatch.setattr(harness, "run_status", fail)
    assert harness.main(["status"]) == 1
    assert "credential-body" not in capsys.readouterr().out

def test_alarm_semantics():
    text = (Path(__file__).resolve().parents[1]/"infra/monitoring.tf").read_text()
    assert 'metric_name         = "Errors"' in text
    assert 'expression  = "DIFF(backlog)"' in text
    assert 'FILL(visible,-1)' in text
    assert text.count('treat_missing_data  = "missing"') == 2
    assert '"NumberOfMessagesSent"' not in text
    assert 'aws_sqs_queue.correlation_dlq.name' in text
