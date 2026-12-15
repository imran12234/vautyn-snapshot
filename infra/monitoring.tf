resource "aws_cloudwatch_metric_alarm" "correlation_worker_errors" {
  alarm_name          = "${var.project}-correlation-worker-errors"
  alarm_description   = "Worker invocation errors. Missing metrics remain insufficient data."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  datapoints_to_alarm = 1
  threshold           = 1
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 60
  treat_missing_data  = "missing"
  dimensions = {
    FunctionName = aws_lambda_function.correlation_worker.function_name
  }
}

# NumberOfMessagesSent excludes automatic DLQ transfers. Alarm on observed
# approximate net backlog growth, not gross arrivals. No synthetic zero fill.
resource "aws_cloudwatch_metric_alarm" "correlation_dlq_growth" {
  alarm_name          = "${var.project}-correlation-dlq-growth"
  alarm_description   = "Positive approximate DLQ net backlog change between observed 60-second gauges; not gross arrivals. Missing observations remain insufficient data."
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  datapoints_to_alarm = 1
  threshold           = 0
  treat_missing_data  = "missing"

  dynamic "metric_query" {
    for_each = {
      visible  = "ApproximateNumberOfMessagesVisible"
      inflight = "ApproximateNumberOfMessagesNotVisible"
      delayed  = "ApproximateNumberOfMessagesDelayed"
    }
    content {
      id          = metric_query.key
      return_data = false
      metric {
        namespace   = "AWS/SQS"
        metric_name = metric_query.value
        period      = 60
        stat        = "Average"
        dimensions = {
          QueueName = aws_sqs_queue.correlation_dlq.name
        }
      }
    }
  }
  metric_query {
    id = "backlog"
    # Arithmetic normally fills missing inputs with zero. This guard drops a
    # point unless all three gauges have a real observation at that timestamp.
    expression  = "IF((FILL(visible,-1)>=0) AND (FILL(inflight,-1)>=0) AND (FILL(delayed,-1)>=0),visible+inflight+delayed)"
    return_data = false
  }
  metric_query {
    id          = "growth"
    expression  = "DIFF(backlog)"
    label       = "Approximate observed net DLQ growth"
    return_data = true
  }
}

output "correlation_monitoring_alarm_names" {
  value = [aws_cloudwatch_metric_alarm.correlation_worker_errors.alarm_name, aws_cloudwatch_metric_alarm.correlation_dlq_growth.alarm_name]
}
