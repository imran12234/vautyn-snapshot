import { Check, X, Minus } from "lucide-react";
import { policyFindingsAvailability } from "./policyFindings";
import type { CorrelationEvent, SpanEvent } from "./types";

type RecordedValue = {
  value: string | null;
  conflict: boolean;
  source: string;
  omitted?: boolean;
};

function observedValue(
  values: (string | null | undefined)[],
  source: string,
  omitted = false,
): RecordedValue {
  const distinct = [
    ...new Set(values.filter((value): value is string => Boolean(value))),
  ];
  return {
    value: distinct.length === 1 ? distinct[0] : null,
    conflict: distinct.length > 1,
    source,
    omitted,
  };
}

function eventFindings(item: CorrelationEvent) {
  const aws = item.aws_observation;
  const action = awsAction(item);
  const availability = policyFindingsAvailability(item.policy_findings);
  // A finding must describe this same AWS event/action/source. Never consult spans here.
  return "findings" in availability
    ? availability.findings.filter(
        (finding) =>
          finding.aws_observation.event_id === aws.event_id &&
          finding.aws_observation.event_source === aws.event_source &&
          finding.aws_observation.action === action,
      )
    : [];
}

export function awsOmissionEvidence(
  item: CorrelationEvent,
  field: "resource" | "policy",
) {
  if (item.unavailable?.includes("cloudtrail_request_parameters")) return true;
  const reason =
    field === "resource"
      ? "event_resource_unavailable"
      : "event_policy_unavailable";
  if (
    item.attribution?.candidates?.some(
      (candidate) =>
        !candidate.eligible && candidate.eligibility_reason === reason,
    )
  )
    return true;
  return eventFindings(item).some(
    (finding) => finding.reason === "required_aws_resource_missing",
  );
}

export function recordedTarget(item: CorrelationEvent) {
  const aws = item.aws_observation;
  const findings = eventFindings(item);
  if (aws.event_source === "s3.amazonaws.com")
    return {
      target: observedValue(
        [aws.bucket_name],
        "CloudTrail observation",
        awsOmissionEvidence(item, "resource"),
      ),
      policy: observedValue(
        [aws.bucket_policy_sha256],
        "CloudTrail observation",
        awsOmissionEvidence(item, "policy"),
      ),
    };
  return {
    target: observedValue(
      [
        aws.role_name,
        ...findings.map((f) => f.aws_observation.observed_role_name),
      ],
      "CloudTrail observation / stored AWS policy finding",
      awsOmissionEvidence(item, "resource"),
    ),
    policy: observedValue(
      [
        aws.policy_arn,
        ...findings.map((f) => f.aws_observation.observed_policy_arn),
      ],
      "CloudTrail observation / stored AWS policy finding",
      awsOmissionEvidence(item, "policy"),
    ),
  };
}

function awsAction(item: CorrelationEvent): string | null {
  const aws = item.aws_observation;
  if (!aws.event_name) return null;
  const service =
    aws.event_source === "iam.amazonaws.com"
      ? "iam"
      : aws.event_source === "s3.amazonaws.com"
        ? "s3"
        : null;
  return service
    ? `${service}:${aws.event_name}`
    : `${aws.event_source}:${aws.event_name}`;
}

function roleName(value: string | null | undefined) {
  if (!value) return null;
  // IAM's recorded RoleName omits ARN and path; compare names, without asserting account equality.
  return value.startsWith("arn:") && value.includes(":role/")
    ? value.split("/").slice(-1)[0]
    : value;
}

export function ComparisonRow({
  label,
  declared,
  recorded,
}: {
  label: string;
  declared: string | null | undefined;
  recorded: RecordedValue;
}) {
  const available = Boolean(declared && recorded.value && !recorded.conflict);
  const equal = available && declared === recorded.value;
  const missing = recorded.omitted ? "not recorded" : "not in this record";
  const state = recorded.conflict
    ? "conflicting AWS records"
    : !recorded.value
      ? missing
      : !declared
        ? "no telemetry to compare"
        : equal
          ? "equal"
          : "differs";
  const Icon = available ? (equal ? Check : X) : Minus;
  return (
    <div className="comparison-row" data-testid="comparison-row" role="row">
      <h5 role="rowheader" aria-colindex={1}>
        {label}
      </h5>
      <div
        className="declared-value"
        data-testid="agent-value"
        role="cell"
        aria-colindex={2}
      >
        <code>{declared || "not on this page"}</code>
      </div>
      <div
        className="recorded-value"
        data-testid="aws-value"
        role="cell"
        aria-colindex={3}
      >
        <code>
          {recorded.conflict
            ? "conflicting AWS records"
            : recorded.value || missing}
        </code>
        <span className={`comparison-mark ${equal ? "equal" : "neutral"}`}>
          <Icon size={14} aria-hidden="true" />
          {state}
        </span>
      </div>
    </div>
  );
}

export function Comparison({
  item,
  span,
  reference,
}: {
  item: CorrelationEvent;
  span?: SpanEvent;
  reference?: string;
}) {
  const s3 = item.aws_observation.event_source === "s3.amazonaws.com";
  const recorded = recordedTarget(item);
  const declared = span?.collector_owned;
  return (
    <section
      className="comparison"
      aria-label={
        reference
          ? `Evidence comparison for ${reference}`
          : "Evidence comparison"
      }
      data-testid="comparison"
    >
      {reference ? (
        <p className="comparison-reference">
          Candidate <code>{reference}</code> · no winner selected
        </p>
      ) : null}
      <div
        role="table"
        aria-label="Agent and AWS value comparison"
        aria-colcount={3}
      >
        <div className="comparison-head" role="row">
          <span
            className="visually-hidden"
            role="columnheader"
            aria-colindex={1}
          >
            Field
          </span>
          <h4 role="columnheader" aria-colindex={2}>
            Agent declared
          </h4>
          <h4 role="columnheader" aria-colindex={3}>
            AWS recorded
          </h4>
        </div>
        <ComparisonRow
          label="Action"
          declared={
            declared?.canonical_service && declared.canonical_action
              ? `${declared.canonical_service}:${declared.canonical_action}`
              : null
          }
          recorded={{
            value: awsAction(item),
            conflict: false,
            source: "CloudTrail observation",
          }}
        />
        <ComparisonRow
          label={s3 ? "Bucket" : "Role name"}
          declared={
            s3
              ? declared?.primary_resource
              : roleName(declared?.primary_resource)
          }
          recorded={recorded.target}
        />
        <ComparisonRow
          label={s3 ? "Policy digest (SHA-256)" : "Policy ARN"}
          declared={s3 ? declared?.bucket_policy_sha256 : declared?.policy_arn}
          recorded={recorded.policy}
        />
      </div>
      <p className="comparison-provenance">
        Declared: normalized telemetry. Recorded:{" "}
        {recorded.target.source.toLowerCase()}.
      </p>
    </section>
  );
}
