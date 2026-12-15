import { Comparison } from "./Comparison";
import { Verdict } from "./Verdict";
import { CopyButton } from "./CopyButton";
import {
  errorCodeLabel,
  formatAttributionScore,
  shortResourceName,
} from "./format";
import {
  policyFindingsAvailability,
  policyOutcomePresentation,
  policyReasonPresentation,
  sanitizeDiagnostic,
  shortDigest,
} from "./policyFindings";
import type {
  Candidate,
  CorrelationEvent,
  PolicyFinding,
  PolicyFindings,
  SpanEvent,
  TimelineItem,
} from "./types";

function Field({
  label,
  value,
  testId,
}: {
  label: string;
  value: string | null | undefined;
  testId?: string;
}) {
  return (
    <div className="field" data-testid={testId}>
      <dt>{label}</dt>
      <dd>{value || "unavailable"}</dd>
    </div>
  );
}

function ResourceField({
  label,
  value,
  provenance,
}: {
  label: string;
  value: string | null | undefined;
  provenance: string;
}) {
  const short = shortResourceName(value);
  return (
    <div className="field">
      <dt>{label}</dt>
      <dd>
        <span>{short || "unavailable"}</span>
        {value ? (
          <details className="inline-details">
            <summary>Full value</summary>
            <code>{value}</code>
            <p className="note">{provenance}</p>
          </details>
        ) : null}
      </dd>
    </div>
  );
}

function ScoreLine({ candidate }: { candidate: Candidate }) {
  const score = formatAttributionScore(candidate.total);
  return (
    <div className="score-line" data-testid="score-display">
      <span>
        {candidate.eligible
          ? `Comparison score ${score.display ?? "unavailable"} · eligible`
          : "Not eligible for attribution"}
      </span>
      {score.exact ? (
        <details>
          <summary>Stored score</summary>
          <code data-testid="exact-score">{score.exact}</code>
          <p className="note">
            Action {candidate.action_points}, resource{" "}
            {candidate.resource_points}, temporal {candidate.temporal_points},
            delta {candidate.delta_seconds}s
          </p>
        </details>
      ) : null}
    </div>
  );
}

function SpanCard({ item }: { item: SpanEvent }) {
  return (
    <article className="card agent" data-testid="span-card">
      <header>
        <span className="kicker">Agent telemetry</span>
        <h3>Tool call</h3>
        <p className="identity">
          <span className="mono">{item.span_id}</span>
          <CopyButton value={item.span_id} label="span ID" />
        </p>
      </header>
      <dl>
        <Field label="Instruction" value={item.instruction} />
        <Field label="Tool" value={item.tool_name} />
        <Field label="Tool-call time" value={item.tool_call_time} />
        {item.ingested_at ? (
          <Field label="Ingestion time" value={item.ingested_at} />
        ) : null}
        <ResourceField
          label={
            item.collector_owned.canonical_service === "s3" ? "Bucket" : "Role"
          }
          value={item.collector_owned.primary_resource}
          provenance="Derived from agent telemetry."
        />
        {item.collector_owned.canonical_service === "s3" ? (
          <Field
            label="Policy digest (SHA-256)"
            value={item.collector_owned.bucket_policy_sha256}
          />
        ) : (
          <ResourceField
            label="Policy"
            value={item.collector_owned.policy_arn}
            provenance="Derived from agent telemetry."
          />
        )}
      </dl>
      <details>
        <summary>Technical details</summary>
        <dl>
          <Field label="Span ID" value={item.span_id} />
          <Field label="Evidence key" value={item.evidence_reference.s3_key} />
          <Field
            label="Evidence version"
            value={item.evidence_reference.s3_version_id}
          />
        </dl>
      </details>
    </article>
  );
}

function AwsFacts({ item }: { item: CorrelationEvent }) {
  const aws = item.aws_observation;
  return (
    <section className="aws" data-testid="aws-observation">
      <h4>AWS observation</h4>
      <dl>
        <Field label="CloudTrail event time" value={aws.event_time} />
        <Field label="Event name" value={aws.event_name} />
        <Field label="Event source" value={aws.event_source} />
        <Field label="Event ID" value={aws.event_id} />
        <Field
          label="Error code"
          value={errorCodeLabel(aws.error_code)}
          testId="error-code"
        />
        {aws.event_source === "s3.amazonaws.com" ? (
          <>
            <Field label="AWS bucket" value={aws.bucket_name} />
            <Field
              label="AWS policy digest (SHA-256)"
              value={aws.bucket_policy_sha256}
            />
          </>
        ) : null}
        {aws.role_name ? (
          <Field label="AWS role" value={aws.role_name} />
        ) : null}
        {aws.policy_arn ? (
          <ResourceField
            label="AWS policy"
            value={aws.policy_arn}
            provenance="Present in the investigator API AWS observation."
          />
        ) : null}
      </dl>
    </section>
  );
}

function CandidateList({
  item,
  definitive,
}: {
  item: CorrelationEvent;
  definitive: boolean;
}) {
  return (
    <section data-testid="candidates">
      <h4>{definitive ? "Selected tool call" : "Candidate tool calls"}</h4>
      {!definitive ? (
        <p className="note">
          Candidate references are listed for comparison. No winner is selected.
        </p>
      ) : null}
      <ul className="candidate-list">
        {item.attribution.candidates.map((candidate) => {
          const selected =
            definitive &&
            candidate.span_id === item.attribution.matched_span_id;
          return (
            <li
              key={candidate.span_id}
              data-testid={selected ? "selected-candidate" : "candidate-row"}
            >
              <div className="candidate-head">
                <strong className="mono">{candidate.span_id}</strong>
                {selected ? (
                  <span className="badge badge-match">
                    Selected by stored matched_span_id
                  </span>
                ) : null}
              </div>
              <ScoreLine candidate={candidate} />
              {candidate.eligibility_reason ? (
                <p className="note">Reason: {candidate.eligibility_reason}</p>
              ) : null}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function EvidenceList({ label, values }: { label: string; values: string[] }) {
  if (values.length === 0) {
    return <Field label={label} value="none" />;
  }
  return (
    <div className="field">
      <dt>{label}</dt>
      <dd>
        <ul className="evidence-list">
          {values.map((value) => (
            <li key={value} className="mono">
              {sanitizeDiagnostic(value)}
            </li>
          ))}
        </ul>
      </dd>
    </div>
  );
}

function PolicyFindingCard({
  finding,
  index,
}: {
  finding: PolicyFinding;
  index: number;
}) {
  const outcome = policyOutcomePresentation(finding.outcome);
  const reason = policyReasonPresentation(finding.reason);
  const digest = finding.boundary_digest;
  const digestShort = shortDigest(digest);
  return (
    <article className="policy-finding" data-testid="policy-finding">
      <header>
        <span className="kicker">Stored finding revision {index + 1}</span>
        <h5>
          <span className={`badge badge-${outcome.kind}`}>{outcome.label}</span>
        </h5>
        {finding.outcome !== outcome.kind ? (
          <p className="note" data-testid="unknown-policy-outcome">
            Diagnostic outcome code:{" "}
            <code>{sanitizeDiagnostic(finding.outcome)}</code>
          </p>
        ) : null}
      </header>
      <p className="policy-summary">{reason.explanation}</p>
      <details data-testid={`policy-finding-details-${index}`}>
        <summary>Finding identity and AWS-observed evidence</summary>
        <dl>
          <Field
            label="Reason"
            value={reason.explanation}
            testId="policy-reason"
          />
          <Field label="Reason code" value={reason.code} />
          {finding.severity ? (
            <Field
              label="Severity"
              value={finding.severity}
              testId="policy-severity"
            />
          ) : null}
          <Field
            label="Rule"
            value={`${finding.rule_id} version ${finding.rule_version}`}
          />
          <Field label="Boundary version" value={finding.boundary_version} />
          <div className="field">
            <dt>Boundary digest</dt>
            <dd>
              <code data-testid="policy-digest-short">
                {digestShort || "unavailable"}
              </code>
            </dd>
          </div>
          <Field label="Evaluated at" value={finding.evaluated_at} />
          <Field
            label="Boundary applicable"
            value={finding.boundary_applicable ? "yes" : "no"}
          />
          {finding.agent_id ? (
            <Field
              label="Agent identity"
              value={finding.agent_id}
              testId="policy-agent-id"
            />
          ) : (
            <div className="field" data-testid="policy-agent-unassigned">
              <dt>Agent identity</dt>
              <dd>not assigned by this finding</dd>
            </div>
          )}
        </dl>
        <dl>
          <Field label="Finding ID" value={finding.finding_id} />
          <Field label="Full boundary digest" value={digest} />
          <Field
            label="Configured boundary agent"
            value={finding.considered_agent_id}
          />
          <Field label="Account" value={finding.aws_observation.account} />
          <Field label="Event ID" value={finding.aws_observation.event_id} />
          <Field label="Region" value={finding.aws_observation.region} />
          <Field
            label="Event time"
            value={finding.aws_observation.event_time}
          />
          <Field
            label="Event source"
            value={finding.aws_observation.event_source}
          />
          <Field
            label="Source identity"
            value={finding.aws_observation.source_identity}
          />
          <Field label="Action" value={finding.aws_observation.action} />
          <ResourceField
            label="Observed role"
            value={finding.aws_observation.observed_role_name}
            provenance="AWS-observed evidence from the stored policy finding."
          />
          <ResourceField
            label="Observed policy"
            value={finding.aws_observation.observed_policy_arn}
            provenance="AWS-observed evidence from the stored policy finding."
          />
          <Field
            label="Error code"
            value={errorCodeLabel(finding.aws_observation.error_code)}
          />
          <ResourceField
            label="Execution role"
            value={finding.aws_observation.execution_role_arn}
            provenance="AWS-observed evidence from the stored policy finding."
          />
          <EvidenceList
            label="Missing evidence"
            values={finding.evidence.missing}
          />
          <EvidenceList
            label="Unsupported evidence"
            values={finding.evidence.unsupported}
          />
          <EvidenceList
            label="Malformed evidence"
            values={finding.evidence.malformed}
          />
        </dl>
      </details>
    </article>
  );
}

export function PolicyEvaluation({
  findings,
}: {
  findings: PolicyFindings | null | undefined;
}) {
  const availability = policyFindingsAvailability(findings);
  return (
    <section className="policy-evaluation" data-testid="policy-evaluation">
      <h4>Policy evaluation</h4>
      {availability.state === "absent" ? (
        <p data-testid="policy-unavailable">
          Policy findings unavailable from this response.
        </p>
      ) : null}
      {availability.state === "not_evaluated" ? (
        <p data-testid="policy-not-evaluated">
          No stored policy finding. This is not a within-boundary result.
        </p>
      ) : null}
      {availability.state === "unknown" ? (
        <p
          className="warning"
          data-testid="policy-unknown-status"
          role="status"
        >
          Unrecognized policy lookup status
          {availability.status ? (
            <>
              : <code>{availability.status}</code>
            </>
          ) : null}
          . This is not a within-boundary result.
        </p>
      ) : null}
      {availability.state === "incomplete" ? (
        <p className="warning" data-testid="policy-incomplete" role="alert">
          Incomplete policy finding lookup
          {availability.incompleteReason ? (
            <>
              {" "}
              (<code>{sanitizeDiagnostic(availability.incompleteReason)}</code>)
            </>
          ) : null}
          . Results below are partial and must not be treated as a complete
          evaluation.
        </p>
      ) : null}
      {(availability.state === "stored" ||
        availability.state === "incomplete" ||
        availability.state === "unknown") &&
      availability.findings.length > 0 ? (
        <ol className="policy-finding-list">
          {availability.findings.map((finding, index) => (
            <li
              key={finding.finding_id || `${finding.boundary_digest}-${index}`}
            >
              <PolicyFindingCard finding={finding} index={index} />
            </li>
          ))}
        </ol>
      ) : null}
      {availability.state === "stored" && availability.findings.length === 0 ? (
        <p data-testid="policy-stored-empty">
          The API reported stored findings but included none.
        </p>
      ) : null}
    </section>
  );
}

function CorrelationCard({
  item,
  spans,
}: {
  item: CorrelationEvent;
  spans: SpanEvent[];
}) {
  const status = item.attribution.status;
  const supported =
    item.attribution.finalization_reason !== "unsupported_action";
  const hasDefinitiveLink =
    supported &&
    status === "match" &&
    Boolean(item.attribution.matched_span_id);
  const matched = hasDefinitiveLink
    ? spans.find((span) => span.span_id === item.attribution.matched_span_id)
    : undefined;
  return (
    <article
      className={`card attribution status-${supported ? status : "unsupported"}`}
      data-testid="correlation-card"
    >
      <Verdict
        status={status}
        reason={item.attribution.finalization_reason}
        {...item.attribution.binding}
      />
      {status === "ambiguous" && supported ? (
        <p className="margin-explanation">
          Eligible candidates need a gap of at least 10 points to select a
          winner. These candidates are too close.
        </p>
      ) : null}
      {hasDefinitiveLink ? (
        <section data-testid={matched ? "matched-span" : undefined}>
          <Comparison item={item} span={matched} />
          {matched ? (
            <p className="note" data-testid="matched-relationship">
              Linked to agent tool call <code>{matched.span_id}</code> by stored{" "}
              <code>matched_span_id</code>.
            </p>
          ) : (
            <p className="note">
              Matched span {item.attribution.matched_span_id} is not on this
              page.
            </p>
          )}
        </section>
      ) : item.attribution.candidates.length ? (
        item.attribution.candidates.map((candidate) => (
          <Comparison
            key={candidate.span_id}
            item={item}
            span={spans.find((span) => span.span_id === candidate.span_id)}
            reference={candidate.span_id}
          />
        ))
      ) : (
        <Comparison item={item} />
      )}
      <div className="event-meta">
        <span className="kicker">
          CloudTrail event · {item.aws_observation.event_time}
        </span>
        <p className="identity">
          <code>{item.event_id}</code>
          <CopyButton value={item.event_id} label="CloudTrail event ID" />
        </p>
        {item.aws_observation.error_code ? (
          <span className="badge badge-neutral">
            AWS error: {item.aws_observation.error_code}
          </span>
        ) : null}
      </div>
      <p className="visually-hidden" data-testid="attribution-explanation">
        {!supported
          ? "This AWS action is unsupported for attribution."
          : status === "match"
            ? "One eligible candidate met the selection rules."
            : status === "ambiguous"
              ? "Multiple eligible candidates are too close to select. No definitive link is drawn."
              : "The available evidence did not support attribution."}
      </p>
      {item.unavailable.length > 0 ? (
        <p className="unavailable" data-testid="unavailable">
          Unavailable information: {item.unavailable.join(", ")}
        </p>
      ) : null}
      <PolicyEvaluation findings={item.policy_findings} />
      {supported ? (
        <details data-testid="comparison-scores">
          <summary>Comparison score, not confidence</summary>
          {status === "ambiguous" ? (
            <p className="note">
              Stored ambiguity margin:{" "}
              {item.attribution.scorer.ambiguity_margin || "unavailable"}. Small
              score differences do not select a winner.
            </p>
          ) : null}
          <CandidateList item={item} definitive={hasDefinitiveLink} />
          {item.attribution.candidates_truncated ? (
            <p className="warning">
              Candidate list is truncated; additional candidates are not shown.
            </p>
          ) : null}
        </details>
      ) : null}
      <details>
        <summary>Attribution technical details</summary>
        <AwsFacts item={item} />
        <dl>
          <Field
            label="Stored attribution status"
            value={
              status === "ambiguous"
                ? "Terminal ambiguous"
                : status === "match"
                  ? "Terminal match"
                  : "Terminal no_match"
            }
          />
          <Field
            label="Finalization reason"
            value={item.attribution.finalization_reason}
          />
          <Field label="Correlated at" value={item.attribution.correlated_at} />
          <Field
            label="First received at"
            value={item.retry_clock.first_received_at}
          />
          <Field
            label="Retry deadline"
            value={item.retry_clock.retry_deadline}
          />
          <Field
            label="Receive count (diagnostic only)"
            value={item.receive_count.value}
          />
        </dl>
      </details>
    </article>
  );
}

export function Timeline({ items }: { items: TimelineItem[] }) {
  const spans = items.filter((item): item is SpanEvent => item.kind === "span");
  const correlations = items.filter(
    (item): item is CorrelationEvent => item.kind === "correlation",
  );
  if (!items.length)
    return (
      <p className="empty-state" data-testid="empty-items">
        No timeline items in this page.
      </p>
    );
  return (
    <>
      <ol className="timeline" aria-label="Attribution results">
        {correlations.map((item) => (
          <li key={item.event_id}>
            <CorrelationCard item={item} spans={spans} />
          </li>
        ))}
      </ol>
      {spans.length ? (
        <details className="telemetry-panel">
          <summary>
            Agent telemetry · {spans.length} tool{" "}
            {spans.length === 1 ? "call" : "calls"}
          </summary>
          <ol className="timeline">
            {spans.map((item) => (
              <li key={item.span_id}>
                <SpanCard item={item} />
              </li>
            ))}
          </ol>
        </details>
      ) : null}
    </>
  );
}
