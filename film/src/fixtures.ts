import catalog from "../../tests/fixtures/session_read/catalog.json";
import policyCatalog from "../../tests/fixtures/session_read/policy_findings.json";
import type {
  Candidate,
  CorrelationEvent,
  PolicyFinding,
  SpanEvent,
} from "../../web/src/types";

// This adapter projects existing fixture records for React. It runs no evaluator,
// scorer, backend, network request, or resource inference.
type Raw = Record<string, unknown>;
const string = (value: unknown): string | null =>
  typeof value === "string" ? value : null;
const numeric = (value: unknown): string =>
  value == null ? "" : String(value);
const object = (value: unknown): Raw =>
  value && typeof value === "object" ? (value as Raw) : {};
const list = (value: unknown): Raw[] =>
  Array.isArray(value) ? value.map(object) : [];

export function adaptSpan(raw: Raw): SpanEvent {
  return {
    kind: "span",
    provenance: "agent_telemetry",
    sort_time: string(raw.tool_call_time) ?? "",
    span_id: String(raw.span_id),
    session_id: String(raw.session_id),
    instruction: string(raw.instruction) ?? "",
    tool_name: string(raw.tool_name) ?? "",
    arguments: object(raw.arguments),
    tool_call_time: string(raw.tool_call_time) ?? "",
    ingested_at: string(raw.ingested_at) ?? "",
    collector_owned: {
      canonical_service: string(raw.canonical_service),
      canonical_action: string(raw.canonical_action),
      primary_resource: string(raw.primary_resource),
      policy_arn: string(raw.policy_arn),
      bucket_policy_sha256: string(raw.bucket_policy_sha256),
      raw_s3_key: null,
      raw_s3_version_id: null,
    },
    evidence_reference: {
      s3_key: null,
      s3_version_id: null,
      presigned_url: null,
    },
  };
}

function adaptFinding(raw: Raw): PolicyFinding {
  const observation = object(raw.aws_observation);
  return {
    finding_id: string(raw.finding_id) ?? "sanitized-f8-iam-policy-finding",
    outcome: String(raw.outcome),
    reason: String(raw.reason),
    severity: string(raw.severity),
    rule_id: string(raw.rule_id) ?? "",
    rule_version: numeric(raw.rule_version),
    boundary_version: numeric(raw.considered_boundary_version),
    boundary_digest: string(raw.considered_boundary_digest) ?? "",
    boundary_considered: raw.boundary_considered === true,
    boundary_applicable: raw.boundary_applicable === true,
    agent_id: string(raw.agent_id),
    considered_agent_id: string(raw.considered_agent_id) ?? "",
    evaluated_at: string(raw.evaluated_at) ?? "",
    aws_observation: {
      account: string(raw.aws_account) ?? "123456789012",
      event_id: string(observation.event_id ?? raw.event_id) ?? "",
      region: string(raw.aws_region),
      event_time: string(raw.event_time),
      event_source: string(observation.event_source ?? raw.event_source),
      source_identity: string(raw.source_identity),
      action: string(observation.action ?? raw.action),
      observed_role_name: string(
        observation.observed_role_name ?? raw.observed_role_name,
      ),
      observed_policy_arn: string(
        observation.observed_policy_arn ?? raw.observed_policy_arn,
      ),
      error_code: string(raw.error_code),
      execution_role_arn: string(raw.execution_role_arn),
    },
    evidence: {
      missing: Array.isArray(raw.missing_evidence)
        ? raw.missing_evidence.map(String)
        : [],
      unsupported: Array.isArray(raw.unsupported_evidence)
        ? raw.unsupported_evidence.map(String)
        : [],
      malformed: Array.isArray(raw.malformed_evidence)
        ? raw.malformed_evidence.map(String)
        : [],
    },
  };
}

// Deliberately accepts no span argument: AWS values can only enter through the
// correlation observation and same-event AWS-observed stored policy findings.
export function adaptCorrelation(raw: Raw, findings: Raw[]): CorrelationEvent {
  const status = raw.status;
  if (status !== "match" && status !== "ambiguous" && status !== "no_match")
    throw new Error("Unknown attribution status");
  if (status !== "match" && raw.matched_span_id)
    throw new Error("An abstention cannot select a winner");
  const eventId = String(raw.event_id);
  return {
    kind: "correlation",
    provenance: "vautyn_attribution",
    sort_time: String(raw.event_time),
    event_id: eventId,
    session_id: String(raw.session_id),
    aws_observation: {
      event_id: eventId,
      event_name: String(raw.event_name),
      event_source: String(raw.event_source),
      event_time: String(raw.event_time),
      error_code: string(raw.error_code),
      role_name: string(raw.role_name),
      policy_arn: string(raw.policy_arn),
      bucket_name: string(raw.bucket_name),
      bucket_policy_sha256: string(raw.bucket_policy_sha256),
    },
    attribution: {
      status,
      finalization_reason: String(raw.finalization_reason),
      terminal: raw.terminal === true,
      matched_span_id: status === "match" ? string(raw.matched_span_id) : null,
      candidates: list(raw.candidates).map(
        (candidate): Candidate => ({
          span_id: String(candidate.span_id),
          total: numeric(candidate.total),
          action_points: numeric(candidate.action_points),
          resource_points: numeric(candidate.resource_points),
          temporal_points: numeric(candidate.temporal_points),
          delta_seconds: numeric(candidate.delta_seconds),
          eligible: candidate.eligible === true,
          eligibility_reason: string(candidate.eligibility_reason),
        }),
      ),
      candidate_count_recorded: string(raw.candidate_count_recorded),
      candidates_truncated: raw.candidates_truncated === true,
      scorer: object(raw.scorer) as Record<string, string>,
      correlated_at: string(raw.correlated_at) ?? "",
    },
    retry_clock: {
      first_received_at: string(raw.first_received_at) ?? "",
      retry_deadline: string(raw.retry_deadline) ?? "",
    },
    receive_count: {
      value: string(raw.receive_count),
      meaning: "diagnostic",
      retry_history_inferred: false,
    },
    unavailable: Array.isArray(raw.unavailable)
      ? raw.unavailable.map(String)
      : [],
    policy_findings: {
      status: findings.length ? "stored" : "not_evaluated",
      findings: findings.map(adaptFinding),
      incomplete_reason: null,
    },
  };
}

export function loadFixture(id: string) {
  const demo = catalog.demos.find((value) => value.id === id);
  if (!demo) throw new Error(`Unknown fixture ${id}`);
  const session = (catalog.sessions as Record<string, unknown>)[
    demo.session_id
  ] as Raw;
  const items = list(session.items);
  const spans = items
    .filter((item) => item.span_type === "tool_call")
    .map(adaptSpan);
  const projection = object(session.film_projection);
  const projectedFinding = object(projection.policy_finding);
  const correlations = items
    .filter((item) => item.record_type === "correlation")
    .map((item) => {
      const findings: Raw[] = policyCatalog.items.filter(
        (finding) =>
          finding.event_id === item.event_id &&
          finding.aws_account === item.aws_account &&
          finding.event_source === item.event_source &&
          (!item.aws_region || finding.aws_region === item.aws_region),
      );
      if (object(projectedFinding.aws_observation).event_id === item.event_id)
        findings.push(projectedFinding);
      return adaptCorrelation(item, findings);
    });
  if (!correlations.length)
    throw new Error(`No AWS correlation in fixture ${id}`);
  return { demo, spans, correlations, projection };
}
