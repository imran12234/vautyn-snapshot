export type Provenance =
  | "agent_telemetry"
  | "aws_observation"
  | "vautyn_attribution";

export type SpanEvent = {
  kind: "span";
  provenance: "agent_telemetry";
  sort_time: string;
  span_id: string;
  session_id: string;
  instruction: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  tool_call_time: string;
  ingested_at: string;
  collector_owned: {
    canonical_service: string | null;
    canonical_action: string | null;
    primary_resource: string | null;
    policy_arn: string | null;
    bucket_policy_sha256?: string | null;
    raw_s3_key: string | null;
    raw_s3_version_id: string | null;
  };
  evidence_reference: {
    s3_key: string | null;
    s3_version_id: string | null;
    presigned_url: null;
  };
};

export type Candidate = {
  span_id: string;
  total: string;
  action_points: string;
  resource_points: string;
  temporal_points: string;
  delta_seconds: string;
  eligible: boolean;
  eligibility_reason: string | null;
};

export type CorrelationEvent = {
  kind: "correlation";
  provenance: "vautyn_attribution";
  sort_time: string;
  event_id: string;
  session_id: string;
  aws_observation: {
    event_id: string;
    event_name: string;
    event_source: string;
    event_time: string;
    error_code: string | null;
    bucket_name?: string | null;
    bucket_policy_sha256?: string | null;
    role_name?: string | null;
    policy_arn?: string | null;
  };
  attribution: {
    status: "match" | "ambiguous" | "no_match";
    finalization_reason: string;
    terminal: boolean;
    matched_span_id: string | null;
    candidates: Candidate[];
    candidate_count_recorded: string | null;
    candidates_truncated: boolean;
    scorer: Record<string, string>;
    correlated_at: string;
    binding?: {
      binding_status?: string | null;
      target_verification?: string | null;
      binding_flags?: string[] | null;
    };
  };
  retry_clock: {
    first_received_at: string;
    retry_deadline: string;
  };
  receive_count: {
    value: string | null;
    meaning: string;
    retry_history_inferred: boolean;
  };
  unavailable: string[];
  policy_findings?: PolicyFindings;
};

export type PolicyFindingOutcome =
  | "within_boundary"
  | "violation"
  | "cannot_evaluate";

export type PolicyFindingsStatus = "stored" | "not_evaluated" | "incomplete";

export type PolicyFinding = {
  finding_id: string;
  outcome: PolicyFindingOutcome | string;
  reason: string;
  severity: string | null;
  rule_id: string;
  rule_version: string;
  boundary_version: string;
  boundary_digest: string;
  boundary_considered: boolean;
  boundary_applicable: boolean;
  agent_id: string | null;
  considered_agent_id: string;
  evaluated_at: string;
  aws_observation: {
    account: string;
    event_id: string;
    region: string | null;
    event_time: string | null;
    event_source: string | null;
    source_identity: string | null;
    action: string | null;
    observed_role_name: string | null;
    observed_policy_arn: string | null;
    error_code: string | null;
    execution_role_arn: string | null;
  };
  evidence: {
    missing: string[];
    unsupported: string[];
    malformed: string[];
  };
};

export type PolicyFindings = {
  status: PolicyFindingsStatus | string;
  findings: PolicyFinding[];
  incomplete_reason: string | null;
};

export type TimelineItem = SpanEvent | CorrelationEvent;

export type SessionEventsResponse = {
  session_id: string;
  aws_account: string;
  found: boolean;
  processing_status: "terminal" | "pending" | "empty";
  numeric_representation: string;
  items: TimelineItem[];
  next_cursor: string | null;
  truncated_scan: boolean;
};

export type EventSessionLink = {
  status:
    | "linked"
    | "no_session_identity_recorded"
    | "correlation_not_found"
    | "correlation_unreadable"
    | "finding_lookup_incomplete"
    | "finding_not_found";
  message: string;
  session_id: string | null;
  events_path: string | null;
};

export type EventFindingsResponse = {
  event_id: string;
  aws_account: string;
  found: boolean;
  policy_findings: PolicyFindings;
  session_link: EventSessionLink;
  coverage: {
    lookup_source: "policy_findings";
    policy_processing_required: boolean;
    message: string;
  };
};
