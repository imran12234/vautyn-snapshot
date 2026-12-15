import { hostedRuntime } from "./config";
import { signedInvestigatorFetch } from "./investigatorAuth";
import type { EventFindingsResponse, SessionEventsResponse } from "./types";

export const INVALID_RESPONSE =
  "This record could not be displayed safely (invalid response)";

const object = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value: unknown): value is string => typeof value === "string";
const optionalText = (value: unknown) => value == null || text(value);
const texts = (value: unknown) => Array.isArray(value) && value.every(text);
const textFields = (value: Record<string, unknown>, fields: string[]) =>
  fields.every((field) => optionalText(value[field]));

function validFindings(value: unknown): boolean {
  if (
    !object(value) ||
    !["stored", "not_evaluated", "incomplete"].includes(String(value.status)) ||
    !Array.isArray(value.findings) ||
    !optionalText(value.incomplete_reason)
  )
    return false;
  return value.findings.every(
    (finding) =>
      object(finding) &&
      text(finding.outcome) &&
      text(finding.reason) &&
      textFields(finding, [
        "finding_id",
        "severity",
        "rule_id",
        "rule_version",
        "boundary_version",
        "boundary_digest",
        "agent_id",
        "considered_agent_id",
        "evaluated_at",
      ]) &&
      typeof finding.boundary_applicable === "boolean" &&
      object(finding.aws_observation) &&
      Object.values(finding.aws_observation).every(optionalText) &&
      object(finding.evidence) &&
      texts(finding.evidence.missing) &&
      texts(finding.evidence.unsupported) &&
      texts(finding.evidence.malformed),
  );
}

function validItem(item: unknown): boolean {
  if (!object(item)) return false;
  if (item.kind === "span") {
    return (
      textFields(item, [
        "span_id",
        "session_id",
        "instruction",
        "tool_name",
        "tool_call_time",
        "ingested_at",
      ]) &&
      object(item.collector_owned) &&
      Object.values(item.collector_owned).every(optionalText) &&
      object(item.evidence_reference) &&
      Object.values(item.evidence_reference).every(optionalText)
    );
  }
  if (
    item.kind !== "correlation" ||
    !object(item.attribution) ||
    !object(item.aws_observation) ||
    !Object.values(item.aws_observation).every(optionalText) ||
    !texts(item.unavailable) ||
    !object(item.retry_clock) ||
    !Object.values(item.retry_clock).every(optionalText) ||
    !object(item.receive_count) ||
    !optionalText(item.receive_count.value)
  )
    return false;
  const attribution = item.attribution;
  if (
    !["match", "ambiguous", "no_match"].includes(String(attribution.status)) ||
    !text(attribution.finalization_reason) ||
    !object(attribution.scorer) ||
    !Object.values(attribution.scorer).every(optionalText) ||
    !Array.isArray(attribution.candidates)
  )
    return false;
  if (attribution.status === "match") {
    if (
      !text(attribution.matched_span_id) ||
      !attribution.matched_span_id.trim()
    )
      return false;
  } else if (attribution.matched_span_id != null) return false;
  if (
    !attribution.candidates.every(
      (candidate) =>
        object(candidate) &&
        text(candidate.span_id) &&
        typeof candidate.eligible === "boolean" &&
        textFields(candidate, [
          "total",
          "action_points",
          "resource_points",
          "temporal_points",
          "delta_seconds",
          "eligibility_reason",
        ]),
    )
  )
    return false;
  if (
    attribution.binding != null &&
    (!object(attribution.binding) ||
      !optionalText(attribution.binding.binding_status) ||
      !optionalText(attribution.binding.target_verification) ||
      (attribution.binding.binding_flags != null &&
        !texts(attribution.binding.binding_flags)))
  )
    return false;
  return (
    textFields(item, ["event_id", "session_id"]) &&
    (item.policy_findings == null || validFindings(item.policy_findings))
  );
}

function validSession(value: unknown): value is SessionEventsResponse {
  return (
    object(value) &&
    Array.isArray(value.items) &&
    value.items.every(validItem) &&
    ["terminal", "pending", "empty"].includes(
      String(value.processing_status),
    ) &&
    text(value.session_id) &&
    optionalText(value.next_cursor) &&
    typeof value.truncated_scan === "boolean"
  );
}

function validEvent(value: unknown): value is EventFindingsResponse {
  return (
    object(value) &&
    text(value.event_id) &&
    validFindings(value.policy_findings) &&
    object(value.session_link) &&
    [
      "linked",
      "no_session_identity_recorded",
      "correlation_not_found",
      "correlation_unreadable",
      "finding_lookup_incomplete",
      "finding_not_found",
    ].includes(String(value.session_link.status)) &&
    text(value.session_link.message) &&
    optionalText(value.session_link.session_id) &&
    object(value.coverage) &&
    text(value.coverage.message)
  );
}

async function safeJson<T>(
  response: Response,
  valid: (value: unknown) => value is T,
  invalid: () => Error,
): Promise<T> {
  let value: unknown;
  try {
    value = await response.json();
  } catch {
    throw invalid();
  }
  if (!valid(value)) throw invalid();
  return value;
}

export class SessionReadError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export class EventReadError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function fetchSessionEvents(
  sessionId: string,
  cursor?: string | null,
  signal?: AbortSignal,
): Promise<SessionEventsResponse> {
  const params = new URLSearchParams({ limit: "20" });
  if (cursor) {
    params.set("cursor", cursor);
  }
  const hosted = hostedRuntime();
  const path = `/sessions/${encodeURIComponent(sessionId)}/events?${params.toString()}`;
  const url = hosted ? `${hosted.investigatorApiUrl}${path}` : `/api${path}`;
  const response = await signedInvestigatorFetch(url, signal);
  if (!response.ok) {
    throw new SessionReadError(
      response.status,
      response.status === 404
        ? "Session not found in this account."
        : response.status === 403 || response.status === 401
          ? "Investigator authentication failed."
          : "Session read failed.",
    );
  }
  return safeJson(
    response,
    validSession,
    () => new SessionReadError(response.status, INVALID_RESPONSE),
  );
}

export async function fetchEventFindings(
  eventId: string,
  signal?: AbortSignal,
): Promise<EventFindingsResponse> {
  const hosted = hostedRuntime();
  const path = `/events/${encodeURIComponent(eventId)}/findings`;
  const url = hosted ? `${hosted.investigatorApiUrl}${path}` : `/api${path}`;
  const response = await signedInvestigatorFetch(url, signal);
  if (!response.ok) {
    throw new EventReadError(
      response.status,
      response.status === 404
        ? "No stored policy finding was found for this event in this account."
        : response.status === 403 || response.status === 401
          ? "Investigator authentication failed."
          : "Event finding read failed.",
    );
  }
  return safeJson(
    response,
    validEvent,
    () => new EventReadError(response.status, INVALID_RESPONSE),
  );
}
