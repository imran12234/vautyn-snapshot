import { describe, expect, it } from "vitest";
import type { CorrelationEvent } from "./types";
import {
  policyAvailability,
  policyOutcomePresentation,
  policyReasonPresentation,
  sanitizeDiagnostic,
  shortDigest,
} from "./policyFindings";

function item(
  policy_findings?: CorrelationEvent["policy_findings"],
): CorrelationEvent {
  return {
    kind: "correlation",
    provenance: "vautyn_attribution",
    sort_time: "2026-09-16T12:00:00Z",
    event_id: "event",
    session_id: "session",
    aws_observation: {
      event_id: "event",
      event_name: "AttachRolePolicy",
      event_source: "iam.amazonaws.com",
      event_time: "2026-09-16T12:00:00Z",
      error_code: null,
    },
    attribution: {
      status: "match",
      finalization_reason: "match",
      terminal: true,
      matched_span_id: "span",
      candidates: [],
      candidate_count_recorded: "1",
      candidates_truncated: false,
      scorer: {},
      correlated_at: "2026-09-16T12:00:01Z",
    },
    retry_clock: {
      first_received_at: "2026-09-16T12:00:00Z",
      retry_deadline: "2026-09-16T12:15:00Z",
    },
    receive_count: {
      value: "1",
      meaning: "diagnostic_metadata",
      retry_history_inferred: false,
    },
    unavailable: [],
    policy_findings,
  };
}

describe("policy finding presentation", () => {
  it("treats a missing policy_findings object as unavailable, not not_evaluated", () => {
    expect(policyAvailability(item(undefined)).state).toBe("absent");
    expect(policyAvailability(item({ status: "not_evaluated", findings: [], incomplete_reason: null })).state).toBe(
      "not_evaluated",
    );
  });

  it("does not map unknown status or outcome to a favorable label", () => {
    const availability = policyAvailability(
      item({ status: "latest_ok", findings: [], incomplete_reason: null }),
    );
    expect(availability.state).toBe("unknown");
    expect(policyOutcomePresentation("within_boundary").label).toBe("Within boundary");
    expect(policyOutcomePresentation("cleared").label).toBe("Unknown policy outcome");
    expect(policyOutcomePresentation("cleared").kind).toBe("unknown");
  });

  it("explains known reason codes and keeps unknown codes as diagnostics", () => {
    expect(policyReasonPresentation("approved_tuple").explanation).toMatch(/approved boundary tuple/);
    expect(policyReasonPresentation("required_aws_resource_missing").explanation).toMatch(
      /did not name the role or policy/,
    );
    expect(policyReasonPresentation("novel_reason").code).toBe("novel_reason");
    expect(policyReasonPresentation("novel_reason").explanation).toMatch(/does not explain/);
  });

  it("redacts access-key shaped diagnostics and shortens digests", () => {
    expect(sanitizeDiagnostic("A" + "KIA" + "EXAMPLEKEYID12 leftover")).toContain("[redacted]");
    expect(shortDigest("96f89e7a65a44d63e5ca0b73062242a3501f616379b1c525fafd64bc73db2b2f")).toBe(
      "96f89e7a65a4…",
    );
  });
});
