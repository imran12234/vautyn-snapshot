import { describe, expect, it } from "vitest";
import { countOutcomes, isPartialOverview, noMatchNotes } from "./overview";
import type { TimelineItem } from "./types";

function correlation(
  extras: Partial<Extract<TimelineItem, { kind: "correlation" }>> & {
    attribution?: Partial<Extract<TimelineItem, { kind: "correlation" }>["attribution"]>;
  } = {},
): TimelineItem {
  return {
    kind: "correlation",
    provenance: "vautyn_attribution",
    sort_time: "2026-09-12T00:00:00Z",
    event_id: extras.event_id || "event",
    session_id: "session",
    aws_observation: {
      event_id: "event",
      event_name: "AttachRolePolicy",
      event_source: "iam.amazonaws.com",
      event_time: "2026-09-12T00:00:00Z",
      error_code: null,
    },
    attribution: {
      status: "no_match",
      finalization_reason: "no_candidates",
      terminal: true,
      matched_span_id: null,
      candidates: [],
      candidate_count_recorded: "0",
      candidates_truncated: false,
      scorer: {},
      correlated_at: "2026-09-12T00:00:01Z",
      ...extras.attribution,
    },
    retry_clock: {
      first_received_at: "2026-09-12T00:00:00Z",
      retry_deadline: "2026-09-12T00:15:00Z",
    },
    receive_count: {
      value: "1",
      meaning: "diagnostic_metadata",
      retry_history_inferred: false,
    },
    unavailable: extras.unavailable || [],
    policy_findings: extras.policy_findings,
  };
}

describe("session overview", () => {
    it("counts loaded terminal outcomes without inventing a session verdict", () => {
    const items: TimelineItem[] = [
      correlation({
        event_id: "a",
        attribution: { status: "match", finalization_reason: "match", terminal: true, matched_span_id: "s", candidates: [], candidate_count_recorded: "1", candidates_truncated: false, scorer: {}, correlated_at: "t" },
        policy_findings: {
          status: "stored",
          incomplete_reason: null,
          findings: [
            {
              finding_id: "ACCOUNT#123456789012\nFINDING#a#us-east-1#VAUTYN-IAM-001#1#1#00",
              outcome: "violation",
              reason: "unapproved_tuple",
              severity: "medium",
              rule_id: "VAUTYN-IAM-001",
              rule_version: "1",
              boundary_version: "1",
              boundary_digest: "00",
              boundary_considered: true,
              boundary_applicable: true,
              agent_id: "iam-maintenance-agent",
              considered_agent_id: "iam-maintenance-agent",
              evaluated_at: "2026-09-16T12:00:00.000000Z",
              aws_observation: {
                account: "123456789012",
                event_id: "a",
                region: "us-east-1",
                event_time: "2026-09-16T12:00:00.000000Z",
                event_source: "iam.amazonaws.com",
                source_identity: null,
                action: "iam:AttachRolePolicy",
                observed_role_name: "example-target-role",
                observed_policy_arn: "arn:aws:iam::123456789012:policy/example-deny-only-b",
                error_code: null,
                execution_role_arn: "arn:aws:iam::123456789012:role/example-agent-role",
              },
              evidence: { missing: [], unsupported: [], malformed: [] },
            },
          ],
        },
      }),
      correlation({
        event_id: "b",
        attribution: { status: "ambiguous", finalization_reason: "ambiguous", terminal: true, matched_span_id: null, candidates: [], candidate_count_recorded: "2", candidates_truncated: false, scorer: {}, correlated_at: "t" },
      }),
      correlation({ event_id: "c" }),
    ];
    expect(countOutcomes(items)).toEqual({ match: 1, ambiguous: 1, noMatch: 1 });
  });

  it("labels remaining pages or a truncated scan as partial", () => {
    expect(isPartialOverview({ hasMorePages: true, truncatedScan: false })).toBe(true);
    expect(isPartialOverview({ hasMorePages: false, truncatedScan: true })).toBe(true);
    expect(isPartialOverview({ hasMorePages: false, truncatedScan: false })).toBe(false);
  });

  it("distinguishes no_candidates from missing CloudTrail resources", () => {
    const none = noMatchNotes([correlation()]);
    expect(none.join(" ")).toMatch(/No candidate/);
    expect(none.join(" ")).not.toMatch(/Independent AWS evidence was missing/);

    const missing = noMatchNotes([
      correlation({
        attribution: {
          status: "no_match",
          finalization_reason: "candidates_not_attributed",
          terminal: true,
          matched_span_id: null,
          candidates: [
            {
              span_id: "span",
              total: "99.9",
              action_points: "40",
              resource_points: "40",
              temporal_points: "19.9",
              delta_seconds: "1",
              eligible: false,
              eligibility_reason: "event_resource_unavailable",
            },
          ],
          candidate_count_recorded: "1",
          candidates_truncated: false,
          scorer: {},
          correlated_at: "t",
        },
        unavailable: ["cloudtrail_request_parameters"],
      }),
    ]);
    expect(missing.join(" ")).toMatch(/Independent AWS evidence was missing/);
    expect(missing.join(" ")).not.toMatch(/No candidate/);
  });
});
