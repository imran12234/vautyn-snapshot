import type { CorrelationEvent, TimelineItem } from "./types";

export const OUTCOME_EXPLANATIONS = {
  match: "Match: one eligible candidate met the selection rules.",
  ambiguous: "Ambiguous: multiple eligible candidates are too close to select.",
  no_match: "No match: the available evidence did not support attribution.",
} as const;

export type OutcomeCounts = {
  match: number;
  ambiguous: number;
  noMatch: number;
};

export function countOutcomes(items: TimelineItem[]): OutcomeCounts {
  const counts: OutcomeCounts = { match: 0, ambiguous: 0, noMatch: 0 };
  for (const item of items) {
    if (item.kind !== "correlation") {
      continue;
    }
    if (item.attribution.status === "match") {
      counts.match += 1;
    } else if (item.attribution.status === "ambiguous") {
      counts.ambiguous += 1;
    } else if (item.attribution.status === "no_match") {
      counts.noMatch += 1;
    }
  }
  return counts;
}

export function isPartialOverview(options: {
  hasMorePages: boolean;
  truncatedScan: boolean;
}): boolean {
  return options.hasMorePages || options.truncatedScan;
}

function hasEligibilityReason(item: CorrelationEvent, reason: string): boolean {
  return item.attribution.candidates.some(
    (candidate) => candidate.eligibility_reason === reason,
  );
}

export function noMatchNotes(items: TimelineItem[]): string[] {
  const notes: string[] = [];
  const correlations = items.filter(
    (item): item is CorrelationEvent =>
      item.kind === "correlation" && item.attribution.status === "no_match",
  );
  const noCandidates = correlations.some(
    (item) => item.attribution.finalization_reason === "no_candidates",
  );
  const missingAwsResource = correlations.some(
    (item) =>
      hasEligibilityReason(item, "event_resource_unavailable") ||
      item.unavailable.includes("cloudtrail_request_parameters"),
  );
  if (noCandidates) {
    notes.push(
      "No candidate: no agent tool call was available to attribute this AWS event before the retry deadline.",
    );
  }
  if (missingAwsResource) {
    notes.push(
      "Independent AWS evidence was missing: CloudTrail did not name the role or policy, so the candidate could not be attributed.",
    );
  }
  return notes;
}
