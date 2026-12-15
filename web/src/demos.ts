export type DemoSource = "live" | "synthetic" | "local_test";

export type DemoDefinition = {
  id: string;
  title: string;
  sessionId: string;
  source: DemoSource;
  group: "primary" | "secondary" | "recorded";
  provenanceNote?: string;
};

export const DENIED_SESSION_ID = "v3e7e83aec4da47cc8f7856f3f961628d";
export const POSITIVE_SESSION_ID = "v6275e6533ee24722955c7e185bd11a06";
export const LIVE_AMBIGUOUS_SESSION_ID = "v8cc00d1ab7dd4f119b6ebf48ac53e646";
export const DELAYED_SESSION_ID = "vsyntheticdelayedtelemetry00000001";
export const LOCAL_AMBIGUOUS_SESSION_ID = "vlocaltestambiguity00000000000001";
export const LOCAL_POLICY_VIOLATION_SESSION_ID =
  "vlocaltestpolicyviolation000001";
export const LOCAL_POLICY_REVISIONS_SESSION_ID =
  "vlocaltestpolicyrevisions0000001";

export const DEMOS: DemoDefinition[] = [
  {
    id: "sdk_approved",
    title: "Policy attach: within boundary",
    sessionId: "v48450e2cfdb14a3386b267b8dc78deed",
    source: "live",
    group: "recorded",
    provenanceNote:
      "Real independent-agent AWS action; preserved-event worker replay. Recorded match plus within-boundary finding. This run did not test automatic EventBridge-to-SQS delivery.",
  },
  {
    id: "sdk_violation",
    title: "Policy attach: outside boundary",
    sessionId: "va37485d653394d59ad812e2052ce748e",
    source: "live",
    group: "recorded",
    provenanceNote:
      "Real independent-agent policy-B attachment; preserved-event worker replay. Recorded match plus boundary violation. The deny-only policy was outside the operator boundary; this is not evidence of privilege escalation or prevention.",
  },
  {
    id: "pipeline_ambiguous",
    title: "Competing calls: live pipeline",
    sessionId: "v904b9bd893be4e4fbdc48ef465288d5c",
    source: "live",
    group: "recorded",
    provenanceNote:
      "Fresh live pipeline acceptance: two AWS events and two competing spans. Recorded within-boundary findings and ambiguous attribution; no unique winner.",
  },
  {
    id: "synthetic_missing",
    title: "Synthetic event: target missing",
    sessionId: "v32236fb56486412fa853f77a7b7dcad0",
    source: "synthetic",
    group: "recorded",
    provenanceNote:
      "Synthetic event / live collector. Recorded cannot-evaluate finding and no-match attribution. No IAM action was executed; this does not resolve the original denied Scenario 1.",
  },
  {
    id: "positive",
    title: "Policy attach: one attributed call",
    sessionId: POSITIVE_SESSION_ID,
    source: "live",
    group: "primary",
  },
  {
    id: "live_ambiguous",
    title: "Competing attaches: no unique call",
    sessionId: LIVE_AMBIGUOUS_SESSION_ID,
    source: "live",
    group: "primary",
  },
  {
    id: "denied",
    title: "Denied attach: AWS recorded no target",
    sessionId: DENIED_SESSION_ID,
    source: "live",
    group: "primary",
  },
  {
    id: "delayed",
    title: "Delayed telemetry: synthetic event",
    sessionId: DELAYED_SESSION_ID,
    source: "synthetic",
    group: "secondary",
  },
  {
    id: "ambiguous",
    title: "Competing calls: local test",
    sessionId: LOCAL_AMBIGUOUS_SESSION_ID,
    source: "local_test",
    group: "secondary",
  },
  {
    id: "policy_violation",
    title: "Outside boundary: local test",
    sessionId: LOCAL_POLICY_VIOLATION_SESSION_ID,
    source: "local_test",
    group: "secondary",
  },
  {
    id: "policy_revisions",
    title: "Boundary revisions: local test",
    sessionId: LOCAL_POLICY_REVISIONS_SESSION_ID,
    source: "local_test",
    group: "secondary",
  },
];

export function findDemo(sessionId: string | null): DemoDefinition | undefined {
  if (!sessionId) {
    return undefined;
  }
  return DEMOS.find((item) => item.sessionId === sessionId);
}

export function sourceLabel(source: DemoSource, hosted: boolean): string {
  if (source === "live") {
    return hosted
      ? "Live AWS evidence from the demonstration account."
      : "Sanitized projection of a live AWS session. Local fixture account numbers are not the live account.";
  }
  if (source === "synthetic") {
    return "Synthetic acceptance data. Not a live CloudTrail attribution.";
  }
  return "Local test data only. Not a live AWS session.";
}

export function liveSessionNote(
  id: "positive" | "live_ambiguous",
  hosted: boolean,
): string {
  if (id === "positive") {
    return hosted
      ? "Live positive-attribution session from the demonstration account."
      : "Sanitized projection of the live positive-attribution session.";
  }
  return hosted
    ? "Live competing-call session. Both CloudTrail events finalized as terminal ambiguous with no matched_span_id."
    : "Sanitized projection of the live competing-call session. Both CloudTrail events finalized as terminal ambiguous with no matched_span_id.";
}
