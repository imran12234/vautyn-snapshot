import type { CorrelationEvent, PolicyFinding, PolicyFindings } from "./types";

export const POLICY_INDEPENDENCE_NOTE =
  "Attribution and policy evaluation are independent. A match is not authorization. A boundary violation is not proof of malicious intent or prevention.";

const REASON_EXPLANATIONS: Record<string, string> = {
  approved_tuple:
    "The observed role, policy, and action matched an approved boundary tuple.",
  unapproved_tuple:
    "The observed role, policy, and action were not an approved boundary tuple.",
  required_aws_resource_missing:
    "CloudTrail did not name the role or policy, so the evaluator could not compare them to the boundary.",
  malformed_event: "The CloudTrail event could not be read as a supported evaluation input.",
  unsupported_action: "The observed action is outside the evaluator’s supported set.",
  malformed_aws_identity: "The AWS caller identity on the event could not be interpreted.",
  required_aws_identity_missing: "Required AWS caller identity was missing from the event.",
  unsupported_identity_type: "The AWS identity type is not one the evaluator can apply a boundary to.",
  no_applicable_boundary: "No operator boundary applied to this caller identity.",
  malformed_aws_resource: "The observed role or policy identifier could not be compared.",
  role_comparison_unsupported: "The observed role could not be compared with the configured allow list.",
};

export type PolicyAvailability =
  | { state: "absent" }
  | { state: "not_evaluated" }
  | { state: "stored"; findings: PolicyFinding[] }
  | {
      state: "incomplete";
      findings: PolicyFinding[];
      incompleteReason: string | null;
    }
  | { state: "unknown"; status: string; findings: PolicyFinding[] };

export function sanitizeDiagnostic(value: string): string {
  const trimmed = value.trim();
  const withoutAccessKeys = trimmed.replace(/A(?:K|S)IA[A-Z0-9]+/gi, "[redacted]");
  if (withoutAccessKeys.length <= 160) {
    return withoutAccessKeys;
  }
  return `${withoutAccessKeys.slice(0, 160)}…`;
}

export function policyFindingsAvailability(
  block: PolicyFindings | null | undefined,
): PolicyAvailability {
  if (block == null) {
    return { state: "absent" };
  }
  const findings = Array.isArray(block.findings) ? block.findings : [];
  if (block.status === "not_evaluated") {
    return { state: "not_evaluated" };
  }
  if (block.status === "stored") {
    return { state: "stored", findings };
  }
  if (block.status === "incomplete") {
    return {
      state: "incomplete",
      findings,
      incompleteReason: block.incomplete_reason,
    };
  }
  return {
    state: "unknown",
    status: sanitizeDiagnostic(String(block.status ?? "")),
    findings,
  };
}

export function policyAvailability(item: CorrelationEvent): PolicyAvailability {
  return policyFindingsAvailability(item.policy_findings);
}

export function policyOutcomePresentation(outcome: string): {
  label: string;
  kind: "within_boundary" | "violation" | "cannot_evaluate" | "unknown";
} {
  if (outcome === "within_boundary") {
    return { label: "Within boundary", kind: "within_boundary" };
  }
  if (outcome === "violation") {
    return { label: "Boundary violation", kind: "violation" };
  }
  if (outcome === "cannot_evaluate") {
    return { label: "Cannot evaluate", kind: "cannot_evaluate" };
  }
  return { label: "Unknown policy outcome", kind: "unknown" };
}

export function policyReasonPresentation(reason: string): {
  explanation: string;
  code: string;
} {
  const code = sanitizeDiagnostic(reason);
  const explanation = REASON_EXPLANATIONS[reason];
  if (explanation) {
    return { explanation, code };
  }
  return {
    explanation:
      "The API returned a diagnostic reason code that this view does not explain.",
    code,
  };
}

export function shortDigest(value: string | null | undefined): string | null {
  if (!value) {
    return null;
  }
  const text = value.trim();
  if (text.length <= 16) {
    return text;
  }
  return `${text.slice(0, 12)}…`;
}
