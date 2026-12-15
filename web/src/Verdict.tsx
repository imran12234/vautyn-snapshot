import { Check, GitFork, Minus, CircleHelp } from "lucide-react";
import { sanitizeDiagnostic } from "./policyFindings";
import type { CorrelationEvent } from "./types";

export type BindingPresentation = {
  binding_status?: string | null;
  target_verification?: string | null;
  binding_flags?: string[] | null;
};

export function verdictLine(
  status: CorrelationEvent["attribution"]["status"],
  reason: string,
) {
  if (reason === "unsupported_action")
    return "Unsupported action — attribution unavailable";
  if (status === "match") return "Match — one tool call attributed";
  if (status === "ambiguous") return "Ambiguous — no winner selected";
  return "No match — evidence did not support attribution";
}

export function Verdict({
  status,
  reason,
  binding_status,
  target_verification,
  binding_flags,
}: BindingPresentation & {
  status: CorrelationEvent["attribution"]["status"];
  reason: string;
}) {
  const Icon =
    reason === "unsupported_action"
      ? CircleHelp
      : status === "match"
        ? Check
        : status === "ambiguous"
          ? GitFork
          : Minus;
  return (
    <div
      className={`verdict verdict-${reason === "unsupported_action" ? "unsupported" : status}`}
    >
      <h3 data-testid="verdict-line">
        <Icon size={20} aria-hidden="true" />
        {verdictLine(status, reason)}
      </h3>
      {binding_status || target_verification || binding_flags?.length ? (
        <dl className="binding-context" data-testid="binding-context">
          {binding_status ? (
            <div>
              <dt>Binding status</dt>
              <dd>{sanitizeDiagnostic(binding_status)}</dd>
            </div>
          ) : null}
          {target_verification ? (
            <div>
              <dt>Target verification</dt>
              <dd>{sanitizeDiagnostic(target_verification)}</dd>
            </div>
          ) : null}
          {binding_flags?.length ? (
            <div>
              <dt>Binding flags</dt>
              <dd>{binding_flags.map(sanitizeDiagnostic).join(", ")}</dd>
            </div>
          ) : null}
        </dl>
      ) : null}
    </div>
  );
}
