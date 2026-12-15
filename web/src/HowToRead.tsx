import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "./components/ui/accordion";
import { OUTCOME_EXPLANATIONS } from "./overview";
import { POLICY_INDEPENDENCE_NOTE } from "./policyFindings";

export function HowToRead() {
  return (
    <Accordion type="single" collapsible className="reading-panel">
      <AccordionItem value="reading">
        <AccordionTrigger>How to read this</AccordionTrigger>
        <AccordionContent>
          <p data-testid="policy-independence">{POLICY_INDEPENDENCE_NOTE}</p>
          <ul data-testid="outcome-explanations">
            {Object.values(OUTCOME_EXPLANATIONS).map((value) => (
              <li key={value}>{value}</li>
            ))}
          </ul>
          <p>
            Missing evidence stays missing. A high comparison score cannot make
            an ineligible candidate a match. Scores are not probability
            percentages or calibrated confidence.
          </p>
          <p data-testid="agent-derived-note">
            Declared values are derived from agent telemetry; collector
            ownership does not make them independent AWS facts. A ✓ compares the
            displayed values only, not account identity or authorization.
          </p>
          <p data-testid="bucket-change-caveat">
            A match does not mean the bucket changed. No error code recorded is
            not proof that an AWS call succeeded.
          </p>
          <p>
            No match and candidate rejection reasons are evidence limits, not
            security alerts. They can reflect missing telemetry or AWS evidence,
            or delayed delivery.
          </p>
          <p>
            This view does not issue download URLs. Evidence uses stored keys
            and versions. Receive count is diagnostic metadata, not inferred
            retry history.
          </p>
        </AccordionContent>
      </AccordionItem>
    </Accordion>
  );
}
