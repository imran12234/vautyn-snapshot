import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Verdict, verdictLine } from "./Verdict";

describe("event verdict", () => {
  it.each([
    ["match", "match", "Match — one tool call attributed"],
    ["ambiguous", "ambiguous", "Ambiguous — no winner selected"],
    [
      "no_match",
      "no_candidates",
      "No match — evidence did not support attribution",
    ],
    [
      "no_match",
      "candidates_not_attributed",
      "No match — evidence did not support attribution",
    ],
    [
      "no_match",
      "unsupported_action",
      "Unsupported action — attribution unavailable",
    ],
  ] as const)("describes %s / %s", (status, reason, expected) => {
    render(<Verdict status={status} reason={reason} />);
    expect(screen.getByTestId("verdict-line")).toHaveTextContent(expected);
    expect(screen.queryByTestId("binding-context")).not.toBeInTheDocument();
  });

  it("shows optional binding context without changing the attribution outcome", () => {
    render(
      <Verdict
        status="ambiguous"
        reason="ambiguous"
        binding_status="unbound"
        target_verification="unverified"
        binding_flags={["session_reused", "target_missing"]}
      />,
    );
    expect(screen.getByTestId("verdict-line")).toHaveTextContent(
      "no winner selected",
    );
    expect(screen.getByTestId("binding-context")).toHaveTextContent("unbound");
    expect(screen.getByTestId("binding-context")).toHaveTextContent(
      "unverified",
    );
    expect(screen.getByTestId("binding-context")).toHaveTextContent(
      "session_reused, target_missing",
    );
  });

  it("reports an unsupported action even with an inconsistent stored match status", () => {
    expect(verdictLine("match", "unsupported_action")).toBe(
      "Unsupported action — attribution unavailable",
    );
  });
});
