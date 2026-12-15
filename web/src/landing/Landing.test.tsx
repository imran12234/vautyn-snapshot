import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import Landing from "./Landing";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe("public landing demo", () => {
  it.each(["[Space]", "[Enter]"])("preserves scenario button focus with %s and resets the inspector", async (key) => {
    const user = userEvent.setup();
    render(<Landing />);
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    const next = screen.getByRole("button", { name: /Two competing calls/ });
    next.focus();
    await user.keyboard(key);
    expect(next).toHaveFocus();
    expect(next).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByRole("region", { name: "Evidence comparison" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reveal findings" })).toBeInTheDocument();
  });

  it("keeps repeated result checks collapsed until requested", async () => {
    const user = userEvent.setup();
    render(<Landing />);
    await user.click(screen.getByRole("button", { name: /Two competing calls/ }));
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    const disclosure = screen.getByText("How this result was reached").closest("details")!;
    expect(disclosure).not.toHaveAttribute("open");
    expect(screen.getByText("Two tool calls are eligible")).not.toBeVisible();
    await user.click(screen.getByText("How this result was reached"));
    expect(screen.getByText("Two tool calls are eligible")).toBeVisible();
    expect(screen.getByRole("region", { name: "Evidence comparison" })).toBeVisible();
  });

  it("discloses the predicted lost-telemetry wrong match in plain language", () => {
    render(<Landing />);
    const limits = screen.getByText(/In our field test, a repeated identical call/);
    expect(limits).toHaveTextContent("was attributed to the earlier call");
    expect(limits).toHaveTextContent("predicted in advance");
    expect(limits).toHaveTextContent("v0.3 adds per-call credentials");
    expect(limits).not.toHaveTextContent(/closeout|Scenario 1/);
  });

  it("shows a clearly labeled browser simulation without API requests", async () => {
    const fetchSpy = vi.spyOn(window, "fetch");
    const user = userEvent.setup();
    render(<Landing />);
    expect(screen.getByText("INTERACTIVE SAMPLE")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    expect(screen.getByRole("heading", { name: "The evidence connects." })).toBeInTheDocument();
    expect(screen.getByText("One eligible candidate · identifying resources agree")).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("resets the result when switching cases and does not select an ambiguous winner", async () => {
    const user = userEvent.setup();
    render(<Landing />);
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    await user.click(screen.getByRole("button", { name: /Two competing calls/ }));
    expect(screen.queryByRole("heading", { name: "The evidence connects." })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /A second tool call/ })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    expect(screen.getByText("Two eligible candidates · no selected winner")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Inspect sample JSON/ }));
    expect(screen.getByText(/"status": "ambiguous"/)).not.toHaveTextContent("matched_span_id");
  });

  it("keeps absent AWS resources missing even when agent telemetry supplies them", async () => {
    const user = userEvent.setup();
    render(<Landing />);
    await user.click(screen.getByRole("button", { name: /A gap in the evidence/ }));
    expect(screen.getAllByText("Not recorded")).toHaveLength(2);
    await user.click(screen.getByRole("button", { name: /Inspect sample JSON/ }));
    expect(screen.getByText(/"requestParameters": null/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Agent tool call/ }));
    expect(screen.getByText("demo-target", { selector: "dd" })).toBeInTheDocument();
    expect(screen.queryByText(/"requestParameters": null/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    expect(screen.getByRole("heading", { name: "A missing fact stays missing." })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Inspect sample JSON/ }));
    expect(screen.getByText(/"eligibility_reason": "event_resource_unavailable"/)).not.toHaveTextContent("matched_span_id");
    await user.click(screen.getByRole("button", { name: /Reset this case/ }));
    expect(screen.getByRole("button", { name: "Reveal findings" })).toBeInTheDocument();
    expect(screen.getAllByText("Not recorded")).toHaveLength(2);
  });

  it.each([
    ["One clear match", "Match — one tool call attributed", 3],
    ["A boundary violation", "Match — one tool call attributed", 3],
    ["Two competing calls", "Ambiguous — no winner selected", 3],
    ["A gap in the evidence", "No match — evidence did not support attribution", 1],
    ["An S3 policy call", "Match — one tool call attributed", 3],
  ])("shows the verdict and comparison for %s", async (name, verdict, equalCount) => {
    const user = userEvent.setup();
    render(<Landing />);
    await user.click(screen.getByRole("button", { name: new RegExp(name) }));
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    const comparison = screen.getByRole("region", { name: "Evidence comparison" });
    expect(within(comparison).getAllByText("equal")).toHaveLength(equalCount);
    expect(within(comparison).getAllByRole("columnheader", { name: "Agent declared" }).length).toBeGreaterThan(0);
    expect(within(comparison).getAllByRole("columnheader", { name: "AWS recorded" }).length).toBeGreaterThan(0);
    expect(screen.getByText(verdict, { selector: ".lp-verdict" })).toBeInTheDocument();
    if (name === "Two competing calls") {
      expect(within(comparison).getAllByRole("table")).toHaveLength(1);
      expect(within(comparison).getByText("demo-span-01", { selector: "code" })).toBeInTheDocument();
      expect(within(comparison).getByText("demo-span-02", { selector: "code" })).toBeInTheDocument();
      expect(within(comparison).getByText(/No winner selected/)).toBeInTheDocument();
      expect(screen.getByText(/gap of at least 10 points/)).toBeInTheDocument();
      expect(screen.getByText(/comparison scores are not confidence/)).toBeInTheDocument();
    }
    if (name === "A gap in the evidence") {
      const awsCells = within(comparison).getAllByTestId("aws-value");
      expect(awsCells[1]).toHaveTextContent("not recorded");
      expect(awsCells[2]).toHaveTextContent("not recorded");
      expect(awsCells[1]).not.toHaveTextContent("demo-target");
      expect(awsCells[2]).not.toHaveTextContent("demo-deny-only");
      expect(screen.getByText(verdict, { selector: ".lp-verdict" })).not.toHaveTextContent("!");
    }
  });

  it("keeps S3 attribution independent of unsupported policy evaluation", async () => {
    const fetchSpy = vi.spyOn(window, "fetch");
    const user = userEvent.setup();
    render(<Landing />);
    await user.click(screen.getByRole("button", { name: /An S3 policy call/ }));
    expect(screen.getByText("demo-example-bucket", { selector: "dd" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    expect(screen.queryByRole("region", { name: "Policy evaluation" })).not.toBeInTheDocument();
    expect(screen.getByText(/A match does not prove the bucket changed/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Inspect sample JSON/ }));
    const raw = screen.getByText(/"matched_span_id"/);
    expect(raw).toHaveTextContent('"status": "match"');
    expect(raw).not.toHaveTextContent("policy_finding");
    expect(raw).not.toHaveTextContent("within_boundary");
    await user.click(screen.getByRole("button", { name: /Two competing calls/ }));
    expect(screen.queryByRole("region", { name: "Evidence comparison" })).not.toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("provides the user's contact link and working FAQ disclosure", async () => {
    const user = userEvent.setup();
    render(<Landing />);
    expect(screen.getByRole("link", { name: /Talk to the founder/ })).toHaveAttribute("href", "mailto:ia237808@gmail.com?subject=Vautyn%20design%20partner%20conversation");
    expect(screen.queryByRole("link", { name: /Investigator sign-in/ })).not.toBeInTheDocument();
    const question = screen.getByText("Does Vautyn stop an agent from taking an action?");
    await user.click(question);
    expect(question.closest("details")).toHaveAttribute("open");
    expect(within(question.closest("details")!).getByText(/AWS IAM denied the action/)).toBeVisible();
  });

  it("keeps a supported match separate from a boundary violation and resets both", async () => {
    const fetchSpy = vi.spyOn(window, "fetch");
    const user = userEvent.setup();
    render(<Landing />);
    await user.click(screen.getByRole("button", { name: /A boundary violation/ }));
    expect(screen.getByText("demo-deny-only-b", { selector: "dd" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Agent tool call/ }));
    expect(screen.getByText("demo-deny-only-b", { selector: "dd" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    expect(within(screen.getByRole("region", { name: "Policy evaluation" })).getByText("Boundary violation")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Inspect sample JSON/ }));
    const result = screen.getByText(/"matched_span_id"/);
    expect(result).toHaveTextContent('"status": "match"');
    expect(result).toHaveTextContent('"outcome": "violation"');
    expect(result).toHaveTextContent('"severity": "medium"');
    await user.click(screen.getByRole("button", { name: /A gap in the evidence/ }));
    expect(screen.queryByRole("region", { name: "Policy evaluation" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    await user.click(screen.getByRole("button", { name: /Inspect sample JSON/ }));
    const missing = screen.getByText(/"outcome": "cannot_evaluate"/);
    expect(missing).not.toHaveTextContent("matched_span_id");
    expect(missing).not.toHaveTextContent("severity");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("opens the competing-call case from the explanation section", async () => {
    const user = userEvent.setup();
    render(<Landing />);
    await user.click(screen.getByRole("link", { name: /Explore the ambiguity case/ }));
    expect(screen.getByRole("button", { name: /Two competing calls/ })).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByRole("button", { name: "Reveal findings" }));
    expect(screen.getByRole("heading", { name: "Close isn’t conclusive." })).toBeInTheDocument();
  });

  it("offers the pilot brief when clipboard access fails", async () => {
    const user = userEvent.setup();
    vi.spyOn(navigator.clipboard, "writeText").mockRejectedValue(new Error("denied"));
    render(<Landing />);
    await user.click(screen.getByRole("button", { name: "Copy a pilot brief" }));
    expect(screen.getByText(/Clipboard unavailable/).closest("details")).toHaveAttribute("open");
    expect(screen.getByText(/I’d like to explore a Vautyn pilot/)).toBeVisible();
  });
});
