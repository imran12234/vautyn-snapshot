// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import {
  act,
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import App from "../../web/src/App";
import { HowToRead } from "../../web/src/HowToRead";
import { loadFixture } from "../src/fixtures";
import {
  decorateDifference,
  differenceRange,
  selectDemo,
  toggleReading,
} from "../src/product/interactions";
import { evidenceMotion, settle } from "../src/motion";
afterEach(cleanup);
describe("real product interactions", () => {
  it("selects a fixture through the App's real controlled picker and renders the recorded contradiction", async () => {
    const view = render(<App />);
    const select = screen.getByRole("combobox", {
      name: "Example session",
    }) as HTMLSelectElement;
    expect(screen.getByText("Start with an AWS event")).toBeTruthy();
    await act(async () =>
      selectDemo(select, loadFixture("field_v1_f8_iam").demo.session_id),
    );
    await waitFor(() =>
      expect(screen.getByTestId("verdict-line").textContent).toContain(
        "No match",
      ),
    );
    const aws = view.container.querySelector<HTMLElement>(
      ".comparison-row:nth-child(4) .recorded-value code",
    )!;
    const before = aws.textContent;
    decorateDifference(view.container);
    expect(aws.querySelector("mark")?.textContent).toBe("-b");
    expect(aws.textContent).toBe(before);
    expect(screen.getByText("Boundary violation")).toBeTruthy();
    await act(async () =>
      selectDemo(select, loadFixture("positive").demo.session_id),
    );
    await waitFor(() =>
      expect(screen.getByTestId("verdict-line").textContent).toContain(
        "Match —",
      ),
    );
    expect(screen.getByText("Within boundary")).toBeTruthy();
  });
  it("opens and closes How to read this through its real Radix trigger", async () => {
    render(<HowToRead />);
    const trigger = screen.getByRole("button", {
      name: "How to read this",
    }) as HTMLButtonElement;
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
    await act(async () => toggleReading(trigger, true));
    expect(trigger.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByTestId("policy-independence").textContent).toContain(
      "A match is not authorization",
    );
    await act(async () => toggleReading(trigger, false));
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
  });
  it("renders both candidates through the actual App without a selected winner", async () => {
    render(<App />);
    await act(async () =>
      selectDemo(
        screen.getByRole("combobox") as HTMLSelectElement,
        loadFixture("field_v1_pipeline_ambiguity").demo.session_id,
      ),
    );
    await waitFor(() =>
      expect(screen.getAllByTestId("verdict-line")[0].textContent).toContain(
        "no winner selected",
      ),
    );
    const card = screen.getAllByTestId("correlation-card")[0];
    expect(within(card).getAllByTestId("comparison")).toHaveLength(2);
    expect(within(card).getAllByText("equal")).toHaveLength(6);
    expect(within(card).getByText("Within boundary")).toBeTruthy();
    expect(card.querySelector("[data-testid='matched-span']")).toBeNull();
  });
});
describe("camera and data motion", () => {
  it("has a no-overshoot layout spring and a 1.4x focus", () => {
    for (let i = 0; i < 90; i++) expect(settle(i / 60)).toBeLessThanOrEqual(1);
    expect(evidenceMotion("contradiction", 7, 10.75).scale).toBeCloseTo(1.4);
    expect(evidenceMotion("match", 5, 11.5).scale).toBeCloseTo(1.4);
  });
  it("isolates only the changed AWS substring without replacing the recorded string", () => {
    expect(differenceRange("policy-a", "policy-b")).toEqual({
      start: 7,
      end: 8,
    });
    expect(differenceRange("policy", "policy-b")).toEqual({ start: 6, end: 8 });
  });
});
