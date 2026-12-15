import { afterEach, describe, expect, it } from "vitest";
import {
  investigationPath,
  parseInvestigationSearch,
  parseRememberedInvestigationPath,
} from "./investigationLocation";

afterEach(() => {
  window.history.replaceState({}, "", "/");
});

describe("investigation location", () => {
  it("parses exactly one valid session or event identifier", () => {
    expect(parseInvestigationSearch("?session=session-1")).toEqual({
      selection: { kind: "session", id: "session-1" },
      error: null,
    });
    expect(parseInvestigationSearch("?event=event-1")).toEqual({
      selection: { kind: "event", id: "event-1" },
      error: null,
    });
    expect(parseInvestigationSearch("?session=one&event=two").selection).toBeNull();
    expect(parseInvestigationSearch("?session=%2Finvalid").selection).toBeNull();
  });

  it("builds a selection-only path", () => {
    window.history.replaceState({}, "", "/?code=secret&state=csrf&token=credential");
    expect(investigationPath({ kind: "event", id: "event-1" })).toBe(
      "/?event=event-1",
    );
  });

  it("accepts only a same-page remembered selection", () => {
    expect(parseRememberedInvestigationPath("/?session=session-1")).toEqual({
      kind: "session",
      id: "session-1",
    });
    expect(parseRememberedInvestigationPath("https://example.com/?session=session-1")).toBeNull();
    expect(parseRememberedInvestigationPath("/?event=one&event=two")).toBeNull();
  });
});
