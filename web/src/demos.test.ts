import { describe, expect, it } from "vitest";
import { DEMOS, findDemo, liveSessionNote, sourceLabel } from "./demos";

describe("demo source labels", () => {
  it("labels the newer acceptance sessions without inventing a session for skipped attribution", () => {
    const recorded = DEMOS.filter(item => item.group === "recorded");
    expect(recorded).toHaveLength(4);
    expect(new Set(DEMOS.map(item => item.sessionId)).size).toBe(DEMOS.length);
    expect(findDemo("va37485d653394d59ad812e2052ce748e")?.provenanceNote).toContain("preserved-event worker replay");
    expect(findDemo("v904b9bd893be4e4fbdc48ef465288d5c")?.provenanceNote).toContain("Fresh live pipeline");
    expect(findDemo("v32236fb56486412fa853f77a7b7dcad0")?.source).toBe("synthetic");
    expect(recorded.every(item => item.provenanceNote)).toBe(true);
    expect(DEMOS.some(item => item.sessionId.startsWith("case-e-"))).toBe(false);
  });
  it("uses sanitized copy only for local fixtures of live sessions", () => {
    expect(sourceLabel("live", false)).toMatch(/Sanitized projection/);
    expect(sourceLabel("live", true)).toBe(
      "Live AWS evidence from the demonstration account.",
    );
    expect(liveSessionNote("positive", false)).toMatch(/Sanitized projection/);
    expect(liveSessionNote("positive", true)).toMatch(/^Live positive-attribution/);
    expect(liveSessionNote("live_ambiguous", true)).toMatch(/^Live competing-call/);
    expect(sourceLabel("synthetic", true)).toMatch(/Synthetic acceptance data/);
    expect(sourceLabel("local_test", true)).toMatch(/Local test data only/);
    expect(sourceLabel("local_test", false)).toMatch(/Local test data only/);
  });
});
