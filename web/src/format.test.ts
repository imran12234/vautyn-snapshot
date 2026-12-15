import { describe, expect, it } from "vitest";
import { errorCodeLabel, formatAttributionScore, shortResourceName } from "./format";

describe("presentation helpers", () => {
  it("shortens resource ARNs for scanning", () => {
    expect(
      shortResourceName(
        "arn:aws:iam::123456789012:role/vautyn-attribution-target-tf",
      ),
    ).toBe("vautyn-attribution-target-tf");
    expect(shortResourceName("arn:aws:iam::aws:policy/AdministratorAccess")).toBe(
      "AdministratorAccess",
    );
  });

  it("rounds displayed scores and keeps the exact stored string", () => {
    const score = formatAttributionScore("99.9291143111111");
    expect(score.display).toBe("99.93");
    expect(score.exact).toBe("99.9291143111111");
  });

  it("does not treat a missing error code as success", () => {
    expect(errorCodeLabel(null)).toBe("No error code recorded.");
    expect(errorCodeLabel("")).toBe("No error code recorded.");
    expect(errorCodeLabel("AccessDenied")).toBe("AccessDenied");
  });
});
