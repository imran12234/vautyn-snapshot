import { afterEach, describe, expect, it, vi } from "vitest";
import { completeInvestigatorSignIn } from "./investigatorAuth";

afterEach(() => {
  delete window.__VAUTYN_RUNTIME__;
  window.history.replaceState({}, "", "/");
  window.sessionStorage.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("investigator sign-in return location", () => {
  it("restores the remembered investigation and removes OAuth parameters", async () => {
    window.__VAUTYN_RUNTIME__ = {
      mode: "hosted",
      region: "us-east-1",
      userPoolId: "us-east-1_example",
      userPoolClientId: "exampleclientid",
      userPoolDomain: "https://vautyn-investigator.auth.us-east-1.amazoncognito.com",
      identityPoolId: "us-east-1:00000000-0000-0000-0000-000000000000",
      investigatorApiUrl: "https://investapi.execute-api.us-east-1.amazonaws.com",
    };
    sessionStorage.setItem("vautyn.investigator.pkce", "verifier");
    sessionStorage.setItem(
      "vautyn.investigator.return-selection",
      "/?event=ba924586-edb6-41d5-9c80-ae534cd3fe3f",
    );
    window.history.replaceState(
      {},
      "",
      "/?code=authorization-code&state=opaque-state",
    );
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        Promise.resolve(
          new Response(
            JSON.stringify({ id_token: "id-token", access_token: "access-token" }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        ),
      ),
    );

    await expect(completeInvestigatorSignIn()).resolves.toBe(true);

    expect(window.location.search).toBe(
      "?event=ba924586-edb6-41d5-9c80-ae534cd3fe3f",
    );
    expect(window.location.href).not.toContain("authorization-code");
    expect(window.location.href).not.toContain("opaque-state");
    expect(sessionStorage.getItem("vautyn.investigator.return-selection")).toBeNull();
  });
});
