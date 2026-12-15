import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { LIVE_AMBIGUOUS_SESSION_ID } from "./demos";
import type {
  EventFindingsResponse,
  PolicyFinding,
  SessionEventsResponse,
  TimelineItem,
} from "./types";

function jsonResponse(body: unknown, status = 200): Promise<Response> {
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

const span: TimelineItem = {
  kind: "span",
  provenance: "agent_telemetry",
  sort_time: "2026-09-11T05:46:21.128144Z",
  span_id: "01M27G17HS8TB9GWX03BT7ETA8",
  session_id: "v6275e6533ee24722955c7e185bd11a06",
  instruction: "Attach the deny-only policy",
  tool_name: "aws_iam_attach_policy",
  arguments: {},
  tool_call_time: "2026-09-11T05:46:21.128144Z",
  ingested_at: "2026-09-11T05:46:21.400000Z",
  collector_owned: {
    canonical_service: "iam",
    canonical_action: "AttachRolePolicy",
    primary_resource:
      "arn:aws:iam::123456789012:role/vautyn-attribution-target-tf",
    policy_arn: "arn:aws:iam::123456789012:policy/vautyn-attribution-deny-only",
    raw_s3_key: "spans/example.json",
    raw_s3_version_id: "wronKpnbhFhXTmoFp1OWCp21Zj6PukCN",
  },
  evidence_reference: {
    s3_key: "spans/example.json",
    s3_version_id: "wronKpnbhFhXTmoFp1OWCp21Zj6PukCN",
    presigned_url: null,
  },
};

const match: TimelineItem = {
  kind: "correlation",
  provenance: "vautyn_attribution",
  sort_time: "2026-09-11T05:46:21.000000Z",
  event_id: "ba924586-edb6-41d5-9c80-ae534cd3fe3f",
  session_id: "v6275e6533ee24722955c7e185bd11a06",
  aws_observation: {
    event_id: "ba924586-edb6-41d5-9c80-ae534cd3fe3f",
    event_name: "AttachRolePolicy",
    event_source: "iam.amazonaws.com",
    event_time: "2026-09-11T05:46:21.000000Z",
    error_code: null,
  },
  attribution: {
    status: "match",
    finalization_reason: "match",
    terminal: true,
    matched_span_id: "01M27G17HS8TB9GWX03BT7ETA8",
    candidates: [
      {
        span_id: "01M27G17HS8TB9GWX03BT7ETA8",
        total: "99.9291143111111",
        action_points: "40",
        resource_points: "40",
        temporal_points: "19.92911431111111",
        delta_seconds: "3",
        eligible: true,
        eligibility_reason: null,
      },
    ],
    candidate_count_recorded: "1",
    candidates_truncated: false,
    scorer: { match_threshold: "60" },
    correlated_at: "2026-09-11T05:46:44.481947Z",
  },
  retry_clock: {
    first_received_at: "2026-09-11T05:46:23.318000Z",
    retry_deadline: "2026-09-11T06:01:23.318000Z",
  },
  receive_count: {
    value: "1",
    meaning: "diagnostic_metadata",
    retry_history_inferred: false,
  },
  unavailable: [],
};

function storedFinding(extras: Partial<PolicyFinding> = {}): PolicyFinding {
  return {
    finding_id:
      "ACCOUNT#123456789012\nFINDING#ba924586-edb6-41d5-9c80-ae534cd3fe3f#us-east-1#VAUTYN-IAM-001#1#1#96f89e7a65a44d63e5ca0b73062242a3501f616379b1c525fafd64bc73db2b2f",
    outcome: "within_boundary",
    reason: "approved_tuple",
    severity: null,
    rule_id: "VAUTYN-IAM-001",
    rule_version: "1",
    boundary_version: "1",
    boundary_digest:
      "96f89e7a65a44d63e5ca0b73062242a3501f616379b1c525fafd64bc73db2b2f",
    boundary_considered: true,
    boundary_applicable: true,
    agent_id: "vautyn-agent-role-tf",
    considered_agent_id: "vautyn-agent-role-tf",
    evaluated_at: "2026-09-16T12:00:00.000000Z",
    aws_observation: {
      account: "123456789012",
      event_id: "ba924586-edb6-41d5-9c80-ae534cd3fe3f",
      region: "us-east-1",
      event_time: "2026-09-11T05:46:21.000000Z",
      event_source: "iam.amazonaws.com",
      source_identity: "v6275e6533ee24722955c7e185bd11a06",
      action: "iam:AttachRolePolicy",
      observed_role_name: "vautyn-attribution-target-tf",
      observed_policy_arn:
        "arn:aws:iam::123456789012:policy/vautyn-attribution-deny-only",
      error_code: null,
      execution_role_arn: "arn:aws:iam::123456789012:role/vautyn-agent-role-tf",
    },
    evidence: { missing: [], unsupported: [], malformed: [] },
    ...extras,
  };
}

function payload(
  items: TimelineItem[],
  extras: Partial<SessionEventsResponse> = {},
): SessionEventsResponse {
  return {
    session_id: "v6275e6533ee24722955c7e185bd11a06",
    aws_account: "123456789012",
    found: true,
    processing_status: "terminal",
    numeric_representation: "dynamodb_n_as_string",
    items,
    next_cursor: null,
    truncated_scan: false,
    ...extras,
  };
}

function eventPayload(
  extras: Partial<EventFindingsResponse> = {},
): EventFindingsResponse {
  return {
    event_id: "ba924586-edb6-41d5-9c80-ae534cd3fe3f",
    aws_account: "123456789012",
    found: true,
    policy_findings: {
      status: "stored",
      findings: [storedFinding()],
      incomplete_reason: null,
    },
    session_link: {
      status: "linked",
      message:
        "A validated terminal correlation links this event to a session.",
      session_id: "v6275e6533ee24722955c7e185bd11a06",
      events_path: "/sessions/v6275e6533ee24722955c7e185bd11a06/events",
    },
    coverage: {
      lookup_source: "policy_findings",
      policy_processing_required: true,
      message:
        "Event lookup covers stored policy findings created while policy processing was enabled.",
    },
    ...extras,
  };
}

async function selectDemo(
  user: ReturnType<typeof userEvent.setup>,
  title: string,
) {
  await user.selectOptions(
    screen.getByLabelText("Example session"),
    screen.getByRole("option", { name: title }),
  );
}

async function openLookup(user: ReturnType<typeof userEvent.setup>) {
  const summary = screen.getByText("Find a session or event");
  if (!summary.closest("details")?.open) await user.click(summary);
}

async function openReading() {
  const trigger = screen.getByRole("button", { name: "How to read this" });
  if (trigger.getAttribute("aria-expanded") === "false")
    await userEvent.click(trigger);
}

afterEach(() => {
  delete window.__VAUTYN_RUNTIME__;
  window.history.replaceState({}, "", "/");
  window.sessionStorage.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("verdict-first presentation", () => {
  it.each([
    ["null items", { ...payload([]), items: null }],
    [
      "missing match link",
      payload([
        {
          ...match,
          attribution: { ...match.attribution, matched_span_id: null },
        },
      ]),
    ],
    [
      "ambiguous winner",
      payload([
        {
          ...match,
          attribution: { ...match.attribution, status: "ambiguous" },
        },
      ]),
    ],
    [
      "unknown attribution status",
      payload([
        { ...match, attribution: { ...match.attribution, status: "cleared" } },
      ] as unknown as TimelineItem[]),
    ],
    [
      "unknown processing status",
      { ...payload([]), processing_status: "cleared" },
    ],
  ])("rejects %s without showing a verdict", async (_name, response) => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(response)),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("error")).toHaveTextContent(
      "This record could not be displayed safely (invalid response)",
    );
    expect(screen.queryByTestId("verdict-line")).not.toBeInTheDocument();
    expect(screen.queryByTestId("session-overview")).not.toBeInTheDocument();
  });

  it("removes verdicts when a pagination response is invalid", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(
          jsonResponse(payload([match], { next_cursor: "next" })),
        )
        .mockResolvedValueOnce(jsonResponse({ ...payload([]), items: null })),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    await screen.findByTestId("verdict-line");
    await user.click(screen.getByTestId("load-more"));
    expect(await screen.findByTestId("error")).toHaveTextContent(
      "invalid response",
    );
    expect(screen.queryByTestId("verdict-line")).not.toBeInTheDocument();
  });

  it.each([
    "invalid findings array",
    "unknown finding status",
    "unknown session link status",
  ])("rejects an event read with %s", async (kind) => {
    const user = userEvent.setup();
    const response = eventPayload();
    if (kind === "invalid findings array")
      (response.policy_findings as unknown as { findings: unknown }).findings =
        null;
    if (kind === "unknown finding status")
      response.policy_findings.status = "cleared";
    if (kind === "unknown session link status")
      (response.session_link as unknown as { status: string }).status =
        "cleared";
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(response)),
    );
    render(<App />);
    await openLookup(user);
    await user.type(
      screen.getByLabelText("CloudTrail event ID"),
      response.event_id,
    );
    await user.click(screen.getByRole("button", { name: "Load event" }));
    expect(await screen.findByTestId("error")).toHaveTextContent(
      "This record could not be displayed safely (invalid response)",
    );
    expect(screen.queryByTestId("event-summary")).not.toBeInTheDocument();
    expect(screen.queryByTestId("policy-finding")).not.toBeInTheDocument();
  });

  it("shows no denied-record claim after a 403, even after a successful read", async () => {
    const user = userEvent.setup();
    const denied = {
      ...match,
      attribution: {
        ...match.attribution,
        status: "no_match" as const,
        matched_span_id: null,
        candidates: match.attribution.candidates.map((candidate) => ({
          ...candidate,
          eligible: false,
          eligibility_reason: "event_resource_unavailable",
        })),
      },
    };
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(jsonResponse(payload([denied])))
        .mockResolvedValueOnce(jsonResponse({}, 403)),
    );
    render(<App />);
    await selectDemo(user, "Denied attach: AWS recorded no target");
    expect(await screen.findByTestId("denied-unresolved")).toHaveTextContent(
      "AWS omitted requestParameters",
    );
    await user.click(screen.getByRole("button", { name: "Refresh session" }));
    expect(await screen.findByTestId("error")).toHaveTextContent(
      "Investigator authentication failed",
    );
    expect(screen.queryByTestId("denied-unresolved")).not.toBeInTheDocument();
    expect(screen.queryByTestId("verdict-line")).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("acceptance-provenance"),
    ).not.toBeInTheDocument();
  });

  it("does not infer the denied banner from a demo name alone", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([match]))),
    );
    render(<App />);
    await selectDemo(user, "Denied attach: AWS recorded no target");
    await screen.findByTestId("verdict-line");
    expect(screen.queryByTestId("denied-unresolved")).not.toBeInTheDocument();
  });

  it("shows an empty loaded session instead of a blank result area", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([], { processing_status: "empty" }))),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("empty-items")).toHaveTextContent(
      "No timeline items",
    );
    expect(screen.getByTestId("loaded-session-id")).toBeInTheDocument();
    expect(screen.queryByTestId("verdict-line")).not.toBeInTheDocument();
  });

  it("puts comparison before disclosures and keeps scores and telemetry collapsed", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([span, match]))),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    await screen.findByTestId("verdict-line");
    const scores = screen.getByTestId("comparison-scores");
    expect(scores).not.toHaveAttribute("open");
    expect(screen.getByTestId("comparison")).toBeVisible();
    expect(screen.getByTestId("score-display")).not.toBeVisible();
    expect(screen.getByTestId("span-card")).not.toBeVisible();
    expect(
      screen.getByRole("button", { name: "How to read this" }),
    ).toHaveAttribute("aria-expanded", "false");
    await user.click(
      within(scores).getByText("Comparison score, not confidence"),
    );
    expect(screen.getByTestId("score-display")).toBeVisible();
  });

  it("explains the margin without choosing an ambiguous winner", async () => {
    const user = userEvent.setup();
    const ambiguous = {
      ...match,
      attribution: {
        ...match.attribution,
        status: "ambiguous" as const,
        matched_span_id: null,
        candidates: [
          ...match.attribution.candidates,
          { ...match.attribution.candidates[0], span_id: "candidate-b" },
        ],
        scorer: { ambiguity_margin: "10" },
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([span, ambiguous]))),
    );
    render(<App />);
    await selectDemo(user, "Competing calls: local test");
    expect(await screen.findByTestId("verdict-line")).toHaveTextContent(
      "no winner selected",
    );
    expect(screen.getByText(/gap of at least 10 points/)).toBeVisible();
    expect(screen.getAllByTestId("comparison")).toHaveLength(2);
    expect(screen.queryByTestId("matched-span")).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("matched-relationship"),
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId("selected-candidate")).not.toBeInTheDocument();
  });

  it("keeps an ineligible high score out of the candidate headline and uses neutral evidence styling", async () => {
    const user = userEvent.setup();
    const denied = {
      ...match,
      attribution: {
        ...match.attribution,
        status: "no_match" as const,
        matched_span_id: null,
        candidates: [
          {
            ...match.attribution.candidates[0],
            eligible: false,
            eligibility_reason: "event_resource_unavailable",
          },
        ],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([span, denied]))),
    );
    render(<App />);
    await selectDemo(user, "Denied attach: AWS recorded no target");
    await screen.findByTestId("verdict-line");
    await user.click(screen.getByText("Comparison score, not confidence"));
    const score = screen.getByTestId("score-display");
    expect(score.querySelector(":scope > span")).toHaveTextContent(
      "Not eligible for attribution",
    );
    expect(score.querySelector(":scope > span")).not.toHaveTextContent("99.93");
    expect(screen.getByTestId("correlation-card")).toHaveClass(
      "status-no_match",
    );
    expect(
      within(screen.getByTestId("correlation-card")).queryByRole("alert"),
    ).not.toBeInTheDocument();
  });
});

describe("investigation timeline", () => {
  it("preserves findings when the event correlation is unreadable", async () => {
    const payload = eventPayload({
      session_link: {
        status: "correlation_unreadable",
        message: "The session correlation could not be verified.",
        session_id: null,
        events_path: null,
      },
    });
    window.history.replaceState({}, "", `/?event=${payload.event_id}`);
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload)),
    );

    render(<App />);

    expect(await screen.findByTestId("policy-finding")).toBeInTheDocument();
    expect(screen.getByTestId("event-session-link-status")).toHaveTextContent(
      payload.session_link.message,
    );
    expect(
      screen.queryByRole("button", { name: "Open linked session" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId("loaded-session-id")).not.toBeInTheDocument();
  });

  it("requires investigator sign-in when hosted runtime is present", async () => {
    window.__VAUTYN_RUNTIME__ = {
      mode: "hosted",
      region: "us-east-1",
      userPoolId: "us-east-1_example",
      userPoolClientId: "exampleclientid",
      userPoolDomain:
        "https://vautyn-investigator.auth.us-east-1.amazoncognito.com",
      identityPoolId: "us-east-1:00000000-0000-0000-0000-000000000000",
      investigatorApiUrl:
        "https://investapi.execute-api.us-east-1.amazonaws.com",
    };
    render(<App />);
    expect(
      await screen.findByTestId("investigator-signin"),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("empty-start")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("option", {
        name: "Policy attach: one attributed call",
      }),
    ).not.toBeInTheDocument();
  });

  it("shows an empty start state", () => {
    render(<App />);
    expect(screen.getByTestId("empty-start")).toBeInTheDocument();
  });

  it("restores a session link after reload", async () => {
    const session = "v6275e6533ee24722955c7e185bd11a06";
    window.history.replaceState({}, "", `/?session=${session}`);
    const fetchMock = vi.fn((_input: RequestInfo | URL) =>
      jsonResponse(payload([match, span])),
    );
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    expect(await screen.findByTestId("loaded-session-id")).toHaveTextContent(
      session,
    );
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain(
      `/sessions/${session}/events`,
    );
    expect(window.location.search).toBe(`?session=${session}`);
  });

  it("loads an event from the URL and opens its validated session link", async () => {
    const user = userEvent.setup();
    const event = "ba924586-edb6-41d5-9c80-ae534cd3fe3f";
    const session = "v6275e6533ee24722955c7e185bd11a06";
    window.history.replaceState({}, "", `/?event=${event}`);
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(eventPayload()))
      .mockResolvedValueOnce(jsonResponse(payload([match, span])));
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    expect(await screen.findByTestId("loaded-event-id")).toHaveTextContent(
      event,
    );
    expect(screen.getByTestId("event-summary")).toHaveTextContent(
      "Stored policy findings",
    );
    expect(screen.getByTestId("event-summary")).toHaveTextContent("1");
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain(
      `/events/${event}/findings`,
    );
    await user.click(
      screen.getByRole("button", { name: "Open linked session" }),
    );
    expect(await screen.findByTestId("loaded-session-id")).toHaveTextContent(
      session,
    );
    expect(window.location.search).toBe(`?session=${session}`);
  });

  it("writes a submitted event selection to the URL", async () => {
    const user = userEvent.setup();
    const event = "ba924586-edb6-41d5-9c80-ae534cd3fe3f";
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(eventPayload())),
    );
    render(<App />);

    await openLookup(user);
    await user.type(screen.getByLabelText("CloudTrail event ID"), event);
    await user.click(screen.getByRole("button", { name: "Load event" }));

    expect(await screen.findByTestId("loaded-event-id")).toHaveTextContent(
      event,
    );
    expect(window.location.search).toBe(`?event=${event}`);
    expect(window.location.search).not.toContain("token");
  });

  it("renders every Case E finding revision without assigning an agent or session", async () => {
    const user = userEvent.setup();
    const event = "case-e-event-1";
    const first = storedFinding({
      finding_id: "case-e-revision-1",
      outcome: "cannot_evaluate",
      reason: "no_applicable_boundary",
      severity: null,
      boundary_applicable: false,
      boundary_version: "1",
      boundary_digest:
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      agent_id: null,
      considered_agent_id: "configured-agent-boundary",
      aws_observation: {
        account: "123456789012",
        event_id: event,
        region: "us-east-1",
        event_time: "2026-09-18T12:00:00.000000Z",
        event_source: "iam.amazonaws.com",
        source_identity: null,
        action: "iam:AttachRolePolicy",
        observed_role_name: null,
        observed_policy_arn: null,
        error_code: null,
        execution_role_arn:
          "arn:aws:iam::123456789012:role/unrelated-human-role",
      },
    });
    const second: PolicyFinding = {
      ...first,
      finding_id: "case-e-revision-2",
      boundary_version: "2",
      boundary_digest:
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      evaluated_at: "2026-09-18T12:01:00.000000Z",
    };
    window.history.replaceState({}, "", `/?event=${event}`);
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        jsonResponse(
          eventPayload({
            event_id: event,
            policy_findings: {
              status: "stored",
              findings: [first, second],
              incomplete_reason: null,
            },
            session_link: {
              status: "no_session_identity_recorded",
              message: "No session identity recorded.",
              session_id: null,
              events_path: null,
            },
          }),
        ),
      ),
    );

    render(<App />);

    const revisions = await screen.findAllByTestId("policy-finding");
    expect(revisions).toHaveLength(2);
    expect(revisions[0]).toHaveTextContent("Stored finding revision 1");
    expect(revisions[0]).toHaveTextContent("Cannot evaluate");
    expect(revisions[0]).toHaveTextContent("No operator boundary applied");
    expect(revisions[0]).toHaveTextContent("Boundary version1");
    expect(revisions[1]).toHaveTextContent("Stored finding revision 2");
    expect(revisions[1]).toHaveTextContent("Boundary version2");
    expect(screen.getAllByTestId("policy-agent-unassigned")).toHaveLength(2);
    expect(screen.queryByTestId("policy-agent-id")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Open linked session" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId("loaded-session-id")).not.toBeInTheDocument();
    expect(screen.getByTestId("event-session-link-status")).toHaveTextContent(
      "No session identity recorded.",
    );

    await user.click(
      within(revisions[0]).getByText(
        "Finding identity and AWS-observed evidence",
      ),
    );
    expect(revisions[0]).toHaveTextContent(
      "Configured boundary agentconfigured-agent-boundary",
    );
    expect(revisions[0]).toHaveTextContent("Source identityunavailable");
    expect(revisions[0]).toHaveTextContent("Observed roleunavailable");
  });

  it("writes selections to history and restores them on popstate", async () => {
    const user = userEvent.setup();
    const session = "v6275e6533ee24722955c7e185bd11a06";
    const event = "ba924586-edb6-41d5-9c80-ae534cd3fe3f";
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(payload([match, span])))
      .mockResolvedValueOnce(jsonResponse(eventPayload()));
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    await openLookup(user);
    await user.type(screen.getByLabelText("Session ID"), session);
    await user.click(screen.getByRole("button", { name: "Load session" }));
    expect(await screen.findByTestId("loaded-session-id")).toHaveTextContent(
      session,
    );
    expect(window.location.search).toBe(`?session=${session}`);

    act(() => {
      window.history.pushState({}, "", `/?event=${event}`);
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(await screen.findByTestId("loaded-event-id")).toHaveTextContent(
      event,
    );

    act(() => {
      window.history.pushState({}, "", "/");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(await screen.findByTestId("empty-start")).toBeInTheDocument();
    expect(screen.queryByTestId("event-summary")).not.toBeInTheDocument();
  });

  it("rejects conflicting selection parameters without making a request", async () => {
    window.history.replaceState({}, "", "/?session=session-1&event=event-1");
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    expect(await screen.findByTestId("error")).toHaveTextContent(
      "Use one session or event identifier",
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("states the event lookup coverage limit", () => {
    render(<App />);
    expect(
      screen.getByText(/Events processed while policy processing was disabled/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/no session identity recorded/),
    ).toBeInTheDocument();
  });

  it("renders a successful match with selected span and no download URL", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([match, span]))),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(
      await screen.findByText("Match — one tool call attributed"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("matched-span")).toHaveTextContent(
      "vautyn-attribution-deny-only",
    );
    expect(screen.getByTestId("aws-observation")).toHaveTextContent(
      "AttachRolePolicy",
    );
    expect(screen.getByTestId("score-display")).toHaveTextContent("99.93");
    expect(screen.getByTestId("exact-score")).toHaveTextContent(
      "99.9291143111111",
    );
    await openReading();
    expect(
      screen.getByText(/not probability percentages/i),
    ).toBeInTheDocument();
    expect(screen.getByTestId("agent-derived-note")).toHaveTextContent(
      /derived from agent telemetry/i,
    );
    expect(screen.getByTestId("error-code")).toHaveTextContent(
      "No error code recorded.",
    );
    expect(screen.getByTestId("aws-observation")).not.toHaveTextContent(
      "vautyn-attribution-target-tf",
    );
    expect(
      screen.getByText(/does not issue download URLs/),
    ).toBeInTheDocument();
    expect(screen.queryByText(/https?:\/\//)).not.toBeInTheDocument();
    expect(screen.queryByTestId("truncated-scan")).not.toBeInTheDocument();
    await openReading();
    expect(screen.getByTestId("outcome-explanations")).toHaveTextContent(
      "one eligible candidate met the selection rules",
    );
    expect(screen.getByTestId("live-positive-note")).toHaveTextContent(
      "Sanitized projection of the live positive-attribution session.",
    );
    expect(screen.getByTestId("policy-unavailable")).toHaveTextContent(
      "Policy findings unavailable from this response.",
    );
    expect(screen.queryByText("Within boundary")).not.toBeInTheDocument();
  });

  it("renders match with a stored within_boundary finding separately from attribution", async () => {
    const user = userEvent.setup();
    const withFindings: TimelineItem = {
      ...match,
      policy_findings: {
        status: "stored",
        incomplete_reason: null,
        findings: [storedFinding()],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([withFindings, span]))),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(
      await screen.findByText("Match — one tool call attributed"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("matched-span")).toHaveTextContent(
      "vautyn-attribution-deny-only",
    );
    expect(screen.getByTestId("policy-evaluation")).toHaveTextContent(
      "Within boundary",
    );
    expect(screen.getByTestId("policy-reason")).toHaveTextContent(
      "approved boundary tuple",
    );
    await openReading();
    expect(screen.getByTestId("policy-independence")).toHaveTextContent(
      "A match is not authorization",
    );
    expect(screen.getByTestId("score-display")).toHaveTextContent(
      "Comparison score",
    );
    expect(screen.queryByTestId("policy-severity")).not.toBeInTheDocument();
  });

  it("renders match plus violation without prevention or intent claims", async () => {
    const user = userEvent.setup();
    const violation: TimelineItem = {
      ...match,
      policy_findings: {
        status: "stored",
        incomplete_reason: null,
        findings: [
          storedFinding({
            outcome: "violation",
            reason: "unapproved_tuple",
            severity: "medium",
            agent_id: "iam-maintenance-agent",
            considered_agent_id: "iam-maintenance-agent",
          }),
        ],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([violation, span]))),
    );
    render(<App />);
    await selectDemo(user, "Outside boundary: local test");
    expect(
      await screen.findByText("Match — one tool call attributed"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("policy-evaluation")).toHaveTextContent(
      "Boundary violation",
    );
    expect(screen.getByTestId("policy-severity")).toHaveTextContent("medium");
    expect(screen.getByTestId("local-policy-note")).toHaveTextContent(
      "Local test data only",
    );
    await openReading();
    expect(screen.getByTestId("policy-independence")).toHaveTextContent(
      "not proof of malicious intent or prevention",
    );
    await openReading();
    expect(screen.getByTestId("policy-independence")).toHaveTextContent(
      "not proof of malicious intent or prevention",
    );
    expect(screen.queryByText(/blocked the call/i)).not.toBeInTheDocument();
  });

  it("renders no_match with cannot_evaluate when AWS evidence is missing", async () => {
    const user = userEvent.setup();
    const denied: TimelineItem = {
      ...match,
      event_id: "b0dbaad7-ac41-4115-afa7-33089e2871ae",
      aws_observation: {
        ...match.aws_observation,
        event_id: "b0dbaad7-ac41-4115-afa7-33089e2871ae",
        error_code: "AccessDenied",
      },
      attribution: {
        ...match.attribution,
        status: "no_match",
        finalization_reason: "candidates_not_attributed",
        matched_span_id: null,
        candidates: [
          {
            span_id: "01M27DRKHXWS5GXMPZMK8FSRST",
            total: "99.9",
            action_points: "40",
            resource_points: "40",
            temporal_points: "19.9",
            delta_seconds: "3",
            eligible: false,
            eligibility_reason: "event_resource_unavailable",
          },
        ],
      },
      unavailable: ["cloudtrail_request_parameters"],
      policy_findings: {
        status: "stored",
        incomplete_reason: null,
        findings: [
          storedFinding({
            outcome: "cannot_evaluate",
            reason: "required_aws_resource_missing",
            evidence: {
              missing: ["requestParameters"],
              unsupported: [],
              malformed: [],
            },
          }),
        ],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([denied]))),
    );
    render(<App />);
    await selectDemo(user, "Denied attach: AWS recorded no target");
    expect(await screen.findByTestId("denied-unresolved")).toBeInTheDocument();
    expect(
      screen.getByText("No match — evidence did not support attribution"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("policy-evaluation")).toHaveTextContent(
      "Cannot evaluate",
    );
    expect(screen.getByTestId("policy-reason")).toHaveTextContent(
      "did not name the role or policy",
    );
    expect(screen.getByTestId("denied-unresolved")).toHaveTextContent(
      "not a pass",
    );
    expect(screen.queryByText("Within boundary")).not.toBeInTheDocument();
  });

  it("keeps ambiguous attribution independent of a supplied policy outcome", async () => {
    const user = userEvent.setup();
    const ambiguous: TimelineItem = {
      ...match,
      attribution: {
        ...match.attribution,
        status: "ambiguous",
        finalization_reason: "ambiguous",
        matched_span_id: null,
        candidates: [
          {
            span_id: "01LOCALAMBIGSPAN00000000001",
            total: "92",
            action_points: "40",
            resource_points: "40",
            temporal_points: "12",
            delta_seconds: "2",
            eligible: true,
            eligibility_reason: null,
          },
          {
            span_id: "01LOCALAMBIGSPAN00000000002",
            total: "88",
            action_points: "40",
            resource_points: "40",
            temporal_points: "8",
            delta_seconds: "1",
            eligible: true,
            eligibility_reason: null,
          },
        ],
      },
      policy_findings: {
        status: "stored",
        incomplete_reason: null,
        findings: [storedFinding()],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([ambiguous]))),
    );
    render(<App />);
    await selectDemo(user, "Competing calls: local test");
    expect(
      await screen.findByText("Ambiguous — no winner selected"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("policy-evaluation")).toHaveTextContent(
      "Within boundary",
    );
    expect(screen.queryByTestId("matched-span")).not.toBeInTheDocument();
  });

  it("says no stored finding without implying within_boundary", async () => {
    const user = userEvent.setup();
    const none: TimelineItem = {
      ...match,
      policy_findings: {
        status: "not_evaluated",
        findings: [],
        incomplete_reason: null,
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([none, span]))),
    );
    render(<App />);
    await selectDemo(user, "Delayed telemetry: synthetic event");
    expect(await screen.findByTestId("policy-not-evaluated")).toHaveTextContent(
      "No stored policy finding",
    );
    expect(screen.getByTestId("policy-not-evaluated")).toHaveTextContent(
      "not a within-boundary result",
    );
    expect(screen.queryByText("Within boundary")).not.toBeInTheDocument();
  });

  it("warns when a policy lookup is incomplete, with or without findings", async () => {
    const user = userEvent.setup();
    const incompleteEmpty: TimelineItem = {
      ...match,
      policy_findings: {
        status: "incomplete",
        findings: [],
        incomplete_reason: "finding_query_truncated",
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([incompleteEmpty]))),
    );
    const { unmount } = render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("policy-incomplete")).toHaveTextContent(
      "partial",
    );
    expect(
      screen.queryByTestId("policy-not-evaluated"),
    ).not.toBeInTheDocument();
    unmount();

    const incompletePartial: TimelineItem = {
      ...match,
      policy_findings: {
        status: "incomplete",
        findings: [storedFinding()],
        incomplete_reason: "finding_query_truncated",
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([incompletePartial]))),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("policy-incomplete")).toBeInTheDocument();
    expect(screen.getByTestId("policy-evaluation")).toHaveTextContent(
      "Within boundary",
    );
  });

  it("preserves multiple policy revisions in API order", async () => {
    const user = userEvent.setup();
    const first = storedFinding({
      finding_id: "rev-1",
      boundary_version: "1",
      boundary_digest:
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    });
    const second = storedFinding({
      finding_id: "rev-2",
      boundary_version: "2",
      boundary_digest:
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      evaluated_at: "2026-09-16T12:01:00.000000Z",
    });
    const revisions: TimelineItem = {
      ...match,
      policy_findings: {
        status: "stored",
        incomplete_reason: null,
        findings: [first, second],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([revisions]))),
    );
    render(<App />);
    await selectDemo(user, "Boundary revisions: local test");
    const findings = await screen.findAllByTestId("policy-finding");
    expect(findings).toHaveLength(2);
    expect(findings[0]).toHaveTextContent("Boundary version");
    expect(findings[0]).toHaveTextContent("1");
    expect(findings[1]).toHaveTextContent("2");
    expect(screen.getByTestId("local-policy-note")).toHaveTextContent(
      "Local test data only",
    );
  });

  it("rejects unknown policy status and never treats an unknown outcome as favorable", async () => {
    const user = userEvent.setup();
    const unknown: TimelineItem = {
      ...match,
      policy_findings: {
        status: "latest_ok",
        incomplete_reason: null,
        findings: [storedFinding({ outcome: "cleared" })],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([unknown]))),
    );
    const { unmount } = render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("error")).toHaveTextContent(
      "This record could not be displayed safely (invalid response)",
    );
    expect(screen.queryByTestId("verdict-line")).not.toBeInTheDocument();
    expect(screen.queryByText("Within boundary")).not.toBeInTheDocument();
    unmount();
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        jsonResponse(
          payload([
            {
              ...unknown,
              policy_findings: {
                ...unknown.policy_findings!,
                status: "stored",
              },
            },
          ]),
        ),
      ),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    await screen.findByTestId("unknown-policy-outcome");
    expect(screen.getByTestId("unknown-policy-outcome")).toHaveTextContent(
      "cleared",
    );
    expect(screen.getByText("Unknown policy outcome")).toBeInTheDocument();
    expect(screen.queryByText("Within boundary")).not.toBeInTheDocument();
  });

  it("opens finding details to inspect stored evidence", async () => {
    const user = userEvent.setup();
    const withFindings: TimelineItem = {
      ...match,
      policy_findings: {
        status: "stored",
        incomplete_reason: null,
        findings: [storedFinding()],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([withFindings]))),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    const summary = await screen.findByText(
      "Finding identity and AWS-observed evidence",
    );
    expect(summary.tagName).toBe("SUMMARY");
    await user.click(summary);
    expect(screen.getByText(/Full boundary digest/)).toBeVisible();
  });

  it("renders denied no_match, unavailable requestParameters, and unresolved banner", async () => {
    const user = userEvent.setup();
    const denied: TimelineItem = {
      ...match,
      event_id: "b0dbaad7-ac41-4115-afa7-33089e2871ae",
      aws_observation: {
        ...match.aws_observation,
        event_id: "b0dbaad7-ac41-4115-afa7-33089e2871ae",
        error_code: "AccessDenied",
      },
      attribution: {
        ...match.attribution,
        status: "no_match",
        finalization_reason: "candidates_not_attributed",
        matched_span_id: null,
        candidates: [
          {
            span_id: "01M27DRKHXWS5GXMPZMK8FSRST",
            total: "99.9",
            action_points: "40",
            resource_points: "40",
            temporal_points: "19.9",
            delta_seconds: "3",
            eligible: false,
            eligibility_reason: "event_resource_unavailable",
          },
        ],
      },
      unavailable: ["cloudtrail_request_parameters"],
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([denied]))),
    );
    render(<App />);
    await selectDemo(user, "Denied attach: AWS recorded no target");
    expect(await screen.findByTestId("denied-unresolved")).toBeInTheDocument();
    expect(
      screen.getByText("No match — evidence did not support attribution"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("unavailable")).toHaveTextContent(
      "cloudtrail_request_parameters",
    );
    expect(screen.getByTestId("candidates")).toHaveTextContent(
      "event_resource_unavailable",
    );
    expect(screen.queryByTestId("matched-span")).not.toBeInTheDocument();
  });

  it("labels delayed receive_count as diagnostic", async () => {
    const user = userEvent.setup();
    const delayed: TimelineItem = {
      ...match,
      receive_count: {
        value: "2",
        meaning: "diagnostic_metadata",
        retry_history_inferred: false,
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([delayed, span]))),
    );
    render(<App />);
    await selectDemo(user, "Delayed telemetry: synthetic event");
    await openReading();
    expect(await screen.findByText(/diagnostic metadata/)).toBeInTheDocument();
    expect(screen.queryByText(/retry 1/i)).not.toBeInTheDocument();
  });

  it("labels a loaded live ambiguous session without the local-fixture banner", async () => {
    const user = userEvent.setup();
    const liveSession = "vcompetingcalltest000000000000001";
    const ambiguous: TimelineItem = {
      ...match,
      session_id: liveSession,
      attribution: {
        ...match.attribution,
        status: "ambiguous",
        finalization_reason: "ambiguous",
        matched_span_id: null,
        candidates: [
          {
            span_id: "01COMPETINGSPAN00000000000001",
            total: "99.98",
            action_points: "40",
            resource_points: "40",
            temporal_points: "19.98",
            delta_seconds: "1",
            eligible: true,
            eligibility_reason: null,
          },
          {
            span_id: "01COMPETINGSPAN00000000000002",
            total: "99.93",
            action_points: "40",
            resource_points: "40",
            temporal_points: "19.93",
            delta_seconds: "3",
            eligible: true,
            eligibility_reason: null,
          },
        ],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        jsonResponse(payload([ambiguous], { session_id: liveSession })),
      ),
    );
    render(<App />);
    await openLookup(user);
    await user.type(screen.getByLabelText("Session ID"), liveSession);
    await user.click(screen.getByRole("button", { name: "Load session" }));
    expect(
      await screen.findByText("Ambiguous — no winner selected"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("candidates")).toHaveTextContent(
      "01COMPETINGSPAN00000000000001",
    );
    expect(screen.getByTestId("candidates")).toHaveTextContent(
      "01COMPETINGSPAN00000000000002",
    );
    expect(screen.queryByTestId("matched-span")).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("local-ambiguity-note"),
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId("denied-unresolved")).not.toBeInTheDocument();
  });

  it("renders local ambiguity without selecting a winner", async () => {
    const user = userEvent.setup();
    const ambiguous: TimelineItem = {
      ...match,
      attribution: {
        ...match.attribution,
        status: "ambiguous",
        finalization_reason: "ambiguous",
        matched_span_id: null,
        candidates: [
          {
            span_id: "01LOCALAMBIGSPAN00000000001",
            total: "92",
            action_points: "40",
            resource_points: "40",
            temporal_points: "12",
            delta_seconds: "2",
            eligible: true,
            eligibility_reason: null,
          },
          {
            span_id: "01LOCALAMBIGSPAN00000000002",
            total: "88",
            action_points: "40",
            resource_points: "40",
            temporal_points: "8",
            delta_seconds: "1",
            eligible: true,
            eligibility_reason: null,
          },
        ],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([ambiguous]))),
    );
    render(<App />);
    await selectDemo(user, "Competing calls: local test");
    expect(
      await screen.findByTestId("local-ambiguity-note"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Ambiguous — no winner selected"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("candidates")).toHaveTextContent(
      "01LOCALAMBIGSPAN00000000002",
    );
    expect(screen.queryByTestId("matched-span")).not.toBeInTheDocument();
  });

  it("shows loading and 404 errors", async () => {
    const user = userEvent.setup();
    let resolveFetch: ((value: Response) => void) | undefined;
    vi.stubGlobal(
      "fetch",
      vi.fn(
        () =>
          new Promise<Response>((resolve) => {
            resolveFetch = resolve;
          }),
      ),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(screen.getByTestId("loading")).toBeInTheDocument();
    resolveFetch?.(
      new Response("{}", {
        status: 404,
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(await screen.findByTestId("error")).toHaveTextContent(
      "Session not found in this account.",
    );
  });

  it("shows pending processing without implying a terminal no_match", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        jsonResponse(payload([span], { processing_status: "pending" })),
      ),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("pending")).toBeInTheDocument();
    expect(
      screen.queryByText("No match — evidence did not support attribution"),
    ).not.toBeInTheDocument();
  });

  it("paginates with load more", async () => {
    const user = userEvent.setup();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(payload([span], { next_cursor: "abc" })),
      )
      .mockResolvedValueOnce(
        jsonResponse(payload([match], { next_cursor: null })),
      );
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("span-card")).toBeInTheDocument();
    await user.click(screen.getByTestId("load-more"));
    await waitFor(() => {
      expect(screen.getByTestId("correlation-card")).toBeInTheDocument();
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("paginates the loaded session after the input changes", async () => {
    const user = userEvent.setup();
    const positive = "v6275e6533ee24722955c7e185bd11a06";
    const denied = "v3e7e83aec4da47cc8f7856f3f961628d";
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(payload([span], { next_cursor: "abc" })),
      )
      .mockResolvedValueOnce(
        jsonResponse(payload([match], { next_cursor: null })),
      );
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("span-card")).toBeInTheDocument();
    await openLookup(user);
    const input = screen.getByLabelText("Session ID");
    await user.clear(input);
    await user.type(input, denied);
    await user.click(screen.getByTestId("load-more"));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });
    const loadMoreUrl = String(fetchMock.mock.calls[1]?.[0]);
    expect(loadMoreUrl).toContain(positive);
    expect(loadMoreUrl).not.toContain(denied);
  });

  it("ignores a stale response after the selected session changes", async () => {
    const user = userEvent.setup();
    let resolvePositive: ((value: Response) => void) | undefined;
    let resolveDenied: ((value: Response) => void) | undefined;
    const deniedItem: TimelineItem = {
      ...match,
      event_id: "b0dbaad7-ac41-4115-afa7-33089e2871ae",
      attribution: {
        ...match.attribution,
        status: "no_match",
        finalization_reason: "candidates_not_attributed",
        matched_span_id: null,
        candidates: [
          {
            span_id: "01M27DRKHXWS5GXMPZMK8FSRST",
            total: "99.9",
            action_points: "40",
            resource_points: "40",
            temporal_points: "19.9",
            delta_seconds: "3",
            eligible: false,
            eligibility_reason: "event_resource_unavailable",
          },
        ],
      },
      unavailable: ["cloudtrail_request_parameters"],
    };
    const fetchMock = vi.fn((url: string) => {
      if (String(url).includes("v3e7e83aec4da47cc8f7856f3f961628d")) {
        return new Promise<Response>((resolve) => {
          resolveDenied = resolve;
        });
      }
      return new Promise<Response>((resolve) => {
        resolvePositive = resolve;
      });
    });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    await selectDemo(user, "Denied attach: AWS recorded no target");
    resolveDenied?.(
      await jsonResponse(
        payload([deniedItem], {
          session_id: "v3e7e83aec4da47cc8f7856f3f961628d",
        }),
      ),
    );
    expect(await screen.findByTestId("denied-unresolved")).toBeInTheDocument();
    expect(
      screen.getByText("No match — evidence did not support attribution"),
    ).toBeInTheDocument();
    resolvePositive?.(await jsonResponse(payload([match, span])));
    await waitFor(() => {
      expect(screen.getByTestId("denied-unresolved")).toBeInTheDocument();
    });
    expect(
      screen.queryByText("Match — one tool call attributed"),
    ).not.toBeInTheDocument();
  });

  it("keeps the denied banner on the loaded session after the input changes", async () => {
    const user = userEvent.setup();
    const deniedItem: TimelineItem = {
      ...match,
      event_id: "b0dbaad7-ac41-4115-afa7-33089e2871ae",
      attribution: {
        ...match.attribution,
        status: "no_match",
        finalization_reason: "candidates_not_attributed",
        matched_span_id: null,
        candidates: match.attribution.candidates.map((candidate) => ({
          ...candidate,
          eligible: false,
          eligibility_reason: "event_resource_unavailable",
        })),
      },
      unavailable: ["cloudtrail_request_parameters"],
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        jsonResponse(
          payload([deniedItem], {
            session_id: "v3e7e83aec4da47cc8f7856f3f961628d",
          }),
        ),
      ),
    );
    render(<App />);
    await selectDemo(user, "Denied attach: AWS recorded no target");
    expect(await screen.findByTestId("denied-unresolved")).toBeInTheDocument();
    await openLookup(user);
    await user.clear(screen.getByLabelText("Session ID"));
    await openLookup(user);
    await user.type(
      screen.getByLabelText("Session ID"),
      "vtypedbutnotloaded000000000000001",
    );
    expect(screen.getByTestId("denied-unresolved")).toBeInTheDocument();
    expect(
      screen.getByText("No match — evidence did not support attribution"),
    ).toBeInTheDocument();
  });

  it("shows a prominent incomplete-timeline warning when the scan is truncated", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([span], { truncated_scan: true }))),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    const warning = await screen.findByTestId("truncated-scan");
    expect(warning).toHaveTextContent("Incomplete timeline");
    expect(warning).toHaveTextContent("partial");
    expect(screen.queryByText(/complete session history/i)).toBeInTheDocument();
    expect(screen.getByTestId("overview-partial")).toHaveTextContent(
      "Partial overview",
    );
  });

  it("labels a remaining page as a partial overview", async () => {
    const user = userEvent.setup();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([span], { next_cursor: "abc" }))),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("overview-partial")).toHaveTextContent(
      "loaded records only",
    );
    expect(screen.getByTestId("overview-partial")).toHaveTextContent(
      "not a session-level verdict",
    );
  });

  it("does not treat every no_match as missing AWS evidence", async () => {
    const user = userEvent.setup();
    const none: TimelineItem = {
      ...match,
      attribution: {
        ...match.attribution,
        status: "no_match",
        finalization_reason: "no_candidates",
        matched_span_id: null,
        candidates: [],
      },
      unavailable: [],
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([none]))),
    );
    render(<App />);
    await openLookup(user);
    await user.type(
      screen.getByLabelText("Session ID"),
      "vlookupnocandidates0000000000001",
    );
    await user.click(screen.getByRole("button", { name: "Load session" }));
    expect(await screen.findByTestId("no-match-notes")).toHaveTextContent(
      "No candidate",
    );
    expect(screen.getByTestId("no-match-notes")).not.toHaveTextContent(
      "Independent AWS evidence was missing",
    );
    await openReading();
    expect(screen.getByTestId("outcome-explanations")).toHaveTextContent(
      "available evidence did not support attribution",
    );
  });

  it("shows AWS role or policy only when those fields are in the API data", async () => {
    const user = userEvent.setup();
    const withAwsRole: TimelineItem = {
      ...match,
      aws_observation: {
        ...match.aws_observation,
        role_name: "vautyn-attribution-target-tf",
        policy_arn:
          "arn:aws:iam::123456789012:policy/vautyn-attribution-deny-only",
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([withAwsRole, span]))),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("aws-observation")).toHaveTextContent(
      "AWS role",
    );
    expect(screen.getByTestId("aws-observation")).toHaveTextContent(
      "vautyn-attribution-target-tf",
    );
  });

  it("labels live ambiguity separately from local test data and keeps details expandable", async () => {
    const user = userEvent.setup();
    const liveAmbiguous: TimelineItem = {
      ...match,
      session_id: LIVE_AMBIGUOUS_SESSION_ID,
      event_id: "ad23ab3b-b82b-4869-9db7-74d6500f0836",
      attribution: {
        ...match.attribution,
        status: "ambiguous",
        finalization_reason: "ambiguous",
        matched_span_id: null,
        candidates: [
          {
            span_id: "01M2A5V15GSHN1W6X5W36DXY23",
            total: "99.98688528888889",
            action_points: "40",
            resource_points: "40",
            temporal_points: "19.98688528888889",
            delta_seconds: "0.590162",
            eligible: true,
            eligibility_reason: null,
          },
          {
            span_id: "01M2A5V15GSHN1W6X5W36DXY22",
            total: "99.91559664444445",
            action_points: "40",
            resource_points: "40",
            temporal_points: "19.915596644444445",
            delta_seconds: "3.798151",
            eligible: true,
            eligibility_reason: null,
          },
        ],
      },
    };
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(
          payload([liveAmbiguous], { session_id: LIVE_AMBIGUOUS_SESSION_ID }),
        ),
      )
      .mockResolvedValueOnce(jsonResponse(payload([match, span])));
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await selectDemo(user, "Competing attaches: no unique call");
    expect(
      await screen.findByTestId("live-ambiguity-note"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("record-source-label")).toHaveTextContent(
      "Sanitized projection of the live competing-call session",
    );
    expect(screen.getByTestId("live-ambiguity-note")).toHaveTextContent(
      "Sanitized projection of the live competing-call session",
    );
    expect(
      screen.queryByTestId("local-ambiguity-note"),
    ).not.toBeInTheDocument();
    expect(
      screen.getByText("Ambiguous — no winner selected"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("candidates")).toHaveTextContent(
      "No winner is selected",
    );
    expect(screen.getAllByTestId("score-display")[0]).toHaveTextContent(
      "99.99",
    );
    expect(screen.getAllByTestId("exact-score")[0]).toHaveTextContent(
      "99.98688528888889",
    );
    expect(
      screen.getByText("Attribution technical details"),
    ).toBeInTheDocument();
    await selectDemo(user, "Policy attach: one attributed call");
    expect(
      await screen.findByText("Match — one tool call attributed"),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("live-ambiguity-note")).not.toBeInTheDocument();
    expect(screen.getByTestId("live-positive-note")).toBeInTheDocument();
  });

  it("keeps arbitrary session lookup working without a demo banner", async () => {
    const user = userEvent.setup();
    const other = "varbitrarylookup00000000000000001";
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([match, span], { session_id: other }))),
    );
    render(<App />);
    await openLookup(user);
    await user.type(screen.getByLabelText("Session ID"), other);
    await user.click(screen.getByRole("button", { name: "Load session" }));
    expect(
      await screen.findByText("Match — one tool call attributed"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("loaded-session-id")).toHaveTextContent(other);
    expect(screen.getByTestId("record-source-label")).toHaveTextContent(
      "Arbitrary session lookup",
    );
    expect(screen.queryByTestId("live-ambiguity-note")).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("local-ambiguity-note"),
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId("denied-unresolved")).not.toBeInTheDocument();
  });

  it("labels hosted DynamoDB sessions as live evidence, not sanitized fixtures", async () => {
    const user = userEvent.setup();
    window.__VAUTYN_RUNTIME__ = {
      mode: "hosted",
      region: "us-east-1",
      userPoolId: "us-east-1_example",
      userPoolClientId: "exampleclientid",
      userPoolDomain:
        "https://vautyn-investigator.auth.us-east-1.amazoncognito.com",
      identityPoolId: "us-east-1:00000000-0000-0000-0000-000000000000",
      investigatorApiUrl:
        "https://investapi.execute-api.us-east-1.amazonaws.com",
    };
    sessionStorage.setItem(
      "vautyn.investigator.tokens",
      JSON.stringify({
        idToken: "id",
        accessToken: "access",
      }),
    );
    sessionStorage.setItem(
      "vautyn.investigator.temp",
      JSON.stringify({
        accessKeyId: "EXAMPLE_TEST_KEY",
        secretAccessKey: "test-secret",
        sessionToken: "test-token",
        expiration: new Date(Date.now() + 3_600_000).toISOString(),
      }),
    );
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([match, span]))),
    );
    render(<App />);
    await screen.findByLabelText("Example session");
    await selectDemo(user, "Policy attach: one attributed call");
    expect(await screen.findByTestId("record-source-label")).toHaveTextContent(
      "Live positive-attribution session from the demonstration account.",
    );
    expect(screen.getByTestId("live-positive-note")).toHaveTextContent(
      "Live positive-attribution session from the demonstration account.",
    );
    expect(screen.queryByText(/Sanitized projection/i)).not.toBeInTheDocument();
    expect(screen.getByText(/existing stored records/i)).toBeInTheDocument();
    expect(
      screen.queryByRole("option", { name: "Outside boundary: local test" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("option", {
        name: "Delayed telemetry: synthetic event",
      }),
    ).not.toBeInTheDocument();
    const recordedSession = "va37485d653394d59ad812e2052ce748e";
    vi.mocked(fetch).mockImplementation(() =>
      jsonResponse(payload([], { session_id: recordedSession })),
    );
    await selectDemo(user, "Policy attach: outside boundary");
    expect(await screen.findByTestId("loaded-session-id")).toHaveTextContent(
      recordedSession,
    );
    expect(screen.getByTestId("acceptance-provenance")).toHaveTextContent(
      "preserved-event worker replay",
    );
    expect(screen.getByTestId("acceptance-provenance")).toHaveTextContent(
      "Historical context only",
    );
    const request = vi.mocked(fetch).mock.calls.at(-1)?.[0] as Request;
    expect(request.url).toContain(recordedSession);
    expect(
      screen.queryByText("Match — one tool call attributed"),
    ).not.toBeInTheDocument();
    sessionStorage.clear();
  });
});

describe("S3 attribution", () => {
  it.each(["AccessDenied", "NoSuchBucket"])(
    "shows %s beside an S3 match without claiming mutation",
    async (errorCode) => {
      const user = userEvent.setup();
      const digest = "a".repeat(64);
      const s3Span: TimelineItem = {
        ...span,
        tool_name: "aws_s3_put_bucket_policy",
        collector_owned: {
          ...span.collector_owned,
          canonical_service: "s3",
          canonical_action: "PutBucketPolicy",
          primary_resource: "arn:aws:s3:::synthetic-bucket",
          policy_arn: null,
          bucket_policy_sha256: digest,
        },
      };
      const s3Match: TimelineItem = {
        ...match,
        aws_observation: {
          ...match.aws_observation,
          event_name: "PutBucketPolicy",
          event_source: "s3.amazonaws.com",
          error_code: errorCode,
          bucket_name: "synthetic-bucket",
          bucket_policy_sha256: digest,
        },
      };
      vi.stubGlobal(
        "fetch",
        vi.fn(() => jsonResponse(payload([s3Match, s3Span]))),
      );
      render(<App />);
      await selectDemo(user, "Policy attach: one attributed call");
      expect(
        await screen.findByText("Match — one tool call attributed"),
      ).toBeInTheDocument();
      expect(screen.getByTestId("aws-observation")).toHaveTextContent(
        errorCode,
      );
      expect(screen.getByTestId("aws-observation")).toHaveTextContent(
        "synthetic-bucket",
      );
      expect(screen.getByTestId("aws-observation")).toHaveTextContent(digest);
      expect(screen.getByTestId("span-card")).toHaveTextContent("Bucket");
      expect(screen.getByTestId("span-card")).toHaveTextContent(digest);
      await openReading();
      expect(screen.getByTestId("bucket-change-caveat")).toHaveTextContent(
        "A match does not mean the bucket changed.",
      );
    },
  );

  it("shows unsupported attribution even without candidates", async () => {
    const user = userEvent.setup();
    const unsupported: TimelineItem = {
      ...match,
      attribution: {
        ...match.attribution,
        status: "no_match",
        finalization_reason: "unsupported_action",
        candidates: [],
        candidate_count_recorded: "0",
        matched_span_id: null,
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(() => jsonResponse(payload([unsupported]))),
    );
    render(<App />);
    await selectDemo(user, "Policy attach: one attributed call");
    expect(
      await screen.findByText("Unsupported action — attribution unavailable"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("attribution-explanation")).toHaveTextContent(
      "This AWS action is unsupported for attribution.",
    );
    expect(
      screen.queryByTestId("matched-relationship"),
    ).not.toBeInTheDocument();
  });
});
