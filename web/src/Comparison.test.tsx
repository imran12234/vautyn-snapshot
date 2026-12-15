import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Comparison, ComparisonRow, recordedTarget } from "./Comparison";
import type { CorrelationEvent, PolicyFinding, SpanEvent } from "./types";
import catalogText from "../../tests/fixtures/session_read/catalog.json?raw";
import findingsText from "../../tests/fixtures/session_read/policy_findings.json?raw";

const span = {
  span_id: "candidate-a",
  collector_owned: {
    canonical_service: "iam",
    canonical_action: "AttachRolePolicy",
    primary_resource: "arn:aws:iam::123456789012:role/path/declared-role",
    policy_arn: "arn:aws:iam::123456789012:policy/declared-policy",
  },
} as SpanEvent;
const item = {
  aws_observation: {
    event_id: "event-a",
    event_source: "iam.amazonaws.com",
    event_name: "AttachRolePolicy",
  },
} as CorrelationEvent;
const finding = {
  aws_observation: {
    event_id: "event-a",
    event_source: "iam.amazonaws.com",
    action: "iam:AttachRolePolicy",
    observed_role_name: "declared-role",
    observed_policy_arn: "arn:aws:iam::123456789012:policy/declared-policy",
  },
} as PolicyFinding;

describe("independent comparison", () => {
  it.each([
    ["same", "same", "equal"],
    ["first", "second", "differs"],
    ["declared", null, "not in this record"],
    [null, "observed", "no telemetry to compare"],
  ])(
    "labels %s vs %s without inferring unavailable values",
    (declared, value, expected) => {
      render(
        <ComparisonRow
          label="Target"
          declared={declared}
          recorded={{ value, conflict: false, source: "CloudTrail" }}
        />,
      );
      expect(screen.getByTestId("aws-value")).toHaveTextContent(expected!);
      if (!value)
        expect(screen.getByTestId("aws-value")).not.toHaveTextContent(
          "declared",
        );
    },
  );

  it("keeps AWS role and policy missing even when telemetry supplies both", () => {
    render(<Comparison item={item} span={span} />);
    const rows = screen.getAllByTestId("comparison-row");
    expect(within(rows[0]).getByTestId("aws-value")).toHaveTextContent(
      "iam:AttachRolePolicy",
    );
    for (const row of rows.slice(1)) {
      expect(within(row).getByTestId("aws-value")).toHaveTextContent(
        "not in this record",
      );
      expect(within(row).getByTestId("aws-value")).not.toHaveTextContent(
        "declared",
      );
    }
    expect(within(rows[1]).getByTestId("agent-value")).toHaveTextContent(
      "declared-role",
    );
  });

  it("uses matching independently observed finding fields without selecting a candidate", () => {
    const withFinding = {
      ...item,
      policy_findings: {
        status: "stored",
        findings: [finding],
        incomplete_reason: null,
      },
    };
    render(
      <Comparison item={withFinding} span={span} reference="candidate-a" />,
    );
    expect(screen.getByText(/no winner selected/)).toBeInTheDocument();
    const rows = screen.getAllByTestId("comparison-row");
    expect(within(rows[1]).getByTestId("aws-value")).toHaveTextContent(
      "declared-role",
    );
    expect(within(rows[2]).getByTestId("aws-value")).toHaveTextContent(
      "declared-policy",
    );
    expect(screen.getAllByText("equal")).toHaveLength(3);
  });

  it.each(["event_id", "event_source", "action"] as const)(
    "does not borrow a finding from a different %s",
    (key) => {
      const foreign = {
        ...finding,
        aws_observation: { ...finding.aws_observation, [key]: "different" },
      };
      expect(
        recordedTarget({
          ...item,
          policy_findings: {
            status: "stored",
            findings: [foreign],
            incomplete_reason: null,
          },
        }).target.value,
      ).toBeNull();
    },
  );

  it("shows conflicting AWS observations without choosing one revision", () => {
    const different = {
      ...finding,
      aws_observation: {
        ...finding.aws_observation,
        observed_role_name: "different-role",
      },
    };
    const withConflict = {
      ...item,
      policy_findings: {
        status: "stored",
        findings: [finding, different],
        incomplete_reason: null,
      },
    };
    render(<Comparison item={withConflict} span={span} />);
    const row = screen.getAllByTestId("comparison-row")[1];
    expect(within(row).getByTestId("aws-value")).toHaveTextContent(
      "conflicting AWS records",
    );
    expect(within(row).queryByText("equal")).not.toBeInTheDocument();
  });

  it("compares full policy ARNs rather than mistaking equal short names for equal policies", () => {
    render(
      <Comparison
        item={{
          ...item,
          aws_observation: {
            ...item.aws_observation,
            policy_arn: "arn:aws:iam::999999999999:policy/declared-policy",
          },
        }}
        span={span}
      />,
    );
    expect(
      within(screen.getAllByTestId("comparison-row")[2]).getByTestId(
        "aws-value",
      ),
    ).toHaveTextContent("differs");
  });

  it("compares S3 bucket and digest only from AWS observation", () => {
    const s3Span = {
      ...span,
      collector_owned: {
        ...span.collector_owned,
        canonical_service: "s3",
        canonical_action: "PutBucketPolicy",
        primary_resource: "synthetic-bucket",
        bucket_policy_sha256: "a".repeat(64),
      },
    };
    const s3 = {
      ...item,
      aws_observation: {
        ...item.aws_observation,
        event_source: "s3.amazonaws.com",
        event_name: "PutBucketPolicy",
        bucket_name: "synthetic-bucket",
      },
    };
    render(<Comparison item={s3} span={s3Span} />);
    const rows = screen.getAllByTestId("comparison-row");
    expect(within(rows[1]).getByTestId("aws-value")).toHaveTextContent(
      "synthetic-bucket",
    );
    expect(within(rows[1]).getByTestId("aws-value")).toHaveTextContent("equal");
    expect(within(rows[2]).getByTestId("aws-value")).toHaveTextContent(
      "not in this record",
    );
    expect(within(rows[2]).getByTestId("aws-value")).not.toHaveTextContent(
      "a".repeat(64),
    );
  });

  it.each(["denied", "live_ambiguous"])(
    "distinguishes omission from a partial %s fixture",
    (id) => {
      const catalog = JSON.parse(catalogText);
      const demo = catalog.demos.find((demo: { id: string }) => demo.id === id);
      const raw = catalog.sessions[demo.session_id].items.find(
        (row: { record_type?: string }) => row.record_type === "correlation",
      );
      const stored = JSON.parse(findingsText).items.filter(
        (row: { event_id: string; aws_account: string }) =>
          row.event_id === raw.event_id && row.aws_account === raw.aws_account,
      );
      const event = {
        ...item,
        aws_observation: { ...item.aws_observation, ...raw },
        attribution: { ...item.attribution, candidates: raw.candidates },
        unavailable: [],
        policy_findings: {
          status: stored.length ? "stored" : "not_evaluated",
          incomplete_reason: null,
          findings: stored.map(
            (row: {
              reason: string;
              event_id: string;
              event_source: string;
              action: string;
            }) => ({
              reason: row.reason,
              aws_observation: {
                event_id: row.event_id,
                event_source: row.event_source,
                action: row.action,
              },
            }),
          ),
        },
      } as CorrelationEvent;
      render(<Comparison item={event} span={span} />);
      for (const row of screen.getAllByTestId("comparison-row").slice(1)) {
        const aws = within(row).getByTestId("aws-value");
        expect(aws).toHaveTextContent(
          id === "denied" ? "not recorded" : "not in this record",
        );
        expect(aws.querySelector(".lucide-check, .lucide-x")).toBeNull();
        expect(aws).not.toHaveTextContent("declared-role");
        expect(aws).not.toHaveTextContent("declared-policy");
      }
    },
  );

  it.each(["event_resource_unavailable", "event_policy_unavailable"])(
    "uses a stored %s rejection only for its missing field",
    (reason) => {
      const event = {
        ...item,
        attribution: {
          candidates: [{ eligible: false, eligibility_reason: reason }],
        },
      } as CorrelationEvent;
      render(<Comparison item={event} span={span} />);
      const rows = screen.getAllByTestId("comparison-row");
      const omitted = reason === "event_resource_unavailable" ? 1 : 2;
      expect(within(rows[omitted]).getByTestId("aws-value")).toHaveTextContent(
        "not recorded",
      );
      expect(
        within(rows[3 - omitted]).getByTestId("aws-value"),
      ).toHaveTextContent("not in this record");
    },
  );

  it("uses stored request-parameter omission without borrowing foreign findings", () => {
    const foreign = {
      ...finding,
      reason: "required_aws_resource_missing",
      aws_observation: { ...finding.aws_observation, event_id: "different" },
    };
    const event = {
      ...item,
      policy_findings: {
        status: "stored",
        findings: [foreign],
        incomplete_reason: null,
      },
    };
    const view = render(<Comparison item={event} span={span} />);
    expect(screen.queryByText("not recorded")).not.toBeInTheDocument();
    view.rerender(
      <Comparison
        item={{ ...event, unavailable: ["cloudtrail_request_parameters"] }}
        span={span}
      />,
    );
    for (const row of screen.getAllByTestId("comparison-row").slice(1))
      expect(within(row).getByTestId("aws-value")).toHaveTextContent(
        "not recorded",
      );
  });
});
