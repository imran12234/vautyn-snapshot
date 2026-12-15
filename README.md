# Vautyn

Vautyn correlates telemetry submitted by an instrumented AI agent with independently recorded AWS CloudTrail events. It helps an investigator see which observed tool call may correspond to an AWS action and what evidence supports that attribution. Vautyn records and explains observed activity; it does not prevent actions or establish an agent’s intent.

## How it works

The SDK assigns a session identity and captures tool-call spans. The collector validates and stores those spans and their evidence. CloudTrail events enter the correlation worker through EventBridge and SQS, where independently sourced AWS fields are compared with eligible spans. The investigator API and web UI show the event, candidate spans, evidence, attribution outcome, and policy finding when available.

Attribution (`match`, `ambiguous`, or `no_match`) and policy evaluation (`within_boundary`, `violation`, or `cannot_evaluate`) are separate outcomes. Ambiguity never selects a winner, and missing AWS evidence cannot be supplied by agent telemetry.

## Supported actions

Vautyn supports attribution for **`iam:AttachRolePolicy`** and
**`s3:PutBucketPolicy`**. Policy evaluation currently covers only
`iam:AttachRolePolicy`; `s3:PutBucketPolicy` produces
`cannot_evaluate / unsupported_action`. The SDK rejects unknown tools, and the
worker records an explicit unsupported result for unmapped AWS actions. The
frozen v2 scenarios cover unsupported `DeleteBucketPolicy` activity; that
action is not supported.

## Quickstart

The [agent integration quickstart](docs/quickstart.md) documents the live
integration path and its operator prerequisites. Live AWS actions require an
approved deployment and a separately reviewed activation plan. For the local
v1/v2 scenario walkthrough and the source-labeled evidence guide, see the
[demo walkthrough](docs/demo-walkthrough.md).

## Limits

Vautyn reports attribution of recorded activity. A `match` does not prove
intent, authorization, or that an S3 bucket changed; `ambiguous` names no
winner; and `no_match` may reflect missing or delayed telemetry or AWS
evidence. Absence of a finding is not a `no_match`. Policy findings are
available only for events processed while policy processing is enabled, so
earlier events may not be discoverable by event ID. The original denied IAM
Scenario 1 match remains unmet; see the [D5 scope decision](docs/release-scope-decisions.md).
The SDK’s assumed-role credentials do not refresh automatically. See the
quickstart and [operations guide](docs/operations.md) for current limits and
shutdown procedures.

## Development and project docs

- [Release plan](docs/release-plan.md) — current scope, decisions, and release gates.
- [Operations](docs/operations.md) — deployment operation, processing controls, and teardown.
- [Demo walkthrough](docs/demo-walkthrough.md) — local synthetic scenarios and separate evidence records.
- [Release scope decisions](docs/release-scope-decisions.md) — D5 and remaining Alpha closeout qualifications.
- [Collector deployment](docs/collector-deployment.md) — collector packaging and ingress.
- [Architecture and acceptance notes](docs/milestone3.md) — investigator workflow and earlier milestone records.
- [Historical README and status record](docs/HISTORY.md) — preserved prior README content; dated status there is historical.

Run the local suites with `.venv/bin/python -m pytest -q` and `npm --prefix web test`. The ordinary web build `npm --prefix web run build` writes `web/dist` independently of Terraform. Before deploying the investigator UI, run `npm --prefix web run build:investigator`; Terraform uploads only `build/frontend/investigator-deploy`. The landing page stays on Vercel. The owner must review and authorize any resulting Terraform plan. Read [AGENTS.md](AGENTS.md) before changing the system. Do not run live AWS harnesses or infrastructure changes without the owner’s specific approval.
