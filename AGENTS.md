# Vautyn — instructions for coding agents

Shared by every agent working in this repository (Claude Code reads it via
`CLAUDE.md`; Codex reads this file directly). Keep it short. Update it when a
rule changes; do not create parallel instruction files.

## What Vautyn is

Vautyn correlates AI-agent tool-call telemetry with independently recorded AWS
CloudTrail events. It attributes observed activity; it does not prevent
actions or prove intent. Supported actions:
iam:AttachRolePolicy (attribution + policy evaluation) and
s3:PutBucketPolicy (attribution only).

Flow: SDK (`sdk.py`, `transport.py`) → collector (`api.py`, `ingest.py`,
`evidence.py`, `spans.py`) → S3 evidence + DynamoDB → EventBridge → SQS →
worker (`worker.py`, `process.py`, `correlate.py`, `score.py`, `record.py`,
plus policy: `policy_process.py`, `evaluate.py`, `boundary.py`,
`policy_finding*.py`) → investigator API (`investigator_api.py`,
`session_read.py`, `session_findings.py`, `auth.py`) → UI in `web/`.

Attribution outcomes: `match`, `ambiguous`, `no_match`. Policy outcomes:
`within_boundary`, `violation`, `cannot_evaluate`. They are independent.

Current plan: [`docs/v0.3-plan.md`](docs/v0.3-plan.md) (v0.2 record: [`docs/release-plan.md`](docs/release-plan.md)).

## Commands

```sh
.venv/bin/python -m pytest -q          # Python suite
npm --prefix web test                  # frontend (vitest)
npm --prefix web run build             # typecheck + build
terraform -chdir=infra fmt -check
terraform -chdir=infra init -backend=false && terraform -chdir=infra validate
```

Ordinary `npm --prefix web run build` writes `web/dist` and does not feed Terraform.
Before an investigator UI deployment, run `npm --prefix web run build:investigator`;
only `build/frontend/investigator-deploy` feeds Terraform. The landing page stays
on Vercel. Old hashed objects were deleted (D11; see `docs/release-plan.md`).
The owner must specifically authorize any Terraform
plan; a build does not authorize one.

The historical saved-plan test skips only when its exact UI assets are missing.
Frozen v2 supersedes v1 S6, retired in #63; the remaining v1 cases and v2 run
together. The historical skip is not a passing acceptance result.

## Correctness rules (never break these)

- Never copy agent-submitted values (span arguments, instructions, error
  bodies) into the AWS/CloudTrail side of a comparison.
- Never remove or weaken the resource or policy eligibility gates in
  `score.py` to produce a match. Missing AWS evidence stays
  `no_match` / `cannot_evaluate`.
- `ambiguous` never selects a winner.
- `no_match` and per-candidate rejection reasons are not security alerts.
  They can mean missing telemetry, delayed delivery, or missing AWS evidence.
- Unsupported actions must be reported as unsupported, never as a low score.
- Stored evidence and final correlations are first-write-wins. Never
  overwrite, backfill, or rewrite them.
- Never put credentials, tokens, or signed URLs in payloads, logs, fixtures,
  or share links.

## AWS and infrastructure (human approval required)

Without explicit approval from the owner for that specific action, do not run:
`terraform plan/apply/import/state/destroy`, any `scripts/run_*` live
harness, AWS CLI/SDK calls that change resources, processing enablement, or
DLQ receive/purge/redrive.

Successful live `s3:PutBucketPolicy` tests must use a throwaway bucket, never
the investigator UI, Terraform state, or CloudTrail buckets.

Terraform state is in the S3 backend configured by
`infra/backend.s3.hcl.example`, with native locking. Initialize each worktree
against that backend before infrastructure work; never migrate from an empty
worktree. Local backups are recovery evidence only. See `docs/operations.md`.

## Process rules

- One harness runs the fixed scenario set. Do not add per-case acceptance
  scripts, plan validators, or status documents.
- Do not edit historical acceptance records (`docs/alpha01-*`).
- Once `tests/scenarios/` exists, never edit frozen expected answers in
  place. If one is demonstrably wrong, propose a new versioned set that
  records the reason; the owner reviews it.
- Adding an AWS action touches: SDK tool validation, collector normalization,
  `score.py` mappings, `boundary.py`/`evaluate.py` (or an explicit
  unsupported result), the EventBridge rule in `infra/events.tf`, and the
  timeline UI. Change them together.

## Working with more than one agent

- One writer per branch. Each agent works in its own branch or worktree.
- The reviewing agent comments; it does not push to the author's branch.
- PR description: what changed, commands run with results, what is
  unverified.
