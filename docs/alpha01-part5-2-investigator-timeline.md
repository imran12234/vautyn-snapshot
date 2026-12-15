# Alpha 0.1 Part 5.2 — investigator timeline display of policy findings

Part 5.2 is **complete** for local UI implementation and verification. It
does not deploy the investigator UI, overwrite `web/dist`, rebuild Lambda
packages, or evaluate CloudTrail events in the browser. Part 5 is
complete for API/UI deployment and user-confirmed hosted acceptance;
see Part 5.3. Part 4 remains pending end-to-end acceptance. The
original denied Scenario 1 remains unresolved.

Label: **local UI / mocked fixtures**. Session buttons named “Local
policy …” are sanitized test data. They are not live AWS evidence and
are not the Part 4.4 replay.

This subpart reuses `GET /sessions/{session_id}/events` `policy_findings`
from Part 5.1. The React timeline does not call `evaluate_boundary`.

## Display rules

Each correlation card keeps an **Attribution** section
(`match` / `ambiguous` / `no_match`) and adds a separate **Policy
evaluation** section. Neither outcome determines the other. Copy states
that a match is not authorization and a violation is not proof of
malicious intent or prevention.

### Persisted findings (`status: stored`)

Every returned revision is listed in API order. The UI does not select
“latest,” merge revisions, or invent a session policy verdict.

For each finding the card shows:

- Outcome text: Within boundary / Boundary violation / Cannot evaluate
- A plain-language reason for known codes, plus the diagnostic code
- Severity only when the API supplied a value
- Rule ID and version, boundary version, shortened digest, evaluated-at
- Boundary applicability and agent identity when present

Finding identity, full digest, AWS-observed evidence, and
missing/unsupported/malformed evidence lists stay behind a keyboard-
accessible `<details>` summary.

Cannot evaluate is a persisted evaluator outcome, not a loading error.

### Availability states

| API / client state | UI |
| --- | --- |
| `stored` | List all returned findings |
| `not_evaluated` | “No stored policy finding. This is not a within-boundary result.” |
| `incomplete` | Prominent incomplete-lookup warning; list any partial findings; do not treat them as complete |
| `policy_findings` absent | “Policy findings unavailable from this response.” Not the same as a completed empty lookup |
| Unknown `status` or `outcome` | Unrecognized / unknown labels with a sanitized diagnostic code. Never mapped to Within boundary |

Access-key-shaped diagnostics are redacted. Attribution overview counts
are unchanged. This view does not add aggregate policy counts.

## Provenance

Agent telemetry, AWS observations, and attribution scores stay labeled
as before. Scores remain attribution evidence, not policy confidence.
Denied Scenario 1 keeps the unresolved `no_match` banner and is not
relabeled as a pass or a blocked attack. Hosted live-evidence labels
versus sanitized local fixtures are unchanged. Pagination, refresh,
sign-in/out, UTC order, and `truncated_scan` warnings are unchanged.

## Verification build (not deploy)

`web/dist` remains the Terraform-managed investigator package. Do not
overwrite it for this subpart.

```sh
npm --prefix web run build:verify
```

Output: `build/frontend/part5-2-investigator-ui/` (gitignored). Terraform
still points at `web/dist`. Local preview of the verification build:

```sh
VAUTYN_UI_DIST=build/frontend/part5-2-investigator-ui \
  .venv/bin/python scripts/run_milestone3_local.py
```

If those default ports are occupied, choose others explicitly. Do not
kill an unknown listener:

```sh
VAUTYN_UI_DIST=build/frontend/part5-2-investigator-ui \
  VAUTYN_API_PORT=8123 VAUTYN_UI_PORT=4199 \
  .venv/bin/python scripts/run_milestone3_local.py
```

The launcher starts and owns the current investigator API. It does not
reuse an existing listener. If the API port is occupied, it exits and
asks you to stop your known preview or set `VAUTYN_API_PORT`. If the UI
port is occupied, it stops only the API it started and asks you to set
`VAUTYN_UI_PORT`. Do not apply Terraform, upload S3, or invalidate
CloudFront.

## Local verification (not hosted)

- `.venv/bin/python -m pytest tests/test_milestone3_local_preview.py`:
  occupied API port refuses reuse; free port starts the current API;
  API startup failure and occupied UI port do not announce a ready
  preview; this invocation’s API is the only one stopped.
- `npm --prefix web run build:verify`: TypeScript plus Vite output in
  `build/frontend/part5-2-investigator-ui/`. `web/dist` was unchanged.
- Browser checks against that verification build and the local fixture
  API: match + within_boundary, match + violation, no_match +
  cannot_evaluate with the denied Scenario 1 banner, ambiguous with no
  stored finding, two preserved revisions, keyboard-accessible finding
  details, wrapping ARNs/digests, text outcome labels (not color-only),
  desktop and ~375px layouts, demo navigation, and refresh.

Incomplete lookup and a legacy response without `policy_findings` are
covered by mocked frontend tests. Those states are not present in the
local session fixtures.

## Status

Part 5.2 is complete for this local UI contract. Part 5 is not complete.
Part 5.3 prepares the review-only hosted plan; it is not applied.
Hosted investigator UI apply remains later. Processing remains inactive.
