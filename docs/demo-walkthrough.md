# Local scenario walkthrough and evidence

This walkthrough checks the frozen v1 and v2 scenarios locally, then points to
separate evidence records. It makes no AWS calls. The frozen scenarios are
synthetic inputs; this command does not replay preserved CloudTrail events.

## Run the local scenarios

From the repository root, with the development virtualenv installed:

```sh
.venv/bin/python -m pytest -q tests/test_release_scenarios.py
```

The test reports 31 checks: eight applicable v1 cases (the superseded v1 S6 is
excluded), twenty v2 cases, two frozen-digest checks, and one canonicalization
vector with its B8 assertion. Add `-v` to see IDs such as
`release-v1-<caseID>` and `release-v2-<caseID>`. Every scenario fixture is
labelled `synthetic`. A passing result demonstrates local behavior against
constructed inputs; it is not a live run or a replay of preserved AWS data.

The frozen inputs and reviewed digests are recorded in the [release plan](release-plan.md)
and stored in [`tests/scenarios/release-v1.json`](../tests/scenarios/release-v1.json)
and [`tests/scenarios/release-v2.json`](../tests/scenarios/release-v2.json).

## Inspect separate evidence records

These records have different sources and purposes:

- [Phase 1 live acceptance](evidence/phase1-live-20260929.json) records a
  fresh successful IAM action, its CloudTrail event, and the linked
  attribution and policy outcomes. It is live evidence, not a local fixture.
- [Phase 2 clean-install acceptance](evidence/phase2-clean-install-20261001.json)
  records a fresh quickstart run and sanitized investigator/CloudTrail
  captures. It is live evidence, not a replay.
- [Phase 3 S3 discovery](evidence/phase3-put-bucket-policy-20261001.json)
  records observed CloudTrail fields from discovery probes. It is live
  discovery evidence, not attribution acceptance for the second action.
- The [D5 scope decision](release-scope-decisions.md) explains why the
  original denied IAM Scenario 1 match remains unmet.

Do not label the synthetic scenario output `live` or `replay`. A future live
S3 denied-attempt claim remains gated on the separate owner-run acceptance
described in the [release plan](release-plan.md).
