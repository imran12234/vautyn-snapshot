# Alpha 0.1 Part 5.1 — investigator API exposure of policy findings

Part 5.1 is **complete** for the local investigator read contract and
mocked integration. It does not redesign the timeline UI, reevaluate
events, change attribution, activate processing, or deploy. Part 5 is
complete for API/UI deployment and user-confirmed hosted acceptance;
see Part 5.3. Part 4 remains pending end-to-end acceptance. The
original denied Scenario 1 remains unresolved.

Label: **local API contract / mocked integration**. Fixtures below are
sanitized. They are not live acceptance. Part 4.4’s preserved-live-event
replay used account `623242866475`; local investigator fixtures keep
account `123456789012`.

This subpart reuses `GET /sessions/{session_id}/events`, investigator
authorization, account-scoped session reads, UTC pagination,
`truncated_scan`, and `validate_policy_finding_item`. It does not add a
second evaluator or a new table/index.

## Additive response contract

Attribution outcomes stay `match` / `ambiguous` / `no_match` on
`item.attribution.status`. Policy outcomes stay
`within_boundary` / `violation` / `cannot_evaluate` on each stored
finding. Those enumerations are never mixed.

Span items are unchanged. Terminal correlation items gain an additive
`policy_findings` object. Existing clients that ignore unknown fields
keep working.

```json
{
  "kind": "correlation",
  "provenance": "vautyn_attribution",
  "event_id": "ba924586-edb6-41d5-9c80-ae534cd3fe3f",
  "attribution": {
    "status": "match",
    "terminal": true
  },
  "policy_findings": {
    "status": "stored",
    "findings": [
      {
        "finding_id": "ACCOUNT#123456789012\nFINDING#ba924586-edb6-41d5-9c80-ae534cd3fe3f#us-east-1#VAUTYN-IAM-001#1#1#96f89e7a65a44d63e5ca0b73062242a3501f616379b1c525fafd64bc73db2b2f",
        "outcome": "within_boundary",
        "reason": "approved_tuple",
        "severity": null,
        "rule_id": "VAUTYN-IAM-001",
        "rule_version": "1",
        "boundary_version": "1",
        "boundary_digest": "96f89e7a65a44d63e5ca0b73062242a3501f616379b1c525fafd64bc73db2b2f",
        "boundary_considered": true,
        "boundary_applicable": true,
        "agent_id": "vautyn-agent-role-tf",
        "considered_agent_id": "vautyn-agent-role-tf",
        "evaluated_at": "2026-09-16T12:00:00.000000Z",
        "aws_observation": {
          "account": "123456789012",
          "event_id": "ba924586-edb6-41d5-9c80-ae534cd3fe3f",
          "region": "us-east-1",
          "event_time": "2026-09-11T05:46:21.000000Z",
          "event_source": "iam.amazonaws.com",
          "source_identity": "v6275e6533ee24722955c7e185bd11a06",
          "action": "iam:AttachRolePolicy",
          "observed_role_name": "vautyn-attribution-target-tf",
          "observed_policy_arn": "arn:aws:iam::123456789012:policy/vautyn-attribution-deny-only",
          "error_code": null,
          "execution_role_arn": "arn:aws:iam::123456789012:role/vautyn-agent-role-tf"
        },
        "evidence": {
          "missing": [],
          "unsupported": [],
          "malformed": []
        }
      }
    ],
    "incomplete_reason": null
  }
}
```

`policy_findings.status`:

| Status | Meaning |
| --- | --- |
| `stored` | One or more validated findings for this event |
| `not_evaluated` | Finding query completed; no stored finding for this event |
| `incomplete` | Lookup could not finish; not an empty successful read |

`not_evaluated` is **not** `cannot_evaluate`. Absence is not
manufactured into a persisted finding and is not assumed
`within_boundary`.

Every relevant persisted revision is returned. Ordering is deterministic:
`rule_id`, `rule_version`, `boundary_version`, `boundary_digest`,
`evaluated_at`, `finding_id`. The API does not select “latest” or
overwrite older findings.

Numeric DynamoDB `N` values stay JSON strings
(`numeric_representation=dynamodb_n_as_string`).

## Join and query strategy

Join key: authorized investigator account + exact CloudTrail `event_id`
taken from the **session correlation record** after account filtering.
Caller-supplied account parameters and agent telemetry claims are not
used.

Finding keys (existing contract):

```
PK = ACCOUNT#{account}
SK = FINDING#{event_id}#{region_or_unspecified}#{rule_id}#{rule_version}#{boundary_version}#{boundary_digest}
```

Query: consistent `Query` on that `PK` with
`SK begins_with FINDING#{event_id}#`. No table scan, no new index, no
cross-account fallback. Event lookups are deduplicated within one
response page.

### Missing and contradictory region

Session correlation records may omit `aws_region` (current catalog
items do). CloudTrail region, when stored on a finding, is a sort-key
slot. The placeholder `unspecified` means the finding was written
without a usable `awsRegion`; it is not an AWS region.

- If the session event has a trusted region, attach findings whose
  stored region is that region or `unspecified`. Other regions are
  contradictory and are not attached.
- If the session event has no region, attach validated findings for
  that account + `event_id`. Distinct specified regions for the same
  event are still returned as separate revisions; they are not merged.
- Unrelated `event_id` or `aws_account` values are never attached.

This endpoint only covers events discoverable through the authorized
session partition. Standalone `ACCOUNT#` findings without a session
correlation on this page are not listed here.

## Completeness and errors

Finding pagination requires `Items` to be a list. Missing, null, or
wrongly typed `Items` is an inspection failure, not `not_evaluated`.
Pagination follows every valid `LastEvaluatedKey`, including empty
`Items` pages. A nonempty continuation must be exactly `{PK, SK}`
strings for `ACCOUNT#{account}` and `FINDING#{event_id}#`. Missing or
extra attributes, invalid types, foreign-account keys, and
unrelated-event keys fail the read before another query. Absent
`LastEvaluatedKey` or `{}` ends pagination. Malformed values are not
stringified into continuation tokens. Repeated keys, later-page service
failures, and malformed stored items are inspection failures: HTTP
**500** with the existing generic internal-error body. That must not
appear as `not_evaluated`.

Exactly 100 collected items with no continuation and no omitted rows is
complete (`stored` when findings validate, `not_evaluated` when none
match). `policy_findings.status` is `incomplete` with
`incomplete_reason=finding_query_truncated` only when rows were omitted
or a continuation remains after an item or page bound. Any validated
findings already collected remain listed. That includes an empty
incomplete result when the page cap prevents finishing. The configured
item and page bounds are not raised to hide truncation.

Stored items are validated with `validate_policy_finding_item`. Reads
do not call `evaluate_boundary` and do not repair malformed records.

## Authorization

Unchanged: investigator-only SigV4 / API Gateway IAM, account
isolation, foreign-account sessions return 404, knowing a session ID is
not access, collector/agent credentials cannot call this route, UTC
item order, session cursors, and `truncated_scan`.

## Hosted package and IAM (later)

The local investigator module list now includes `session_findings.py`,
`policy_finding.py`, `evaluate.py`, and `boundary.py` so the read path can
validate stored records. It still excludes `policy_finding_store.py`,
`policy_process.py`, and worker modules. Local tests import from source.

The investigator ZIP must be rebuilt with
`.venv/bin/python scripts/build_investigator.py` and checked with
`.venv/bin/python scripts/build_investigator.py --verify` against current
source and `lambda/collector-requirements.lock`. An older local ZIP is
not current after `session_findings.py` changes. **Hosted apply** of a
verified ZIP remains later. This subpart does not deploy.

Existing investigator IAM already allows `dynamodb:Query` / `GetItem` on
the spans table ARN, so `ACCOUNT#` keyed queries do not need a new IAM
statement for this contract. Do not change Terraform in this subpart.

UI display of policy outcome, severity, reason, and boundary version is
Part 5.2 (local UI complete). Part 5.3 prepares the review-only hosted
plan; hosted investigator apply remains later.

## Status

Part 5.1 is complete for this local API contract. Part 5 is not
complete. Part 4 is not complete. Processing remains inactive.
