# Milestone 3 — session reads and investigation timeline

Local reads and the React timeline were implemented on 11 September 2026.
Investigator hosting and a later UI rollout were applied in the
disposable account. Processing remains **Disabled**. **Nothing in this
document authorizes apply, activation, queue operations, evidence deletion,
commit, or push.**

Design-partner preparation:
[`customer-discovery.md`](customer-discovery.md),
[`design-partner-pilot.md`](design-partner-pilot.md),
[`denied-path-investigation.md`](denied-path-investigation.md).

This is the investigation UI. It does **not** satisfy the original
denied-path Scenario 1 match. Hosted DynamoDB reads of the documented
live sessions are **live evidence**. “Sanitized projection” applies only
to local fixture mode. That does not change the denied result.

## Investigator sign-in and request path (chosen before implementation)

A session ID is identity for the query, never authorization. Agent
ingestion credentials and the collector caller role cannot read sessions.

The local shared-secret proxy in `scripts/run_milestone3_local.py` signs
requests on `127.0.0.1` only. **Do not deploy that helper.** Hosted
review must not put long-lived investigator keys in the browser bundle
or behind a signing proxy.

Chosen hosted flow:

1. An operator creates investigator users in the Vautyn Cognito user
   pool after an authorized apply. Self-signup is disabled. The agent
   role cannot mint these users or tokens.
2. The investigator opens the CloudFront timeline URL (HTTPS). The
   page loads only public runtime identifiers from same-origin
   `/config.js` (user pool, app client, identity pool, region, API
   URL). That file contains no secrets.
3. Sign-in redirects to the Cognito hosted UI (authorization code +
   PKCE). Cognito returns tokens to the CloudFront origin. Tokens stay
   in `sessionStorage` for the tab; they are not compiled into the UI.
4. The browser exchanges the Cognito ID token with the Cognito
   identity pool for **temporary** STS credentials of
   `vautyn-investigator-role-tf`. Unauthenticated identities are
   disabled. The collector/agent role is not in this mapping.
5. Timeline `GET /sessions/{session_id}/events` is SigV4-signed in the
   browser with those temporary credentials and sent to the
   investigator HTTP API (not through a proxy).
6. API Gateway `AWS_IAM` rejects callers who cannot
   `execute-api:Invoke` that exact route. The HTTP route remains
   `GET /sessions/{session_id}/events`. The Lambda permission
   `source_arn` is the investigator API, `$default` stage, GET method,
   and `/sessions/*/events` suffix. It does not grant the entire API.
   The investigator caller policy grants only
   `GET /sessions/*/events`. It cannot invoke collector `POST /spans`
   or `GET /health`.
7. The investigator Lambda checks the gateway IAM context: the assumed
   role must be `vautyn-investigator-role-tf`, must not be the agent
   role, and the API ID must match. The path session ID is copied as
   requested identity and is not treated as a grant.
8. The Lambda queries the existing spans table (consistent partition
   read), keeps account-scoped spans and terminal correlations, sorts
   by parsed UTC, paginates, and returns `truncated_scan` when the
   scan cap is hit. The UI still warns that those results are
   incomplete. No presigned evidence URLs are issued.

Rejected alternatives:

- Deploying the local shared-secret proxy (explicitly disallowed).
- Embedding collector or investigator access keys in the Vite bundle.
- Reusing the agent role or collector API for session reads.
- Treating knowledge of a session ID as authorization.

Operator CLI review can `sts:AssumeRole` on
`vautyn-investigator-role-tf` from the deploying principal and SigV4
the same route. That path still cannot use agent credentials.

## Local startup

```sh
npm --prefix web ci
npm --prefix web run build
.venv/bin/python scripts/run_milestone3_local.py
```

Open `http://127.0.0.1:4173/`. The page talks to
`http://127.0.0.1:8000` through a same-host proxy that signs investigator
requests. Investigator secrets stay in that process. They are not in the
React bundle.

Direct API (requires investigator SigV4, not collector keys):

```
GET /sessions/{session_id}/events?limit=20&cursor=
```

Environment used by the local runner (defaults are local dummies, not AWS
keys):

- `VAUTYN_INVESTIGATOR_AUTH_MODE=local_shared`
- `VAUTYN_INVESTIGATOR_ACCESS_KEY_ID` (must differ from collector key)
- `VAUTYN_INVESTIGATOR_SECRET_ACCESS_KEY`
- `VAUTYN_AWS_ACCOUNT=123456789012`
- `VAUTYN_SESSION_STORE=fixtures`

`VAUTYN_SESSION_STORE=dynamodb` reads the spans table with consistent
partition queries. That path is untested against live AWS in this
milestone.

## Endpoint contract

Authenticated investigator GET only. Knowledge of a session ID is not
authorization. Agent ingestion credentials and the collector caller role
are rejected.

JSON DynamoDB numbers are strings (`numeric_representation:
dynamodb_n_as_string`). Pagination is after event-time sort because
DynamoDB `SK` is `SPAN#` / `CORRELATION#`, not event time. Spans and
**terminal** correlations are returned. Non-terminal items are omitted.

The response does not include credentials, CloudTrail access keys, or
presigned evidence URLs. Evidence is `s3_key` plus `s3_version_id`.

`receive_count` is diagnostic metadata. The API does not expand it into
retry attempts. `first_received_at` and `retry_deadline` are the stored
retry clock.

`processing_status=pending` means the session has spans and no terminal
correlation. That is distinct from terminal `no_match`.

Foreign-account items are filtered; the session then looks missing (404).

## Implemented demos (sanitized fixtures)

| Demo | Session | What the UI shows |
| --- | --- | --- |
| Live positive attribution | `v6275e6533ee24722955c7e185bd11a06` | Terminal match, selected span; role/policy labeled as agent-derived |
| Live competing-call ambiguity | `v8cc00d1ab7dd4f119b6ebf48ac53e646` | Two CloudTrail events, both terminal `ambiguous`, no `matched_span_id`. Hosted: live evidence. Local: sanitized fixture. |
| Denied Scenario 1 | `v3e7e83aec4da47cc8f7856f3f961628d` | Terminal `no_match`, `event_resource_unavailable`, unavailable requestParameters |
| Delayed telemetry | `vsyntheticdelayedtelemetry00000001` | Ingest after first receive; receive_count diagnostic; labeled synthetic |
| Local ambiguity | `vlocaltestambiguity00000000000001` | Two eligible candidates, no winner; labeled local test data |

Fixture account is `123456789012`. Live Demo 1 used `623242866475`. IDs
are preserved for walkthrough continuity. No credentials are embedded.

## Hosting package and review-only plan

`investigator_hosting_enabled` defaults to `false`. A review plan may
set it `true` while keeping processing off:

```hcl
collector_ingress_enabled          = true
correlation_pipeline_enabled       = false
correlation_mapping_only_enabled   = false
correlation_concurrency_mode       = "demo_shared"
attribution_acceptance_enabled     = true
investigator_hosting_enabled       = true
```

Build the investigator ZIP and UI before planning. Do not rebuild the
collector or worker unless their packaged inputs changed.

```sh
.venv/bin/python scripts/build_lambda.py --verify
.venv/bin/python scripts/build_collector.py --verify
.venv/bin/python scripts/build_investigator.py
.venv/bin/python scripts/build_investigator.py --verify
npm --prefix web ci
npm --prefix web run build
terraform -chdir=infra plan \
  -var='collector_ingress_enabled=true' \
  -var='correlation_pipeline_enabled=false' \
  -var='correlation_mapping_only_enabled=false' \
  -var='correlation_concurrency_mode=demo_shared' \
  -var='attribution_acceptance_enabled=true' \
  -var='investigator_hosting_enabled=true' \
  -out=../build/terraform/milestone3-investigator-hosting.tfplan
terraform -chdir=infra show -json \
  ../build/terraform/milestone3-investigator-hosting.tfplan \
  > build/terraform/milestone3-investigator-hosting.json
.venv/bin/python scripts/validate_investigator_hosting_plan.py \
  --plan build/terraform/milestone3-investigator-hosting.json
```

`scripts/validate_investigator_hosting_plan.py` allowlists exact
investigator addresses and `aws_s3_object.investigator_ui["…"]`
creates. A name that merely contains “investigator” is not enough.
It walks complete `planned_values`, including child modules. The
existing correlation mapping must keep UUID
`c2069cca-084f-4a69-869d-f42f9c1bde42` and `enabled=false`. The
EventBridge SQS processing target must be absent. Those checks apply
even when `resource_changes` lists a no-op. Unknown safety-critical
values and malformed entries are rejected. The only permitted
existing-resource update is the reviewed collector package hash,
compared before/after and `after_unknown`, matching the verified
collector ZIP. Collector environment, IAM role, handler, runtime,
concurrency, and other configuration must not change.

Stop if the classifier is not `investigator_hosting_ready`.

The regenerated 11 September 2026 review plan
`build/terraform/milestone3-investigator-hosting.tfplan` is
**27 to add, 1 to change, 0 to destroy**. Classifier:
`investigator_hosting_ready`. Mapping stayed Disabled. No EventBridge
SQS processing target. The one in-place change is collector
`source_code_hash`
`t47m41UZYF1SAuB/mrBgoiEZSnuYuSNoh1oFaRZi5ZQ=` →
`a4Mga1K5H+eESRkz62SMKk81qElZKsoSSTeIKdSlYG0=`, matching the verified
collector ZIP. Collector environment, role, handler, runtime, and
concurrency are unchanged. **Not applied.**

Expected creates (addresses; `[0]` / `for_each` keys vary):

- Investigator Lambda, execution role, log group, HTTP API, IAM route,
  stage, integration, invoke permission
- `vautyn-investigator-role-tf`, invoke-only policy, Cognito user pool
  (admin-create only), domain, public app client, identity pool, role
  attachment
- Private UI bucket, encryption, public-access block, bucket policy,
  CloudFront OAC + distribution, `config.js`, hashed UI objects

Expected unchanged: collector ingress, spans table, evidence bucket,
correlation queues, disabled mapping, absent EventBridge SQS target,
attribution resources.

Approximate incremental cost at demo traffic: Cognito and Identity
Pool free-tier; HTTP API and Lambda idle ≈ $0; CloudWatch 14-day logs
pennies; S3 + CloudFront PriceClass_100 pennies to low dollars/month
if unused. No reserved concurrency.

### Post-apply checks (do not run until separately authorized)

1. Mapping UUID `c2069cca-084f-4a69-869d-f42f9c1bde42` remains Disabled.
2. EventBridge rule `vautyn-iam-attach-role-policy` still has no SQS
   processing target.
3. Collector `POST /spans` still requires the agent role; investigator
   role cannot invoke it.
4. Investigator route requires `vautyn-investigator-role-tf`; agent
   role receives 403.
5. Create one investigator user with `admin-create-user` / admin
   password. Do not allow public signup.
6. Sign in through CloudFront, load the denied session
   `v3e7e83aec4da47cc8f7856f3f961628d`, and confirm the unresolved
   `no_match` banner. Do not relabel it as a match.

## Discrepancies with the original milestone text

- Hosting is **prepared, not applied**. Collector API Gateway still has
  only `POST /spans` and `GET /health` in the live account until a
  reviewed apply.
- DynamoDB SK order is not event-time order. Pagination is application
  level after a consistent partition read (cap 1000 items).
- Retry attempt rows are not stored. Showing them from `receive_count`
  would invent history; the UI refuses that.
- The original happy path is a **denied** AttachRolePolicy **match** on
  the timeline. The denied demo is a correct fail-closed `no_match`.
  **The original required match remains unresolved.**
- Local ambiguity is fixture data. It is not the live competing-calls
  acceptance scenario.
- Investigator access is separate from agent ingest. The 9 September
  plan did not specify that split; it is required to avoid treating a
  session ID as authorization.
- Numeric JSON uses decimal strings rather than IEEE floats.

## Hosted UI rollout (review-only)

Do not apply or invalidate CloudFront until separately authorized.

`scripts/validate_investigator_ui_rollout_plan.py` allows only
`aws_s3_object.investigator_ui` creates and updates. It rejects destroys
of previous hashed assets, `config.js` changes, Lambda, IAM, Cognito,
API, queue, processing, collector, and evidence resources.

Hashed JS/CSS use `Cache-Control: public, max-age=31536000, immutable`.
`index.html` and `config.js` use `no-store`. CloudFront’s managed
caching policy can still keep an older `index.html` at the edge, so
cached tabs continue to request the previous hashed filenames. Keep
those objects in `web/dist` (and therefore in the plan) so they are not
destroyed. After an authorized apply, invalidate:

```
/*  or at least  /index.html
```

Do not invalidate hashed `/assets/*` objects that must remain available.

### Hosted acceptance (after a later authorized apply)

Sign in as an investigator. Do not create users, attach policies, or
enable processing from this checklist.

1. **Live positive attribution** `v6275e6533ee24722955c7e185bd11a06`:
   terminal match, live-evidence label, no sanitized-fixture banner.
2. **Live competing-call ambiguity** `v8cc00d1ab7dd4f119b6ebf48ac53e646`:
   terminal ambiguous, no `matched_span_id`, live-evidence label.
3. **Denied Scenario 1** `v3e7e83aec4da47cc8f7856f3f961628d`:
   `no_match` / `candidates_not_attributed` / `event_resource_unavailable`,
   unresolved-requirement banner. Not a pass or blocked attack.
4. **Refresh** reloads the same loaded session without changing input.
5. **Sign out** returns to the investigator sign-in gate.

Delayed telemetry and local ambiguity remain labeled synthetic/local.
They are not hosted DynamoDB evidence.

## Remaining original requirements

- Denied-path Scenario 1 **match** naming session, span, role, and policy
  (investigation only: [`denied-path-investigation.md`](denied-path-investigation.md))
- Milestone 4 recording and public-release hygiene
- Reserved-concurrency quota (unchanged)

Live competing-call / ambiguity acceptance passed
(`v8cc00d1ab7dd4f119b6ebf48ac53e646`). Hosted UI reads DynamoDB; local
fixture mode stays a sanitized projection. That does not complete the
master plan.

## Tests

```sh
.venv/bin/python -m pytest -q
npm --prefix web test
npm --prefix web run build
terraform -chdir=infra fmt -check
terraform -chdir=infra init -backend=false
terraform -chdir=infra validate
git diff --check
```
