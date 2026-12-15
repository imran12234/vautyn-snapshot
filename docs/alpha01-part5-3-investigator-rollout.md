# Alpha 0.1 Part 5.3 — investigator findings API and UI rollout

Part 5.3 applied the reviewed investigator Lambda package and UI on
16 September 2026. Processing stayed inactive. Mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` remains exactly `Disabled`. There
is no EventBridge correlation-queue target.

Signed-in CloudFront acceptance is **user-confirmed** (screenshots and
operator confirmation of Refresh and Sign out). Automated checks in
this conversation covered API authorization, investigator-role reads,
and the unsigned sign-in gate; they did not drive the signed-in
browser session. Part 5 is complete for its API/UI deployment and
hosted acceptance. Part 4 remains pending end-to-end acceptance. The
original denied Scenario 1 remains unresolved. The Alpha as a whole is
not complete.

## Result of this review

Caller `vautyn-operator` in account `623242866475`, region `us-east-1`,
Terraform workspace `default`.

The saved plan
`build/terraform/alpha01-part5-3-investigator-findings-20260916.tfplan`
classifies **`investigator_findings_rollout`**. Terraform reported
**3 to add, 2 to change, 0 to destroy**. The combined validator binds
each UI object to a known `source` that resolves, from Terraform’s
`infra/` working directory, to the reviewed `web/dist/<key>` file. It
rejects alternate upload inputs (`content` / `content_base64`),
unreviewed ACL, encryption, metadata, redirect, tagging, and unknown
configurable fields. A declared ETag is not treated as proof of which
bytes Terraform will upload. Change `after` values must agree with
`planned_values` for those UI fields.

The existing UI-only validator correctly **rejects** this combined plan
because it updates the investigator Lambda. The first-time hosting
validator was not broadened.

## Files changed

Created:

- [`docs/alpha01-part5-3-investigator-rollout.md`](alpha01-part5-3-investigator-rollout.md)
- [`scripts/validate_investigator_findings_rollout_plan.py`](../scripts/validate_investigator_findings_rollout_plan.py)
- [`tests/test_investigator_findings_rollout_plan.py`](../tests/test_investigator_findings_rollout_plan.py)

Updated:

- [`web/package.json`](../web/package.json) (`build:part5-3` staging output)
- [`web/dist/index.html`](../web/dist/index.html) plus three new hashed investigator assets
- [`docs/alpha01-project-plan.md`](alpha01-project-plan.md)
- [`README.md`](../README.md)

`web/dist` still contains the four previously Terraform-managed hashed
files. It does not contain `landing.html`, landing hashed assets, or
`config.js`. Landing source under `web/landing.html` and the Part 5.2
verification build were not deleted.

Worker, collector, and SDK artifacts were not rebuilt.

## Local builds and archives

| Path | Role |
| --- | --- |
| `build/frontend/web-dist-current-20260916T072602Z/` | Archive of `web/dist` before the merge |
| `build/frontend/part5-3-investigator-ui/` | Vite staging output (includes landing files; not copied into `web/dist`) |
| `web/dist/` | Terraform investigator UI input after the merge |
| `build/lambda/vautyn-investigator.zip` | Verified investigator package; not rebuilt |

Archive of the previous `web/dist` (MD5 equals Terraform `filemd5` / state etag):

| Key | MD5 |
| --- | --- |
| `index.html` | `70d294d9930d19e31e313bd16f709b79` |
| `assets/index-CxHQewOu.js` | `3cf74ff6781a57f59ea83e8d23fcaafc` |
| `assets/index-BNTCm_9H.css` | `f21011198e470ea5d4f7ca38c3b26fb5` |
| `assets/index-Bdf4ZWXx.js` | `955383e968fe0ec1aa55b0ffffd1ccc7` |
| `assets/index-B8h7oHod.css` | `fd7cb05b07170ee462a00cee14c0f881` |

Merged investigator files now in `web/dist`:

| Key | MD5 | Action |
| --- | --- | --- |
| `index.html` | `f5c62c6a679afed2506dc8630484d812` | update |
| `assets/investigator-ETc5TxCX.js` | `6777c6b688c35a0163557d45d06f9704` | create |
| `assets/client-BW4HFQ8H.js` | `58917345e58c79bce9311822ed09a809` | create |
| `assets/investigator-DCpLJ32X.css` | `0e635876800b272cd76c8e24f62d1c9a` | create |
| previous four hashed assets | unchanged | preserve |

`index.html` references `/config.js`. Terraform continues to render that
object as `aws_s3_object.investigator_runtime_config[0]`.

## Tests and artifact hashes

- Investigator package, session-read, session-findings, investigator infra, and existing hosting/UI-rollout tests: **107 passed**
- Combined rollout-validator tests: **30 passed**, including source
  binding, alternate upload inputs, unreviewed ACL/configurable fields,
  planned-values agreement, and the saved reviewed plan JSON
- Frontend: **46 passed**
- TypeScript: `tsc --noEmit` passed
- `.venv/bin/python scripts/build_investigator.py --verify` passed without rebuilding

| Artifact | SHA-256 | Terraform `source_code_hash` |
| --- | --- | --- |
| `build/lambda/vautyn-investigator.zip` | `ef0c673dfc3385bfb794d7377d7eff92302d581fa08b3d94c1213b1e2e883d51` | `7wxnPfwzhb+3lNc3fX7/kjAtWB+giz2UwSE7Hi6IPVE=` |
| Deployed investigator (live `CodeSha256`) | | `7wxnPfwzhb+3lNc3fX7/kjAtWB+giz2UwSE7Hi6IPVE=` |
| Worker ZIP (unchanged) | `af5bc897b4e8677a087245ce55d1ee654c5164f7145d5ca00514aa689bdcaf9c` | `r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=` |

The investigator ZIP already matched current source and
`lambda/collector-requirements.lock`, so it was not rebuilt. Collector
and worker ZIPs were not rebuilt.

## Read-only AWS inspection

Observed without writes:

| Check | Observed |
| --- | --- |
| Account / region / workspace | `623242866475` / `us-east-1` / `default` |
| Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` | exactly `Disabled` |
| EventBridge targets (paginated) | probe log only; correlation-queue ARN absent |
| Worker | `VAUTYN_POLICY_PROCESSING=required`, `VAUTYN_BOUNDARY_PATH=/var/task/boundaries/vautyn-iam-001.json`, `CodeSha256=r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=`, reserved concurrency unset (`demo_shared`) |
| Collector ingress | enabled; function Active |
| Investigator hosting | API `4631vxc3yk`, UI bucket `vautyn-investigator-ui-30258319`, CloudFront `E9AWUFZPY1BFR` / `https://d39thyr6mig3aa.cloudfront.net/` |
| Attribution table | `vautyn-spans` ACTIVE |
| Hosted UI objects | previous four hashed assets + `index.html` + `config.js` |

## Saved plan

```sh
terraform -chdir=infra plan \
  -var='collector_ingress_enabled=true' \
  -var='correlation_pipeline_enabled=false' \
  -var='correlation_mapping_only_enabled=false' \
  -var='correlation_concurrency_mode=demo_shared' \
  -var='attribution_acceptance_enabled=true' \
  -var='investigator_hosting_enabled=true' \
  -var='correlation_policy_processing=required' \
  -var='correlation_boundary_path=/var/task/boundaries/vautyn-iam-001.json' \
  -out=../build/terraform/alpha01-part5-3-investigator-findings-20260916.tfplan
terraform -chdir=infra show -json \
  ../build/terraform/alpha01-part5-3-investigator-findings-20260916.tfplan \
  > build/terraform/alpha01-part5-3-investigator-findings-20260916.json
.venv/bin/python scripts/validate_investigator_findings_rollout_plan.py \
  --plan build/terraform/alpha01-part5-3-investigator-findings-20260916.json
```

| File | Role |
| --- | --- |
| `build/terraform/alpha01-part5-3-investigator-findings-20260916.tfplan` | saved binary plan |
| `build/terraform/alpha01-part5-3-investigator-findings-20260916.json` | `terraform show -json` of that exact plan |

Validator result: **`investigator_findings_rollout`**.

The UI-only validator on the same JSON: **`rejected`**
(`unexpected ['update'] on aws_lambda_function.investigator[0]`).

The saved binary plan was not modified. Validator regressions use
copied/mocked plan JSON, not a disguised rejected plan.

## Resource actions

| Address | Action | Assessment |
| --- | --- | --- |
| `aws_lambda_function.investigator[0]` | update in place | Package hash `SpH+6KsCVQcYSOtdVZoa7ldV8FeH+U1pzYL1vGqS7N4=` → `7wxnPfwzhb+3lNc3fX7/kjAtWB+giz2UwSE7Hi6IPVE=`. Environment, role, runtime, handler, timeout, memory, and unreserved concurrency unchanged. |
| `aws_s3_object.investigator_ui["index.html"]` | update in place | source `./../web/dist/index.html`; etag `70d294d9930d19e31e313bd16f709b79` → `f5c62c6a679afed2506dc8630484d812`; `text/html`, `no-store`, same bucket; ACL unset, AES256
| `aws_s3_object.investigator_ui["assets/investigator-ETc5TxCX.js"]` | create | hashed JS, immutable cache |
| `aws_s3_object.investigator_ui["assets/client-BW4HFQ8H.js"]` | create | hashed JS, immutable cache |
| `aws_s3_object.investigator_ui["assets/investigator-DCpLJ32X.css"]` | create | hashed CSS, immutable cache |

73 no-ops, including mapping `enabled=false`, worker, collector,
Cognito, API routes, IAM, queues, evidence, DynamoDB, `config.js`, and
the four previous hashed UI assets. **0 destroys.**

No IAM, Cognito, API route, collector, worker, queue, evidence,
DynamoDB, concurrency, processing-target, replacement, or unrelated
destroy changes. No `-target`, state edits, `ignore_changes`, or manual
S3 uploads.

## Drift and blockers

Apply-time drift: none. Part 5 hosted acceptance is user-confirmed.
Remaining blockers sit outside Part 5: Part 4 end-to-end acceptance,
the original denied Scenario 1, and later Alpha parts. Processing stays
Disabled.

## Authorized apply, cache invalidation, and hosted acceptance

Authorized 16 September 2026 in this conversation. Applied only
`build/terraform/alpha01-part5-3-investigator-findings-20260916.tfplan`.
Terraform reported **3 added, 2 changed, 0 destroyed**. No `-target`,
artifact rebuild, or replacement plan.

Pre-apply confirmation: account `623242866475`, region `us-east-1`,
workspace `default`, mapping Disabled, paginated EventBridge targets
had only the probe log group, worker hash
`r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=` with
`VAUTYN_POLICY_PROCESSING=required`,
`VAUTYN_BOUNDARY_PATH=/var/task/boundaries/vautyn-iam-001.json`, and
unreserved `demo_shared` concurrency. Investigator ZIP verification
matched SHA-256
`ef0c673dfc3385bfb794d7377d7eff92302d581fa08b3d94c1213b1e2e883d51` /
`source_code_hash` `7wxnPfwzhb+3lNc3fX7/kjAtWB+giz2UwSE7Hi6IPVE=`.
Local `web/dist` hashes matched the reviewed plan. Regenerated plan
JSON classified `investigator_findings_rollout`.

After apply:

- Investigator Lambda `Active` / `LastUpdateStatus Successful`,
  `CodeSha256=7wxnPfwzhb+3lNc3fX7/kjAtWB+giz2UwSE7Hi6IPVE=`. Environment,
  role `vautyn-investigator-tf`, handler, runtime `python3.12`, and
  unreserved concurrency unchanged.
- S3 objects: new investigator JS/CSS, updated `index.html`, previous
  four hashed assets, unchanged `config.js`. No `landing.html` object.
- CloudFront invalidation `I1T75SYF531ATHDVO7XKUTQB8V` for `/` and
  `/index.html` completed. Hosted index etag
  `f5c62c6a679afed2506dc8630484d812` references
  `investigator-ETc5TxCX.js`, `client-BW4HFQ8H.js`, and
  `investigator-DCpLJ32X.css`.
- Follow-up full-stack plan with the same deployed settings: **No
  changes.** Not applied.
  Saved as
  `build/terraform/alpha01-part5-3-investigator-findings-followup-20260916.tfplan`.

Completed hosted checks:

- Unsigned `GET /sessions/.../events`: **403**.
- Agent role `vautyn-agent-role-tf` SigV4: **403**.
- Investigator role API read of `v48450e2cfdb14a3386b267b8dc78deed`:
  **200**, event `72aabfac-dee0-4411-8787-17dadd91b03e`, policy
  `stored` / `within_boundary` / `approved_tuple`, rule
  `VAUTYN-IAM-001` version 1, boundary version 1, digest
  `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`,
  attribution terminal `match`, span `01M2KN025T8006YPJJD1QT1FA9`,
  provenance `vautyn_attribution` (not a local-fixture label).
- Denied session `v3e7e83aec4da47cc8f7856f3f961628d`: terminal
  `no_match` / `candidates_not_attributed`; policy `not_evaluated`
  with `unavailable: cloudtrail_request_parameters`.
- Browser at `https://d39thyr6mig3aa.cloudfront.net/` shows the
  investigator sign-in gate. New UI bundle includes “No stored policy
  finding.” Previous hashed assets remain reachable. `config.js`
  still has runtime identifiers only.

User-confirmed signed-in CloudFront checks (screenshots and operator
confirmation; not automated browser steps from this conversation):

- Session `v48450e2cfdb14a3386b267b8dc78deed`, event
  `72aabfac-dee0-4411-8787-17dadd91b03e`: terminal Match selecting
  span `01M2KN025T8006YPJJD1QT1FA9`.
- Separate policy finding: `within_boundary` / `approved_tuple`.
- Rule `VAUTYN-IAM-001` version 1, boundary version 1, digest
  `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`.
- Expanded finding identity and AWS-observed evidence render.
- Denied Scenario 1 session `v3e7e83aec4da47cc8f7856f3f961628d`
  keeps the unresolved `no_match` banner and “No stored policy
  finding.”
- Refresh preserves the loaded session; Sign out returns to the
  investigator gate.

Those browser checks complete Part 5 hosted acceptance. They do not
complete Part 4, the original denied-path match, or the Alpha.

Expected signed-in fields for the Part 4.4 session:

| Field | Expected |
| --- | --- |
| Session | `v48450e2cfdb14a3386b267b8dc78deed` |
| CloudTrail event | `72aabfac-dee0-4411-8787-17dadd91b03e` |
| Policy | Within boundary / `approved_tuple` |
| Rule | `VAUTYN-IAM-001` version 1 |
| Boundary | version 1, digest `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7` |
| Attribution | terminal Match selecting span `01M2KN025T8006YPJJD1QT1FA9` |
| Independence | policy and attribution shown separately |
| Provenance | live AWS evidence; no synthetic/local-fixture label |

Also check:

- Original denied Scenario 1 (`v3e7e83aec4da47cc8f7856f3f961628d`) keeps
  the unresolved `no_match` banner.
- Historical events without stored findings show “No stored policy
  finding,” not a fabricated evaluation.
- Refresh preserves the loaded session; sign-out restores the gate.
- Investigator authorization remains required; the agent role remains
  denied for investigator reads.

Local policy demo sessions are fixtures for the local API only. They
must not appear as hosted live evidence.

## Status

Part 5.3 apply, scoped CloudFront invalidation, and hosted acceptance
are complete. Part 5 is complete for its API/UI deployment and hosted
acceptance. Processing remains inactive. Part 4 remains pending
end-to-end acceptance. The original denied Scenario 1 remains
unresolved. The Alpha is not complete.
