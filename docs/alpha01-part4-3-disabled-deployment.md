# Alpha 0.1 Part 4.3 — inactive policy-worker deployment

Part 4.3 is **deployed and inactive**. The authorized apply updated only
the existing correlation worker package and policy environment. It did
not enable the SQS mapping, create an EventBridge correlation-queue
target, invoke the worker, or rerun the independent agent. Part 4
remains pending end-to-end acceptance. Part 3 worker-attribution
acceptance remains pending.

The pipeline must stay inactive. Setting
`VAUTYN_POLICY_PROCESSING=required` prepares the existing worker to
evaluate an operator-owned boundary when processing is later activated.
**It does not enable the SQS mapping and does not create an EventBridge
correlation-queue target.**

## Result of this review

A versioned operator boundary was authored, packaged with an explicit
build input, and planned against account `623242866475` / `us-east-1`.
Read-only inspection confirmed the live mapping
`c2069cca-084f-4a69-869d-f42f9c1bde42` is Disabled and the EventBridge
correlation-queue target is absent.

The first full-stack plan
(`build/terraform/alpha01-part4-3-disabled.tfplan`) was **rejected**.
A later local `web/dist` rebuild (landing page plus renamed investigator
assets) no longer matched the Terraform-managed investigator UI package,
so that plan also created, updated, and destroyed frontend objects.

The local mismatch was resolved without AWS writes. The authorized plan
`build/terraform/alpha01-part4-3-disabled-20260916.tfplan` classified
`policy_worker_ready` and was applied 16 September 2026 00:11 UTC:
**0 added, 1 changed, 0 destroyed**. The earlier rejected plan
`alpha01-part4-3-disabled.tfplan` was not applied.

## Operator boundary

File: [`deploy/boundaries/vautyn-iam-001.json`](../deploy/boundaries/vautyn-iam-001.json)

This file is operator-authored. The worker loads it from the deployed
path. Telemetry, SQS bodies, and CloudTrail events cannot choose the
file or version.

| Field | Value |
| --- | --- |
| Schema version | `1` |
| Boundary version | `1` |
| Digest | `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7` |
| `agent_id` | `vautyn-agent-role-tf` |

`agent_id` names the configured execution identity
(`vautyn-agent-role-tf`). It does not prove that every caller using that
role is an autonomous agent.

Exact approved tuple:

- Action: `iam:AttachRolePolicy`
- Execution role: `arn:aws:iam::623242866475:role/vautyn-agent-role-tf`
- Target role: `arn:aws:iam::623242866475:role/vautyn-attribution-target-tf`
- Policy: `arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only`

The document does not include `AdministratorAccess` or wildcards. An
unapproved observed tuple may be a `violation`. Missing required AWS
evidence remains `cannot_evaluate`.

Validated with `vautyn.boundary.load_boundary`.

## Artifact

Generic worker builds stay account-neutral. The deployment artifact is
produced only when the boundary path is passed explicitly:

```sh
.venv/bin/python scripts/build_lambda.py \
  --boundary deploy/boundaries/vautyn-iam-001.json
```

Freshness verification of that same artifact:

```sh
.venv/bin/python scripts/build_lambda.py \
  --verify \
  --boundary deploy/boundaries/vautyn-iam-001.json
```

Terraform continues to read
`build/lambda/vautyn-correlation-worker.zip`. A boundary change changes
the packaged bytes, the manifest `operator_boundary` hash, and
`filebase64sha256`. The reviewed ZIP includes
`boundaries/vautyn-iam-001.json`. Its digest matches the reviewed
digest. Collector, investigator, and SDK modules are not added. The
preserved SDK wheel was not rebuilt.

| Field | Value |
| --- | --- |
| Artifact path | `build/lambda/vautyn-correlation-worker.zip` |
| SHA-256 | `af5bc897b4e8677a087245ce55d1ee654c5164f7145d5ca00514aa689bdcaf9c` |
| Terraform `source_code_hash` | `r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=` |
| Packaged path | `boundaries/vautyn-iam-001.json` |
| Deployed path | `/var/task/boundaries/vautyn-iam-001.json` |

Omitting `--boundary` still builds a worker ZIP without this
account-specific file.

## Environment changes

Current worker environment:

- `VAUTYN_TABLE=vautyn-spans`
- `VAUTYN_CORRELATION_QUEUE_ARN=arn:aws:sqs:us-east-1:623242866475:vautyn-correlation`

Proposed additions, only when
`correlation_policy_processing=required`:

- `VAUTYN_POLICY_PROCESSING=required`
- `VAUTYN_BOUNDARY_PATH=/var/task/boundaries/vautyn-iam-001.json`

Terraform defaults remain `correlation_policy_processing=disabled` and
an empty boundary path, so generic plans do not silently enable required
mode. The two existing variables are unchanged. Role, runtime, handler,
timeout, memory, and `demo_shared` reserved concurrency (`-1`) stay as
deployed.

## IAM permissions

Live inline policy `vautyn-correlation-worker` on
`vautyn-correlation-worker-tf`, inspected 16 September 2026 00:02 UTC,
already allows:

- `dynamodb:GetItem` and `dynamodb:PutItem` on
  `arn:aws:dynamodb:us-east-1:623242866475:table/vautyn-spans`
- `dynamodb:Query` on `.../table/vautyn-spans/index/GSI1` only
- queue consume, SQS-via-KMS decrypt, and worker log writes

There is no `dynamodb:LeadingKeys` condition. Finding keys
`ACCOUNT#{account}` / `FINDING#...` are already covered by the table
resource. **No IAM update is necessary.** The generated plan does not
change `aws_iam_role_policy.correlation_worker`. Scan, DeleteItem,
wildcard resources, a new table, GSI, queue, or configuration service
were not added.

Existing versus proposed worker IAM: identical.

Attribution access on `vautyn-agent-role-tf` is unchanged.

## Inactive infrastructure flags

The plan used the current applied flags:

```hcl
collector_ingress_enabled          = true
investigator_hosting_enabled       = true
attribution_acceptance_enabled     = true
correlation_pipeline_enabled       = false
correlation_mapping_only_enabled   = false
correlation_concurrency_mode       = "demo_shared"
correlation_policy_processing      = "required"
correlation_boundary_path          = "/var/task/boundaries/vautyn-iam-001.json"
```

## Investigator UI mismatch and recovery

Cause: Terraform `fileset(web/dist, "**")` treats every local dist file
as an `aws_s3_object.investigator_ui` instance. The 14 September 2026
local frontend build replaced the deployed hashed investigator package
with landing-page files and renamed investigator assets. The first 4.3
plan therefore wanted to create those new objects, update `index.html`,
and destroy the four currently deployed hashed files. `config.js` is a
separate `aws_s3_object.investigator_runtime_config` resource and was
not part of that drift.

There is no Terraform variable for an isolated UI snapshot, so the
smallest reversible fix is to restore `web/dist` to the verified
deployed package after archiving the current build.

Preserved current frontend (gitignored; hashes verified after copy):

- `build/frontend/web-dist-current-20260916T000730Z/`
- Manifest: `build/frontend/web-dist-current-20260916T000730Z/MANIFEST.json`

That archive still holds the seven 14 September files, including
`landing.html` and the renamed investigator/landing assets. Frontend
source under `web/src` and `web/landing.html` was not modified.

Verified deployed snapshot (read-only S3 + Terraform state):

- Bucket: `vautyn-investigator-ui-30258319`
- Staging: `build/frontend/investigator-ui-deployed-20260916T000737Z/`
- Manifest: `build/frontend/investigator-ui-deployed-20260916T000737Z/MANIFEST.json`

Paginated `list-objects-v2` returned exactly six objects. Downloaded
plaintext bytes were checked with MD5 (`filemd5` / Terraform `etag`),
not by treating the S3 ETag as authoritative by itself. For these
AES256 objects the ETag happened to equal that MD5; the acceptance
check is still the downloaded-body MD5 against Terraform state.

Terraform-managed investigator UI objects restored into `web/dist`:

| Key | MD5 (`filemd5` / state etag) | Content-Type | Cache-Control |
| --- | --- | --- | --- |
| `index.html` | `70d294d9930d19e31e313bd16f709b79` | `text/html` | `no-store` |
| `assets/index-CxHQewOu.js` | `3cf74ff6781a57f59ea83e8d23fcaafc` | `application/javascript` | immutable |
| `assets/index-BNTCm_9H.css` | `f21011198e470ea5d4f7ca38c3b26fb5` | `text/css` | immutable |
| `assets/index-Bdf4ZWXx.js` | `955383e968fe0ec1aa55b0ffffd1ccc7` | `application/javascript` | immutable |
| `assets/index-B8h7oHod.css` | `fd7cb05b07170ee462a00cee14c0f881` | `text/css` | immutable |

`index.html` references `/assets/index-CxHQewOu.js`,
`/assets/index-BNTCm_9H.css`, and `/config.js`. The other two hashed
files remain because Terraform still manages them for cached tabs. They
were restored by key, not dropped because the current index no longer
names them.

`config.js` (`etag` `bd8514b3ddb14942b31a43e16368ac40`, `no-store`) was
downloaded for inspection only. It is not copied into `web/dist`.

Provenance: Terraform state serial 158 plus read-only
`s3api list-objects-v2` / `head-object` / `get-object` as
`vautyn-operator` in `623242866475` / `us-east-1` at 16 September 2026
00:07:37 UTC. No upload, invalidation, or state edit.

## Saved plans and validator

Rejected first plan (keep for contrast; do not apply):

- `build/terraform/alpha01-part4-3-disabled.tfplan`
- `build/terraform/alpha01-part4-3-disabled.json`

Current review-only plan:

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
  -out=../build/terraform/alpha01-part4-3-disabled-20260916.tfplan
terraform -chdir=infra show -json \
  ../build/terraform/alpha01-part4-3-disabled-20260916.tfplan \
  > build/terraform/alpha01-part4-3-disabled-20260916.json
.venv/bin/python scripts/validate_policy_worker_plan.py \
  --plan build/terraform/alpha01-part4-3-disabled-20260916.json
```

Validator result for the 16 September plan: **`policy_worker_ready`**.

The validator allowlists the correlation worker update (package hash and
reviewed policy environment). It inspects complete `planned_values`,
including child modules. Mapping UUID must remain
`c2069cca-084f-4a69-869d-f42f9c1bde42` with `enabled=false`. An
EventBridge correlation-queue target is forbidden. Incomplete JSON is
not classified as an already-deployed no-op. IAM updates pass only when
they match a reviewed policy document, not because the address contains
`worker`.

## Resource-by-resource plan summary

Current plan generated 16 September 2026 00:08:22 UTC after refresh.
Terraform reported **0 to add, 1 to change, 0 to destroy**.

| Address | Action | Assessment |
| --- | --- | --- |
| `aws_lambda_function.correlation_worker` | update in place | Intended: package hash `0/8Y8B3MNIY/72dx0MGGQPwUsDyc+JrljU9vkgs+nPs=` → `r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=`; add `VAUTYN_POLICY_PROCESSING=required` and `VAUTYN_BOUNDARY_PATH=/var/task/boundaries/vautyn-iam-001.json`. Role, runtime, handler, concurrency, table, and queue ARN unchanged. |

Not in the current plan: investigator UI objects, `config.js`, collector
or investigator Lambdas, Cognito, CloudFront, APIs, worker IAM, mapping
enablement, EventBridge correlation-queue target, queues, evidence,
DynamoDB schema, concurrency, replacements, or destroys.

Outputs would add `correlation_policy_processing=required` and
`correlation_boundary_path=/var/task/boundaries/vautyn-iam-001.json`.

The rejected 00:03:13 UTC plan remains on disk for comparison. Do not
apply it.

## Avoiding later frontend drift in worker plans

Terraform has no isolated investigator-UI input. `web/dist` is the
deployment directory. Before another worker-only plan:

1. Do not run `npm --prefix web run build` (or `build:vercel`) unless a
   separately reviewed UI rollout is intended.
2. Keep every currently managed hashed object in `web/dist`, even when
   the latest `index.html` no longer references it.
3. Keep landing-page outputs in
   `build/frontend/web-dist-current-20260916T000730Z/` (or a newer
   archive) rather than in `web/dist` while planning worker changes.
4. Leave `config.js` out of `web/dist`; Terraform renders it.
5. Re-run `validate_policy_worker_plan.py` on a fresh full-stack plan.
   Do not use `-target`, `ignore_changes`, or state edits.

## Verified inactive state

Read-only inspection, 16 September 2026 00:02:55 UTC (preflight),
00:07:37 UTC (UI snapshot), and 00:08:09–00:08:22 UTC (mapping check
and restored plan refresh):

- Account `623242866475`, region `us-east-1`, Terraform workspace
  `default`, caller `vautyn-operator`.
- Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` State `Disabled`.
- EventBridge rule `vautyn-iam-attach-role-policy` has the log probe
  target only. Correlation queue ARN is absent. Preflight
  `processing_target_count=0`.
- Worker reserved concurrency is unset (`demo_shared`). SQS
  `maximum_concurrency` remains `5`.
- Collector ingress and investigator hosting remain enabled in state.
- Attribution deny-only policy and target role remain present.
- Collector and investigator Lambda hashes still match the local
  packages; those functions are not in the plan.
- Preflight status `ready` with the existing shared-capacity warning.

## Applied state (16 September 2026 00:11 UTC)

`terraform apply` of
`build/terraform/alpha01-part4-3-disabled-20260916.tfplan` completed:
**0 added, 1 changed, 0 destroyed**.

Observed without Lambda invocation:

- Worker `State=Active`, `LastUpdateStatus=Successful`,
  `LastModified=2026-09-16T00:11:46.000+0000`.
- Deployed `CodeSha256=r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=`.
- Environment:
  `VAUTYN_POLICY_PROCESSING=required`,
  `VAUTYN_BOUNDARY_PATH=/var/task/boundaries/vautyn-iam-001.json`,
  `VAUTYN_TABLE=vautyn-spans`,
  `VAUTYN_CORRELATION_QUEUE_ARN=arn:aws:sqs:us-east-1:623242866475:vautyn-correlation`.
- Unchanged: role `vautyn-correlation-worker-tf`, runtime `python3.12`,
  handler `vautyn.worker.lambda_handler`, timeout `30`, memory `256`,
  reserved concurrency unset (`demo_shared`).
- Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` remains `Disabled`.
- Paginated EventBridge targets: log probe only; correlation-queue
  target absent.

This does **not** prove the packaged boundary loaded at runtime. That
requires later authorized execution.

Follow-up full-stack plan
`build/terraform/alpha01-part4-3-disabled-followup-20260916.tfplan`
showed **no changes**. Validator result: `already_deployed`. Not applied.

## Rollback considerations

If a later accepted apply updates only the worker package and
environment, rollback is another reviewed plan that restores the
previous ZIP hash and omits the two policy variables
(`correlation_policy_processing=disabled`). Keep
`correlation_pipeline_enabled=false` and
`correlation_mapping_only_enabled=false`. Do not destroy investigator UI
objects, queues, or attribution resources as a rollback for this
change.

The rejected first plan remains unused. Rollback, if later authorized,
is a new reviewed plan that restores the previous ZIP hash and sets
`correlation_policy_processing=disabled`.

## Status

Part 4.3 is **deployed and inactive**. Required policy processing is
configured on the existing worker. The SQS mapping remains Disabled and
the EventBridge correlation-queue target remains absent. Part 4 remains
pending end-to-end acceptance. Part 4.4 is executed and passed for one
worker-replay. Part 3 worker-attribution acceptance remains pending.
