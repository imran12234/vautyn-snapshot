# Operator setup and Terraform state

Phase 0 migration completed on 24 September 2026 with owner authorization;
that migration changed no application resources. Phase 1 deployment and
processing changes are recorded below.

## Active destination

- AWS account: `623242866475`, verified read-only with STS on 24 September.
- Region: `us-east-1`.
- Bucket: `vautyn-tfstate-623242866475-us-east-1`.
- State key: `vautyn/operator/terraform.tfstate`.
- Native S3 state locking: `use_lockfile = true`, Terraform 1.10 or newer.
- Bucket settings: versioning, SSE-S3, all public access blocked, and a
  policy denying non-TLS requests. Keep it separate from application teardown.
- The operator needs bucket ListBucket and object GetObject/PutObject on the
  state key; GetObject/PutObject/DeleteObject on its `.tflock` key. Do not
  grant application roles access to the state bucket.

See the official [S3 backend documentation](https://developer.hashicorp.com/terraform/language/backend/s3).
Never use the Object Lock COMPLIANCE evidence bucket for mutable Terraform
state and lock files. Credentials belong in the AWS credential provider chain,
not backend configuration or Git.

## Migration verification

`terraform init -migrate-state` ran from the original checkout and completed.
The destination was empty before the copy. Bucket versioning, AES256 encryption,
all public-access blocks and the TLS-only policy were verified before uploading.
The local backend metadata identifies S3, the expected bucket/key, and
`use_lockfile = true`. The state object has version
`PKEdx7XarxQZiV_myUl1SILihZ1980_O`; no current lock object remains.

The protected original backup remains under `build/state-backups/20260924/`.
`remote-verified.tfstate` contains the downloaded copy (mode 0600).
All 91 resource records and outputs compare exactly. All three passing check
results compare identically after normalizing list order.

Metadata changed: original lineage `000370c1-bfd4-0e9a-6a9d-a37dc1fd90ea`,
serial 208; remote lineage `bdd5ab08-2316-8268-3dc1-5ad0ee381957`, serial 1.
Investigation of [Terraform 1.15.8 state persistence](https://github.com/hashicorp/terraform/blob/v1.15.8/internal/states/remote/state.go)
shows that persistence into an absent remote object refreshes metadata to empty
and generates a new lineage and initial serial. This explains the observed
change; no state rewrite was used to conceal it. Treat the remote state as the
active lineage; do not apply historical saved plans or push the old backup over
it. Backups remain recovery evidence. Lock contention was not tested.

The following procedure is retained for reference; do not repeat this migration.

## Backup and migration (specific owner approval required)

1. Stop concurrent Terraform writers. Use the original checkout
   `/Users/imran/vautyn/infra`, which contains the existing state. Do not copy
   that state into an empty worktree or initialize a new empty remote state.
2. A restricted local backup was prepared at
   `build/state-backups/20260924/terraform.tfstate` in the original checkout,
   with matching SHA-256
   `8c6859e5dae854da53ca87dd92de813310e165b2da6a29c2b1d947b9a130c66b`.
   Recheck the source immediately before migration; if changed, take a new
   timestamped backup and review it. This local copy is not disaster recovery.
3. After approval, create the dedicated bucket and enable its four settings
   above before uploading any state. Verify account, bucket ownership,
   versioning, encryption, public-access block and TLS policy. If the bucket
   already exists unexpectedly, stop rather than adopting or overwriting it.
4. Place the reviewed `backend.tf` in the original checkout and use the
   supplied backend configuration (the `.example` contains this operator
   account's exact non-secret destination; adapt it for other deployments):

   ```sh
   terraform -chdir=/Users/imran/vautyn/infra init -migrate-state -backend-config=backend.s3.hcl.example
   ```

   Inspect the migration prompt and confirm only the existing local state
   moving to this empty destination. Do not use `-force-copy`, `-reconfigure`,
   state push, import, apply, destroy, or a refresh to make migration pass.
5. After copying, download the remote object into a restricted, gitignored
   backup file. Compare lineage, serial and the full resources/outputs to the
   original backup. Verify the remote object has a version ID. Check Terraform's
   local backend metadata says S3, the expected bucket/key and locking enabled.
   These checks verify configuration and data preservation, not a lock-contention
   test. Never print raw state. If checks fail, stop all Terraform operations and
   investigate; preserve both copies and bucket versions.
6. Only after verification, initialize worktrees against the same backend
   with ordinary `terraform init -backend-config=backend.s3.hcl.example`.
   Never run a migration from a worktree lacking the original state. Retain the
   local backup, protect it, and never commit it. Do not delete the remote bucket
   during application shutdown.

Backend migration does not authorize enabling processing, changing IAM roles,
running acceptance harnesses, receiving DLQ messages or deploying application
resources. The procedures below are instructions for separately approved
future operations.

## Enable processing

Processing is disabled by default. Enable it only for an approved live run,
after the release code and complete Terraform plan have been reviewed. Use the
canonical checkout initialized against the active S3 backend and the full,
non-secret operator variable file used for the stack. Keep the boundary file
and policy mode consistent with the deployed worker.

For repeatable run-specific overrides, save a separate non-secret tfvars file
and record its path with the review:

```hcl
correlation_pipeline_enabled = true
correlation_policy_processing = "required"
correlation_boundary_path     = "/var/task/boundaries/vautyn-iam-001.json"
```

Create and inspect a named plan using both the stack's normal variables and
the run overrides. Confirm the plan enables the EventBridge queue target and
SQS worker mapping together, sets policy processing to `required`, and has no
unrelated changes. Only the owner applies a specifically approved plan.
Record the applied plan, enabled state, run evidence, and intended shutdown
time. Do not receive, purge, or redrive DLQ messages as part of activation.

## Disable processing

After the run, create a separately reviewed plan that sets
`correlation_pipeline_enabled = false` while preserving the rest of the stack
configuration. Confirm it removes the EventBridge correlation-queue target
and disables the worker mapping; the log probe target may remain. The owner
applies the approved plan. Verify the mapping and target are disabled or absent
using a fresh refresh-only plan and read-only service checks. Record the
verification and keep the saved plan and evidence with the release record.

Disabling processing leaves collector ingress, investigator hosting, the
policy mode, stored evidence, IAM attachments, and queues in place. Messages
already queued may remain. Do not receive, purge, or redrive them without
separate approval. The latest recorded post-refresh state is processing Disabled
on 2 October 2026; see the Phase 3 closeout below. This is a dated observation,
not a live status check.

## Phase 3 live acceptance and closeout

The owner-approved deployment and three live runs used fresh merged `main` at
`963617c` (package version `0.2.0`) on 1 October 2026. A rule-only saved plan
first updated only the EventBridge pattern. The fresh full plan then applied
exactly 8 additions, 6 changes and 9 deletions: three Lambda code updates,
the dedicated investigator UI (one new bundle, three updates and nine old-asset
deletions), disposable S3 resources and two alarms. It changed no existing KMS,
queue or worker role policy. The earlier plan with extra policy writes was
rejected and never applied. Applied and rejected plan hashes are preserved in
[live evidence](evidence/phase3-live-acceptance-20261001.json).

The targeted activation added only the queue target and enabled the mapping.
Read-only status showed Enabled, policy mode `required`, and approximate queue
and DLQ backlog zero. The harness ran once per case in order: cold IAM
quickstart with `PIP_NO_CACHE_DIR=1`, S3 success, S3 denied. All passed. The
unchanged journals and six sanitized investigator API captures preserve IAM
`match / within_boundary` and both S3 `match / cannot_evaluate` results, with
`unsupported_action` for S3 policy evaluation. The denied run independently
recorded `AccessDenied`. Selected CloudTrail fields corroborate all three AWS
request IDs and session identities. The cold run built and installed version
`0.2.0`; human setup time was not measured.

The denied-result browser check was **Claude-observed after the owner signed
in**. The event showed `unsupported_action`; its linked session showed a
terminal `match` with `AccessDenied`, the matching bucket and digest, and the
qualification that a match does not mean the bucket changed. This meets D13
for these recorded S3 attempts; the original IAM denied-resource match
requirement remains unmet.

On 2 October, the targeted shutdown removed only the queue target and disabled
the mapping (0 additions, 1 change, 1 deletion). Status showed Disabled and
approximate queue/DLQ backlog zero. The owner separately approved the saved
refresh-only plan after reviewing its observations: the already-applied S3
agent policy, the successful test's bucket policy and provider empty-value
normalization. Refresh applied with 0 resource actions and 0 output changes.
Post-refresh service and backend reads verified Disabled, the queue target
absent and all three enablement outputs false; see
[shutdown evidence](evidence/phase3-shutdown-20261002.json).

The throwaway bucket `vautyn-s3-acceptance-cd9e0bcd` retaining the success-run
`DenyInsecureTransport` policy is expected. Its canonical SHA-256 is
`bde85b68e6539f87e4bbbe511e4014b71246afa12a80f463cef29d02bb28990e`.
The bucket, IAM grants, alarms and hosting remain deployed. Removing them
requires a separate reviewed infrastructure change. No queue messages were
received, purged or redriven, and no live action was repeated.

## Full application teardown

Teardown is a separately reviewed and approved operation. First disable
processing and verify the EventBridge queue target is absent and the mapping
is disabled. Stop producers and preserve any evidence and logs required for
investigation. Review evidence retention before removing resources: the
evidence bucket uses versioning and Object Lock compliance retention, so
protected objects cannot be deleted before retention expires. Do not try to
shorten compliance retention to make teardown succeed.

Use the complete current Terraform configuration and a fresh plan. Inspect
every destroy, especially IAM policies/roles, queues and DLQ, CloudTrail,
evidence storage, investigator hosting, and acceptance resources. The owner
must approve and apply the teardown plan. If protected objects prevent bucket
deletion, leave the bucket and its data in place and revisit after retention
expires. Keep the separate Terraform state bucket and lock file until the
application teardown is verified and the owner has chosen a state-retention
plan; never delete the state backend as part of application teardown.

## Cost drivers

This repository does not publish a current monthly price. Estimate the actual
deployment with the AWS Pricing Calculator and the account's usage before
leaving resources enabled. Cost depends on region, traffic, retention, and
whether the correlation worker is reserved or shares account capacity.

The main cost components are CloudTrail management-event delivery and storage;
versioned, Object Lock protected evidence in S3; DynamoDB on-demand reads and
writes; EventBridge, SQS and DLQ requests; Lambda requests and execution time,
including worker retries; CloudWatch log ingestion and retention; and the
HTTP API, Cognito, S3-hosted investigator UI, and CloudFront distribution.
The Terraform state bucket also incurs storage and request charges. Disabling
the correlation pipeline stops its event target and worker mapping, but does
not remove these standing resources or their storage, logging, or hosting
costs. Full teardown is required to remove ongoing resource charges, subject
to evidence retention and the retained state backend.

## Local worktree setup

The Phase 0 worktree is `.worktrees/phase0`, branch `codex/phase0-setup`,
based on merged `main` at `d57a515`. It has its own `.venv` and frontend
dependencies. Codex is already installed on this machine.

For future worktrees, use `python -m venv .venv`, then
`.venv/bin/python -m pip install -e '.[dev]'` and `npm --prefix web ci`.
Before the full Python suite, build the collector, investigator and worker
ZIPs with the repository build scripts (worker boundary:
`deploy/boundaries/vautyn-iam-001.json`). Existing verified ZIPs can be reused
only when their source/lock manifests pass `--verify` in that checkout.
Historical local acceptance artifacts are optional and must retain named skips.

Run `.venv/bin/python -m pytest -q -rs`, `npm --prefix web test`, and
`npm --prefix web run build`. Do not claim that unavailable historical
acceptance artifacts were retested.

## Investigator UI deployment and old assets (D11)

`npm --prefix web run build` and `build:vercel` write `web/dist`; they do not
change Terraform upload inputs. Run `npm --prefix web run build:investigator`
before an investigator UI deployment. It builds only `index.html` and its
investigator dependencies into `build/frontend/investigator-deploy`, copying
only the investigator favicon. Landing HTML, bundles, fonts and media are not
uploaded. Terraform continues to own and render `config.js` separately.

The investigator deployment uses only the dedicated deploy directory. On the
reviewed decoupling apply, Terraform removes the previously managed hashed UI
assets that are no longer in that directory. Do not retain those old objects
as rollback copies; rollback is a separately reviewed redeployment of a known
build. Verify the deployed UI after cutover. The landing page remains on Vercel.

No AWS calls or Terraform plan were run for this change. The owner must review
and specifically authorize the live plan and apply, including deletion of old
hashed objects and the absence of UI asset changes after an ordinary build.
That deployment acceptance condition remains unverified locally.
