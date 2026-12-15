# Demo 1 cleanup plan (review only — do not execute)

Prepared 11 September 2026. **No apply, receive, delete, detach, policy
change, activation, commit, or push has been performed from this
document.**

Keep collector ingress. Keep processing disabled. Do not purge
`vautyn-correlation-dlq`. Do not delete evidence, spans, correlations,
or worker logs.

Current intended live state (last verified during DLQ identification):

- Account `623242866475` / `us-east-1`
- Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` **Disabled**
- EventBridge SQS processing target **absent**
- `vautyn-correlation` `0/0/0`
- `vautyn-correlation-dlq` **`2/0/0`** (not empty)
- `collector_ingress_enabled=true`
- `correlation_pipeline_enabled=false`
- `correlation_mapping_only_enabled=false`
- `correlation_concurrency_mode=demo_shared`
- `attribution_acceptance_enabled=true`
- Deny-only policy still attached to the attribution target from the
  live positive-attribution run (Terraform does **not** track that
  attachment)

## Phase 1 — detach the deny-only policy (manual IAM)

The simulator attached
`arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only` to
`vautyn-attribution-target-tf` with `iam:AttachRolePolicy`. That
attachment is outside Terraform state. Destroying the customer-managed
policy while it is still attached will fail.

Exact action:

```sh
aws iam detach-role-policy \
  --role-name vautyn-attribution-target-tf \
  --policy-arn arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only
```

Verify (expect no attached managed policies):

```sh
aws iam list-attached-role-policies --role-name vautyn-attribution-target-tf
aws iam list-role-policies --role-name vautyn-attribution-target-tf
```

Stop if AdministratorAccess or any other policy is present. Do not
attach anything. Do not touch `vautyn-spike-target-tf`.

## Phase 2 — remove the temporary attribution permission, policy, and role

Terraform-only, after Phase 1. Generate a **fresh** plan. Do not reuse
saved plans.

Expected variable set (preserve ingress; do not enable processing):

```hcl
collector_ingress_enabled          = true
correlation_pipeline_enabled       = false
correlation_mapping_only_enabled   = false
correlation_concurrency_mode       = "demo_shared"
attribution_acceptance_enabled     = false
```

Example (review the JSON before any apply):

```sh
.venv/bin/python scripts/build_lambda.py --verify
.venv/bin/python scripts/build_collector.py --verify
terraform -chdir=infra plan \
  -var='collector_ingress_enabled=true' \
  -var='correlation_pipeline_enabled=false' \
  -var='correlation_mapping_only_enabled=false' \
  -var='correlation_concurrency_mode=demo_shared' \
  -var='attribution_acceptance_enabled=false' \
  -out=../build/terraform/demo1-attribution-cleanup.tfplan
terraform -chdir=infra show -json \
  ../build/terraform/demo1-attribution-cleanup.tfplan \
  > build/terraform/demo1-attribution-cleanup.json
```

Apply **only** if the plan is limited to destroying these addresses:

| Address | AWS object |
| --- | --- |
| `aws_iam_role_policy.agent_attribution_attach[0]` | inline policy `vautyn-attribution-attach` on `vautyn-agent-role-tf` |
| `aws_iam_policy.attribution_deny_only[0]` | customer-managed `vautyn-attribution-deny-only` |
| `aws_iam_role.attribution_target[0]` | role `vautyn-attribution-target-tf` |

`data.aws_iam_policy_document.agent_attribution_attach[0]` may disappear
from planned values; it is not an AWS destroy.

**Reject the plan** if it:

- enables the mapping or creates an EventBridge SQS target
- disables collector ingress or destroys collector invoke / HTTP API
- destroys `vautyn-agent-role-tf`, `vautyn-spike-target-tf`, queues,
  DLQ, worker, KMS, evidence bucket, or spans table
- replaces unrelated resources
- shows attaches or policy updates other than removing
  `vautyn-attribution-attach`

After an authorized apply, confirm:

```sh
aws lambda get-event-source-mapping \
  --uuid c2069cca-084f-4a69-869d-f42f9c1bde42 \
  --query State
# expect Disabled

aws events list-targets-by-rule --rule vautyn-iam-attach-role-policy
# correlation queue ARN must not appear; paginate until NextToken is absent

aws iam get-role-policy \
  --role-name vautyn-agent-role-tf \
  --policy-name vautyn-attribution-attach
# expect NoSuchEntity

terraform -chdir=infra output attribution_acceptance_enabled
# expect false
```

Keep `collector_url` present. Keep `vautyn-collector-invoke` on the
agent role.

## Phase 3 — separately propose deleting only the two identified DLQ messages

**Not part of Phases 1–2.** Do not purge. Do not receive from
`vautyn-correlation`. Do not redrive. Do not delete any other MessageId.

Evidence already preserved (do not wait to copy after delete):

- Fixture body: `tests/fixtures/synthetic_dlq_malformed_message.json`
- Identities and hashes: `tests/fixtures/dlq_recovery_identified_messages.json`
- Overlap history: `tests/fixtures/dlq_isolation_interrupted_runs.json`
- Worker categories/message IDs in `/aws/lambda/vautyn-correlation-worker`
  (14-day retention)

Allowed MessageIds, and only these:

1. `446d8b0b-9800-47fd-b3d0-868103183668` (recovered authorized malformed)
2. `ad9eefef-c9ec-4a79-93e7-0906962d827e` (overlapping malformed)

Bodies must still equal the fixture (token
`VAUTYN-SYNTHETIC-DLQ-MALFORMED-298cb54a`, MD5
`027234256f798f31d187ac61c0a1dc1f`, 388 bytes) before delete.

Suggested later grant (not authorized now):

1. Live mapping exactly Disabled; paginate EventBridge targets; source
   queue counts remain `0/0/0`.
2. `ReceiveMessage` on **`vautyn-correlation-dlq` only**, with a
   non-zero visibility timeout (DLQ default `30`),
   `AWS_MAX_ATTEMPTS=1`, enough to obtain receipt handles for those two
   ids. Do not use `VisibilityTimeout=0` if the intent is delete.
3. `DeleteMessage` only when `MessageId` is one of the two listed ids
   and the body still matches the fixture.
4. `GetQueueAttributes` afterward. If counts are not `0/0/0`, **stop**.
   Report leftover ids. Never `PurgeQueue`.

Forbidden:

```sh
aws sqs purge-queue --queue-url https://sqs.us-east-1.amazonaws.com/623242866475/vautyn-correlation-dlq
aws sqs start-message-move-task ...
aws sqs receive-message --queue-url https://sqs.us-east-1.amazonaws.com/623242866475/vautyn-correlation
aws sqs delete-message  # unless MessageId is one of the two identified ids
```

## Out of scope (do not include in this cleanup)

- Worker mapping enablement or EventBridge SQS target
- Collector ingress disable
- Spike-target role, denied-escalation evidence, or positive-attribution
  S3/DynamoDB items
- Git commit or push
- Reserved-concurrency quota changes

## Execution order when later authorized

1. Re-read live mapping, targets, and queue counts (no receive).
2. Phase 1 detach.
3. Fresh Phase 2 plan; apply only if it matches the destroy set above.
4. Stop. Phase 3 waits for a separate grant after reviewers confirm the
   preserved DLQ evidence is enough.
