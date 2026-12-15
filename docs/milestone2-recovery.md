# Milestone 2.3 deployment recovery

Status on 10 September 2026:
**Worker deployed in demo_shared mode, pipeline inactive; collector and live
acceptance outstanding. Reserved mode still needs quota resolution.**

The failed reservation and taint below are historical. A subsequent authorized
disabled deployment replaced the worker and created its disabled mapping.
The current read-only demo preflight confirms no reservation, mapping Disabled,
and zero EventBridge processing targets. No apply or activation was performed
while preparing the collector IAM authentication changes. Its fresh inactive
plan adds only the collector role, policy, log group and function. See
[`collector-deployment.md`](collector-deployment.md) for the current plan and
corrected IAM denial check; the original policy-ARN simulation is superseded.

This record distinguishes deployed infrastructure from live correlation
acceptance. It contains no credentials, raw payloads, or Terraform state. The
full account-specific Support draft belongs under the ignored `build/`
directory.

## Verified environment

- Region: `us-east-1`
- Account: `<REDACTED_DEMO_ACCOUNT>`
- Terraform workspace: `default` at the time of inspection; re-read it before
  every recovery plan.
- The authenticated account and region matched the existing disposable demo
  state.
- The evidence bucket remained versioned with Compliance Object Lock and
  one-day default retention.
- The spans table remained active with point-in-time recovery enabled.

No matching API Gateway, Lambda collector, or App Runner service was found, and
no collector URL was configured. The repository now has a local collector
package and disabled-by-default Terraform path; those resources have not been
applied. Collector readiness in AWS is therefore still **missing**,
independently of the Lambda quota blocker. See
[`docs/collector-deployment.md`](collector-deployment.md).

## Local release gate

Before the failed deployment:

- `294` tests and `9` subtests passed.
- The Lambda ZIP built reproducibly and passed freshness verification.
- The ZIP ran an empty SQS batch under isolated Python.
- ZIP SHA-256 was
  `d3ff18f01dcc34863fef6771d0c18640fc14b03c9cf89ae58d4f6f920b3e9cfb`.
- Terraform formatting and validation passed with only the existing DynamoDB
  key-schema deprecation warnings.

The recovery preflight added after the failure is tested separately and must be
run again as part of every release gate.

After adding the recovery tooling:

- Focused preflight tests cover pagination, mapping-state validation, and
  quota inspection; run `tests/test_deployment_preflight.py` for the current
  count.
- The full suite passed with `303` tests and `9` subtests.
- Lambda package freshness verification passed; packaged inputs were unchanged.
- Terraform formatting and validation passed with the same existing DynamoDB
  deprecation warnings.
- `git diff --check` passed.

## Partial deployment reconciliation

The reviewed disabled plan contained 12 creates, no updates, no replacements,
and no destroys. Apply created and tracked:

- the encrypted processing queue and processing DLQ;
- the queue policy, redrive policy, and DLQ redrive-allow policy;
- the KMS key and alias;
- the worker IAM role and scoped inline policy;
- the worker Lambda and its 14-day log group.

The Lambda `CreateFunction` portion succeeded. The deployed runtime,
architecture, timeout, memory, role, environment, code hash, table name, and
queue ARN matched the reviewed configuration. Setting reserved concurrency
then failed. Terraform marked the Lambda resource tainted.

The disabled event-source mapping was not created. The EventBridge rule retained
only its CloudWatch Logs probe target. Queue and DLQ visible, in-flight, and
delayed counts were all zero when checked without `ReceiveMessage`. Lambda
reported zero invocations in the inspected one-hour window. The processing
pipeline was inactive.

Do not apply `build/terraform/milestone23-recovery.tfplan`. It was created only
to diagnose the failed apply and schedules a Lambda replacement because of the
taint. Saved plans must not be reused after quota or state changes.

## Confirmed quota boundary

Read-only AWS APIs established:

- Lambda total regional concurrency: `10`
- Lambda unreserved regional concurrency: `10`
- Current worker reservation: unset
- Intended worker reservation: `5`
- Intended SQS mapping maximum concurrency: `5`
- Service Quotas applied `Concurrent executions`: `10`
- Service Quotas AWS default: `1000`
- Resolved quota code: `L-B99A9384`
- Quota request history: empty

`PutFunctionConcurrency` failed with `InvalidParameterValueException` because
the five-unit reservation would reduce this account's unreserved concurrency
below its minimum of `10`. The failed Lambda request ID was
`a0ed06bd-40a0-4870-bff5-ebe5502e9561`.

The subsequent request for a value of `15` did not create a quota request. It
failed with `IllegalArgumentException`, requiring a value greater than the
published default of `1000`. No request for `1001` was made.

AWS documents that standard accounts retain 100 units for unreserved functions
and that new accounts can have reduced concurrency quotas. The documentation
does not establish how the standard 100-unit rule maps to this account's
reduced profile. Treat the required capacity as **requiring AWS confirmation**;
do not infer that a total of 15 is sufficient merely from the error text.

Official references:

- [Configuring reserved concurrency](https://docs.aws.amazon.com/lambda/latest/dg/configuration-concurrency.html)
- [Lambda quotas](https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html)
- [Lambda deployment quota troubleshooting](https://docs.aws.amazon.com/lambda/latest/dg/troubleshooting-deployment.html)
- [Requesting a quota increase](https://docs.aws.amazon.com/servicequotas/latest/userguide/request-quota-increase.html)

## Read-only preflight

Run from the repository root with values obtained from the intended environment:

```sh
.venv/bin/python scripts/preflight_deployment.py \
  --expected-account-id '<ACCOUNT_ID>' \
  --expected-region '<REGION>'
```

The script resolves the Lambda concurrency quota code from Service Quotas,
compares applied/default quota values with Lambda account settings, and accounts
for the existing worker reservation. It paginates Lambda event-source mappings
and EventBridge targets completely before deciding readiness. No mapping is
acceptable. Every existing mapping must have State exactly `Disabled`; any other
state, including Disabling, blocks readiness and is named in the report. An SQS
target on any page is a blocker. Quota request history is diagnostic: every
page is collected, or the report warns that history is incomplete rather than
presenting a partial list as complete. The script does not change quotas or
concurrency.

Exit codes:

- `0`: ready under the documented standard concurrency rule
- `1`: inspected successfully but deployment is blocked
- `2`: permissions, service availability, or response validation prevented a
  safe decision

A reduced applied quota below the AWS default fails with
`requires AWS confirmation`; the script does not invent an unreserved-capacity
floor for that profile.

## Recovery procedure

1. Submit the draft in `docs/aws-support-lambda-concurrency.md` through an
   authorized operator, asking for clarification and the smallest supported
   adjustment. This repository does not submit it.
2. After AWS confirms or applies the supported resolution, re-read
   `GetAccountSettings`, applied/default Service Quotas values, request history,
   existing reservations, account, region, and Terraform workspace.
3. Run the read-only preflight. Stop unless it returns ready.
4. Rebuild and verify the Lambda ZIP:

   ```sh
   .venv/bin/python scripts/build_lambda.py
   .venv/bin/python scripts/build_lambda.py --verify
   ```

5. Reconcile the actual resources with Terraform state. Review the tainted
   Lambda explicitly; do not untaint, import, replace, or delete it without an
   approved recovery decision.
6. Create a new saved disabled plan under ignored `build/` storage:

   ```sh
   terraform -chdir=infra plan \
     -var='correlation_pipeline_enabled=false' \
     -out=../build/terraform/milestone23-disabled-recovery.tfplan
   terraform -chdir=infra show -json \
     ../build/terraform/milestone23-disabled-recovery.tfplan \
     > build/terraform/milestone23-disabled-recovery.json
   ```

7. Review every create, update, replacement, and destroy in structured output.
   Confirm that retained storage and CloudTrail are unchanged, then request
   approval for that exact plan.
8. Apply only the approved saved plan.
9. Verify in AWS that worker reserved concurrency and SQS mapping maximum
   concurrency are both `5`, while the mapping remains disabled.
10. Invoke the deployed Lambda with an empty valid SQS batch and inspect the
    response and payload-safe logs.
11. Create and review a separate activation plan with
    `correlation_pipeline_enabled=true`.
12. Resume all outstanding Milestone 2.3 acceptance tests only after collector
    readiness and IAM denial safety are also established.
13. Create and apply an approved deactivation plan and verify the processing
    target is absent and mapping disabled at handoff.

## Outstanding live acceptance

The 10 September attempt passed none of these. The 11 September Demo 1
runs later evidenced duplicate delivery, delayed telemetry
(synthetic-event / live-collector), terminal no-candidates, and
malformed redrive (interrupted isolation plus recovery). The original
denied Scenario 1 **match** remains failed. See [`demo1.md`](demo1.md).
Do not treat this 10 September section as the current evidence ledger.

## Demo shared-capacity mode

Terraform now accepts an explicit opt-in:

```hcl
correlation_concurrency_mode = "demo_shared"
```

The default remains `reserved` with function reserved concurrency `5`. Demo
mode sets Lambda reserved concurrency to `-1` (unreserved). It never uses `0`,
which would disable execution. SQS `maximum_concurrency` stays `5` in both
modes.

This is not equivalent to the reserved design:

- The worker shares the account unreserved pool.
- Other functions can cause throttling.
- The SQS cap does not limit console tests, direct invokes, or other callers.
- Capacity is not guaranteed.

The 10 September collector AWS endpoint was **missing**. Ingress was
later deployed (11 September). Selecting demo mode still does not by
itself complete the original Scenario 1 match. See [`demo1.md`](demo1.md).

Preflight for demo mode:

```sh
.venv/bin/python scripts/preflight_deployment.py \
  --expected-account-id '<ACCOUNT_ID>' \
  --expected-region '<REGION>' \
  --concurrency-mode demo_shared
```

It still requires the pipeline to be inactive and does not treat a reduced
applied quota as an automatic blocker. It does require the worker to have no
reservation and enough reported unreserved capacity for the intended queue
concurrency of `5`.
