# Case E — corrected worker inactive deployment preparation

Status at this preparation checkpoint: **corrected worker and Case E
IAM prerequisites deployed and verified inactive; Case E live
acceptance had not yet executed**. Prepared locally on 18 September
2026 from `feature/scenario1-agent-simulator` at
`5b75758bd49ca7faa673e58801b4c1fe98463c1c`, with the existing
working-tree correction preserved. The subsequent Case E attempts,
including the later passing run, are recorded in the
[live procedure](alpha01-part6-case-e-live-procedure.md) and
[reconciliation](alpha01-acceptance-reconciliation.md). Part 6 is
incomplete and the original denied Scenario 1 remains unresolved.

## Local correction and package

Required-policy processing now completes a supported event whose valid
assumed-role identity lacks the `sourceIdentity` field only after a
policy finding is durably `created` or validated as `already_present`.
It logs `attribution_skipped` / `source_identity_absent`, with
`message_completed=true`, and creates no session or correlation.
Malformed, null, or blank SourceIdentity and malformed identity do not
take this path. Rejection, uncertain persistence, conflict, and
collision-recovery failure still fail the SQS record. Valid-session
delayed telemetry still retries. Attribution-only mode is unchanged.
The mocked tests establish the local contract, not live acceptance.

The boundary-aware worker build used
`deploy/boundaries/vautyn-iam-001.json`. The validated boundary is
version `1` with digest
`82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`.
`scripts/build_lambda.py --verify --boundary` passed: its manifest
matches the current worker source and pinned dependencies, and the ZIP
contains `boundaries/vautyn-iam-001.json` plus the current `worker.py`,
`correlate.py`, and policy modules. A separate local import check loaded
`vautyn.worker`, `vautyn.correlate`, `vautyn.policy_process`, and
`vautyn.evaluate` from the ZIP path itself.

| Artifact | Value |
| --- | --- |
| Worker ZIP | `build/lambda/vautyn-correlation-worker.zip` |
| ZIP SHA-256 | `c9a183d0f76858c76eeaa8f233a03f7e27ebfcb71c3b1721c708c4844f3ff47a` |
| Terraform `source_code_hash` | `yaGD0PdoWMdu6qjyM6A/fifr/LccOxchxwjEhE8/9Ho=` |
| Previously deployed worker hash at preflight | `r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=` |

No collector, investigator, SDK, or frontend package was rebuilt.

## Historical preflight before the worker deployment

Read-only AWS and local-workspace checks on 18 September 2026 used the
operator IAM user credentials. This table records the earlier worker
preflight, not the later IAM deployment verification or a Case E action.

| Check | Observed |
| --- | --- |
| Caller / account | `arn:aws:iam::623242866475:user/vautyn-operator` / `623242866475` |
| Region / Terraform workspace | `us-east-1` / `default` |
| Mapping `c2069cca-084f-4a69-869d-f42f9c1bde42` | exactly `Disabled` |
| EventBridge targets, all pages | probe log target only; no correlation queue target |
| Source queue / DLQ | `0/0/0` / `2/0/0` visible, in-flight, delayed |
| Worker | `Active`, last update `Successful`, Python 3.12, expected role and handler, required policy mode and packaged boundary path; old deployed code hash above |
| Policy A and B | both exist; both attached to `vautyn-attribution-target-tf` |
| Agent attach grant | `iam:AttachRolePolicy` on only the attribution target, conditioned on policy A or B |
| Case E role at this earlier preflight | `vautyn-case-e-unrelated-role-tf` did not exist |

The direct IAM attachment listing confirmed A+B. One reusable harness
attachment helper returned an inaccessible/malformed error; that
helper result was not treated as a successful observation. No queue
message was received or changed.

## Saved inactive worker plan

The plan was made with the existing `infra/terraform.tfstate`, workspace
`default`, refresh enabled, state locking disabled, and explicit values
for the deployed features. It used no `-target`, state migration, or
replacement state. The JSON was produced from the **same saved binary**
and classified with `validate_policy_worker_plan.py --package-only`.

| Plan artifact | Value |
| --- | --- |
| Binary | `build/terraform/part6-case-e-worker-inactive-20260918T052000Z.tfplan` |
| Binary SHA-256 | `4f4ac48462402523016366f913aea6954d049b0a4d9528e37b6df82ad8b4769d` |
| JSON | `build/terraform/part6-case-e-worker-inactive-20260918T052000Z.json` |
| Classifier | `policy_worker_package_only_ready` |
| Resource changes | `0` add, `1` change, `0` destroy |

The sole resource change is an in-place package update of
`aws_lambda_function.correlation_worker`: `source_code_hash`
`r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w=` →
`yaGD0PdoWMdu6qjyM6A/fifr/LccOxchxwjEhE8/9Ho=`.
`last_modified` became known after apply. Required policy
environment, boundary path, role, runtime, handler, memory, timeout,
and concurrency stay unchanged. The saved plan retains
`attribution_case_b_enabled=true`, `attribution_acceptance_enabled=true`,
`collector_ingress_enabled=true`, `investigator_hosting_enabled=true`,
`correlation_pipeline_enabled=false`,
`correlation_mapping_only_enabled=false`, and `demo_shared`.
All Terraform outputs are no-ops. There is no IAM, queue, EventBridge,
frontend, other Lambda, environment, concurrency, or replacement change.

The exact saved binary was applied **once** after a fresh validated
preflight, with a durable `attempting` journal entry before dispatch.
Terraform reported `0 added, 1 changed, 0 destroyed` and exit 0. The
deployment journal is
`build/acceptance/part6-case-e-inactive-worker-deployment-20260918T052845Z.json`.
Fresh read-only verification found Lambda `Active` / last update
`Successful`, deployed `CodeSha256`
`yaGD0PdoWMdu6qjyM6A/fifr/LccOxchxwjEhE8/9Ho=`, required policy
configuration unchanged, mapping exactly `Disabled`, no correlation
queue target across paginated EventBridge targets, source queue
`0/0/0`, DLQ `2/0/0`, and policy B, the scoped grant, and A+B target
attachments intact. A saved follow-up full-stack plan
`build/terraform/part6-case-e-worker-postapply-nochange-20260918T053000Z.tfplan`
(SHA-256 `270136f067531a5560db57f405eec85b3940692dd3b37a88cc77573847940d9d`)
has **zero resource and output changes** and was not applied. These
observations do not establish live Case E message behavior.

## Separate Case E identity prerequisite

Before the IAM prerequisite deployment, the read-only role listing
contained no dedicated unrelated Case E role.
The existing spike target trusts the operator but has no inline or
attached permissions. The investigator caller role has no attach grant.
The agent role has the attach grant but is the monitored execution role,
so it cannot test an unrelated identity.

The reviewed role:
`arn:aws:iam::623242866475:role/vautyn-case-e-unrelated-role-tf`.
Its trust policy allows only this observed same-account operator
principal to call `sts:AssumeRole`:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "TrustCaseEOperator",
    "Effect": "Allow",
    "Principal": {"AWS": "arn:aws:iam::623242866475:user/vautyn-operator"},
    "Action": "sts:AssumeRole"
  }]
}
```

The only role permission is:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "AttachOnlyDenyPolicyAForCaseE",
    "Effect": "Allow",
    "Action": "iam:AttachRolePolicy",
    "Resource": "arn:aws:iam::623242866475:role/vautyn-attribution-target-tf",
    "Condition": {"ArnEquals": {
      "iam:PolicyARN": "arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only"
    }}
  }]
}
```

No collector, policy B, or unrelated IAM permission was added. The
trust deliberately omits `sts:SetSourceIdentity`; a future direct
AssumeRole call from the currently observed IAM user must also omit the
`SourceIdentity` parameter. AWS documents that SourceIdentity persists
across chained role sessions and requires `sts:SetSourceIdentity` in
the target trust when set. The current caller is an IAM user, not an
assumed-role session, and its attached `AdministratorAccess` plus the
deployed exact same-account user trust supports the proposed access
path; any explicit deny or changed credential path must be checked
again before execution. Do not infer the future CloudTrail field from
this proposal alone. Confirm the assumed session identity and event
only during a separately authorized future run.

The opt-in Terraform prerequisite uses
`attribution_case_e_enabled=true` together with
`attribution_acceptance_enabled=true`; the new flag defaults to false.
Once deployed, every future activation and shutdown plan must preserve
`attribution_case_e_enabled=true` and `attribution_case_b_enabled=true`.
The reviewed plan created only `aws_iam_role.attribution_case_e[0]` and
`aws_iam_role_policy.attribution_case_e_attach[0]`.

The reviewed full-stack IAM binary is
`build/terraform/part6-case-e-iam-review-20260918T053409Z.tfplan`
(SHA-256 `056f6a8ae739078578b0873d7d97fa5d3543cc6e55e94ea996c153ea0e40d313`).
Its JSON came from the exact binary and
`scripts/validate_case_e_iam_plan.py` classified it
`case_e_exact_iam_prerequisites_ready`: **2 creates, 0 updates, 0
destroys, 0 output changes**. The mapping remains disabled, the
correlation target absent, and the deployed worker hash and required
policy mode retained. The plan preserves Case B, collector ingress,
investigator hosting and frontend assets, and `demo_shared`. It used
full refresh without `-target`. This classifier proves the reviewed
Terraform delta, not future Case E behavior or an event.

## IAM deployment and inactive verification

On 18 September 2026, a fresh read-only preflight confirmed account
`623242866475`, caller `arn:aws:iam::623242866475:user/vautyn-operator`,
region `us-east-1`, workspace `default`, Terraform state serial `193`,
and absence of the Case E role. Worker `Active` / `Successful` with the
reviewed code hash, boundary version `1` and the digest above, required
policy mode, policy B, the agent's exact A+B scoped grant, and target
A+B attachments all matched. The mapping was exactly `Disabled`, the
correlation target absent across EventBridge pages, source queue
`0/0/0`, and DLQ `2/0/0`. Fresh JSON from the exact IAM binary again
classified `case_e_exact_iam_prerequisites_ready`; its SHA-256 was
rechecked immediately before apply.

The exclusive [deployment journal](../build/acceptance/part6-case-e-iam-deployment-20260918T054230Z.json)
contains a durable `attempting` entry before dispatch. Terraform
applied the exact reviewed binary **once**, exited `0`, and reported
`2 added, 0 changed, 0 destroyed`: only the role and its inline grant.

Fresh read-only IAM verification found
`arn:aws:iam::623242866475:role/vautyn-case-e-unrelated-role-tf`.
Its trust and inline permission match the exact documents above.
Paginated listings found only `vautyn-case-e-attach-policy-a` inline
and **zero attached managed policies**; the role has no permissions
boundary. Policy B, the original agent A+B grant, and target A+B
attachments remained intact. Worker code and configuration, boundary,
mapping `Disabled`, absent correlation target, source `0/0/0`, and DLQ
`2/0/0` remained as in preflight.

The saved follow-up full-stack plan
`build/terraform/part6-case-e-iam-postapply-nochange-20260918T054321Z.tfplan`
(SHA-256 `9822e0508a3be300391aef9fd129cd5315146b0dbb9f62473a876751fc4292be`)
retains `attribution_case_b_enabled=true` and
`attribution_case_e_enabled=true` with processing off and has **zero
resource and output changes**. It was not applied. Every future Case E
activation and shutdown plan must retain both true flags; unrelated
historical harness modes are unchanged.

The authoritative boundary, policy B, its scoped grant, and target
A+B attachments are unchanged. Future execution still needs separate
authorization, a fresh preflight for the intended operator and role
assumption, a bounded Case E run, and actual AWS finding and
processing evidence. This configuration verification does not prove
that a future session will omit SourceIdentity or pass Case E. Part 6
remains incomplete; the original denied Scenario 1 is unresolved.

Sources for the trust and inheritance rule: [AWS IAM source identity
guide](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html),
[AWS STS AssumeRole reference](https://docs.aws.amazon.com/cli/latest/reference/sts/assume-role.html).
