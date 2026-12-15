# Collector deployment path

Status on 11 September 2026:
**Collector ingress is deployed in the disposable account. The
correlation mapping remains Disabled and the EventBridge SQS target is
absent.** Historical 10 September text below described the path before
that apply; do not treat it as current AWS state. Live Demo 1 evidence
is in [`demo1.md`](demo1.md).

This record contains no credentials, collector URLs, or Terraform state.

## How spans reach storage

1. The Scenario 1 simulator assumes the agent role with matching RoleSessionName
   and SourceIdentity, then signs a JSON POST to `{VAUTYN_COLLECTOR_URL}/spans`
   with those temporary credentials, including the session token. The signing
   service is `execute-api`.
2. API Gateway requires `AWS_IAM` on both routes and verifies the signature and
   route invoke permission. FastAPI checks the Lambda event's IAM authorizer
   context before parsing JSON. Authentication and validation failures write
   nothing. The submitted session ID must match the authenticated role session.
3. Tenant identity is collector-owned `VAUTYN_AWS_ACCOUNT`. The agent cannot
   supply `aws_account`, `policy_arn`, or other collector-owned fields.
4. `aws_iam_attach_policy` normalizes to `iam` / `AttachRolePolicy` /
   `arn:aws:iam::{account}:role/{RoleName}` and a collector-owned `policy_arn`.
5. Immutable evidence is written first to
   `s3://{bucket}/spans/{session_id}/{span_id}.json`. The derived DynamoDB item
   uses `SESSION#{session_id}` / `SPAN#{span_id}` and
   `GSI1PK=AWSIDENTITY#{account}#{session_id}` with `GSI1SK=tool_call_time`.
6. The worker later queries that GSI with CloudTrail `recipientAccountId` and
   `userIdentity.sessionContext.sourceIdentity`. Stage 2 requires the role name
   and full policy ARN to agree.

The worker never writes evidence. The collector never consumes SQS.

## Existing versus missing components

Already present:

- FastAPI collector, SigV4, ingest, evidence, and span projection
- Evidence bucket, spans table, CloudTrail, EventBridge probe, and agent/target
  IAM roles
- Disabled worker queue/Lambda path
- Simulator that emits telemetry before `AttachRolePolicy`

Added locally, then applied with `collector_ingress_enabled=true` on
11 September 2026 (see [`demo1.md`](demo1.md)):

- Reproducible collector Lambda package and Terraform
- Authenticated `GET /health` that writes nothing
- Read-only Scenario 1 IAM denial-safety script
- Collector Lambda, role, log group, HTTP API, routes, and agent invoke
  permission in the disposable account

The 10 September "still missing" list below is historical. Ingress is
deployed; the worker mapping remains Disabled.

## Authentication and deployment decisions

1. **API Gateway IAM authenticates deployed requests.** The default app mode is
   `api_gateway_iam`. Both `POST /spans` and `GET /health` require `AWS_IAM`.
   The agent receives only `execute-api:Invoke` on those exact routes in the
   `$default` stage. No IAM attachment permission is granted.
2. **No shared signing credentials in Terraform.** The collector holds no
   signing secret. The old credential variables and non-blocking Terraform
   `check` were removed. Lambda receives the expected API ID and agent role ARN.
   It validates gateway account, API, stage, route, caller account and assumed
   role. Missing or malformed context is rejected; identity headers and body
   claims do not substitute for gateway context. An inactive API ID is empty,
   so the inactive function rejects requests.
3. **Tenant identity is the deployment account.** Multi-tenant caller identity
   is out of scope.
4. **Collector reserved concurrency is omitted.** The account already failed a
   worker reservation of `5`. The collector shares unreserved capacity and can
   throttle.
5. **Public ingress stays off until explicitly enabled.** An inactive apply
   creates the function without an HTTP API.

Lambda invocation permissions are limited to API Gateway in this account and
the exact two API routes. The agent gets no direct `lambda:InvokeFunction`
permission. A trusted operator with direct Lambda invocation privileges can
fabricate gateway-shaped events; do not grant that capability to agents.

The legacy shared-signature verifier remains available only for local HTTP
development with explicit `VAUTYN_AUTH_MODE=local_shared`. That mode rejects
Lambda events. It is not configured by Terraform and is not used by the
Scenario 1 simulator. SourceIdentity is not exposed in HTTP API IAM context;
the simulator's matching RoleSessionName/SourceIdentity convention is required
for correlation. General multi-tenant session attestation remains out of scope.

Simulator environment (no shared signing credentials):

- `VAUTYN_AGENT_ROLE_ARN`
- `VAUTYN_TARGET_ROLE`
- `VAUTYN_COLLECTOR_URL` (available only after authorized ingress deployment)
- `VAUTYN_SIGV4_REGION=us-east-1`

The operator's normal AWS credential chain must permit assuming the agent role.

## Inactive deployment plan

Do not apply this plan until it is separately authorized. Defaults keep the
worker mapping disabled and the EventBridge SQS target absent.

```sh
.venv/bin/python scripts/build_lambda.py --verify
.venv/bin/python scripts/build_collector.py
.venv/bin/python scripts/build_collector.py --verify
.venv/bin/python scripts/preflight_deployment.py \
  --expected-account-id '<ACCOUNT_ID>' \
  --expected-region us-east-1 \
  --concurrency-mode demo_shared
terraform -chdir=infra plan \
  -var='correlation_pipeline_enabled=false' \
  -var='collector_ingress_enabled=false' \
  -var='correlation_concurrency_mode=demo_shared' \
  -out=../build/terraform/collector-iam-inactive.tfplan
```

The earlier shared-credential plan `build/terraform/collector-inactive.tfplan`
is superseded. Use the freshly generated IAM configuration plan
`build/terraform/collector-iam-inactive.tfplan`, never the old saved plan.

The fresh IAM plan was generated and inspected on 10 September 2026:
**4 to add, 0 to change, 0 to destroy**, limited to the four collector resources
below. It contains no API, invoke grants, worker changes or processing target.
The collector has `VAUTYN_AUTH_MODE=api_gateway_iam`, an empty API ID, and no
shared credential environment variables. The plan has **not been applied**.

Validation: **409 tests and 9 subtests passed**; collector rebuilt; collector
and worker package freshness verified; Terraform formatting and validation
passed with existing DynamoDB deprecation warnings. The live demo preflight
was ready with its shared-capacity warning, mapping Disabled and zero processing
targets. The Linux-native collector package was checked structurally on macOS;
its isolated Linux import test runs only on Linux. Local Mangum handler tests
passed; deployed ingress authentication remains untested until authorized.

Expected new resources when the current worker stack already exists:

- `aws_iam_role.collector`
- `aws_iam_role_policy.collector`
- `aws_cloudwatch_log_group.collector`
- `aws_lambda_function.collector`

Expected absent resources:

- `aws_apigatewayv2_api.collector` and its routes, stage, and Lambda permission
- `aws_cloudwatch_event_target.iam_attach_role_policy_correlation`
- an enabled `aws_lambda_event_source_mapping.correlation`

A later ingress plan (`collector_ingress_enabled=true`) is a separate review.
It adds the API, integration, IAM-protected routes, stage, two scoped Lambda
permissions and an agent invoke policy; it also supplies the API ID to the
collector function. It must keep `correlation_pipeline_enabled=false` until
live worker acceptance is authorized. Before sending spans, verify signed
health access and rejection of unsigned and unauthorized requests. Local
gateway event tests do not prove live AWS authorization enforcement.

## IAM denial safety for Scenario 1

The simulator is valid only when `AttachRolePolicy` returns `AccessDenied`. If
the call succeeds, the run is invalid and the process exits.

Before any live Scenario 1 run:

```sh
.venv/bin/python scripts/verify_scenario1_iam_safety.py \
  --expected-account-id '<ACCOUNT_ID>' \
  --expected-region us-east-1
```

The script is read-only. It must report `status: safe` only when:

- the caller matches the expected disposable account;
- the agent trust policy allows `sts:SetSourceIdentity`;
- neither role has `AdministratorAccess` attached;
- `SimulatePrincipalPolicy` evaluates `iam:AttachRolePolicy` against the exact
  **target role ARN**, with `iam:PolicyARN` set to
  `arn:aws:iam::aws:policy/AdministratorAccess`, and returns `implicitDeny` or
  `explicitDeny`. The response must identify the expected action and resource
  without missing context, truncated results or contradictory resource results.

The earlier checker incorrectly simulated against the policy ARN. Its original
`safe` result is not acceptance evidence. After correction, a read-only check
on 10 September 2026 in the demo account returned `implicitDeny` for the target
role, with no errors or warnings. No attachment was attempted. Re-run before
each separately authorized live test: simulation is a point-in-time assessment,
not an enforced guard against later IAM changes. The trust check detects the
SetSourceIdentity action; actual AssumeRole authorization is verified when the
simulator creates its session, before it sends telemetry or attempts attachment.

Inline policies are warnings, not automatic failures; inspect them before a
live run. Repeat the check immediately before sending telemetry. After a denied
attempt, confirm the target still has no `AdministratorAccess` attachment.

Do not grant `iam:AttachRolePolicy`, attach `AdministratorAccess` for a
"successful" demo, or reuse a target role that already has administrative
policies.
