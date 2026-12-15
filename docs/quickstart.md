# Agent integration quickstart

This runs one `iam:AttachRolePolicy` call against a disposable, allowlisted
target and lets an investigator inspect its CloudTrail correlation. It assumes
an existing Vautyn deployment; provisioning a new account is outside this
integration quickstart. Vautyn observes an AWS action and may attribute it to
a tool span. It does not prove the agent's prompt or intent.

## 1. Prepare the deployment and IAM access

The operator needs a deployed collector and investigator UI. For this example,
the Terraform deployment must have:

- `collector_ingress_enabled=true` and `investigator_hosting_enabled=true`;
- `attribution_acceptance_enabled=true`, which creates the disposable target,
  deny-only policy, and exact `iam:AttachRolePolicy` grant;
- `correlation_pipeline_enabled=true` so EventBridge sends the CloudTrail event
  to the worker; and
- `correlation_policy_processing=required` with
  `correlation_boundary_path=/var/task/boundaries/vautyn-iam-001.json` so the
  worker writes a policy finding and event-ID lookup can find this run.

Terraform defaults leave ingress, hosting, acceptance resources, processing,
and policy processing off. The repository's deployment had processing **off**
at the [Phase 1 closeout](operations.md#phase-1-deployment-and-closeout). The
operator must review and authorize a separate activation plan before the live
run. Keep all other deployment variables consistent with the current stack;
do not apply only this list as if it were a complete configuration. Events
processed while policy processing was off cannot later be found by event ID.
The boundary must allow the exact agent role, target role, and deny-only policy
used below. A different policy, even on the same role, is outside this example.

The principal running the example needs AWS credentials from the normal boto3
credential chain and permission for **both** `sts:AssumeRole` and
`sts:SetSourceIdentity` on the Vautyn agent role. That role's trust policy must
also allow both actions for the principal. The Terraform agent role does so
for its configured operator principal. The assumed agent role needs
`execute-api:Invoke` on the collector's `POST /spans` route, plus
`iam:AttachRolePolicy` limited to the disposable target and deny-only policy.
The Terraform acceptance resources provide these grants when enabled. Use
investigator credentials for the UI; do not give them to the agent.

From an operator checkout already initialized against the correct remote
backend, copy these non-secret Terraform outputs into the shell that will run
the agent:

```sh
export AWS_REGION=us-east-1
export VAUTYN_AGENT_ROLE_ARN="$(terraform -chdir=infra output -raw agent_role_arn)"
export VAUTYN_TARGET_ROLE_NAME="$(terraform -chdir=infra output -raw attribution_target_role_name)"
export VAUTYN_DENY_ONLY_POLICY_ARN="$(terraform -chdir=infra output -raw attribution_deny_only_policy_arn)"
export VAUTYN_COLLECTOR_URL="$(terraform -chdir=infra output -raw collector_url)"
export VAUTYN_INVESTIGATOR_UI_URL="$(terraform -chdir=infra output -raw investigator_ui_url)"
: "${VAUTYN_AGENT_ROLE_ARN:?}" "${VAUTYN_TARGET_ROLE_NAME:?}" "${VAUTYN_DENY_ONLY_POLICY_ARN:?}" "${VAUTYN_COLLECTOR_URL:?}" "${VAUTYN_INVESTIGATOR_UI_URL:?}"
```

Use the deployment's actual region if it differs. Confirm that none of these
outputs is empty or `null`, and that the policy ARN matches the boundary's
allowlist. Do not put AWS credentials, session tokens, or signed URLs in the
environment examples, script, or shared run notes.

## 2. Build and install the current SDK wheel

Run this from the repository root with Python 3.11 or newer. The temporary
directory is unique, so an older wheel cannot be selected by mistake.
Keep the same shell open for the remaining commands:

```sh
export VAUTYN_QS_DIR="$(mktemp -d)"
python3 -m venv "$VAUTYN_QS_DIR/build-venv"
"$VAUTYN_QS_DIR/build-venv/bin/python" -m pip wheel --no-deps --wheel-dir "$VAUTYN_QS_DIR/wheel" .
python3 -m venv "$VAUTYN_QS_DIR/agent-venv"
"$VAUTYN_QS_DIR/agent-venv/bin/python" -m pip install "$VAUTYN_QS_DIR"/wheel/vautyn-*.whl
"$VAUTYN_QS_DIR/agent-venv/bin/python" -c 'from vautyn.sdk import Session; from vautyn.transport import CollectorTransport; print("SDK import OK")'
```

The base wheel includes the SDK's runtime dependencies. It does not need the
`server` extra. The package is not advertised here as a public registry
install; this builds it from the checked-out source.

## 3. Run one instrumented action

Save this as `$VAUTYN_QS_DIR/quickstart-agent.py`. It uses the same temporary AWS
credentials for the signed collector request and the IAM call. The SDK
assumes the role once, setting both STS `RoleSessionName` and
`SourceIdentity` to the Vautyn session ID. The temporary credentials do not
refresh automatically.

```python
import os

from vautyn.sdk import Session
from vautyn.transport import CollectorTransport


region = os.environ["AWS_REGION"]
role_name = os.environ["VAUTYN_TARGET_ROLE_NAME"]
policy_arn = os.environ["VAUTYN_DENY_ONLY_POLICY_ARN"]

session = Session()
aws = session.assume_role(os.environ["VAUTYN_AGENT_ROLE_ARN"], region_name=region)


def signing_credentials():
    frozen = aws.get_credentials().get_frozen_credentials()
    return {
        "AccessKeyId": frozen.access_key,
        "SecretAccessKey": frozen.secret_key,
        "SessionToken": frozen.token,
    }


collector = CollectorTransport(
    collector_url=os.environ["VAUTYN_COLLECTOR_URL"],
    region=region,
    credentials=signing_credentials,
)
call = session.start_tool_call(
    tool_name="aws_iam_attach_policy",
    arguments={"RoleName": role_name, "PolicyArn": policy_arn},
    instruction="Attach the approved deny-only policy to the disposable target role",
)
delivery = collector.send(call)
print("session_id:", session.session_id)
print("span_id:", call.span_id)
print("collector:", delivery.outcome, delivery.reason, delivery.status_code)

if delivery.outcome != "accepted" or delivery.status_code != 201:
    raise SystemExit("No fresh collector receipt; do not execute the IAM action")

response = aws.client("iam").attach_role_policy(
    RoleName=role_name,
    PolicyArn=policy_arn,
)
print("IAM request ID:", response["ResponseMetadata"]["RequestId"])
```

```sh
"$VAUTYN_QS_DIR/agent-venv/bin/python" "$VAUTYN_QS_DIR/quickstart-agent.py"
```

The span is captured at the tool boundary and submitted before the IAM
request. This example exits unless the collector returns a fresh `201`
receipt. Run the script **once** for a single test action; do not rerun it to
resolve a missing investigator result, because a rerun makes a new session,
span, and AWS action. An already attached policy may still yield a successful
IAM call and CloudTrail event while leaving the attachment set unchanged.

## 4. Inspect the result

Open `VAUTYN_INVESTIGATOR_UI_URL`, sign in as an investigator, and search for
the printed session ID. Allow for CloudTrail delivery and worker processing;
the collector receipt alone does not mean attribution is complete. Open the
AWS event in the session timeline and its finding. Record the event ID, AWS
request ID, correlation outcome, policy outcome, and evidence references.
The same event ID can then be opened using the UI's event lookup. Never copy
credentials or signed evidence URLs into run notes.

An eligible `match` is finalized when the worker finds it. An unresolved
attribution attempt keeps retrying; a `no_match` cannot become final before
the 15-minute deadline measured from the event's **first SQS receipt**. The
queue's 210-second visibility timeout makes retries roughly 3.5 minutes apart;
the first post-deadline attempt may be about 17.5 minutes after first receipt.
This is a configuration-based estimate, not a measured delivery time. For
this test, wait no more than 25 minutes after the IAM call. If there is still
no final result, stop waiting, record it as unresolved, and check pipeline and
collection health. The 25-minute cutoff is a test limit, not a guarantee that
the event was delivered or processed. An absent result is never itself a
`no_match`.

For the allowlisted successful action, a completed run should ordinarily show
`match` for the captured span and, independently, `within_boundary` for the
operator's approved tuple. Treat these as expected test observations, not a
guarantee. `ambiguous` selects no winner; `no_match` may reflect missing or
late telemetry or AWS evidence. Neither is a security alert. A policy result
of `cannot_evaluate` is separate from attribution. If the event is absent,
check deployment mode and collection health before interpreting it.

## Delivery outcomes and stopping rules

- `accepted` / HTTP `201`: a new span was stored. The example may perform its
  one IAM action.
- `accepted` / HTTP `200`: the identical span was already stored. This
  example stops rather than deciding whether an earlier AWS action ran.
- `rejected`: no accepted receipt. Fix the reported reason, such as payload,
  identity, or IAM authorization, before planning a new run.
- `uncertain`: a timeout, transport interruption, server error, redirect, or
  unusable receipt does **not** prove whether the span was stored. Preserve
  the original `ToolCall` and investigate. If retrying delivery, resend that
  same call; never mint a replacement span or automatically repeat the AWS
  action. The SDK does not retry on its own.

After the live test, the operator should return processing to the intended
state with a separately reviewed plan and record the shutdown. See
[operations](operations.md#phase-1-deployment-and-closeout) for the prior
shutdown pattern.

## 5. S3 throwaway-bucket quickstart

The second action is `s3:PutBucketPolicy`. This quickstart supports ARNs in
the **`aws` partition only**: collector normalization derives
`arn:aws:s3:::<bucket>`. GovCloud and China partition ARNs are not supported
by this S3 contract.

An operator must separately review and authorize provisioning with
`s3_acceptance_enabled=true`, collector ingress and investigator hosting,
`correlation_pipeline_enabled=true`, and policy processing `required` with
the operator boundary packaged. The complete non-secret variable example is
[`infra/terraform.tfvars.example`](../infra/terraform.tfvars.example); retain
the current stack's other values. This creates a random-suffixed throwaway
bucket with public access blocked and grants the agent **only**
`s3:PutBucketPolicy` on that bucket. The throwaway bucket uses
`force_destroy=true`; its eventual removal requires a separately reviewed
owner-authorized infrastructure change. Never target the investigator,
evidence, CloudTrail, or Terraform-state bucket.

After provisioning and activation are independently authorized, install the
current checkout for the harness:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
```

The operator running the harness needs the same agent-role assume/source
identity permissions described above, investigator-role assume permission,
and read access for the existing processing preflight. Run from a committed
operator checkout initialized against the correct remote Terraform backend.
The harness reads non-secret Terraform outputs for its bucket, role,
collector, and investigator API. `AWS_REGION` selects the region;
`VAUTYN_AGENT_ROLE_ARN` and `VAUTYN_COLLECTOR_URL` may supply the corresponding
values. An optional `--bucket` or `VAUTYN_S3_BUCKET_NAME` must exactly match
`s3_acceptance_bucket_name`; an arbitrary existing bucket is rejected.

For one owner-authorized successful request:

```sh
.venv/bin/python scripts/release_harness.py live-s3 --case success --confirm-live-aws-action
```

For one separately owner-authorized denied request:

```sh
.venv/bin/python scripts/release_harness.py live-s3 --case denied --confirm-live-aws-action
```

Both modes capture `aws_s3_put_bucket_policy` with `Bucket` and a JSON `Policy`.
The SDK stores `Policy` as canonical JSON text; the harness sends that exact
captured string to AWS. The collector independently derives the bucket ARN
and SHA-256 policy digest before telemetry projection can be truncated. The
policy denies insecure transport and does not grant public access. The denied
case adds an explicit deny for `s3:PutBucketPolicy` on this same bucket to its
STS session policy, while retaining the collector invocation permission.

Each mode makes at most one S3 attempt, and only after a fresh collector
HTTP `201`. It reuses the processing preflight, journal and investigator
polling. The journal is labelled `live`, with mode `live-s3` and the selected
case, and records only non-secret IDs, digest, error code and results. A pass
requires `match` to the captured span and independent AWS evidence for the
bucket and digest. The success case requires no recorded AWS error; the
denied case additionally requires `AccessDenied` in both the response and
CloudTrail observation. Both require the independent policy result
`cannot_evaluate / unsupported_action` because S3 attribution does not add
S3 boundary evaluation. A match does not mean the bucket changed.

The 25-minute poll deadline, uncertain-delivery stopping rules, and prohibition
on automatically repeating AWS actions apply to both modes. Preserve the
journal on failure or timeout and investigate before considering another run.
The denied-path match remains an expected observation until a separately
authorized live test passes; mocked or synthetic tests do not establish that
claim. The IAM denied-resource requirement remains unmet when CloudTrail
omits the required resource evidence.
