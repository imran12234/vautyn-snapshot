# AWS Support draft — reduced Lambda concurrency quota

Do not submit this source-controlled template without replacing placeholders
from a current, read-only preflight. Do not request a quota value merely because
it passes Service Quotas input validation.

## Subject

Clarify the supported Lambda reserved-concurrency path for a reduced-quota demo
account

## Environment

- AWS account: `<ACCOUNT_ID>`
- Region: `<REGION>`
- Lambda quota code resolved from Service Quotas: `<QUOTA_CODE>`
- Workload: one controlled SQS-triggered correlation worker

## Request

We are deploying a small demonstration workload with these fixed controls:

- Lambda function reserved concurrency: `5`
- SQS event-source maximum concurrency: `5`
- Pipeline disabled until deployment checks pass

Current read-only results:

- Lambda `GetAccountSettings` reports total concurrent executions of
  `<APPLIED_LIMIT>` and unreserved concurrent executions of
  `<UNRESERVED_LIMIT>`.
- Service Quotas reports an applied `Concurrent executions` value of
  `<APPLIED_QUOTA>` and an AWS default value of `<DEFAULT_QUOTA>`.
- Existing regional function reservations total `<EXISTING_RESERVATIONS>`.
- `PutFunctionConcurrency` for a reservation of `5` failed with
  `InvalidParameterValueException`: it would reduce unreserved concurrency
  below the account-specific minimum.
- A Service Quotas request for `15` failed with
  `IllegalArgumentException`, stating that the request must be greater than the
  default value of `1000`.
- Service Quotas request history contains no request created by that rejected
  call.

We are not requesting `1001`. We need the smallest supported account adjustment
that permits a reservation of `5` while retaining Lambda's required unreserved
capacity.

Please:

1. Confirm the minimum unreserved concurrency applicable to this reduced-quota
   account and Region.
2. Explain why the applied value is below the published default while the quota
   request API validates against that default.
3. Identify the supported path to raise or graduate this reduced quota only as
   far as necessary for the five-unit function reservation.
4. Confirm the applied account limit that must be observed before retrying
   `PutFunctionConcurrency`.

## Diagnostic references

- Failed Lambda operation request ID: `<LAMBDA_REQUEST_ID>`
- Rejected Service Quotas operation request ID: `<QUOTA_REQUEST_ID_OR_UNAVAILABLE>`
- Read-only preflight output captured at: `<TIMESTAMP>`

No credentials, request signatures, Terraform state, or application payloads
should be attached to the case.
