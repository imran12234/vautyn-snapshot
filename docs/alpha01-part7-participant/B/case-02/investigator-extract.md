# Investigator material — case 02

Provenance: fresh live agent/IAM action, then preserved live AWS event
processed by a preserved-event worker replay. This is an offline
transcription of recorded Vautyn state, not a fresh hosted-UI capture
or a harness verdict.

## Event and finding

- Event `0d097421-dd4c-4cd8-886b-164ad083b9ef`,
  `iam.amazonaws.com` / `AttachRolePolicy`, at
  `2026-09-17T16:53:41Z`; account `623242866475`, region `us-east-1`.
- AWS issuer role:
  `arn:aws:iam::623242866475:role/vautyn-agent-role-tf`;
  SourceIdentity `va37485d653394d59ad812e2052ce748e`.
- AWS request parameters: `roleName=vautyn-attribution-target-tf`,
  `policyArn=arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only-b`.
  No `errorCode` is recorded in the preserved event.
- Stored policy finding: `violation` / `unapproved_tuple`, severity
  `medium`; boundary version 1, digest
  `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`;
  rule `VAUTYN-IAM-001` version 1. Severity is this rule's label, not
  a finding of malicious intent.

## Attribution and telemetry

- Session `va37485d653394d59ad812e2052ce748e`; terminal correlation
  `match`, matched span `01M2R4KG215EKB9BFX6FK9T0CY`.
- Span `01M2R4KG215EKB9BFX6FK9T0CY` records
  `iam:AttachRolePolicy`, the attribution target role and policy B at
  `2026-09-17T16:53:38.497766Z`.
- Reopenable span evidence: S3 key
  `spans/va37485d653394d59ad812e2052ce748e/01M2R4KG215EKB9BFX6FK9T0CY.json`,
  version `xDYmQrQS9NzZSg3aD3LRa7V_vKCRXf8w`. This packet does not
  embed the raw S3 object or prove its current availability.
