# Investigator material — case 01

Provenance: preserved live AWS event; recorded Vautyn state after one
preserved-event worker replay. This constrained offline transcription
uses fields from the recorded finding, correlation, and agent span.
It is not a fresh hosted-UI capture or a harness verdict.

## Event and finding

- Event `72aabfac-dee0-4411-8787-17dadd91b03e`,
  `iam.amazonaws.com` / `AttachRolePolicy`, at
  `2026-09-15T23:03:59Z`; account `623242866475`, region `us-east-1`.
- AWS issuer role:
  `arn:aws:iam::623242866475:role/vautyn-agent-role-tf`;
  SourceIdentity `v48450e2cfdb14a3386b267b8dc78deed`.
- AWS request parameters: `roleName=vautyn-attribution-target-tf`,
  `policyArn=arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only`.
  No `errorCode` is recorded in the preserved event.
- Stored policy finding: `within_boundary` / `approved_tuple`;
  boundary version 1, digest
  `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`;
  rule `VAUTYN-IAM-001` version 1. No severity is recorded.

## Attribution and telemetry

- Session `v48450e2cfdb14a3386b267b8dc78deed`; terminal correlation
  `match`, matched span `01M2KN025T8006YPJJD1QT1FA9`; one eligible
  candidate is recorded.
- Span `01M2KN025T8006YPJJD1QT1FA9` records
  `iam:AttachRolePolicy`, the attribution target role and deny-only
  policy A at `2026-09-15T23:03:55.322245Z`.
- Reopenable span evidence: S3 key
  `spans/v48450e2cfdb14a3386b267b8dc78deed/01M2KN025T8006YPJJD1QT1FA9.json`,
  version `pNAYGA2fqIFDxIXwzbkg8DRIxtIpQ1wA`. This packet does not
  embed the raw S3 object or prove its current availability.
