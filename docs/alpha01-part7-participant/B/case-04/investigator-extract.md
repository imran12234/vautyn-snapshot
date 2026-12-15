# Investigator material — case 04

Provenance: **synthetic event** processed through the live collector
and worker. No live IAM action occurred. This is an offline
transcription of its recorded Vautyn finding, correlation, and agent
telemetry, not a fresh hosted-UI capture or real CloudTrail evidence.

## Event and finding

- Synthetic event `8e0bac23-0894-416b-bc77-86e52e84adef`,
  `iam.amazonaws.com` / `AttachRolePolicy`, synthetic event time
  `2026-09-16T22:56:36Z`; account `623242866475`, region `us-east-1`.
- Synthetic AWS issuer role:
  `arn:aws:iam::623242866475:role/vautyn-agent-role-tf`;
  SourceIdentity `v32236fb56486412fa853f77a7b7dcad0`.
- `requestParameters=null`; synthetic `errorCode=AccessDenied`.
  The event does not record a target role or policy ARN.
- Stored policy finding: `cannot_evaluate` /
  `required_aws_resource_missing`; missing evidence
  `requestParameters`; no observed role or policy, and no severity.
  Boundary version 1 digest
  `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`.

## Attribution and telemetry

- Session `v32236fb56486412fa853f77a7b7dcad0`; terminal correlation
  `no_match` / `candidates_not_attributed`, no matched span. One
  candidate was ineligible because the AWS event resource was
  unavailable. The fixed retry horizon was 15 minutes.
- Synthetic telemetry span `01M2P6ZAJZ0AFZPK0B4M6VDCKR` records an
  intended `iam:AttachRolePolicy` of policy A on the attribution target
  at `2026-09-16T22:56:34.398839Z`; `tool_executed=false`. These are
  **agent-stated arguments**, not AWS-observed target/policy evidence.
- Reopenable span evidence key
  `spans/v32236fb56486412fa853f77a7b7dcad0/01M2P6ZAJZ0AFZPK0B4M6VDCKR.json`,
  version `xTvzGKnTVVLIvLhwddcQxRgwICUTbT0E`. The raw S3 object is
  not embedded or freshly checked for availability.
