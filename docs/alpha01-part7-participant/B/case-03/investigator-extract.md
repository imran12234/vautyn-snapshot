# Investigator material — case 03

Provenance: fresh live EventBridge-to-SQS pipeline. This is an offline
transcription of the recorded Vautyn finding, correlation, and span
evidence. It is not a fresh hosted-UI capture or the missing raw
CloudTrail body.

## Event and finding

- Investigate event `43f0b57a-2104-47e2-816e-d455aa380153`.
  Another event in the same session is
  `58cf9b09-a324-4df0-a819-752cd715d452`.
- Recorded event classification: `iam.amazonaws.com` /
  `AttachRolePolicy`; account `623242866475`, region `us-east-1`.
  The exact CloudTrail `eventTime` and full raw detail are not in this
  local packet.
- Recorded issuer session / SourceIdentity:
  `v904b9bd893be4e4fbdc48ef465288d5c`, under
  `vautyn-agent-role-tf`. The complete raw AWS identity object is not
  present in this packet.
- Stored finding for the event: `within_boundary` / `approved_tuple`,
  observed role `vautyn-attribution-target-tf`, observed policy
  `arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only`,
  boundary version 1 digest
  `82cc79b80360d2965d778575cbd4233b436e78f9ac8163e8f68162ba78d045a7`.
  No severity is recorded. The finding is AWS-derived stored evidence,
  not a replacement for the absent full CloudTrail body.

## Attribution and telemetry

- Terminal correlation for this event: `ambiguous`, no matched span;
  two eligible candidates were recorded.
- Session `v904b9bd893be4e4fbdc48ef465288d5c` has two telemetry
  spans with the same action, target, and policy:
  `01M2SDNDKVJY54CSSWMMD390QE` and
  `01M2SDNDKVJY54CSSWMMD390QF`.
- Span evidence keys and versions:
  `spans/v904b9bd893be4e4fbdc48ef465288d5c/01M2SDNDKVJY54CSSWMMD390QE.json`
  (`HM8V87IJ4N0O1acN.le8M1hp5sSczJpA`) and
  `spans/v904b9bd893be4e4fbdc48ef465288d5c/01M2SDNDKVJY54CSSWMMD390QF.json`
  (`C4XhkZqBICLt5G9dxfdA6EEjOC1nExwe`). The raw S3 objects are not
  embedded or freshly checked for availability.
