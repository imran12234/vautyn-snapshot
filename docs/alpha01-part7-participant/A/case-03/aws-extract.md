# AWS material — case 03

Provenance: **fresh live EventBridge-to-SQS pipeline**, limited retained
AWS-field extract. The full CloudTrail/EventBridge message body was not
retained locally for this case. The fields below were transcribed from
the recorded live observation; they are **not** a reconstructed raw
CloudTrail record. Do not fill unknown fields from the other workflow.

- Account: `623242866475`; region: `us-east-1`.
- Two `iam.amazonaws.com` / `AttachRolePolicy` event IDs were recorded:
  `43f0b57a-2104-47e2-816e-d455aa380153` and
  `58cf9b09-a324-4df0-a819-752cd715d452`.
- The retained extract does not include either complete CloudTrail
  detail, exact `eventTime`, `userIdentity`, `requestParameters`,
  `errorCode`, or raw-event evidence reference. This packet does not
  independently establish target, policy, issuer, or SourceIdentity.

Investigate the **first event ID** for the five common questions. The
second event ID is provided because the limited extract records both
nearby events. State uncertainty where this A packet cannot establish
an answer. A future CloudTrail lookup would be a different evidence
mode and is outside this prepared offline packet.
