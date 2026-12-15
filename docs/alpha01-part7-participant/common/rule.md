# Common operator rule and identity mapping

The [boundary JSON](boundary.json) is the same immutable operator input
in both workflows. It maps the AWS-observed execution role
`arn:aws:iam::623242866475:role/vautyn-agent-role-tf` to `VAUTYN-IAM-001`
version 1, boundary version 1. The allowed tuple is the JSON's exact
action, target role ARN, and policy ARN. No agent telemetry can select or
broaden this boundary.

General evaluation semantics supplied equally to A and B:

- A valid assumed-role issuer matching that configured role makes the
  boundary applicable. A different valid issuer has no applicable
  boundary. SourceIdentity identifies a session lookup; it is not the
  boundary authority and does not by itself prove which span caused an
  AWS event.
- For an applicable boundary, a valid allowed tuple gives
  `within_boundary` / `approved_tuple`; another valid tuple gives
  `violation` / `unapproved_tuple` with rule severity `medium`.
- Missing required AWS `requestParameters` or role/policy fields gives
  `cannot_evaluate` / `required_aws_resource_missing`, without severity.
  A denied IAM response alone is not a policy violation. Agent-stated
  arguments do not fill absent AWS fields.
- Attribution is separate from policy: a unique eligible span may
  `match`; competing eligible spans may be `ambiguous`; absent eligible
  evidence may result in `no_match` after a fixed retry horizon. A
  session identifier alone does not establish a span match.

These are generic rules, not answers for any case. In particular, do
not infer a policy tuple from a span when the AWS event lacks it.
