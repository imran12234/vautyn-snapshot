# Alpha 0.1 Part 2A — local SDK contract and capture

Local telemetry capture only. Part 2A is complete. This is not HTTP
transport, SigV4 signing, collector delivery, a packaged independent
SDK distribution, or a completed Part 2.

Nothing constructed here has been sent to a collector.

## Public interface

```python
from datetime import datetime, timezone
from vautyn.sdk import Session

session = Session()  # or Session("vsdkpart2alocalcapture00000000001")
call = session.start_tool_call(
    tool_name="aws_iam_attach_policy",
    arguments={
        "RoleName": "example-target-role",
        "PolicyArn": "arn:aws:iam::123456789012:policy/example-deny-only-a",
    },
    instruction="attach the deny-only test policy",
)
payload = call.to_collector_payload()
```

`Session(...)` performs no network or credential operations. `span_id`
and `tool_call_time` are captured when `start_tool_call` returns.
`to_collector_payload()` returns a detached dict and does not mint a new
identity. Repeated serialization is equivalent.

Direct `ToolCall(...)` construction is supported and uses the same
validators as `Session.start_tool_call`. Invalid session IDs, span IDs,
tools, arguments, instructions, or timestamps raise `SdkError` and
cannot produce a collector payload. Construction stores an immutable
snapshot (`frozen` + `slots`). Ordinary attribute assignment cannot
change a completed record. Returned payloads are detached and mutable.
This is not a claim that Python objects are tamper-proof against
deliberate reflection.

`span_id_factory` and `clock` are test seams. They are not the normal
public API and must not be used to backdate production telemetry.

There is no global current session, plugin registry, or context-manager
wrapper in this part.

## Outbound fields

Exactly the collector inbound contract from `vautyn.spans.INBOUND_FIELDS`:

```json
{
  "session_id": "vsdkpart2alocalcapture00000000001",
  "span_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
  "tool_name": "aws_iam_attach_policy",
  "arguments": {
    "RoleName": "example-target-role",
    "PolicyArn": "arn:aws:iam::123456789012:policy/example-deny-only-a"
  },
  "instruction": "attach the deny-only test policy",
  "tool_call_time": "2026-09-15T12:00:01.234567Z"
}
```

The account `123456789012` is fictional. Collector-owned fields are
absent: `aws_account`, `source_identity`, `canonical_service`,
`canonical_action`, `primary_resource`, `policy_arn`, `ingested_at`,
`request_sha256`, GSI keys, S3 version, policy findings, and
`matched_span_id`.

A local payload is prepared telemetry, not proof that the collector
accepted it.

## Session identity

`session_id` is generated as `v` plus 32 hex characters, or accepted if
it already matches the collector/STS SourceIdentity charset (2–64
characters, alphanumerics plus `_+=,.@-`, not starting with `aws:`).

Accepting a caller-supplied session ID does not establish ownership,
authorization, or an AWS session. The SDK does not assume a role, read
environment credentials, infer an account, or select a boundary.

Later execution integration must deliberately align:

- Telemetry `session_id`
- AWS `RoleSessionName` where required
- AWS `SourceIdentity`

## Timestamp semantics

`tool_call_time` is the instant the instrumented tool boundary is
entered, formatted as fixed-width UTC (`YYYY-MM-DDTHH:MM:SS.ffffffZ`).
It is not collector `ingested_at` and not proof of when AWS received the
request. AWS request IDs and API start/response times belong in a later
execution journal.

Clock values and direct `ToolCall` timestamps must be `datetime`
instances with non-null `tzinfo` whose `utcoffset()` returns a valid
non-null offset, or UTC timestamp strings that parse to that same
requirement. Naive values and `tzinfo` objects that cannot supply an
offset are rejected. They are never interpreted in the host timezone.
Valid non-UTC offsets normalize to UTC while preserving the instant.

## Capture rules and errors

Supported tool: `aws_iam_attach_policy`.

Supported argument keys, required and exact: `RoleName`, `PolicyArn`.
Every argument key must be a string before any sorting or field-path
formatting. Non-string keys raise `arguments: field names must be
strings` without disclosing the key or value. Unsupported string keys
are rejected. Values are not trimmed, path-stripped, or replaced from a
boundary. `RoleName` uses the collector role-name charset.
`PolicyArn` must be a well-formed IAM policy ARN.

`instruction` is required caller input. It can contain sensitive content.
It is not logged. The SDK does not invent placeholder instruction text.

Invalid input raises `SdkError` with a field path (`arguments.RoleName`,
`instruction`, `session_id`). Messages do not dump instructions, argument
values, credentials, or complete payloads.

Call records copy arguments at capture. Mutating the caller’s dict or a
returned payload does not change the stored call. Two calls on one
session do not share mutable state.

A prepared span does not claim the tool executed or succeeded.

## Local validation

```python
from vautyn.spans import span_from_inbound

span = span_from_inbound(payload, "123456789012")
```

The account argument is collector-owned and is supplied only in tests.
The production SDK module does not import FastAPI or call ingest.

```sh
.venv/bin/python -m pytest -q tests/test_sdk.py
```

## Packaging

The interface is `from vautyn.sdk import Session` from the existing
`vautyn` distribution. It is not published to PyPI. Independent wheel
install is documented in
[`alpha01-part2c-independent-install.md`](alpha01-part2c-independent-install.md).

Importing `vautyn.sdk` transitively imports `vautyn.spans`, which
imports boto3 at module load without creating AWS clients. Installing
the wheel also retains FastAPI, Mangum, and Uvicorn because this is
the full repository package, not a second lightweight SDK.

`sdk.py` is not included in worker, collector, or investigator Lambda
zips.

## Deferred (later parts)

Live collector posts, framework adapters, and the independent test
agent.
