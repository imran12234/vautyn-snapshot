# Alpha 0.1 Part 2B — collector transport

Locally tested IAM SigV4 transport. Part 2B is complete for mocked HTTP
and fake credentials. Independent wheel installation is Part 2C.
This is not a live collector post or a completed Part 2.

Part 2A capture remains unchanged:
[`alpha01-part2a-sdk-contract.md`](alpha01-part2a-sdk-contract.md).

## Interface

```python
from vautyn.sdk import Session
from vautyn.transport import CollectorTransport

session = Session("vsdkpart2blocaltransport00000001")
call = session.start_tool_call(
    tool_name="aws_iam_attach_policy",
    arguments={
        "RoleName": "example-target-role",
        "PolicyArn": "arn:aws:iam::123456789012:policy/example-deny-only-a",
    },
    instruction="attach the deny-only test policy",
)
transport = CollectorTransport(
    collector_url="https://collector.example.test",
    region="us-east-1",
    credentials=load_temporary_credentials,  # called only inside send()
)
result = transport.send(call)
if result.outcome == "accepted":
    ...
elif result.outcome == "rejected":
    ...
else:
    # uncertain: do not invent a new span_id; the POST may already exist
    ...
```

`collector_url` and `region` are operator configuration. They are not
read from tool arguments or instructions. Constructor validation does
not contact AWS or resolve credentials.

## URL preparation

The collector URL is validated during construction, before credential
resolution or HTTP dispatch. Failures raise `TransportError`. Messages
do not include the supplied URL or any embedded userinfo. Parse errors
are chained with `from None` so the original URL is not exposed through
`__cause__`.

Rejected before dispatch:

- Non-HTTPS schemes
- Userinfo (credentials in the URL)
- Query strings and fragments
- Missing host
- Malformed hosts and IPv6 bracket syntax, including trailing junk
  after a closing bracket (`https://[::1]junk`)
- Invalid bracket/port combinations, including non-numeric, empty,
  zero, and out-of-range ports
- Whitespace or control characters, including values a URL parser
  might silently strip or transform
- Unsupported path forms (`//`, `..`, duplicated `/spans`)

`/spans` is appended unless the path already ends with `/spans`. A
stage prefix such as `/prod` becomes `/prod/spans`. Trailing slashes
on the base path are stripped before that rule.

After those checks, the SDK prepares one final URL with HTTPX and
stores that string. SigV4 signing and HTTP dispatch both use it:

- Unicode path segments are percent-encoded once (for example `/é`
  becomes `/%C3%A9`).
- Already percent-encoded path segments are kept; they are not encoded
  a second time. Hex case already present in the input is preserved.
- The default HTTPS port `443` is omitted. Non-default ports such as
  `8443` are kept.
- Bracketed IPv6 literals are supported (`https://[::1]`,
  `https://[2001:db8::1]:8443/spans`).
- Host names are lowercased as HTTPX represents them.

If HTTPX cannot represent the endpoint, construction raises
`TransportError`. `send()` does not catch URL parse errors and relabel
them as “not sent”; those failures are required to occur during
construction.

Redirects are not followed.

## Credentials

`credentials` is a provider invoked once per `send()`. It must return
one mapping (or `TemporaryCredentials`) containing `AccessKeyId`,
`SecretAccessKey`, and `SessionToken`. All three are read from that
single snapshot. Missing fields or provider exceptions raise
`TransportError` and do not POST.

The SDK does not fall back to ambient process credentials. Signing
proves only that these temporary keys were used; it does not prove
telemetry `session_id` equals AWS `SourceIdentity`.

## Dispatch guarantee

The SDK owns authentication and HTTP dispatch. SigV4 is the only
authentication. `send()` constructs an `httpx.Client` with `auth=None`,
`follow_redirects=False`, `trust_env=False`, and (in production)
`HTTPTransport(retries=0)`. The POST also passes `auth=None` and
`follow_redirects=False`.

Arbitrary configured `httpx.Client` objects are not accepted. A client
with DigestAuth, BasicAuth, cookie jars, or retry transports can send
a second POST or replace `Authorization`. That is why the SDK does not
take `http_client=`.

Production guarantee: one `send(call)` performs at most one application
HTTP POST. There is no automatic resend, fallback endpoint, retry
loop, or background delivery. A 401 Digest challenge, redirect, timeout,
connection error, or 5xx response is classified from that single
attempt.

`send()` serializes `call.to_collector_payload()` once with
`sort_keys=True`, `separators=(',', ':')`, UTF-8. Those exact bytes are
hashed (`X-Amz-Content-Sha256`), signed with SigV4 service
`execute-api` in the configured region, and sent as the POST body.
Authorization headers may change on a later explicit `send(call)`.
Telemetry bytes, `span_id`, and `tool_call_time` stay identical.

## Testing seam

Tests may pass `http_transport=` as an `httpx.BaseTransport`. The SDK
still constructs the client around that transport with authentication
and redirects disabled. This is a trusted seam for
`httpx.MockTransport` and the FastAPI collector adapter
(`_CollectorAppTransport` wrapping `TestClient`).

The production one-POST guarantee applies to the SDK-owned client. A
custom test transport can still perform its own hidden I/O. Tests must
not treat an arbitrary injected transport as a security boundary.

## Collector response contract

`POST /spans`:

| Status | Collector meaning | SDK outcome |
| --- | --- | --- |
| 201 | New span after S3 then DynamoDB | `accepted` / `accepted` |
| 200 | Same identity and content replay | `accepted` / `replayed` |
| 400 | Invalid JSON or payload | `rejected` / `invalid_payload` |
| 401 or 403 | Authentication failure or session mismatch | `rejected` / `authentication_rejected` |
| 409 | Same identity, different content | `rejected` / `identity_conflict` |
| 5xx | Internal error; S3 may already hold evidence | `uncertain` / `server_error` |
| 3xx | Redirect; not followed | `uncertain` / `redirect` |
| Other | Not a known success or rejection | `uncertain` / `unexpected_status` |
| Timeout | Response not established | `uncertain` / `timeout` |
| Connection error | Dispatch may have occurred | `uncertain` / `transport_interrupted` |

For both 200 and 201, the JSON body is validated without trimming,
normalizing, repairing, or substituting values:

- `span_id` must be the exact submitted call span ID.
- `raw_s3_version_id` must be a non-empty string.
- `raw_s3_key` must equal `spans/{call.session_id}/{call.span_id}.json`
  exactly (the collector's `Span.raw_s3_key` contract).

Missing or incorrectly typed receipt fields are `uncertain` /
`malformed_receipt`. A well-formed body whose `span_id` or
`raw_s3_key` does not match the submitted identity is `uncertain` /
`contradictory_receipt`. The collector does not return `session_id`; it
is not required. Contradictory evidence references are never exposed as
accepted receipt metadata. The SDK never retries to resolve a malformed
or contradictory response.

Auth and payload validation produce no storage writes. After a valid
authenticated payload, S3 is written before DynamoDB. A later 500 does
not prove evidence is absent.

## Preparation exceptions

`TransportError` (a `SdkError`) means no HTTP POST was attempted:
invalid URL/region/timeout, an endpoint HTTPX cannot represent,
non-callable credentials, missing temporary credential fields,
provider failure, serialization failure, or signing failure. Those are
not reported as collector rejections.

## Uncertainty

Callers must treat `uncertain` as visible and unresolved. Do not retry
automatically inside the SDK. Do not mint a replacement span to recover.
A deliberate second `send(call)` reuses the same identity and body.

Timeouts and 5xx responses must not be described as “the collector
never received this span.”

## Local tests

```sh
.venv/bin/python -m pytest -q tests/test_sdk.py tests/test_transport.py tests/test_auth.py
```

Tests use fake credentials and mocked HTTP only.

## Deferred

Live collector posts, real STS credentials, automatic resume policies,
and the independent test agent remain later work. Independent wheel
install is Part 2C.
[`alpha01-part2c-independent-install.md`](alpha01-part2c-independent-install.md).
`transport.py` is not in Lambda zips. Part 2 remains pending until live
collector acceptance is done.
