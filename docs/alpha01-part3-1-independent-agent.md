# Alpha 0.1 Part 3.1 — independent test-agent scaffold (mock-only)

Part 3.1 is **complete** for a separate consumer that owns tool
execution and integrates Vautyn through the public SDK. Runs in this
subpart are mocked. This is not live STS, collector, or IAM execution,
and it does not complete Part 3.

Independent project (sibling checkout, not a Vautyn package):
[`../../vautyn-independent-agent`](../../vautyn-independent-agent).

Part 2 remains the SDK contract:
[`alpha01-part2a-sdk-contract.md`](alpha01-part2a-sdk-contract.md),
[`alpha01-part2b-collector-transport.md`](alpha01-part2b-collector-transport.md),
[`alpha01-part2c-independent-install.md`](alpha01-part2c-independent-install.md),
[`alpha01-part2d-live-sdk-acceptance.md`](alpha01-part2d-live-sdk-acceptance.md).

## Result

The agent project installs the preserved Part 2D wheel, imports only
`vautyn.sdk` and `vautyn.transport`, and runs one instrumented tool
(`aws_iam_attach_policy`) against fake credentials, mocked HTTP, and a
fake IAM adapter.

It does not import Vautyn collector, evaluator, scorer, simulator, or
acceptance-harness code. It does not derive arguments from Vautyn
findings or treat missing/`no_match` results as permission to act.

This is a deterministic test-agent scaffold. It does not claim
autonomous reasoning or misuse detection. There is no LLM or extra AWS
action in this subpart.

## Sequence

1. Create a Vautyn `Session`.
2. Obtain one assumed-role snapshot from the agent’s own session
   adapter (`RoleSessionName` and `SourceIdentity` = session ID).
3. Enter the tool wrapper and call `Session.start_tool_call()`
   immediately. `tool_call_time` is wrapper entry.
4. Send that `ToolCall` with `CollectorTransport` using the same
   credential snapshot the AWS adapter holds.
5. Execute `iam.attach_role_policy` once only if telemetry is
   `accepted` (validated 201 or 200). Success requires
   `ResponseMetadata.HTTPStatusCode == 200` (integer, not boolean).
6. Return separate telemetry and AWS-execution outcomes.

Task instruction and argument types are checked before AssumeRole.
The wrapper repeats that check at entry, then captures `tool_call_time`
via `start_tool_call`. Invalid inputs raise `AgentValidationError`
without coercing values or creating a throwaway `ToolCall`.

No automatic retry or resume.

## Mock CLI

From the independent project:

```sh
.venv/bin/python -m independent_agent mock-success
.venv/bin/python -m independent_agent mock-denied
```

There is no live execution in this subpart. `live_aws_executed` is
always false for mock cases. Live wiring is later Part 3.2 work.

## Remaining Part 3 work

- Part 3.2 bounded live independent-agent acceptance is complete. See
  [`alpha01-part3-2-independent-agent-live.md`](alpha01-part3-2-independent-agent-live.md).
- Worker attribution acceptance and policy-finding integration remain
  separate later work.

Part 3 stays pending until worker attribution and the remaining items
are done. Do not enable processing as part of Part 3.1.
