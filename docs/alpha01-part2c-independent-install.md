# Alpha 0.1 Part 2C — independent SDK install

Locally tested wheel installation. Part 2C is complete for an isolated
virtual environment and a mocked consumer. This is not a PyPI release
or a live collector post. Live collector acceptance is Part 2D.

Part 2A capture:
[`alpha01-part2a-sdk-contract.md`](alpha01-part2a-sdk-contract.md).
Part 2B transport:
[`alpha01-part2b-collector-transport.md`](alpha01-part2b-collector-transport.md).

## Supported Python

Package metadata: `requires-python = ">=3.11"`.
Distribution: `vautyn` version `0.1.0`.
Isolated consumer Python recorded by the verifier: `3.12.4`.

## Wheel build and installation

From the repository root, using the existing `pyproject.toml`
setuptools distribution. Do not publish this wheel.

```sh
python -m pip wheel --no-deps --no-cache-dir -w dist .
python -m venv /tmp/vautyn-sdk-check
/tmp/vautyn-sdk-check/bin/python -m pip install dist/vautyn-0.1.0-py3-none-any.whl
/tmp/vautyn-sdk-check/bin/python -m pip check
```

Installation uses the declared project dependencies. It does not
require an editable checkout, `PYTHONPATH`, or the repository working
directory.

## Public imports

```python
from vautyn.sdk import Session
from vautyn.transport import CollectorTransport
```

Minimal consumer:

```python
from vautyn.sdk import Session
from vautyn.transport import CollectorTransport

session = Session("vsdkpart2cindependent000000000001")
call = session.start_tool_call(
    tool_name="aws_iam_attach_policy",
    arguments={
        "RoleName": "example-target-role",
        "PolicyArn": "arn:aws:iam::123456789012:policy/example-deny-only-a",
    },
    instruction="attach the deny-only test policy",
)
payload = call.to_collector_payload()
transport = CollectorTransport(
    collector_url="https://collector.example.test",
    region="us-east-1",
    credentials=load_temporary_credentials,
)
result = transport.send(call)
```

`Session`, `ToolCall`, and `CollectorTransport` construction perform no
credential lookup, network access, or AWS operations. Credentials are
read only inside `send()`.

## Isolated verification

```sh
.venv/bin/python scripts/verify_sdk_install.py
```

Optional: pass an already built wheel with `--wheel path/to/vautyn-0.1.0-py3-none-any.whl`.

The script:

1. Builds a fresh wheel, or accepts `--wheel`.
2. Inspects the wheel for required modules and excluded paths.
3. Creates a temporary virtual environment without system site packages.
4. Installs the wheel and its declared dependencies through pip.
5. Runs `pip check`.
6. Copies the consumer to a temporary directory outside the repository.
7. Clears `PYTHONPATH` and `PYTHONHOME` and runs the consumer with
   `python -I`.
8. Requires `vautyn.sdk` and `vautyn.transport` to resolve inside that
   environment’s site-packages, not `src/`.
9. Records the installed version and wheel SHA-256.
10. Exits non-zero on build, install, import, dependency, or consumer
    failure.

The consumer uses fictional credentials, a fictional collector URL, and
`httpx.MockTransport` only. It does not import pytest, repository test
helpers, collector internals, the simulator, boundary configuration, or
scorer functions.

## Runtime dependencies

The distribution is the existing `vautyn` package, not a second SDK
namespace. Installing the wheel therefore installs the current project
footprint:

Required by SDK imports (`vautyn.sdk` → `vautyn.spans` / `vautyn.policy`;
`vautyn.transport` → httpx and botocore):

- `boto3` (and its `botocore` dependency)
- `python-ulid`
- `httpx`

Retained because this is the full repository distribution, not a
minimal SDK:

- `fastapi`
- `mangum`
- `uvicorn`
- `typing_extensions`

`pytest` is an optional `dev` extra. Independent install does not
install development extras. A successful install is not a claim that
the SDK is lightweight.

`sdk.py` still imports collector identity helpers from `vautyn.spans`.
That import loads boto3 modules; it does not create AWS clients or
resolve credentials.

## Proved locally

- A non-editable wheel install works in a clean virtual environment.
- Public imports resolve from that environment’s site-packages.
- Capture, serialization, mocked 201/200/403/500, contradictory
  receipt, and malformed-URL `TransportError` behave as documented.
- Fake credentials are unused until `send()`.
- One explicit `send(call)` performs one mock dispatch.

## Not proved

Live collector POSTs, real STS credentials, IAM identity binding, and
publication to a package registry. Part 2D is prepared in
[`alpha01-part2d-live-sdk-acceptance.md`](alpha01-part2d-live-sdk-acceptance.md)
but has not been executed. Part 2 stays pending until that live
acceptance is authorized and run.
