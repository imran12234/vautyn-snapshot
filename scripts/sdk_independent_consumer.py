#!/usr/bin/env python3
"""Isolated consumer smoke test for an installed Vautyn SDK wheel.

Import only public SDK interfaces plus declared dependencies. Fictional
credentials and mocked HTTP only. No pytest, repository helpers, or live
collector access.
"""

from __future__ import annotations

import argparse
import json
import site
import sys
from pathlib import Path

import httpx
from importlib.metadata import version as distribution_version

from vautyn import sdk as sdk_module
from vautyn import transport as transport_module
from vautyn.sdk import Session
from vautyn.transport import CollectorTransport, TransportError

ACCOUNT = "123456789012"
SESSION_ID = "vsdkpart2cindependent000000000001"
COLLECTOR_URL = "https://collector.example.test"
REGION = "us-east-1"
ROLE_NAME = "example-target-role"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a"
INSTRUCTION = "attach the deny-only test policy"
VERSION_ID = "3N4NEXAMPLEVERSION"
PAYLOAD_FIELDS = {
    "session_id",
    "span_id",
    "tool_name",
    "arguments",
    "instruction",
    "tool_call_time",
}


class FakeCredentials:
    def __init__(self) -> None:
        self.calls = 0

    def __call__(self) -> dict[str, str]:
        self.calls += 1
        return {
            "AccessKeyId": "ASIATESTACCESSKEYEXAMP",
            "SecretAccessKey": "test-secret-not-real",
            "SessionToken": "test-session-token-not-real",
        }


def _fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def _site_packages() -> list[Path]:
    paths = [Path(item).resolve() for item in site.getsitepackages()]
    user = site.getusersitepackages()
    if user:
        paths.append(Path(user).resolve())
    return paths


def _require_installed(module_file: Path, repo_root: Path) -> None:
    resolved = module_file.resolve()
    repo_src = (repo_root / "src").resolve()
    if repo_src in resolved.parents or resolved.is_relative_to(repo_src):
        _fail(f"import resolved to repository source: {resolved}")
    if any(Path(item).resolve() == repo_src for item in sys.path if item):
        _fail("repository src is present on sys.path")
    if not any(resolved.is_relative_to(root) for root in _site_packages()):
        _fail(f"import is not in the environment site-packages: {resolved}")


def _receipt(call, *, key: str | None = None) -> bytes:
    raw_s3_key = key or f"spans/{call.session_id}/{call.span_id}.json"
    return json.dumps(
        {
            "span_id": call.span_id,
            "raw_s3_key": raw_s3_key,
            "raw_s3_version_id": VERSION_ID,
        }
    ).encode("utf-8")


def _transport(credentials, handler):
    seen: list[httpx.Request] = []

    def wrap(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    sender = CollectorTransport(
        collector_url=COLLECTOR_URL,
        region=REGION,
        credentials=credentials,
        http_transport=httpx.MockTransport(wrap),
    )
    return sender, seen


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", required=True)
    args = parser.parse_args()
    repo_root = Path(args.repo_root).resolve()

    _require_installed(Path(sdk_module.__file__), repo_root)
    _require_installed(Path(transport_module.__file__), repo_root)

    credentials = FakeCredentials()
    if credentials.calls != 0:
        _fail("credential provider ran during import")

    session = Session(SESSION_ID)
    class FakeSts:
        def __init__(self) -> None:
            self.calls: list[dict[str, str]] = []

        def assume_role(self, **kwargs: str) -> dict[str, object]:
            self.calls.append(kwargs)
            return {
                "SourceIdentity": SESSION_ID,
                "AssumedRoleUser": {
                    "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/example-agent/{SESSION_ID}"
                },
                "Credentials": {
                    "AccessKeyId": "EXAMPLE_ACCESS_ID",
                    "SecretAccessKey": "example-secret",
                    "SessionToken": "example-session-token",
                },
            }

    fake_sts = FakeSts()
    bound = session.assume_role(
        f"arn:aws:iam::{ACCOUNT}:role/example-agent",
        region_name=REGION,
        sts_client=fake_sts,
    )
    if fake_sts.calls != [{
        "RoleArn": f"arn:aws:iam::{ACCOUNT}:role/example-agent",
        "RoleSessionName": SESSION_ID,
        "SourceIdentity": SESSION_ID,
    }]:
        _fail("identity helper did not make one correctly bound STS request")
    if bound.region_name != REGION:
        _fail("identity helper did not return a regional boto3 session")

    call = session.start_tool_call(
        tool_name="aws_iam_attach_policy",
        arguments={"RoleName": ROLE_NAME, "PolicyArn": POLICY_ARN},
        instruction=INSTRUCTION,
    )
    payload = call.to_collector_payload()
    replayed = call.to_collector_payload()
    if credentials.calls != 0:
        _fail("credential provider ran during capture")
    if set(payload) != PAYLOAD_FIELDS:
        _fail("collector payload field set mismatch")
    if payload != replayed:
        _fail("repeated serialization changed the payload")
    if payload["span_id"] != call.span_id:
        _fail("serialized span_id does not match the captured call")
    if payload["tool_call_time"] != call.tool_call_time:
        _fail("serialized tool_call_time does not match the captured call")
    if payload["session_id"] != SESSION_ID:
        _fail("serialized session_id does not match the session")

    responses = [
        httpx.Response(201, content=_receipt(call)),
        httpx.Response(200, content=_receipt(call)),
        httpx.Response(403, json={"detail": "no"}),
        httpx.Response(500, json={"detail": "Internal server error"}),
        httpx.Response(
            201,
            content=_receipt(call, key="spans/OTHER_SESSION/OTHER_SPAN.json"),
        ),
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        if not responses:
            _fail("unexpected extra HTTP dispatch")
        return responses.pop(0)

    sender, seen = _transport(credentials, handler)
    if credentials.calls != 0:
        _fail("credential provider ran during transport construction")
    if seen:
        _fail("HTTP dispatch occurred during transport construction")

    created = sender.send(call)
    if len(seen) != 1:
        _fail(f"201 send dispatched {len(seen)} times")
    if credentials.calls != 1:
        _fail("201 send did not resolve credentials exactly once")
    expected_key = f"spans/{call.session_id}/{call.span_id}.json"
    if (
        created.outcome != "accepted"
        or created.reason != "accepted"
        or created.status_code != 201
        or created.raw_s3_key != expected_key
        or created.raw_s3_version_id != VERSION_ID
    ):
        _fail("201 receipt was not accepted with the expected evidence key")

    replayed_result = sender.send(call)
    if replayed_result.outcome != "accepted" or replayed_result.reason != "replayed":
        _fail("200 replay was not accepted")
    if replayed_result.span_id != call.span_id:
        _fail("replay minted a replacement span identity")

    denied = sender.send(call)
    if denied.outcome != "rejected" or denied.reason != "authentication_rejected":
        _fail("403 was not classified as rejected")

    failed = sender.send(call)
    if failed.outcome != "uncertain" or failed.reason != "server_error":
        _fail("500 was not classified as uncertain")

    contradictory = sender.send(call)
    if (
        contradictory.outcome != "uncertain"
        or contradictory.reason != "contradictory_receipt"
        or contradictory.raw_s3_key is not None
    ):
        _fail("mismatched evidence key was not uncertain / contradictory_receipt")

    if len(seen) != 5:
        _fail(f"expected five mock dispatches, observed {len(seen)}")
    if credentials.calls != 5:
        _fail("credential provider call count does not match send() count")
    if responses:
        _fail("not every planned mock response was consumed")
    if call.to_collector_payload() != payload:
        _fail("explicit resend changed the original payload")

    unused = FakeCredentials()

    def fail_dispatch(request: httpx.Request) -> httpx.Response:
        _fail("malformed endpoint dispatched HTTP")

    try:
        CollectorTransport(
            collector_url="https://[::1]junk",
            region=REGION,
            credentials=unused,
            http_transport=httpx.MockTransport(fail_dispatch),
        )
    except TransportError:
        pass
    else:
        _fail("malformed endpoint did not raise TransportError")
    if unused.calls != 0:
        _fail("malformed endpoint resolved credentials")

    report = {
        "distribution": "vautyn",
        "version": distribution_version("vautyn"),
        "python": sys.version,
        "sdk_file": str(Path(sdk_module.__file__).resolve()),
        "transport_file": str(Path(transport_module.__file__).resolve()),
        "site_packages": [str(path) for path in _site_packages()],
        "dispatches": len(seen),
        "credential_calls": credentials.calls,
        "accepted_key": created.raw_s3_key,
        "span_id": call.span_id,
        "tool_call_time": call.tool_call_time,
    }
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
