"""Mock collector HTTP and fake AWS clients for local Part 3.1 runs."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping

import httpx
from vautyn.transport import CollectorTransport

from independent_agent.aws_adapter import IamAttachAdapter, MockIamClient
from independent_agent.models import AttachPolicyTask, example_task
from independent_agent.orchestrate import run_attach_task
from independent_agent.session_adapter import MockStsClient, StsSessionAdapter

MOCK_VERSION = "MOCKINDEPENDENTVERSION"


def accepted_http_handler(
    request: httpx.Request, *, status_code: int = 201
) -> httpx.Response:
    payload = json.loads(request.content.decode("utf-8"))
    session_id = payload["session_id"]
    span_id = payload["span_id"]
    return httpx.Response(
        status_code,
        headers={"x-amzn-requestid": "collector-mock-request"},
        content=json.dumps(
            {
                "span_id": span_id,
                "raw_s3_key": f"spans/{session_id}/{span_id}.json",
                "raw_s3_version_id": MOCK_VERSION,
            }
        ).encode("utf-8"),
    )


def rejected_http_handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(403, content=b'{"message":"forbidden"}')


def uncertain_http_handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(500, content=b'{"message":"unavailable"}')


def recording_handler(
    inner: Callable[[httpx.Request], httpx.Response],
    seen: list[httpx.Request],
) -> Callable[[httpx.Request], httpx.Response]:
    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return inner(request)

    return wrapped


def mock_transport_factory(
    handler: Callable[[httpx.Request], httpx.Response],
    task: AttachPolicyTask | None = None,
) -> Callable[[Callable[[], Mapping[str, str]]], CollectorTransport]:
    configured = task or example_task()

    def factory(credentials: Callable[[], Mapping[str, str]]) -> CollectorTransport:
        return CollectorTransport(
            collector_url=configured.collector_url,
            region=configured.region,
            credentials=credentials,
            http_transport=httpx.MockTransport(handler),
        )

    return factory


def run_mock_case(case: str):
    task = example_task()
    sts = MockStsClient()
    if case == "mock-success":
        iam = MockIamClient("success")
        handler = accepted_http_handler
    elif case == "mock-denied":
        iam = MockIamClient("denied")
        handler = accepted_http_handler
    else:
        raise ValueError(f"unsupported mock case: {case}")

    seen: list[httpx.Request] = []
    return run_attach_task(
        task,
        session_adapter=StsSessionAdapter(sts),
        transport_factory=mock_transport_factory(
            recording_handler(handler, seen), task
        ),
        aws_factory=lambda snapshot: IamAttachAdapter(iam, credential_snapshot=snapshot),
    )
