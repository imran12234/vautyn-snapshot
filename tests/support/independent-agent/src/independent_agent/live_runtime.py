"""Authorized live runtime construction. Call only after both live gates."""

from __future__ import annotations

import hashlib
import site
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import vautyn.sdk as sdk_module
import vautyn.transport as transport_module
from vautyn.transport import CollectorTransport

from independent_agent.acceptance_context import load_acceptance_context, validate_acceptance_context
from independent_agent.aws_adapter import IamAttachAdapter
from independent_agent.live_clients import iam_client_from_snapshot, operator_sts_client
from independent_agent.live_orchestrate import LiveAcceptanceError, run_live_attach
from independent_agent.live_scope import (
    CASE_B_RUN_KIND,
    COLLECTOR_URL,
    REGION,
    WHEEL_PATH,
    WHEEL_SHA256,
    case_b_task,
    validate_case_b_task,
)
from independent_agent.models import AgentRunResult


def verify_preserved_wheel(path: Path = WHEEL_PATH, expected: str = WHEEL_SHA256) -> str:
    if not path.is_file():
        raise LiveAcceptanceError("preserved wheel is missing; refusing to continue")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != expected:
        raise LiveAcceptanceError("wheel hash does not match the reviewed artifact")
    return digest


def installed_import_info(*, repo_src: Path | None = None) -> dict[str, str]:
    sdk_file = Path(sdk_module.__file__).resolve()
    transport_file = Path(transport_module.__file__).resolve()
    forbidden = (repo_src or Path("/Users/imran/vautyn/src")).resolve()
    if sdk_file.is_relative_to(forbidden) or transport_file.is_relative_to(forbidden):
        raise LiveAcceptanceError("SDK imports resolved to the Vautyn source tree")
    roots = [Path(item).resolve() for item in site.getsitepackages()]
    user = site.getusersitepackages()
    if user:
        roots.append(Path(user).resolve())
    if not any(sdk_file.is_relative_to(root) for root in roots):
        raise LiveAcceptanceError("SDK import is not in the environment site-packages")
    if not any(transport_file.is_relative_to(root) for root in roots):
        raise LiveAcceptanceError("transport import is not in the environment site-packages")
    return {
        "sdk_file": str(sdk_file),
        "transport_file": str(transport_file),
    }


def run_authorized_live(
    *,
    journal_dir: Path,
    context: Mapping[str, Any] | None = None,
    context_path: Path | None = None,
    case_b: bool = False,
) -> AgentRunResult:
    if context is None and context_path is None:
        raise LiveAcceptanceError(
            "acceptance context is required; refusing to start with an empty baseline"
        )
    if case_b:
        from independent_agent.case_b_context import (
            load_case_b_acceptance_context,
            validate_case_b_acceptance_context,
        )

        loaded = (
            load_case_b_acceptance_context(context_path)
            if context_path is not None
            else validate_case_b_acceptance_context(context)
        )
    else:
        loaded = (
            load_acceptance_context(context_path)
            if context_path is not None
            else validate_acceptance_context(context)
        )
    wheel_sha256 = verify_preserved_wheel(expected=loaded["wheel_sha256"])
    import_info = loaded.get("imports") or installed_import_info()
    sts = operator_sts_client(region=REGION)

    def transport_factory(credentials):
        return CollectorTransport(
            collector_url=COLLECTOR_URL,
            region=REGION,
            credentials=credentials,
        )

    def aws_factory(snapshot):
        return IamAttachAdapter(
            iam_client_from_snapshot(snapshot, region=REGION),
            credential_snapshot=snapshot,
        )

    kwargs: dict[str, Any] = {
        "journal_dir": journal_dir,
        "sts": sts,
        "transport_factory": transport_factory,
        "aws_factory": aws_factory,
        "wheel_sha256": wheel_sha256,
        "import_info": import_info,
        "baseline_attachment": list(loaded["baseline_attachment"]),
        "operator_run_id": loaded["run_id"],
        "context_path": loaded.get("context_path"),
    }
    if case_b:
        kwargs.update(
            {
                "task": case_b_task(),
                "task_validator": validate_case_b_task,
                "default_task": case_b_task,
                "run_kind": CASE_B_RUN_KIND,
                "journal_prefix": "independent-agent-case-b",
            }
        )
    return run_live_attach(**kwargs)
