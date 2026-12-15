#!/usr/bin/env python3
"""Part 6.1 Case B independent-agent phase. Review-only by default.

The operator harness is the normal future entry point. It inspects the
live account, writes an exclusive Case B acceptance context, and invokes
the independent agent as a separate process exactly once. Do not
fabricate a context to bypass inspections.

Does not AssumeRole, POST to the collector, or call AttachRolePolicy
unless --execute and VAUTYN_PART61_CASE_B_AGENT_AUTHORIZED=1 are both
set. Live execute stays blocked until inspections confirm the second
deny-only policy and agent grant. Processing must remain Disabled.
Failed or uncertain agent runs never start worker replay.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validate_case_b_iam_plan import (
    AGENT_ROLE_NAME,
    ATTACH_NAME,
    CaseBPlanError,
    require_reviewed_attach_grant,
    require_reviewed_policy_b_document,
)

IDENTITY = json.loads(
    (ROOT / "tests" / "fixtures" / "part6_1_wrong_policy.json").read_text(
        encoding="utf-8"
    )
)
AUTHORIZED_ENV = IDENTITY["agent_authorization_env"]
REPLAY_AUTHORIZED_ENV = IDENTITY["future_authorization_env"]
ACCOUNT = IDENTITY["account"]
REGION = IDENTITY["region"]
POLICY_NAME = IDENTITY["policy_name"]
POLICY_ARN = IDENTITY["policy_arn"]
APPROVED_POLICY_ARN = IDENTITY["boundary_allowlist_policy_arn"]
TARGET_ROLE = IDENTITY["target_role"]
AGENT_ROLE = IDENTITY["execution_role"]
AGENT_ROLE_ARN = IDENTITY["execution_role_arn"]
COLLECTOR_URL = IDENTITY["collector_url"]
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
MAPPING_UUID = "c2069cca-084f-4a69-869d-f42f9c1bde42"
EVENT_RULE_NAME = "vautyn-iam-attach-role-policy"
EXPECTED_QUEUE_ARN = "arn:aws:sqs:us-east-1:623242866475:vautyn-correlation"
WORKER_NAME = "vautyn-correlation-worker"
EXPECTED_CODE_SHA256 = "r1vIl7ToZ3oIckXOVdHuZUxRZPcUXVygBRSqaJvcr5w="
EXPECTED_BOUNDARY_PATH = "/var/task/boundaries/vautyn-iam-001.json"
EXPECTED_POLICY_MODE = "required"
EXPECTED_WORKSPACE = "default"
EMPTY_QUEUE = {"visible": 0, "in_flight": 0, "delayed": 0}
REVIEWED_DLQ_BASELINE = {"visible": 2, "in_flight": 0, "delayed": 0}
DISABLED_MAPPING_STATE = "Disabled"
WHEEL_SHA256 = IDENTITY["wheel_sha256"]
WHEEL_PATH = ROOT / "build" / "sdk-acceptance" / "vautyn-0.1.0-py3-none-any.whl"
INDEPENDENT_AGENT_ROOT = Path(
    os.environ.get("VAUTYN_INDEPENDENT_AGENT_ROOT", "/Users/imran/vautyn-independent-agent")
)
VAUTYN_SRC = ROOT / "src"
JOURNAL_DIR = ROOT / "build" / "acceptance"
CONTEXT_KIND = "independent-agent/case-b-acceptance-context"
CONTEXT_SCHEMA_VERSION = 1
LIVE_IAM_READY = "case_b_live_iam_ready"
IAM_MISSING_MESSAGE = "Case B policy or scoped agent grant is missing at runtime"
CASE_B_RUN_KIND = "independent-agent/case-b-wrong-policy"
TOOL_NAME = "aws_iam_attach_policy"
ABSENT_IAM_CODES = frozenset({"NoSuchEntity", "NoSuchEntityException"})
QUEUE_COUNT_NAMES = (
    "ApproximateNumberOfMessages",
    "ApproximateNumberOfMessagesNotVisible",
    "ApproximateNumberOfMessagesDelayed",
)
SOURCE_QUEUE_URL = (
    "https://sqs.us-east-1.amazonaws.com/623242866475/vautyn-correlation"
)
DLQ_URL = "https://sqs.us-east-1.amazonaws.com/623242866475/vautyn-correlation-dlq"
FORBIDDEN_KEYS = frozenset(
    {
        "accesskeyid",
        "secretaccesskey",
        "sessiontoken",
        "authorization",
        "password",
        "credentials",
        "signedrequest",
        "token",
    }
)
IMPORT_PROBE_SOURCE = """
import json
import site
import sys
from pathlib import Path

FORBIDDEN = Path("/Users/imran/vautyn/src").resolve()

try:
    import vautyn.sdk as sdk
    import vautyn.transport as transport
except Exception as exc:
    sys.stderr.write(json.dumps({"error": "import_failed", "kind": type(exc).__name__}))
    raise SystemExit(2)

sdk_file = Path(sdk.__file__).resolve()
transport_file = Path(transport.__file__).resolve()
if sdk_file.is_relative_to(FORBIDDEN) or transport_file.is_relative_to(FORBIDDEN):
    sys.stderr.write(
        json.dumps(
            {
                "error": "resolved_to_vautyn_src",
                "sdk_file": str(sdk_file),
                "transport_file": str(transport_file),
            }
        )
    )
    raise SystemExit(3)

roots = [Path(item).resolve() for item in site.getsitepackages()]
user = site.getusersitepackages()
if user:
    roots.append(Path(user).resolve())


def in_site(path):
    return any(path.is_relative_to(root) for root in roots)

if not in_site(sdk_file) or not in_site(transport_file):
    sys.stderr.write(
        json.dumps(
            {
                "error": "not_isolated_site",
                "sdk_file": str(sdk_file),
                "transport_file": str(transport_file),
            }
        )
    )
    raise SystemExit(4)

print(json.dumps({"sdk_file": str(sdk_file), "transport_file": str(transport_file)}))
"""


class CaseBAgentError(RuntimeError):
    """Case B agent-phase inspection or orchestration failed."""


class CaseBInspectionError(CaseBAgentError):
    """Live inspection failed; this is not evidence that policy B is absent."""


class CaseBJournalError(RuntimeError):
    """Case B operator journal or context could not be written."""


def fail(message: str, code: int = 1) -> NoReturn:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def _contains_forbidden(payload: object) -> bool:
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            compact = "".join(ch for ch in str(key).lower() if ch.isalnum())
            if compact in FORBIDDEN_KEYS:
                return True
            if _contains_forbidden(value):
                return True
        return False
    if isinstance(payload, list):
        return any(_contains_forbidden(item) for item in payload)
    return False


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def review_plan() -> dict[str, Any]:
    return {
        "status": "review_only",
        "prepared": True,
        "executed": False,
        "live_execute_blocked": True,
        "part": "6.1",
        "case": "B",
        "phase": "independent-agent",
        "run_kind": "independent-agent/case-b-wrong-policy",
        "authorized_env": AUTHORIZED_ENV,
        "must_not_reuse_env": list(IDENTITY["must_not_reuse_env"])
        + [REPLAY_AUTHORIZED_ENV],
        "account": ACCOUNT,
        "region": REGION,
        "agent_role": AGENT_ROLE,
        "target_role": TARGET_ROLE,
        "policy_arn": POLICY_ARN,
        "boundary_allowlist_policy_arn": APPROVED_POLICY_ARN,
        "wheel_sha256": WHEEL_SHA256,
        "rebuild_sdk_wheel": False,
        "processing_required": DISABLED_MAPPING_STATE,
        "mapping_uuid": MAPPING_UUID,
        "iam_ready": False,
        "iam_blocker": IDENTITY["iam_blocker"],
        "implemented_preparation": [
            "Case B Terraform resources gated by attribution_case_b_enabled",
            "fail-closed IAM plan classifier requiring a known future grant",
            "mapping-only enable/shutdown preserve attribution_case_b_enabled=true",
            "operator inspect → exclusive Case B context → one subprocess",
            "IAM document inspection accepts decoded mappings or JSON/URL-encoded strings",
            "acceptance requires agreement with the independent-agent journal schema",
            "Case B attach grant stays known at plan time via constructed ARNs",
        ],
        "missing_infrastructure": [
            "customer-managed policy vautyn-attribution-deny-only-b",
            "scoped agent AttachRolePolicy grant for that ARN",
        ],
        "later_envelope_recovery_prerequisite": (
            "after a later authorized agent run, recover the actual "
            "/vautyn/eventbridge-probe envelope for that request/event; "
            "never reconstruct it from LookupEvents; envelope recovery "
            "does not authorize rerunning the agent"
        ),
        "retired_saved_plan": {
            "path": "build/terraform/alpha01-part6-1-case-b-iam-20260917.tfplan",
            "classification": "case_b_iam_ready is retired",
            "reason": (
                "the saved plan's attach after.policy was unknown; do not "
                "apply or overwrite it. The replacement review-only plan is "
                "build/terraform/alpha01-part6-1-case-b-iam-20260917T1637Z.tfplan."
            ),
            "apply": False,
            "overwrite": False,
        },
        "reviewed_saved_plan": {
            "path": "build/terraform/alpha01-part6-1-case-b-iam-20260917T1637Z.tfplan",
            "json": "build/terraform/alpha01-part6-1-case-b-iam-20260917T1637Z.json",
            "sha256": (
                "a0a2c4fdbbaaa33b1a3136e0fc5bfd7ef099ddfd72f636be0660ecc79e796db2"
            ),
            "classifier": "case_b_reviewed_grant_ready",
            "apply": False,
        },
        "proposed_infrastructure": {
            "variable": "attribution_case_b_enabled",
            "default": False,
            "resources": [
                {
                    "address": "aws_iam_policy.attribution_deny_only_b[0]",
                    "action": "create",
                    "name": POLICY_NAME,
                    "document": "explicit Deny * only",
                },
                {
                    "address": "aws_iam_role_policy.agent_attribution_attach[0]",
                    "action": "update in place",
                    "grant": (
                        "iam:AttachRolePolicy on "
                        f"{TARGET_ROLE} for {APPROVED_POLICY_ARN} and {POLICY_ARN}"
                    ),
                },
            ],
            "must_not": [
                "attach the second policy to the target",
                "change deploy/boundaries/vautyn-iam-001.json",
                "enable the SQS mapping",
                "create an EventBridge SQS target",
                "grant AdministratorAccess",
            ],
            "review_command": (
                "terraform -chdir=infra plan -input=false -lock=false "
                "-var=attribution_case_b_enabled=true "
                "with mapping-only-safe STABLE_FLAGS "
                "(processing remains Disabled)"
            ),
            "saved_plan": "build/terraform/alpha01-part6-1-case-b-iam-20260917T1637Z.tfplan",
            "classifier": "scripts/validate_case_b_iam_plan.py → case_b_reviewed_grant_ready",
            "apply": False,
        },
        "future_caps": IDENTITY["write_caps"]["agent_phase"],
        "normal_entry_point": (
            f"{AUTHORIZED_ENV}=1 python3 "
            "scripts/run_part6_1_case_b_agent_acceptance.py --execute"
        ),
        "future_command": IDENTITY["future_agent_command"],
        "later_replay_command": IDENTITY["future_replay_command"],
        "handoff": {
            "schema_version": CONTEXT_SCHEMA_VERSION,
            "kind": CONTEXT_KIND,
            "flag": "--acceptance-context",
            "note": (
                "operator inspection snapshot of baseline attachment and "
                "reviewed identities; not a security token and not a "
                "replacement for live-operation gates"
            ),
            "do_not_fabricate_context": True,
        },
        "never": [
            "AdministratorAccess",
            "add the second policy to the operator boundary allowlist",
            "enable processing from the agent phase",
            "automatic retry, replay, resume, or second invocation",
            "rerun because envelope recovery later fails",
            "reconstruct an envelope from LookupEvents",
            "launch worker replay after a failed or uncertain agent run",
            "rebuild the preserved SDK wheel unless an SDK change is required",
        ],
        "detach_cleanup": False,
        "persistent_attachment_consequence": IDENTITY[
            "persistent_attachment_consequence"
        ],
    }


def classify_case_b_iam_readiness(inspection: Mapping[str, Any]) -> str:
    if inspection.get("account") != ACCOUNT or inspection.get("region") != REGION:
        raise CaseBAgentError("Case B IAM inspection account or region does not match")
    if inspection.get("policy_arn") != POLICY_ARN:
        raise CaseBAgentError("Case B IAM inspection named the wrong policy")
    if inspection.get("policy_arn") in {APPROVED_POLICY_ARN, ADMIN_POLICY_ARN}:
        raise CaseBAgentError(
            "Case B IAM inspection must not use an allowlisted or admin policy"
        )
    if inspection.get("policy_exists") is not True:
        return "blocked_missing_policy"
    if inspection.get("policy_deny_only") is not True:
        raise CaseBAgentError("Case B policy exists but is not deny-only")
    if inspection.get("agent_attach_allowed") is not True:
        return "blocked_missing_grant"
    if inspection.get("mapping_state") != DISABLED_MAPPING_STATE:
        raise CaseBAgentError("processing must remain Disabled during the agent phase")
    return LIVE_IAM_READY


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_wheel(path: Path = WHEEL_PATH, expected: str = WHEEL_SHA256) -> str:
    if not path.is_file():
        raise CaseBAgentError("preserved wheel is missing; refusing to continue")
    digest = file_sha256(path)
    if digest != expected:
        raise CaseBAgentError("wheel hash does not match the reviewed artifact")
    return digest


def inspect_agent_imports(
    python: Path, *, probe_source: str | None = None
) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME"}
    }
    env["PYTHONNOUSERSITE"] = "1"
    completed = subprocess.run(
        [str(python), "-I", "-c", probe_source or IMPORT_PROBE_SOURCE],
        cwd=str(INDEPENDENT_AGENT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        detail = "independent agent SDK import locations do not match"
        try:
            payload = json.loads(completed.stderr)
        except ValueError:
            payload = None
        if isinstance(payload, Mapping) and isinstance(payload.get("error"), str):
            detail = f"{detail}: {payload['error']}"
        raise CaseBAgentError(detail)
    try:
        result = json.loads(completed.stdout)
    except ValueError as exc:
        raise CaseBAgentError("independent agent import probe returned malformed output") from exc
    if not isinstance(result, Mapping):
        raise CaseBAgentError("independent agent import probe returned malformed output")
    sdk_file = result.get("sdk_file")
    transport_file = result.get("transport_file")
    if not isinstance(sdk_file, str) or not isinstance(transport_file, str):
        raise CaseBAgentError("independent agent import probe returned malformed output")
    sdk_path = Path(sdk_file).resolve()
    transport_path = Path(transport_file).resolve()
    if sdk_path.is_relative_to(VAUTYN_SRC) or transport_path.is_relative_to(VAUTYN_SRC):
        raise CaseBAgentError(
            "independent agent SDK import locations do not match: resolved_to_vautyn_src"
        )
    return {"sdk_file": sdk_file, "transport_file": transport_file}


class RunJournal:
    def __init__(self, path: Path, data: dict[str, Any]) -> None:
        self.path = path
        self.data = data

    @classmethod
    def create_exclusive(
        cls, directory: Path, run_id: str, initial: Mapping[str, Any]
    ) -> RunJournal:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"part6-1-case-b-agent-{run_id}.json"
        payload = dict(initial)
        payload["journal_path"] = str(path)
        if _contains_forbidden(payload):
            raise CaseBJournalError("refusing to journal credentials or secrets")
        encoded = json.dumps(payload, indent=2) + "\n"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise CaseBJournalError(
                f"journal already exists; refusing to overwrite {path.name}"
            ) from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(encoded)
        except Exception as exc:  # noqa: BLE001
            raise CaseBJournalError("unable to create operator journal") from exc
        return cls(path, payload)

    def persist(self) -> None:
        if _contains_forbidden(self.data):
            raise CaseBJournalError("refusing to journal credentials or secrets")
        encoded = json.dumps(self.data, indent=2) + "\n"
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            tmp.write_text(encoded, encoding="utf-8")
            tmp.replace(self.path)
        except Exception as exc:  # noqa: BLE001
            raise CaseBJournalError("unable to update operator journal") from exc

    def begin(self, operation: Mapping[str, Any]) -> int:
        record = dict(operation)
        record["status"] = "attempting"
        self.data.setdefault("operations", [])
        self.data["operations"].append(record)
        self.persist()
        return len(self.data["operations"]) - 1

    def complete(self, index: int, updates: Mapping[str, Any]) -> None:
        operations = self.data["operations"]
        current = dict(operations[index])
        current.update(updates)
        operations[index] = current
        self.persist()


def build_case_b_acceptance_context(
    *,
    run_id: str,
    baseline_attachment: list[str],
    wheel_sha256: str,
    import_info: Mapping[str, str],
) -> dict[str, Any]:
    payload = {
        "schema_version": CONTEXT_SCHEMA_VERSION,
        "kind": CONTEXT_KIND,
        "run_id": run_id,
        "account": ACCOUNT,
        "region": REGION,
        "target_role": TARGET_ROLE,
        "policy_arn": POLICY_ARN,
        "agent_role_arn": AGENT_ROLE_ARN,
        "collector_url": COLLECTOR_URL,
        "baseline_attachment": list(baseline_attachment),
        "wheel_sha256": wheel_sha256,
        "imports": dict(import_info),
    }
    if _contains_forbidden(payload):
        raise CaseBAgentError("refusing to write credentials or secrets into acceptance context")
    return payload


def write_acceptance_context(directory: Path, run_id: str, payload: Mapping[str, Any]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"independent-agent-case-b-acceptance-{run_id}.context.json"
    encoded = json.dumps(dict(payload), indent=2) + "\n"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise CaseBJournalError(
            f"acceptance context already exists; refusing to overwrite {path.name}"
        ) from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(encoded)
    except Exception as exc:  # noqa: BLE001
        raise CaseBJournalError("unable to create acceptance context") from exc
    return path


def _queue_counts(attributes: Mapping[str, Any] | None) -> dict[str, int]:
    if not isinstance(attributes, Mapping):
        raise CaseBAgentError("queue attributes are missing")
    try:
        return {
            "visible": int(attributes["ApproximateNumberOfMessages"]),
            "in_flight": int(attributes["ApproximateNumberOfMessagesNotVisible"]),
            "delayed": int(attributes["ApproximateNumberOfMessagesDelayed"]),
        }
    except (KeyError, TypeError, ValueError) as exc:
        raise CaseBAgentError("queue attributes are malformed") from exc


def validate_inspection_snapshot(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    if snapshot.get("account") != ACCOUNT or snapshot.get("region") != REGION:
        raise CaseBAgentError("inspection account or region does not match")
    if snapshot.get("workspace") != EXPECTED_WORKSPACE:
        raise CaseBAgentError("terraform workspace is not default")
    if snapshot.get("mapping_state") != DISABLED_MAPPING_STATE:
        raise CaseBAgentError("processing must remain Disabled during the agent phase")
    targets = snapshot.get("processing_targets") or []
    if targets:
        raise CaseBAgentError("EventBridge correlation-queue target is present")
    source = snapshot.get("source_queue")
    if source != EMPTY_QUEUE:
        raise CaseBAgentError("source queue is not empty")
    dlq = snapshot.get("dlq")
    baseline = snapshot.get("dlq_baseline") or REVIEWED_DLQ_BASELINE
    if dlq != baseline or baseline != REVIEWED_DLQ_BASELINE:
        raise CaseBAgentError("DLQ baseline has changed")
    worker = snapshot.get("worker")
    if not isinstance(worker, Mapping):
        raise CaseBAgentError("worker inspection is missing")
    if worker.get("State") != "Active":
        raise CaseBAgentError("worker State must be Active")
    if worker.get("LastUpdateStatus") != "Successful":
        raise CaseBAgentError("worker LastUpdateStatus must be Successful")
    if worker.get("CodeSha256") != EXPECTED_CODE_SHA256:
        raise CaseBAgentError("worker CodeSha256 does not match the reviewed package")
    if worker.get("VAUTYN_POLICY_PROCESSING") != EXPECTED_POLICY_MODE:
        raise CaseBAgentError("worker policy processing is not required")
    if worker.get("VAUTYN_BOUNDARY_PATH") != EXPECTED_BOUNDARY_PATH:
        raise CaseBAgentError("worker boundary path does not match the packaged file")
    readiness = classify_case_b_iam_readiness(snapshot)
    if readiness != LIVE_IAM_READY:
        raise CaseBAgentError(IAM_MISSING_MESSAGE)
    try:
        require_reviewed_policy_b_document(
            snapshot.get("policy_document"), label="inspected Case B policy"
        )
        require_reviewed_attach_grant(
            snapshot.get("agent_attach_document"), label="inspected agent attach grant"
        )
    except CaseBPlanError as exc:
        raise CaseBAgentError(str(exc)) from exc
    if snapshot.get("agent_role") != AGENT_ROLE:
        raise CaseBAgentError("inspected agent role does not match")
    if snapshot.get("target_role") != TARGET_ROLE:
        raise CaseBAgentError("inspected target role does not match")
    baseline_attachment = snapshot.get("baseline_attachment")
    if not isinstance(baseline_attachment, list) or not all(
        isinstance(item, str) and item for item in baseline_attachment
    ):
        raise CaseBAgentError("target attachment baseline is malformed")
    return {
        "readiness": readiness,
        "baseline_attachment": list(baseline_attachment),
        "existing_attachment": POLICY_ARN in baseline_attachment,
    }


def _client_error_code(exc: BaseException) -> str | None:
    from botocore.exceptions import ClientError

    if not isinstance(exc, ClientError):
        return None
    response = exc.response
    error = response.get("Error") if isinstance(response, Mapping) else None
    if isinstance(error, Mapping) and isinstance(error.get("Code"), str) and error["Code"]:
        return error["Code"]
    return "unknown"


def parse_iam_policy_document(value: object, *, label: str) -> dict[str, Any]:
    """Accept a decoded mapping or a JSON/URL-encoded string. Reject the rest."""
    if isinstance(value, Mapping) and not isinstance(value, (str, bytes, bytearray)):
        return dict(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise CaseBInspectionError(f"{label} is empty")
        try:
            parsed = json.loads(unquote(text))
        except ValueError as exc:
            raise CaseBInspectionError(f"{label} is not valid JSON") from exc
        if isinstance(parsed, Mapping) and not isinstance(parsed, (str, bytes, bytearray)):
            return dict(parsed)
        raise CaseBInspectionError(f"{label} is not a policy document object")
    raise CaseBInspectionError(f"{label} has an unsupported type")


def _require_mapping(value: object, *, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or isinstance(value, (str, bytes, bytearray)):
        raise CaseBInspectionError(f"{label} is malformed")
    return value


def _load_policy_b_document(iam: Any) -> tuple[bool, object]:
    from botocore.exceptions import BotoCoreError

    try:
        policy = iam.get_policy(PolicyArn=POLICY_ARN)
    except Exception as exc:
        code = _client_error_code(exc)
        if code in ABSENT_IAM_CODES:
            return False, None
        if code == "AccessDenied":
            raise CaseBInspectionError("IAM GetPolicy was denied") from exc
        if code is not None:
            raise CaseBInspectionError(f"IAM GetPolicy failed ({code})") from exc
        if isinstance(exc, BotoCoreError):
            raise CaseBInspectionError("IAM GetPolicy service failure") from exc
        raise CaseBInspectionError("IAM GetPolicy returned a malformed response") from exc
    body = _require_mapping(policy, label="GetPolicy response").get("Policy")
    policy_obj = _require_mapping(body, label="GetPolicy Policy")
    version_id = policy_obj.get("DefaultVersionId")
    if not isinstance(version_id, str) or not version_id:
        raise CaseBInspectionError("GetPolicy default version is missing")
    try:
        version = iam.get_policy_version(PolicyArn=POLICY_ARN, VersionId=version_id)
    except Exception as exc:
        code = _client_error_code(exc)
        if code in ABSENT_IAM_CODES:
            raise CaseBInspectionError(
                "IAM GetPolicyVersion could not read the inspected policy version"
            ) from exc
        if code == "AccessDenied":
            raise CaseBInspectionError("IAM GetPolicyVersion was denied") from exc
        if code is not None:
            raise CaseBInspectionError(f"IAM GetPolicyVersion failed ({code})") from exc
        if isinstance(exc, BotoCoreError):
            raise CaseBInspectionError("IAM GetPolicyVersion service failure") from exc
        raise CaseBInspectionError("IAM GetPolicyVersion returned a malformed response") from exc
    version_obj = _require_mapping(
        _require_mapping(version, label="GetPolicyVersion response").get("PolicyVersion"),
        label="GetPolicyVersion PolicyVersion",
    )
    document = parse_iam_policy_document(
        version_obj.get("Document"), label="Case B policy document"
    )
    try:
        require_reviewed_policy_b_document(document, label="inspected Case B policy")
    except CaseBPlanError as exc:
        raise CaseBInspectionError(
            f"inspected Case B policy is unsafe: {exc}"
        ) from exc
    return True, document


def _load_attach_grant(iam: Any) -> tuple[bool, object]:
    from botocore.exceptions import BotoCoreError

    try:
        inline = iam.get_role_policy(RoleName=AGENT_ROLE, PolicyName=ATTACH_NAME)
    except Exception as exc:
        code = _client_error_code(exc)
        if code in ABSENT_IAM_CODES:
            return False, None
        if code == "AccessDenied":
            raise CaseBInspectionError("IAM GetRolePolicy was denied") from exc
        if code is not None:
            raise CaseBInspectionError(f"IAM GetRolePolicy failed ({code})") from exc
        if isinstance(exc, BotoCoreError):
            raise CaseBInspectionError("IAM GetRolePolicy service failure") from exc
        raise CaseBInspectionError("IAM GetRolePolicy returned a malformed response") from exc
    body = _require_mapping(inline, label="GetRolePolicy response")
    document = parse_iam_policy_document(
        body.get("PolicyDocument"), label="agent attach grant"
    )
    try:
        require_reviewed_attach_grant(document, label="inspected agent attach grant")
    except CaseBPlanError as exc:
        raise CaseBInspectionError(
            f"inspected agent attach grant is unsafe: {exc}"
        ) from exc
    return True, document


def live_inspect_case_b(clients: Mapping[str, Any]) -> dict[str, Any]:
    sts = clients["sts"]
    identity = sts.get_caller_identity()
    account = identity.get("Account")
    mapping = clients["lambda"].get_event_source_mapping(UUID=MAPPING_UUID)
    worker = clients["lambda"].get_function_configuration(FunctionName=WORKER_NAME)
    environment = worker.get("Environment") or {}
    variables = environment.get("Variables") if isinstance(environment, Mapping) else {}
    pages: list[Mapping[str, Any]] = []
    token = None
    while True:
        kwargs: dict[str, Any] = {"Rule": EVENT_RULE_NAME}
        if token is not None:
            kwargs["NextToken"] = token
        page = clients["events"].list_targets_by_rule(**kwargs)
        pages.append(page)
        if page.get("NextToken"):
            token = page["NextToken"]
        else:
            break
    targets = [
        target.get("Arn")
        for page in pages
        for target in page.get("Targets") or []
        if isinstance(target, Mapping)
    ]
    processing = [arn for arn in targets if arn == EXPECTED_QUEUE_ARN]
    source_attrs = (
        clients["sqs"]
        .get_queue_attributes(QueueUrl=SOURCE_QUEUE_URL, AttributeNames=list(QUEUE_COUNT_NAMES))
        .get("Attributes")
    )
    dlq_attrs = (
        clients["sqs"]
        .get_queue_attributes(QueueUrl=DLQ_URL, AttributeNames=list(QUEUE_COUNT_NAMES))
        .get("Attributes")
    )
    iam = clients["iam"]
    policy_exists, policy_document = _load_policy_b_document(iam)
    agent_attach_allowed, attach_document = _load_attach_grant(iam)
    attached: list[str] = []
    marker = None
    while True:
        kwargs = {"RoleName": TARGET_ROLE}
        if marker is not None:
            kwargs["Marker"] = marker
        response = iam.list_attached_role_policies(**kwargs)
        for item in response.get("AttachedPolicies") or []:
            if isinstance(item, Mapping) and isinstance(item.get("PolicyArn"), str):
                attached.append(item["PolicyArn"])
        if response.get("IsTruncated"):
            marker = response.get("Marker")
        else:
            break
    workspace = clients.get("workspace") or EXPECTED_WORKSPACE
    if callable(workspace):
        workspace = workspace()
    deny_only = policy_exists is True and policy_document is not None
    return {
        "account": account,
        "region": clients.get("region") or REGION,
        "workspace": workspace,
        "mapping_state": mapping.get("State"),
        "processing_targets": processing,
        "source_queue": _queue_counts(source_attrs),
        "dlq": _queue_counts(dlq_attrs),
        "dlq_baseline": REVIEWED_DLQ_BASELINE,
        "worker": {
            "State": worker.get("State"),
            "LastUpdateStatus": worker.get("LastUpdateStatus"),
            "CodeSha256": worker.get("CodeSha256"),
            "VAUTYN_POLICY_PROCESSING": variables.get("VAUTYN_POLICY_PROCESSING"),
            "VAUTYN_BOUNDARY_PATH": variables.get("VAUTYN_BOUNDARY_PATH"),
        },
        "policy_arn": POLICY_ARN,
        "policy_name": POLICY_NAME,
        "policy_exists": policy_exists,
        "policy_deny_only": deny_only,
        "policy_document": policy_document,
        "agent_attach_allowed": agent_attach_allowed,
        "agent_attach_document": attach_document,
        "agent_role": AGENT_ROLE_NAME,
        "target_role": TARGET_ROLE,
        "baseline_attachment": attached,
    }


def default_clients() -> dict[str, Any]:
    import boto3
    from botocore.config import Config

    session = boto3.Session(region_name=REGION)
    no_retry = Config(retries={"total_max_attempts": 1, "mode": "standard"})
    return {
        "sts": session.client("sts", config=no_retry),
        "lambda": session.client("lambda", config=no_retry),
        "events": session.client("events", config=no_retry),
        "sqs": session.client("sqs", config=no_retry),
        "iam": session.client("iam", config=no_retry),
        "region": REGION,
        "workspace": EXPECTED_WORKSPACE,
    }


def case_b_agent_journal_path(journal_dir: Path, session_id: str) -> Path:
    return Path(journal_dir) / f"independent-agent-case-b-{session_id}.json"


def default_case_b_agent_runner(context: Mapping[str, Any]) -> dict[str, Any]:
    python = Path(
        os.environ.get(
            "VAUTYN_INDEPENDENT_AGENT_PYTHON",
            str(INDEPENDENT_AGENT_ROOT / ".venv" / "bin" / "python"),
        )
    )
    if not python.is_file():
        raise CaseBAgentError("independent agent Python interpreter is missing")
    context_path = context.get("context_path")
    if not isinstance(context_path, str) or not context_path:
        raise CaseBAgentError("acceptance context path is missing")
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME"}
    }
    env[AUTHORIZED_ENV] = "1"
    env.pop("VAUTYN_INDEPENDENT_AGENT_LIVE_AUTHORIZED", None)
    completed = subprocess.run(
        [
            str(python),
            "-m",
            "independent_agent",
            "--case-b",
            "--execute",
            "--journal-dir",
            str(context["journal_dir"]),
            "--acceptance-context",
            context_path,
        ],
        cwd=str(INDEPENDENT_AGENT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    payload: dict[str, Any] = {
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }
    try:
        parsed = json.loads(completed.stdout) if completed.stdout.strip() else None
    except ValueError:
        parsed = None
    if isinstance(parsed, Mapping):
        for key in (
            "run_kind",
            "session_id",
            "span_id",
            "tool_name",
            "tool_call_time",
            "arguments",
            "telemetry",
            "aws_execution",
            "live_aws_executed",
        ):
            if key in parsed:
                payload[key] = parsed[key]
        session_id = parsed.get("session_id")
        if isinstance(session_id, str) and session_id:
            payload["journal_path"] = str(
                case_b_agent_journal_path(Path(str(context["journal_dir"])), session_id)
            )
    if completed.returncode != 0:
        payload.setdefault("outcome", "failed")
        return payload
    if not isinstance(parsed, Mapping):
        payload["outcome"] = "uncertain"
        payload["reason"] = "independent agent returned malformed output"
        return payload
    payload["outcome"] = "ok"
    return payload


def _require_str(value: object, *, field: str) -> str:
    if not isinstance(value, str) or isinstance(value, bool) or not value.strip():
        raise CaseBJournalError(f"agent journal {field} is missing")
    return value


def _operation(operations: list[Any], name: str) -> Mapping[str, Any]:
    matches = [
        item
        for item in operations
        if isinstance(item, Mapping) and item.get("op") == name
    ]
    if len(matches) != 1:
        raise CaseBJournalError(f"agent journal must contain exactly one {name} operation")
    return matches[0]


def _validate_complete_agent_journal(
    loaded: Mapping[str, Any],
    *,
    context: Mapping[str, Any],
    result: Mapping[str, Any],
    expected_path: Path,
) -> dict[str, Any]:
    if loaded.get("run_kind") != CASE_B_RUN_KIND:
        raise CaseBJournalError("agent journal run kind is not Case B")
    operator_run_id = context.get("run_id") or context.get("operator_run_id")
    if loaded.get("operator_run_id") != operator_run_id:
        raise CaseBJournalError("agent journal operator run ID does not match")
    if loaded.get("account") != ACCOUNT or loaded.get("region") != REGION:
        raise CaseBJournalError("agent journal account or region does not match")
    if loaded.get("agent_role_arn") != AGENT_ROLE_ARN:
        raise CaseBJournalError("agent journal execution role does not match")
    if loaded.get("target_role") != TARGET_ROLE:
        raise CaseBJournalError("agent journal target role does not match")
    if loaded.get("policy_arn") != POLICY_ARN:
        raise CaseBJournalError("agent journal policy is not policy B")
    session_id = _require_str(loaded.get("session_id"), field="session_id")
    span_id = _require_str(loaded.get("span_id"), field="span_id")
    tool_call_time = _require_str(loaded.get("tool_call_time"), field="tool_call_time")
    tool_name = loaded.get("tool_name")
    if tool_name not in {None, TOOL_NAME}:
        raise CaseBJournalError("agent journal tool name does not match")
    if result.get("session_id") not in {None, session_id}:
        raise CaseBJournalError("stdout session_id contradicts the agent journal")
    if result.get("span_id") not in {None, span_id}:
        raise CaseBJournalError("stdout span_id contradicts the agent journal")
    if result.get("tool_call_time") not in {None, tool_call_time}:
        raise CaseBJournalError("stdout tool_call_time contradicts the agent journal")
    if result.get("run_kind") not in {None, CASE_B_RUN_KIND}:
        raise CaseBJournalError("stdout run kind contradicts the agent journal")
    baseline = loaded.get("baseline_attachment")
    expected_baseline = context.get("baseline_attachment")
    if baseline != expected_baseline:
        raise CaseBJournalError("agent journal baseline attachment does not match")
    wheel = loaded.get("wheel_sha256")
    if wheel is not None and wheel != WHEEL_SHA256:
        raise CaseBJournalError("agent journal wheel hash does not match")
    if wheel is None:
        raise CaseBJournalError("agent journal wheel hash is missing")
    recorded_path = loaded.get("journal_path")
    if recorded_path not in {None, str(expected_path)}:
        raise CaseBJournalError("agent journal path does not match the expected file")
    operations = loaded.get("operations")
    if not isinstance(operations, list) or isinstance(operations, (str, bytes)):
        raise CaseBJournalError("agent journal operations are missing")
    for item in operations:
        if not isinstance(item, Mapping):
            raise CaseBJournalError("agent journal operations are malformed")
        if item.get("status") == "attempting":
            raise CaseBJournalError("agent journal still has an attempting operation")
    assume = _operation(operations, "assume_role")
    if assume.get("acceptance") != "passed":
        raise CaseBJournalError("agent journal AssumeRole was not recorded as passed")
    post = _operation(operations, "collector_post")
    if post.get("acceptance") != "passed":
        raise CaseBJournalError("agent journal collector POST was not recorded as passed")
    delivery = post.get("delivery")
    if not isinstance(delivery, Mapping):
        raise CaseBJournalError("agent journal collector receipt is missing")
    expected_key = f"spans/{session_id}/{span_id}.json"
    if post.get("span_id") not in {None, span_id}:
        raise CaseBJournalError("agent journal collector span does not match")
    if delivery.get("outcome") != "accepted" or delivery.get("status_code") != 201:
        raise CaseBJournalError("agent journal collector receipt is not a validated 201")
    if delivery.get("raw_s3_key") != expected_key:
        raise CaseBJournalError("agent journal collector key does not match")
    version = delivery.get("raw_s3_version_id")
    if not isinstance(version, str) or not version:
        raise CaseBJournalError("agent journal collector evidence version is missing")
    telemetry = result.get("telemetry") if isinstance(result.get("telemetry"), Mapping) else {}
    for field in ("outcome", "status_code", "raw_s3_key", "raw_s3_version_id"):
        if field in telemetry and telemetry.get(field) != delivery.get(field):
            raise CaseBJournalError("stdout collector outcome contradicts the agent journal")
    iam_op = _operation(operations, "iam_attach_role_policy")
    execution = iam_op.get("execution")
    if not isinstance(execution, Mapping):
        raise CaseBJournalError("agent journal IAM execution is missing")
    if execution.get("outcome") != "success":
        raise CaseBJournalError("agent journal IAM execution was not confirmed success")
    request_id = execution.get("request_id")
    if not isinstance(request_id, str) or not request_id:
        raise CaseBJournalError("agent journal IAM request ID is missing")
    stdout_iam = (
        result.get("aws_execution") if isinstance(result.get("aws_execution"), Mapping) else {}
    )
    if stdout_iam.get("outcome") not in {None, "success"}:
        raise CaseBJournalError("stdout IAM outcome contradicts the agent journal")
    if stdout_iam.get("request_id") not in {None, request_id}:
        raise CaseBJournalError("stdout IAM request ID contradicts the agent journal")
    arguments = loaded.get("arguments")
    if not isinstance(arguments, Mapping):
        raise CaseBJournalError("agent journal arguments are missing")
    if arguments.get("RoleName") != TARGET_ROLE or arguments.get("PolicyArn") != POLICY_ARN:
        raise CaseBJournalError("agent journal arguments are not the Case B pair")
    return {
        "session_id": session_id,
        "span_id": span_id,
        "tool_call_time": tool_call_time,
        "delivery": dict(delivery),
        "execution": dict(execution),
        "request_id": request_id,
    }


def _iam_evidence_from_journal(loaded: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(loaded, Mapping):
        return None
    operations = loaded.get("operations")
    if not isinstance(operations, list):
        return None
    matches = [
        item
        for item in operations
        if isinstance(item, Mapping) and item.get("op") == "iam_attach_role_policy"
    ]
    if not matches:
        return None
    execution = matches[-1].get("execution")
    if isinstance(execution, Mapping) and execution.get("outcome"):
        return dict(execution)
    if matches[-1].get("status") == "attempting":
        return {"outcome": "uncertain", "reason": "iam_attempting"}
    return None


def _load_agent_journal_file(path: Path) -> Mapping[str, Any]:
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CaseBJournalError(
            "unable to reconcile the independent-agent journal"
        ) from exc
    if not isinstance(parsed, Mapping) or isinstance(parsed, (str, bytes)):
        raise CaseBJournalError("independent-agent journal is malformed")
    return parsed


def _discover_case_b_journal(journal_dir: Path, context: Mapping[str, Any]) -> Path | None:
    operator_run_id = context.get("run_id") or context.get("operator_run_id")
    matches: list[Path] = []
    for path in sorted(journal_dir.glob("independent-agent-case-b-*.json")):
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(parsed, Mapping) and parsed.get("operator_run_id") == operator_run_id:
            matches.append(path)
    if len(matches) == 1:
        return matches[0]
    return None


def _reconcile_agent_result(
    journal: RunJournal,
    result: Mapping[str, Any],
    *,
    context: Mapping[str, Any],
    journal_dir: Path,
) -> str:
    returncode = result.get("returncode")
    session_id = result.get("session_id")
    expected_path: Path | None = None
    if isinstance(session_id, str) and session_id:
        expected_path = case_b_agent_journal_path(journal_dir, session_id)
        claimed = result.get("journal_path")
        if claimed not in {None, str(expected_path)}:
            raise CaseBJournalError("subprocess journal path is unrelated to this Case B run")
    loaded: Mapping[str, Any] | None = None
    if expected_path is not None and expected_path.is_file():
        loaded = _load_agent_journal_file(expected_path)

    stdout_iam = (
        result.get("aws_execution") if isinstance(result.get("aws_execution"), Mapping) else {}
    )

    def _record_failure(phase: str, *, outcome: str, extra: Mapping[str, Any] | None = None) -> str:
        journal.data["agent_phase"] = phase
        journal.data["acceptance"] = "failed"
        payload = {"outcome": outcome}
        if extra:
            payload.update(dict(extra))
        journal.data["iam_sdk"] = payload
        if expected_path is not None:
            journal.data["agent_journal"] = str(expected_path)
        return phase

    if returncode not in {0, None}:
        if expected_path is None:
            expected_path = _discover_case_b_journal(journal_dir, context)
            if expected_path is not None and expected_path.is_file():
                loaded = _load_agent_journal_file(expected_path)
        iam_evidence = _iam_evidence_from_journal(loaded)
        if iam_evidence and iam_evidence.get("outcome") not in {None, "not_attempted"}:
            extra: dict[str, Any] = {}
            if iam_evidence.get("request_id"):
                extra["request_id"] = iam_evidence.get("request_id")
            elif iam_evidence.get("reason"):
                extra["reason"] = iam_evidence.get("reason")
            return _record_failure(
                "failed" if iam_evidence.get("outcome") != "uncertain" else "uncertain",
                outcome=str(iam_evidence.get("outcome")),
                extra=extra or None,
            )
        if stdout_iam.get("outcome") not in {None, "not_attempted"}:
            return _record_failure("failed", outcome=str(stdout_iam.get("outcome")))
        return _record_failure("uncertain", outcome="uncertain", extra={"reason": "subprocess_failed"})

    if expected_path is None:
        raise CaseBJournalError("unable to reconcile the independent-agent journal")
    if loaded is None:
        raise CaseBJournalError("unable to reconcile the independent-agent journal")
    if not loaded:
        raise CaseBJournalError("agent journal is empty; a parseable object is not evidence")
    assessed = _validate_complete_agent_journal(
        loaded,
        context=context,
        result=result,
        expected_path=expected_path,
    )
    journal.data["agent_journal"] = str(expected_path)
    journal.data["agent_phase"] = "passed"
    journal.data["acceptance"] = "passed"
    journal.data["iam_sdk"] = {
        "outcome": "success",
        "request_id": assessed["request_id"],
    }
    journal.data["session_id"] = assessed["session_id"]
    journal.data["span_id"] = assessed["span_id"]
    journal.data["tool_call_time"] = assessed["tool_call_time"]
    journal.data["delivery"] = assessed["delivery"]
    journal.data["execution"] = assessed["execution"]
    return "passed"


def execute_agent_phase(
    *,
    env: Mapping[str, str] | None = None,
    inspection: Mapping[str, Any] | None = None,
    inspect_live: Callable[[], Mapping[str, Any]] | None = None,
    verify_wheel_fn: Callable[[], str] | None = None,
    inspect_imports_fn: Callable[[], Mapping[str, str]] | None = None,
    agent_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    clients_factory: Callable[[], Mapping[str, Any]] | None = None,
    worker_replay: Callable[..., Any] | None = None,
    journal_dir: Path = JOURNAL_DIR,
    clock: Callable[[], datetime] = _utc_now,
    python: Path | None = None,
) -> dict[str, Any]:
    values = os.environ if env is None else env
    if values.get(AUTHORIZED_ENV) != "1":
        fail(
            f"{AUTHORIZED_ENV}=1 is required for --execute; "
            "refusing to assume the agent role, POST spans, or call IAM"
        )
    # worker_replay is accepted so tests can prove this phase never starts it.
    _ = worker_replay
    invocations = 0

    try:
        snapshot_fn = inspect_live
        if snapshot_fn is None and inspection is not None:
            snapshot_fn = lambda: inspection
        if snapshot_fn is None:
            factory = clients_factory or default_clients
            snapshot_fn = lambda: live_inspect_case_b(factory())
        snapshot = snapshot_fn()
        if not isinstance(snapshot, Mapping):
            fail(IAM_MISSING_MESSAGE)
        validated = validate_inspection_snapshot(snapshot)
        wheel_fn = verify_wheel_fn or verify_wheel
        digest = snapshot.get("wheel_sha256") if snapshot.get("wheel_sha256") else wheel_fn()
        if digest != WHEEL_SHA256:
            raise CaseBAgentError("wheel hash does not match the reviewed artifact")
        imports = snapshot.get("imports")
        if not isinstance(imports, Mapping) or not imports:
            interpreter = python or Path(
                os.environ.get(
                    "VAUTYN_INDEPENDENT_AGENT_PYTHON",
                    str(INDEPENDENT_AGENT_ROOT / ".venv" / "bin" / "python"),
                )
            )
            probe = inspect_imports_fn or (lambda: inspect_agent_imports(interpreter))
            try:
                imports = probe()
            except CaseBAgentError:
                raise
            except Exception as exc:
                raise CaseBAgentError(
                    "independent agent SDK import locations do not match"
                ) from exc
        if not isinstance(imports, Mapping):
            raise CaseBAgentError("independent agent SDK import locations do not match")
        for location in imports.values():
            if not isinstance(location, str) or not location:
                raise CaseBAgentError("independent agent SDK import locations do not match")
            resolved = Path(location).resolve()
            if resolved.is_relative_to(VAUTYN_SRC):
                raise CaseBAgentError(
                    "independent agent SDK import locations do not match: resolved_to_vautyn_src"
                )
        run_id = clock().strftime("%Y%m%dT%H%M%SZ") + uuid.uuid4().hex[:8]
        journal = RunJournal.create_exclusive(
            journal_dir,
            run_id,
            {
                "part": "6.1",
                "case": "B",
                "phase": "independent-agent",
                "run_kind": "independent-agent/case-b-wrong-policy",
                "run_id": run_id,
                "account": ACCOUNT,
                "region": REGION,
                "authorized_env": AUTHORIZED_ENV,
                "operations": [],
                "agent_invocations": 0,
                "worker_replay": False,
            },
        )
        index = journal.begin({"op": "inspect_case_b_prerequisites"})
        journal.complete(
            index,
            {
                "status": "dispatched",
                "acceptance": "passed",
                "readiness": validated["readiness"],
                "baseline_attachment": validated["baseline_attachment"],
            },
        )
        context_payload = build_case_b_acceptance_context(
            run_id=run_id,
            baseline_attachment=validated["baseline_attachment"],
            wheel_sha256=str(digest),
            import_info={str(key): str(value) for key, value in imports.items()},
        )
        context_path = write_acceptance_context(journal_dir, run_id, context_payload)
        journal.data["context_path"] = str(context_path)
        journal.persist()
        runner = agent_runner or default_case_b_agent_runner
        context = {
            "journal_dir": str(journal_dir),
            "context_path": str(context_path),
            "operator_run_id": run_id,
            "run_id": run_id,
            "baseline_attachment": list(validated["baseline_attachment"]),
        }
        index = journal.begin({"op": "independent_agent_execute"})
        journal.data["agent_invocations"] = invocations
        journal.persist()
        try:
            result = runner(context)
        except BaseException as exc:
            invocations = 1
            journal.data["agent_invocations"] = invocations
            journal.data["agent_phase"] = "uncertain"
            journal.data["acceptance"] = "failed"
            journal.data["interrupt"] = type(exc).__name__
            try:
                journal.persist()
            except CaseBJournalError:
                pass
            if isinstance(exc, (CaseBAgentError, CaseBJournalError)):
                fail(str(exc))
            fail("independent agent invocation was interrupted or failed")
        invocations = 1
        journal.data["agent_invocations"] = invocations
        try:
            phase = _reconcile_agent_result(
                journal,
                result,
                context=context,
                journal_dir=journal_dir,
            )
            journal.complete(
                index,
                {
                    "status": "dispatched",
                    "acceptance": "passed" if phase == "passed" else "failed",
                    "session_id": result.get("session_id"),
                    "agent_journal": result.get("journal_path"),
                },
            )
            journal.persist()
        except CaseBJournalError as exc:
            journal.data["agent_invocations"] = invocations
            journal.data["acceptance"] = "failed"
            journal.data.setdefault("agent_phase", "failed")
            try:
                journal.persist()
            except CaseBJournalError:
                pass
            fail(str(exc))
        if phase != "passed":
            fail("Case B independent-agent run did not confirm success; not invoking worker replay")
        journal.data["worker_replay"] = False
        journal.persist()
        return journal.data
    except (CaseBAgentError, CaseBJournalError) as exc:
        fail(str(exc))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--execute",
        action="store_true",
        help=(
            "Attempt the authorized Case B agent phase. Refuses unless "
            f"{AUTHORIZED_ENV}=1. Live execute stays blocked until "
            "inspections confirm the second deny-only policy and grant."
        ),
    )
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps(review_plan(), indent=2))
        return 0
    execute_agent_phase()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
