"""Local tests for the Part 4.3 operator boundary and worker package."""

from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from scripts.build_lambda import (
    APPLICATION_MODULES,
    ArtifactVerificationError,
    _assemble,
    _manifest_bytes,
    verify_artifact,
)
from vautyn.boundary import load_boundary
from vautyn.policy_finding_store import DynamoPolicyFindingStore
from vautyn.policy_process import load_policy_processing_context

ROOT = Path(__file__).resolve().parents[1]
OPERATOR_BOUNDARY = ROOT / "deploy" / "boundaries" / "vautyn-iam-001.json"
ARTIFACT = ROOT / "build" / "lambda" / "vautyn-correlation-worker.zip"
ACCOUNT = "623242866475"
EXEC_ROLE = f"arn:aws:iam::{ACCOUNT}:role/vautyn-agent-role-tf"
TARGET_ROLE = f"arn:aws:iam::{ACCOUNT}:role/vautyn-attribution-target-tf"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/vautyn-attribution-deny-only"
PACKAGED_MEMBER = "boundaries/vautyn-iam-001.json"


class FakeTable:
    def put_item(self, **kwargs: object) -> None:
        return None

    def get_item(self, **kwargs: object) -> dict[str, object]:
        return {}


def test_operator_boundary_is_the_exact_reviewed_tuple() -> None:
    boundary = load_boundary(OPERATOR_BOUNDARY)
    assert boundary.schema_version == 1
    assert boundary.boundary_version == 1
    assert boundary.agent_id == "vautyn-agent-role-tf"
    assert boundary.execution_identity.account_id == ACCOUNT
    assert boundary.execution_identity.role_arn == EXEC_ROLE
    assert len(boundary.allow) == 1
    approved = boundary.allow[0]
    assert approved.action == "iam:AttachRolePolicy"
    assert approved.role_arn == TARGET_ROLE
    assert approved.policy_arn == POLICY_ARN
    assert "AdministratorAccess" not in approved.policy_arn
    assert "*" not in approved.policy_arn
    assert "*" not in approved.role_arn
    assert len(boundary.digest) == 64


def _synthetic_checkout(root: Path) -> None:
    source = root / "src" / "vautyn"
    source.mkdir(parents=True)
    for module in APPLICATION_MODULES:
        (source / module).write_text(
            f"# deterministic fixture for {module}\n",
            encoding="utf-8",
        )
    lock = root / "lambda" / "requirements.lock"
    lock.parent.mkdir()
    lock.write_text("dependency-one==1.0\ndependency-two==2.0\n", encoding="utf-8")


def _synthetic_stage(stage: Path) -> None:
    (stage / "dependency").mkdir(parents=True)
    (stage / "dependency" / "__init__.py").write_text("", encoding="utf-8")


def test_generic_assemble_does_not_include_the_account_boundary(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    stage = tmp_path / "stage"
    artifact = tmp_path / "generic.zip"
    _synthetic_checkout(root)
    _synthetic_stage(stage)
    _assemble(root, stage, artifact)
    verify_artifact(root, artifact)
    with zipfile.ZipFile(artifact) as archive:
        names = archive.namelist()
    assert PACKAGED_MEMBER not in names
    assert not any(name.startswith("boundaries/") for name in names)
    manifest = json.loads(_manifest_bytes(root))
    assert "operator_boundary" not in manifest


def test_explicit_boundary_is_packaged_and_digest_matches(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    stage = tmp_path / "stage"
    artifact = tmp_path / "policy.zip"
    _synthetic_checkout(root)
    _synthetic_stage(stage)
    _assemble(root, stage, artifact, boundary=OPERATOR_BOUNDARY)
    verify_artifact(root, artifact, boundary=OPERATOR_BOUNDARY)
    reviewed = load_boundary(OPERATOR_BOUNDARY)
    with zipfile.ZipFile(artifact) as archive:
        packaged = archive.read(PACKAGED_MEMBER)
        manifest = json.loads(archive.read("vautyn-build-manifest.json"))
    assert packaged == OPERATOR_BOUNDARY.read_bytes()
    assert manifest["operator_boundary"]["member"] == PACKAGED_MEMBER
    from vautyn.boundary import parse_boundary

    assert parse_boundary(packaged.decode("utf-8")).digest == reviewed.digest


def test_freshness_fails_when_the_reviewed_boundary_changes(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    stage = tmp_path / "stage"
    artifact = tmp_path / "policy.zip"
    _synthetic_checkout(root)
    _synthetic_stage(stage)
    _assemble(root, stage, artifact, boundary=OPERATOR_BOUNDARY)
    changed = tmp_path / "changed.json"
    document = json.loads(OPERATOR_BOUNDARY.read_text(encoding="utf-8"))
    document["boundary_version"] = 2
    changed.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ArtifactVerificationError, match="does not match"):
        verify_artifact(root, artifact, boundary=changed)


def test_boundary_change_changes_artifact_hash(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _synthetic_checkout(root)
    first = tmp_path / "first.zip"
    second = tmp_path / "second.zip"
    _assemble(root, tmp_path / "stage-a", first, boundary=OPERATOR_BOUNDARY)
    changed = tmp_path / "changed.json"
    document = json.loads(OPERATOR_BOUNDARY.read_text(encoding="utf-8"))
    document["boundary_version"] = 2
    changed.write_text(json.dumps(document), encoding="utf-8")
    _assemble(root, tmp_path / "stage-b", second, boundary=changed)
    assert first.read_bytes() != second.read_bytes()


def test_required_mode_initializes_from_the_packaged_boundary(tmp_path: Path) -> None:
    assert ARTIFACT.is_file(), (
        "Lambda artifact is missing; run the documented "
        "`scripts/build_lambda.py --boundary deploy/boundaries/vautyn-iam-001.json` command"
    )
    verify_artifact(ROOT, ARTIFACT, boundary=OPERATOR_BOUNDARY)
    extract = tmp_path / "extracted"
    extract.mkdir()
    with zipfile.ZipFile(ARTIFACT) as archive:
        archive.extract(PACKAGED_MEMBER, extract)
    packaged = extract / PACKAGED_MEMBER
    reviewed = load_boundary(OPERATOR_BOUNDARY)
    context = load_policy_processing_context(
        environ_map={
            "VAUTYN_POLICY_PROCESSING": "required",
            "VAUTYN_BOUNDARY_PATH": str(packaged),
        },
        store_factory=lambda: DynamoPolicyFindingStore(FakeTable()),
    )
    assert context.mode == "required"
    assert context.boundary is not None
    assert context.boundary.digest == reviewed.digest
    assert context.boundary.allow[0].policy_arn == POLICY_ARN


def test_packaged_worker_required_mode_loads_without_processing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert ARTIFACT.is_file()
    verify_artifact(ROOT, ARTIFACT, boundary=OPERATOR_BOUNDARY)
    extract = tmp_path / "runtime"
    with zipfile.ZipFile(ARTIFACT) as archive:
        archive.extractall(extract)
    program = f"""
import sys
sys.path.insert(0, {str(extract)!r})
from vautyn.policy_process import load_policy_processing_context
from vautyn.policy_finding_store import DynamoPolicyFindingStore
class Table:
    pass
context = load_policy_processing_context(
    environ_map={{
        "VAUTYN_POLICY_PROCESSING": "required",
        "VAUTYN_BOUNDARY_PATH": {str(extract / PACKAGED_MEMBER)!r},
    }},
    store_factory=lambda: DynamoPolicyFindingStore(Table()),
)
assert context.mode == "required"
assert context.boundary.digest == {load_boundary(OPERATOR_BOUNDARY).digest!r}
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", program],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
