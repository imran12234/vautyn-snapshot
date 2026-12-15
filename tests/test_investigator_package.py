from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path, PurePosixPath

import pytest

from scripts.build_lambda import (
    COLLECTOR_APPLICATION_MODULES,
    INVESTIGATOR_APPLICATION_MODULES,
    INVESTIGATOR_PROFILE,
    MANIFEST_NAME,
    MANIFEST_VERSION,
    ArtifactVerificationError,
    _assemble,
    _manifest_bytes,
    _write_reproducible_zip,
    verify_artifact,
)

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / INVESTIGATOR_PROFILE.default_output_relative


def _require_built_artifact() -> Path:
    assert ARTIFACT.is_file(), (
        "Investigator artifact is missing; run "
        "`.venv/bin/python scripts/build_investigator.py` before tests"
    )
    verify_artifact(ROOT, ARTIFACT, INVESTIGATOR_PROFILE)
    return ARTIFACT


def _synthetic_checkout(root: Path) -> None:
    source = root / "src" / "vautyn"
    source.mkdir(parents=True)
    for module in INVESTIGATOR_APPLICATION_MODULES:
        (source / module).write_text(
            f"# deterministic fixture for {module}\n",
            encoding="utf-8",
        )
    lock = root / INVESTIGATOR_PROFILE.lock_relative
    lock.parent.mkdir()
    lock.write_text("fastapi==1.0\nmangum==2.0\n", encoding="utf-8")


def _synthetic_stage(stage: Path, checkout: Path) -> None:
    (stage / "bin").mkdir(parents=True)
    (stage / "bin" / "fastapi").write_text(
        f"#!{checkout}/.venv/bin/python\n",
        encoding="utf-8",
    )
    (stage / "dependency").mkdir(parents=True)
    (stage / "dependency" / "__init__.py").write_text("", encoding="utf-8")
    metadata = stage / "dependency-1.0.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text("Name: dependency\n", encoding="utf-8")
    (metadata / "RECORD").write_text(
        "../../bin/fastapi,,\n"
        "dependency/__init__.py,,\n"
        "dependency-1.0.dist-info/RECORD,,\n",
        encoding="utf-8",
    )


def _synthetic_artifact(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "checkout"
    stage = tmp_path / "stage"
    artifact = tmp_path / "investigator.zip"
    _synthetic_checkout(root)
    _synthetic_stage(stage, root)
    _assemble(root, stage, artifact, INVESTIGATOR_PROFILE)
    return root, artifact


def test_investigator_package_excludes_collector_ingest() -> None:
    required = {
        "__init__.py",
        "auth.py",
        "boundary.py",
        "evaluate.py",
        "event_read.py",
        "investigator_api.py",
        "investigator_handler.py",
        "policy.py",
        "bucket_policy.py",
        "policy_finding.py",
        "session_findings.py",
        "session_read.py",
        "spans.py",
        "storage_validation.py",
    }
    assert set(INVESTIGATOR_APPLICATION_MODULES) == required
    assert "api.py" not in INVESTIGATOR_APPLICATION_MODULES
    assert "collector_handler.py" not in INVESTIGATOR_APPLICATION_MODULES
    assert "ingest.py" not in INVESTIGATOR_APPLICATION_MODULES
    assert "evidence.py" not in INVESTIGATOR_APPLICATION_MODULES
    assert "worker.py" not in INVESTIGATOR_APPLICATION_MODULES
    assert "session_read.py" not in COLLECTOR_APPLICATION_MODULES
    assert "investigator_api.py" not in COLLECTOR_APPLICATION_MODULES
    assert "investigator_handler.py" not in COLLECTOR_APPLICATION_MODULES


def test_investigator_package_includes_finding_read_not_store() -> None:
    for name in (
        "session_findings.py",
        "policy_finding.py",
        "evaluate.py",
        "boundary.py",
    ):
        assert name in INVESTIGATOR_APPLICATION_MODULES
    assert "policy_finding_store.py" not in INVESTIGATOR_APPLICATION_MODULES
    assert "policy_process.py" not in INVESTIGATOR_APPLICATION_MODULES
    assert "worker.py" not in INVESTIGATOR_APPLICATION_MODULES


def test_investigator_artifact_contains_read_path_not_ingest() -> None:
    artifact = _require_built_artifact()
    with zipfile.ZipFile(artifact) as archive:
        names = set(archive.namelist())
    assert "vautyn/investigator_handler.py" in names
    assert "vautyn/investigator_api.py" in names
    assert "vautyn/session_read.py" in names
    assert "vautyn/session_findings.py" in names
    assert "vautyn/policy_finding.py" in names
    assert "vautyn/evaluate.py" in names
    assert "vautyn/event_read.py" in names
    assert "vautyn/boundary.py" in names
    assert "vautyn/auth.py" in names
    assert "vautyn/api.py" not in names
    assert "vautyn/collector_handler.py" not in names
    assert "vautyn/ingest.py" not in names
    assert "vautyn/worker.py" not in names
    assert "vautyn/policy_finding_store.py" not in names
    assert "vautyn/policy_process.py" not in names
    assert any(name.startswith("mangum/") for name in names)


def test_investigator_manifest_is_environment_independent(tmp_path: Path) -> None:
    root, artifact = _synthetic_artifact(tmp_path)
    expected = _manifest_bytes(root, INVESTIGATOR_PROFILE)
    assert str(root).encode() not in expected
    with zipfile.ZipFile(artifact) as archive:
        assert archive.read(MANIFEST_NAME) == expected
        names = archive.namelist()
    assert "bin/fastapi" not in names
    manifest = json.loads(expected)
    assert manifest["format_version"] == MANIFEST_VERSION
    assert set(manifest["application_modules"]) == {
        f"vautyn/{module}" for module in INVESTIGATOR_APPLICATION_MODULES
    }


def test_investigator_verification_rejects_changed_lock(tmp_path: Path) -> None:
    root, artifact = _synthetic_artifact(tmp_path)
    (root / INVESTIGATOR_PROFILE.lock_relative).write_text(
        "fastapi==1.1\nmangum==2.0\n",
        encoding="utf-8",
    )
    with pytest.raises(ArtifactVerificationError, match="does not match"):
        verify_artifact(root, artifact, INVESTIGATOR_PROFILE)


def test_investigator_zip_writer_is_deterministic(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    (stage / "vautyn").mkdir(parents=True)
    (stage / "vautyn" / "investigator_api.py").write_text("VALUE = 1\n")
    first = tmp_path / "first.zip"
    second = tmp_path / "second.zip"
    _write_reproducible_zip(stage, first)
    _write_reproducible_zip(stage, second)
    assert hashlib.sha256(first.read_bytes()).digest() == hashlib.sha256(
        second.read_bytes()
    ).digest()
    with zipfile.ZipFile(first) as archive:
        assert not any(
            part in {"bin", "Scripts"}
            for name in archive.namelist()
            for part in PurePosixPath(name).parts
        )
