from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path, PurePosixPath

import pytest

from scripts.build_lambda import (
    COLLECTOR_APPLICATION_MODULES,
    COLLECTOR_PROFILE,
    MANIFEST_NAME,
    MANIFEST_VERSION,
    ArtifactVerificationError,
    _assemble,
    _manifest_bytes,
    _write_reproducible_zip,
    verify_artifact,
)

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / COLLECTOR_PROFILE.default_output_relative


def _require_built_artifact() -> Path:
    assert ARTIFACT.is_file(), (
        "Collector artifact is missing; run "
        "`.venv/bin/python scripts/build_collector.py` before tests"
    )
    verify_artifact(ROOT, ARTIFACT, COLLECTOR_PROFILE)
    return ARTIFACT


def _synthetic_checkout(root: Path) -> None:
    source = root / "src" / "vautyn"
    source.mkdir(parents=True)
    for module in COLLECTOR_APPLICATION_MODULES:
        (source / module).write_text(
            f"# deterministic fixture for {module}\n",
            encoding="utf-8",
        )
    lock = root / COLLECTOR_PROFILE.lock_relative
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
    artifact = tmp_path / "collector.zip"
    _synthetic_checkout(root)
    _synthetic_stage(stage, root)
    _assemble(root, stage, artifact, COLLECTOR_PROFILE)
    return root, artifact


def test_collector_package_excludes_worker_and_includes_http_path() -> None:
    required = {
        "__init__.py",
        "api.py",
        "auth.py",
        "collector_handler.py",
        "evidence.py",
        "ingest.py",
        "policy.py",
        "bucket_policy.py",
        "spans.py",
        "storage_validation.py",
    }
    assert set(COLLECTOR_APPLICATION_MODULES) == required
    assert "worker.py" not in COLLECTOR_APPLICATION_MODULES
    assert "process.py" not in COLLECTOR_APPLICATION_MODULES
    assert "correlate.py" not in COLLECTOR_APPLICATION_MODULES
    assert "score.py" not in COLLECTOR_APPLICATION_MODULES
    assert "record.py" not in COLLECTOR_APPLICATION_MODULES


def test_collector_requirements_lock_pins_http_and_storage_stack() -> None:
    lines = [
        line.strip()
        for line in (ROOT / COLLECTOR_PROFILE.lock_relative).read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert lines
    names = {line.split("==", 1)[0].lower() for line in lines}
    assert all(line.count("==") == 1 for line in lines)
    assert {
        "boto3",
        "botocore",
        "fastapi",
        "mangum",
        "python-ulid",
        "starlette",
        "pydantic",
    } <= names
    assert "uvicorn" not in names


def test_collector_artifact_contains_handler_and_linux_native_stack(
    tmp_path: Path,
) -> None:
    artifact = _require_built_artifact()
    with zipfile.ZipFile(artifact) as archive:
        names = set(archive.namelist())
    assert "vautyn/collector_handler.py" in names
    assert "vautyn/api.py" in names
    assert "vautyn/auth.py" in names
    assert "vautyn/ingest.py" in names
    assert "vautyn/worker.py" not in names
    assert any(name.startswith("mangum/") for name in names)
    assert any(
        Path(name).name.startswith("_pydantic_core")
        and name.startswith("pydantic_core/")
        for name in names
    )
    if not sys.platform.startswith("linux"):
        return
    extracted = tmp_path / "extracted"
    extracted.mkdir()
    with zipfile.ZipFile(artifact) as archive:
        archive.extractall(extracted)
    program = f"""
import sys
import os
sys.path.insert(0, {str(extracted)!r})
os.environ["VAUTYN_AUTH_MODE"] = "api_gateway_iam"
os.environ["VAUTYN_AWS_ACCOUNT"] = "123456789012"
os.environ["VAUTYN_TABLE"] = "vautyn-spans"
os.environ["VAUTYN_BUCKET"] = "vautyn-evidence"
from vautyn.collector_handler import handler
from vautyn.api import app
assert callable(handler)
assert app.title or app.routes
import importlib.util
assert importlib.util.find_spec("vautyn.worker") is None
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", program],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_collector_manifest_is_environment_independent(tmp_path: Path) -> None:
    root, artifact = _synthetic_artifact(tmp_path)
    expected = _manifest_bytes(root, COLLECTOR_PROFILE)
    assert expected == _manifest_bytes(root, COLLECTOR_PROFILE)
    assert str(root).encode() not in expected
    with zipfile.ZipFile(artifact) as archive:
        assert archive.read(MANIFEST_NAME) == expected
        names = archive.namelist()
    assert "bin/fastapi" not in names
    manifest = json.loads(expected)
    assert manifest["format_version"] == MANIFEST_VERSION
    assert set(manifest["application_modules"]) == {
        f"vautyn/{module}" for module in COLLECTOR_APPLICATION_MODULES
    }


def test_collector_verification_rejects_changed_lock(tmp_path: Path) -> None:
    root, artifact = _synthetic_artifact(tmp_path)
    (root / COLLECTOR_PROFILE.lock_relative).write_text(
        "fastapi==1.1\nmangum==2.0\n",
        encoding="utf-8",
    )
    with pytest.raises(ArtifactVerificationError, match="does not match"):
        verify_artifact(root, artifact, COLLECTOR_PROFILE)


def test_collector_zip_writer_is_deterministic(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    (stage / "vautyn").mkdir(parents=True)
    (stage / "vautyn" / "api.py").write_text("VALUE = 1\n")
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
