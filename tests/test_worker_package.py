from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from unittest.mock import patch

import pytest

from scripts.build_lambda import (
    APPLICATION_MODULES,
    MANIFEST_NAME,
    MANIFEST_VERSION,
    ArtifactVerificationError,
    _assemble,
    _manifest_bytes,
    _write_reproducible_zip,
    verify_artifact,
)
from vautyn.worker import lambda_handler

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "build" / "lambda" / "vautyn-correlation-worker.zip"
OPERATOR_BOUNDARY = ROOT / "deploy" / "boundaries" / "vautyn-iam-001.json"


def _require_built_artifact() -> Path:
    assert ARTIFACT.is_file(), (
        "Lambda artifact is missing; run "
        "`.venv/bin/python scripts/build_lambda.py "
        "--boundary deploy/boundaries/vautyn-iam-001.json` before tests"
    )
    verify_artifact(ROOT, ARTIFACT, boundary=OPERATOR_BOUNDARY)
    return ARTIFACT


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


def _synthetic_stage(stage: Path, checkout: Path) -> None:
    (stage / "bin").mkdir(parents=True)
    (stage / "bin" / "ulid").write_text(
        f"#!{checkout}/.venv/bin/python\n",
        encoding="utf-8",
    )
    (stage / "bin" / "jp.py").write_text(
        f"#!{checkout}/.venv/bin/python\n",
        encoding="utf-8",
    )
    (stage / "dependency").mkdir(parents=True)
    (stage / "dependency" / "__init__.py").write_text("", encoding="utf-8")
    metadata = stage / "dependency-1.0.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text("Name: dependency\n", encoding="utf-8")
    (metadata / "RECORD").write_text(
        "../../bin/ulid,,\n"
        "../../bin/jp.py,,\n"
        "dependency/__init__.py,,\n"
        "dependency-1.0.dist-info/RECORD,,\n",
        encoding="utf-8",
    )


def _synthetic_artifact(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "checkout"
    stage = tmp_path / "stage"
    artifact = tmp_path / "worker.zip"
    _synthetic_checkout(root)
    _synthetic_stage(stage, root)
    _assemble(root, stage, artifact)
    return root, artifact


def _rewrite_zip(
    artifact: Path,
    transform: Callable[[dict[str, bytes]], None],
) -> None:
    with zipfile.ZipFile(artifact) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    transform(files)
    with zipfile.ZipFile(artifact, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(files):
            archive.writestr(name, files[name])


def test_worker_handles_empty_batch_without_processing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VAUTYN_TABLE", "test-table")
    monkeypatch.setenv(
        "VAUTYN_CORRELATION_QUEUE_ARN",
        "arn:aws:sqs:us-east-1:123456789012:test-queue",
    )

    class Context:
        def get_remaining_time_in_millis(self) -> int:
            return 30_000

    with patch("vautyn.worker.process_correlation") as process:
        response = lambda_handler({"Records": []}, Context())
    assert response == {"batchItemFailures": []}
    process.assert_not_called()


def test_package_manifest_contains_pipeline_and_excludes_collector() -> None:
    required = {
        "__init__.py",
        "worker.py",
        "process.py",
        "correlate.py",
        "score.py",
        "record.py",
        "spans.py",
        "policy.py",
        "bucket_policy.py",
        "storage_validation.py",
        "boundary.py",
        "evaluate.py",
        "policy_finding.py",
        "policy_finding_store.py",
        "policy_process.py",
    }
    assert set(APPLICATION_MODULES) == required
    assert "api.py" not in APPLICATION_MODULES
    assert "auth.py" not in APPLICATION_MODULES
    assert "collector_handler.py" not in APPLICATION_MODULES
    assert "evidence.py" not in APPLICATION_MODULES
    assert "ingest.py" not in APPLICATION_MODULES
    assert "sdk.py" not in APPLICATION_MODULES


def test_lambda_requirements_lock_pins_every_dependency() -> None:
    lines = [
        line.strip()
        for line in (ROOT / "lambda" / "requirements.lock").read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert lines
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+==[^=\s]+", line) for line in lines)
    assert {line.split("==", 1)[0].lower() for line in lines} == {
        "boto3",
        "botocore",
        "jmespath",
        "python-dateutil",
        "python-ulid",
        "s3transfer",
        "six",
        "typing-extensions",
        "urllib3",
    }


def test_built_artifact_imports_and_handles_empty_batch_in_isolated_python() -> None:
    artifact = _require_built_artifact()
    program = f"""
import sys
import os
sys.path.insert(0, {str(artifact)!r})
os.environ["VAUTYN_TABLE"] = "test-table"
os.environ["VAUTYN_CORRELATION_QUEUE_ARN"] = "arn:aws:sqs:us-east-1:123456789012:test-queue"
import vautyn.process
import vautyn.record
from vautyn.worker import lambda_handler
assert ".zip/" in vautyn.process.__file__
assert ".zip/" in vautyn.record.__file__
class Context:
    def get_remaining_time_in_millis(self):
        return 30000
assert lambda_handler({{"Records": []}}, Context()) == {{"batchItemFailures": []}}
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", program],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_built_zip_has_no_launchers_and_records_are_repaired() -> None:
    artifact = _require_built_artifact()
    with zipfile.ZipFile(artifact) as archive:
        names = archive.namelist()
        assert "bin/ulid" not in names
        assert not any(name.startswith(("bin/", "Scripts/")) for name in names)
        for name in names:
            if name.endswith(".dist-info/RECORD"):
                rows = archive.read(name).decode("utf-8").splitlines()
                assert not any(
                    part in {"bin", "Scripts"}
                    for row in rows
                    for part in PurePosixPath(row.split(",", 1)[0]).parts
                )


def test_built_zip_has_no_unsafe_names_or_environment_paths() -> None:
    artifact = _require_built_artifact()
    forbidden = (str(ROOT).encode(), str(Path.home()).encode(), b"/Users/", b".venv")
    with zipfile.ZipFile(artifact) as archive:
        for name in archive.namelist():
            path = PurePosixPath(name)
            assert not path.is_absolute()
            assert ".." not in path.parts
            content = archive.read(name)
            assert not any(needle in content for needle in forbidden)


def test_different_checkout_roots_build_byte_identical_zips(tmp_path: Path) -> None:
    artifacts = []
    for checkout_name in ("first-root", "second-root"):
        root = tmp_path / checkout_name
        stage = tmp_path / f"{checkout_name}-stage"
        artifact = tmp_path / f"{checkout_name}.zip"
        _synthetic_checkout(root)
        _synthetic_stage(stage, root)
        _assemble(root, stage, artifact)
        artifacts.append(artifact.read_bytes())
    assert artifacts[0] == artifacts[1]


def test_manifest_is_deterministic_and_environment_independent(tmp_path: Path) -> None:
    root, artifact = _synthetic_artifact(tmp_path)
    expected = _manifest_bytes(root)
    assert expected == _manifest_bytes(root)
    assert str(root).encode() not in expected
    assert str(Path.home()).encode() not in expected
    with zipfile.ZipFile(artifact) as archive:
        manifest_bytes = archive.read(MANIFEST_NAME)
    assert manifest_bytes == expected
    manifest = json.loads(manifest_bytes)
    assert manifest["format_version"] == MANIFEST_VERSION
    assert manifest["runtime"] == "python3.12"
    assert manifest["target_platform"] == "manylinux2014_x86_64"
    assert manifest["architecture"] == "x86_64"
    assert set(manifest["application_modules"]) == {
        f"vautyn/{module}" for module in APPLICATION_MODULES
    }
    assert manifest["dependencies"] == [
        "dependency-one==1.0",
        "dependency-two==2.0",
    ]


def test_verification_succeeds_for_current_artifact() -> None:
    verify_artifact(ROOT, _require_built_artifact(), boundary=OPERATOR_BOUNDARY)


def test_generic_verify_rejects_deployment_artifact_without_boundary() -> None:
    artifact = _require_built_artifact()
    with pytest.raises(ArtifactVerificationError, match="does not match"):
        verify_artifact(ROOT, artifact)


def test_verification_rejects_changed_application_source(tmp_path: Path) -> None:
    root, artifact = _synthetic_artifact(tmp_path)
    (root / "src" / "vautyn" / "record.py").write_text(
        "# changed after build\n",
        encoding="utf-8",
    )
    with pytest.raises(ArtifactVerificationError, match="does not match"):
        verify_artifact(root, artifact)


def test_verification_rejects_changed_dependency_lock(tmp_path: Path) -> None:
    root, artifact = _synthetic_artifact(tmp_path)
    (root / "lambda" / "requirements.lock").write_text(
        "dependency-one==1.1\ndependency-two==2.0\n",
        encoding="utf-8",
    )
    with pytest.raises(ArtifactVerificationError, match="does not match"):
        verify_artifact(root, artifact)


def test_verification_rejects_missing_vautyn_module(tmp_path: Path) -> None:
    root, artifact = _synthetic_artifact(tmp_path)

    def remove_module(files: dict[str, bytes]) -> None:
        del files["vautyn/record.py"]

    _rewrite_zip(artifact, remove_module)
    with pytest.raises(ArtifactVerificationError, match="missing or unexpected"):
        verify_artifact(root, artifact)


def test_verification_rejects_unexpected_vautyn_module(tmp_path: Path) -> None:
    root, artifact = _synthetic_artifact(tmp_path)

    def add_module(files: dict[str, bytes]) -> None:
        files["vautyn/unexpected.py"] = b""

    _rewrite_zip(artifact, add_module)
    with pytest.raises(ArtifactVerificationError, match="missing or unexpected"):
        verify_artifact(root, artifact)


def test_verification_rejects_invalid_manifest_version(tmp_path: Path) -> None:
    root, artifact = _synthetic_artifact(tmp_path)

    def invalidate_manifest(files: dict[str, bytes]) -> None:
        manifest = json.loads(files[MANIFEST_NAME])
        manifest["format_version"] = MANIFEST_VERSION + 1
        files[MANIFEST_NAME] = json.dumps(manifest).encode()

    _rewrite_zip(artifact, invalidate_manifest)
    with pytest.raises(ArtifactVerificationError, match="unsupported"):
        verify_artifact(root, artifact)


def test_zip_writer_is_deterministic_and_contains_only_staged_files(
    tmp_path: Path,
) -> None:
    stage = tmp_path / "stage"
    (stage / "vautyn").mkdir(parents=True)
    (stage / "vautyn" / "worker.py").write_text("VALUE = 1\n")
    (stage / "dependency.py").write_text("VALUE = 2\n")
    first = tmp_path / "first.zip"
    second = tmp_path / "second.zip"

    _write_reproducible_zip(stage, first)
    _write_reproducible_zip(stage, second)

    assert hashlib.sha256(first.read_bytes()).digest() == hashlib.sha256(
        second.read_bytes()
    ).digest()
    with zipfile.ZipFile(first) as archive:
        assert archive.namelist() == ["dependency.py", "vautyn/worker.py"]
        assert all(info.date_time == (2020, 1, 1, 0, 0, 0) for info in archive.infolist())


def test_assembly_omits_upstream_build_sboms_and_repairs_records(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    stage = tmp_path / "stage"
    artifact = tmp_path / "worker.zip"
    _synthetic_checkout(root)
    _synthetic_stage(stage, root)
    metadata = stage / "dependency-1.0.dist-info"
    sboms = metadata / "sboms"
    sboms.mkdir()
    (sboms / "build.json").write_text(str(Path.home()))
    (metadata / "LICENSE").write_text("retain license")
    record = metadata / "RECORD"
    with record.open("a") as output:
        output.write("dependency-1.0.dist-info/sboms/build.json,,\n")
        output.write("dependency-1.0.dist-info/LICENSE,,\n")
    _assemble(root, stage, artifact)
    verify_artifact(root, artifact)
    with zipfile.ZipFile(artifact) as archive:
        assert not any("/sboms/" in name for name in archive.namelist())
        assert archive.read("dependency-1.0.dist-info/LICENSE") == b"retain license"
        rows = archive.read("dependency-1.0.dist-info/RECORD").decode()
        assert "/sboms/" not in rows
        assert "dependency-1.0.dist-info/LICENSE,sha256=" in rows
