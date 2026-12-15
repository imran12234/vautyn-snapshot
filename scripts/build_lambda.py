#!/usr/bin/env python3
"""Build the reproducible Python 3.12 x86_64 Lambda ZIP."""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import shutil
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

MANIFEST_NAME = "vautyn-build-manifest.json"
MANIFEST_VERSION = 1
RUNTIME = "python3.12"
PLATFORM = "manylinux2014_x86_64"
ARCHITECTURE = "x86_64"
APPLICATION_MODULES = (
    "__init__.py",
    "worker.py",
    "process.py",
    "correlate.py",
    "record.py",
    "score.py",
    "spans.py",
    "policy.py",
    "bucket_policy.py",
    "storage_validation.py",
    "boundary.py",
    "evaluate.py",
    "policy_finding.py",
    "policy_finding_store.py",
    "policy_process.py",
)
COLLECTOR_APPLICATION_MODULES = (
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
)
INVESTIGATOR_APPLICATION_MODULES = (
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
)
ZIP_TIMESTAMP = (2020, 1, 1, 0, 0, 0)
LAUNCHER_DIRECTORIES = frozenset({"bin", "Scripts"})


@dataclass(frozen=True)
class PackageProfile:
    name: str
    modules: tuple[str, ...]
    lock_relative: str
    default_output_relative: str


WORKER_PROFILE = PackageProfile(
    name="worker",
    modules=APPLICATION_MODULES,
    lock_relative="lambda/requirements.lock",
    default_output_relative="build/lambda/vautyn-correlation-worker.zip",
)
OPERATOR_BOUNDARY_PREFIX = "boundaries/"
DEFAULT_OPERATOR_BOUNDARY_RELATIVE = "deploy/boundaries/vautyn-iam-001.json"
COLLECTOR_PROFILE = PackageProfile(
    name="collector",
    modules=COLLECTOR_APPLICATION_MODULES,
    lock_relative="lambda/collector-requirements.lock",
    default_output_relative="build/lambda/vautyn-collector.zip",
)
INVESTIGATOR_PROFILE = PackageProfile(
    name="investigator",
    modules=INVESTIGATOR_APPLICATION_MODULES,
    lock_relative="lambda/collector-requirements.lock",
    default_output_relative="build/lambda/vautyn-investigator.zip",
)
PROFILES = {
    WORKER_PROFILE.name: WORKER_PROFILE,
    COLLECTOR_PROFILE.name: COLLECTOR_PROFILE,
    INVESTIGATOR_PROFILE.name: INVESTIGATOR_PROFILE,
}


class ArtifactVerificationError(RuntimeError):
    """The deployment artifact is unsafe, malformed, or stale."""


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _lock_entries(
    root: Path, profile: PackageProfile = WORKER_PROFILE
) -> list[str]:
    lock = root / profile.lock_relative
    entries = [
        line.strip()
        for line in lock.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not entries or any(
        entry.count("==") != 1 or not all(entry.split("==", 1))
        for entry in entries
    ):
        raise ArtifactVerificationError(
            f"{profile.lock_relative} must contain only pinned dependencies"
        )
    return entries


def _boundary_member_name(boundary: Path) -> str:
    name = boundary.name
    if name != Path(name).name or name in {".", ".."} or "/" in name or "\\" in name:
        raise ArtifactVerificationError("operator boundary filename must be a basename")
    return f"{OPERATOR_BOUNDARY_PREFIX}{name}"


def _operator_boundary_manifest(boundary: Path) -> dict[str, str]:
    if not boundary.is_file():
        raise ArtifactVerificationError(f"operator boundary is missing: {boundary}")
    return {
        "member": _boundary_member_name(boundary),
        "sha256": _sha256_bytes(boundary.read_bytes()),
    }


def _manifest(
    root: Path,
    profile: PackageProfile = WORKER_PROFILE,
    *,
    boundary: Path | None = None,
) -> dict[str, object]:
    modules: dict[str, str] = {}
    for module in profile.modules:
        source = root / "src" / "vautyn" / module
        if not source.is_file():
            raise ArtifactVerificationError(
                f"required Lambda module is missing: vautyn/{module}"
            )
        modules[f"vautyn/{module}"] = _sha256_bytes(source.read_bytes())
    lock = root / profile.lock_relative
    payload: dict[str, object] = {
        "architecture": ARCHITECTURE,
        "application_modules": modules,
        "dependencies": _lock_entries(root, profile),
        "format_version": MANIFEST_VERSION,
        "requirements_lock_sha256": _sha256_bytes(lock.read_bytes()),
        "runtime": RUNTIME,
        "target_platform": PLATFORM,
    }
    if boundary is not None:
        payload["operator_boundary"] = _operator_boundary_manifest(boundary)
    return payload


def _manifest_bytes(
    root: Path,
    profile: PackageProfile = WORKER_PROFILE,
    *,
    boundary: Path | None = None,
) -> bytes:
    return (
        json.dumps(
            _manifest(root, profile, boundary=boundary),
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")


def _install_dependencies(
    root: Path, stage: Path, profile: PackageProfile = WORKER_PROFILE
) -> None:
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-deps",
            "--no-compile",
            "--only-binary=:all:",
            "--platform",
            PLATFORM,
            "--implementation",
            "cp",
            "--python-version",
            RUNTIME.removeprefix("python"),
            "--target",
            str(stage),
            "--requirement",
            str(root / profile.lock_relative),
        ],
        check=True,
    )


def _copy_application(
    root: Path, stage: Path, profile: PackageProfile = WORKER_PROFILE
) -> None:
    destination = stage / "vautyn"
    destination.mkdir(parents=True, exist_ok=True)
    for module in profile.modules:
        source = root / "src" / "vautyn" / module
        if not source.is_file():
            raise FileNotFoundError(f"required Lambda module is missing: {source}")
        shutil.copyfile(source, destination / module)


def _remove_launchers_and_repair_records(stage: Path) -> None:
    for directory_name in LAUNCHER_DIRECTORIES:
        shutil.rmtree(stage / directory_name, ignore_errors=True)

    # Upstream build SBOMs describe dependency build hosts, not this runtime.
    # Omit them so host paths do not leak into reproducible deployment ZIPs.
    for sboms in sorted(stage.glob("*.dist-info/sboms")):
        shutil.rmtree(sboms)

    # Preserve package metadata fields used by importlib.metadata, but omit
    # long-form installer documentation that can contain host-style example
    # paths such as ".venv/bin/activate".
    for metadata in sorted(stage.glob("*.dist-info/METADATA")):
        headers = metadata.read_text(encoding="utf-8").split("\n\n", 1)[0]
        metadata.write_text(f"{headers}\n\n", encoding="utf-8", newline="")

    for record in sorted(stage.glob("*.dist-info/RECORD")):
        rows = list(csv.reader(io.StringIO(record.read_text(encoding="utf-8"))))
        retained: list[list[str]] = []
        for row in rows:
            if not row or any(
                part in LAUNCHER_DIRECTORIES
                for part in PurePosixPath(row[0]).parts
            ):
                continue
            if len(PurePosixPath(row[0]).parts) >= 2 and (
                PurePosixPath(row[0]).parts[0].endswith(".dist-info")
                and PurePosixPath(row[0]).parts[1] == "sboms"
            ):
                continue
            packaged_file = stage / PurePosixPath(row[0])
            if packaged_file == record:
                retained.append([row[0], "", ""])
            elif packaged_file.is_file():
                content = packaged_file.read_bytes()
                digest = base64.urlsafe_b64encode(
                    hashlib.sha256(content).digest()
                ).rstrip(b"=").decode("ascii")
                retained.append(
                    [row[0], f"sha256={digest}", str(len(content))]
                )
            else:
                retained.append(row)
        output = io.StringIO(newline="")
        csv.writer(output, lineterminator="\n").writerows(retained)
        record.write_text(output.getvalue(), encoding="utf-8", newline="")


def _copy_operator_boundary(stage: Path, boundary: Path) -> None:
    member = _boundary_member_name(boundary)
    destination = stage / Path(*PurePosixPath(member).parts)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(boundary, destination)


def _write_manifest(
    root: Path,
    stage: Path,
    profile: PackageProfile = WORKER_PROFILE,
    *,
    boundary: Path | None = None,
) -> None:
    (stage / MANIFEST_NAME).write_bytes(
        _manifest_bytes(root, profile, boundary=boundary)
    )


def _unsafe_member_reason(name: str) -> str | None:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        return "absolute or parent-relative member path"
    if any(part in LAUNCHER_DIRECTORIES for part in path.parts):
        return "executable launcher directory"
    forbidden_parts = {"tests", ".venv", "infra", "build"}
    if any(part in forbidden_parts for part in path.parts):
        return "forbidden repository directory"
    if name.endswith((".docx", ".tfstate", ".env")):
        return "forbidden repository artifact"
    return None


def _validate_package_files(
    files: dict[str, bytes],
    *,
    forbidden_paths: tuple[Path, ...] = (),
) -> None:
    for name, content in files.items():
        reason = _unsafe_member_reason(name)
        if reason is not None:
            raise ArtifactVerificationError(f"{reason}: {name}")
        needles = [
            b".venv",
            b"/Users/",
            *(str(path).encode() for path in forbidden_paths),
        ]
        if any(needle and needle in content for needle in needles):
            raise ArtifactVerificationError(
                f"environment-specific path found in package member: {name}"
            )


def _write_reproducible_zip(
    stage: Path,
    artifact: Path,
    *,
    forbidden_paths: tuple[Path, ...] = (),
) -> None:
    files = {
        source.relative_to(stage).as_posix(): source.read_bytes()
        for source in stage.rglob("*")
        if source.is_file()
    }
    _validate_package_files(
        files,
        forbidden_paths=(stage, *forbidden_paths),
    )
    artifact.parent.mkdir(parents=True, exist_ok=True)
    temporary = artifact.with_suffix(".zip.tmp")
    temporary.unlink(missing_ok=True)
    try:
        with zipfile.ZipFile(
            temporary,
            "w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
        ) as archive:
            for name in sorted(files):
                info = zipfile.ZipInfo(name, ZIP_TIMESTAMP)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                archive.writestr(info, files[name], compresslevel=9)
        temporary.replace(artifact)
    finally:
        temporary.unlink(missing_ok=True)


def _assemble(
    root: Path,
    stage: Path,
    artifact: Path,
    profile: PackageProfile = WORKER_PROFILE,
    *,
    boundary: Path | None = None,
) -> None:
    _remove_launchers_and_repair_records(stage)
    _copy_application(root, stage, profile)
    if boundary is not None:
        _copy_operator_boundary(stage, boundary)
    _write_manifest(root, stage, profile, boundary=boundary)
    _write_reproducible_zip(
        stage,
        artifact,
        forbidden_paths=(root, Path.home()),
    )


def _require_packaged_boundary(
    files: dict[str, bytes],
    *,
    boundary: Path,
) -> None:
    from vautyn.boundary import parse_boundary

    member = _boundary_member_name(boundary)
    if member not in files:
        raise ArtifactVerificationError(
            f"Lambda artifact is missing the operator boundary: {member}"
        )
    expected = boundary.read_bytes()
    if files[member] != expected:
        raise ArtifactVerificationError(
            f"packaged operator boundary does not match source: {member}"
        )
    if _sha256_bytes(files[member]) != _sha256_bytes(expected):
        raise ArtifactVerificationError(
            f"packaged operator boundary hash does not match source: {member}"
        )
    try:
        reviewed = parse_boundary(expected.decode("utf-8"))
        packaged = parse_boundary(files[member].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ArtifactVerificationError(
            "packaged operator boundary is not valid UTF-8 JSON"
        ) from exc
    if packaged.digest != reviewed.digest:
        raise ArtifactVerificationError(
            "packaged operator boundary digest does not match the reviewed digest"
        )


def verify_artifact(
    root: Path,
    artifact: Path,
    profile: PackageProfile = WORKER_PROFILE,
    *,
    boundary: Path | None = None,
) -> None:
    if not artifact.is_file():
        raise ArtifactVerificationError(
            f"Lambda artifact is missing; run the build command: {artifact}"
        )
    try:
        with zipfile.ZipFile(artifact) as archive:
            corrupt = archive.testzip()
            if corrupt is not None:
                raise ArtifactVerificationError(
                    f"Lambda artifact contains a corrupt member: {corrupt}"
                )
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise ArtifactVerificationError(
                    "Lambda artifact contains duplicate member names"
                )
            files = {name: archive.read(name) for name in names}
    except (OSError, zipfile.BadZipFile) as exc:
        raise ArtifactVerificationError("Lambda artifact is not a valid ZIP") from exc

    _validate_package_files(
        files,
        forbidden_paths=(root, Path.home()),
    )
    try:
        manifest = json.loads(files[MANIFEST_NAME])
    except (KeyError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ArtifactVerificationError(
            "Lambda artifact has no valid build manifest"
        ) from exc
    if not isinstance(manifest, dict):
        raise ArtifactVerificationError("Lambda build manifest must be an object")
    if manifest.get("format_version") != MANIFEST_VERSION:
        raise ArtifactVerificationError("unsupported Lambda build manifest version")
    if manifest != _manifest(root, profile, boundary=boundary):
        raise ArtifactVerificationError(
            "Lambda artifact manifest does not match current source and lock inputs"
        )
    packaged_boundaries = {
        name for name in files if name.startswith(OPERATOR_BOUNDARY_PREFIX)
    }
    if boundary is None:
        if packaged_boundaries:
            raise ArtifactVerificationError(
                "Lambda artifact includes an operator boundary that was not requested"
            )
        if "operator_boundary" in manifest:
            raise ArtifactVerificationError(
                "Lambda build manifest includes an unexpected operator boundary"
            )
    else:
        _require_packaged_boundary(files, boundary=boundary)
        expected_member = _boundary_member_name(boundary)
        if packaged_boundaries != {expected_member}:
            raise ArtifactVerificationError(
                "Lambda artifact has missing or unexpected operator boundary members"
            )

    expected_modules = {
        f"vautyn/{module}" for module in profile.modules
    }
    listed_modules = manifest.get("application_modules")
    if not isinstance(listed_modules, dict):
        raise ArtifactVerificationError(
            "Lambda build manifest has invalid application modules"
        )
    if set(listed_modules) != expected_modules:
        raise ArtifactVerificationError(
            "Lambda build manifest has missing or unexpected Vautyn modules"
        )
    packaged_modules = {
        name
        for name in files
        if name.startswith("vautyn/") and name.endswith(".py")
    }
    if packaged_modules != expected_modules:
        raise ArtifactVerificationError(
            "Lambda artifact has missing or unexpected Vautyn modules"
        )
    for name, expected_hash in listed_modules.items():
        if _sha256_bytes(files[name]) != expected_hash:
            raise ArtifactVerificationError(
                f"packaged Vautyn module does not match manifest: {name}"
            )


def build(
    root: Path,
    artifact: Path,
    profile: PackageProfile = WORKER_PROFILE,
    *,
    boundary: Path | None = None,
) -> None:
    stage = root / "build" / "lambda" / f"{profile.name}-package"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)
    _install_dependencies(root, stage, profile)
    _assemble(root, stage, artifact, profile, boundary=boundary)
    verify_artifact(root, artifact, profile, boundary=boundary)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default=WORKER_PROFILE.name,
        help="worker, collector, or investigator package profile",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
    )
    parser.add_argument(
        "--boundary",
        type=Path,
        default=None,
        help=(
            "optional operator boundary JSON to package into the worker ZIP. "
            "Omitted generic builds do not include an account-specific boundary."
        ),
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="verify the existing artifact without rebuilding it",
    )
    args = parser.parse_args()
    profile = PROFILES[args.profile]
    if args.boundary is not None and profile.name != WORKER_PROFILE.name:
        parser.error("--boundary is only valid for the worker profile")
    artifact = (
        args.output.resolve()
        if args.output is not None
        else (root / profile.default_output_relative).resolve()
    )
    boundary = args.boundary.resolve() if args.boundary is not None else None
    if args.verify:
        verify_artifact(root, artifact, profile, boundary=boundary)
        print(f"verified {artifact}")
    else:
        build(root, artifact, profile, boundary=boundary)
        print(artifact)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
