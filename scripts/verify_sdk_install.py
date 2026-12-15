#!/usr/bin/env python3
"""Prove an external project can install and use the Vautyn SDK wheel.

Builds or accepts an identified wheel, installs it into a temporary
virtual environment without the repository source tree, then runs the
isolated mocked consumer. Package installation may download declared
dependencies. The consumer itself performs no real network I/O.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import venv
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CONSUMER = Path(__file__).with_name("sdk_independent_consumer.py")
REQUIRED_WHEEL_FILES = (
    "vautyn/__init__.py",
    "vautyn/sdk.py",
    "vautyn/identity.py",
    "vautyn/transport.py",
    "vautyn/policy.py",
    "vautyn/spans.py",
    "vautyn/storage_validation.py",
)
FORBIDDEN_WHEEL_MARKERS = (
    "/tests/",
    "tests/",
    ".tfstate",
    ".terraform/",
    "terraform.tfstate",
    ".env",
    "credentials.json",
    "acceptance/",
    "build-journal",
)


def _requirement_name(item: str) -> str:
    return item.split(";", 1)[0].split("[", 1)[0].split("=")[0].split("<")[0].split(">")[0].split("!")[0].strip()


def _fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def _run(
    command: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            env=env,
            check=True,
            text=True,
            capture_output=True,
        )
    except subprocess.CalledProcessError as exc:
        details = exc.stderr or exc.stdout or ""
        _fail(f"command failed ({exc.returncode}): {' '.join(command)}\n{details}")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _build_wheel(dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    _run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--no-cache-dir",
            "-w",
            str(dest),
            str(REPO_ROOT),
        ]
    )
    wheels = sorted(dest.glob("vautyn-*.whl"))
    if len(wheels) != 1:
        _fail(f"expected one vautyn wheel, found {len(wheels)}")
    return wheels[0]


def _inspect_wheel(wheel: Path) -> list[str]:
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
    missing = [name for name in REQUIRED_WHEEL_FILES if name not in names]
    if missing:
        _fail(f"wheel is missing required modules: {missing}")
    forbidden = [
        name
        for name in names
        if any(marker in name for marker in FORBIDDEN_WHEEL_MARKERS)
    ]
    if forbidden:
        _fail(f"wheel contains excluded paths: {forbidden}")
    return names


def _venv_python(venv_dir: Path) -> Path:
    unix = venv_dir / "bin" / "python"
    windows = venv_dir / "Scripts" / "python.exe"
    if unix.exists():
        return unix
    if windows.exists():
        return windows
    _fail("virtual environment python was not created")


def _child_env(venv_dir: Path, python: Path) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE"}
    }
    env["VIRTUAL_ENV"] = str(venv_dir)
    env["PATH"] = str(python.parent) + os.pathsep + env.get("PATH", "")
    env["AWS_EC2_METADATA_DISABLED"] = "true"
    return env


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--wheel",
        type=Path,
        help="Explicit freshly built wheel to install instead of building.",
    )
    args = parser.parse_args()
    if not CONSUMER.is_file():
        _fail(f"missing consumer script: {CONSUMER}")

    with tempfile.TemporaryDirectory(prefix="vautyn-sdk-install-") as raw:
        workspace = Path(raw).resolve()
        if args.wheel is not None:
            wheel = args.wheel.resolve()
            if not wheel.is_file() or wheel.suffix != ".whl":
                _fail("--wheel must name an existing .whl file")
            if not wheel.name.startswith("vautyn-"):
                _fail("--wheel must be a vautyn distribution")
        else:
            wheel = _build_wheel(workspace / "wheel")
        names = _inspect_wheel(wheel)
        digest = _sha256(wheel)

        venv_dir = workspace / "venv"
        builder = venv.EnvBuilder(
            system_site_packages=False,
            clear=True,
            with_pip=True,
            symlinks=True,
        )
        builder.create(venv_dir)
        python = _venv_python(venv_dir)
        env = _child_env(venv_dir, python)
        install_cwd = workspace / "install-cwd"
        install_cwd.mkdir()
        _run(
            [str(python), "-m", "pip", "install", "--upgrade", "pip"],
            cwd=install_cwd,
            env=env,
        )
        _run(
            [str(python), "-m", "pip", "install", str(wheel)],
            cwd=install_cwd,
            env=env,
        )
        check = _run([str(python), "-m", "pip", "check"], cwd=install_cwd, env=env)
        metadata = _run(
            [
                str(python),
                "-c",
                (
                    "from importlib.metadata import metadata, version;"
                    "dist = metadata('vautyn');"
                    "print(version('vautyn'));"
                    "print('\\n'.join(dist.get_all('Requires-Dist') or []))"
                ),
            ],
            cwd=install_cwd,
            env=env,
        )
        version_line, *requires = metadata.stdout.splitlines()
        required_names: list[str] = []
        for item in requires:
            if "extra ==" in item:
                continue
            required_names.append(_requirement_name(item))
        if "pytest" in required_names:
            _fail("pytest must not be a required runtime dependency")
        for needed in ("boto3", "httpx", "python-ulid", "typing_extensions"):
            if needed not in required_names:
                _fail(f"wheel metadata is missing runtime dependency {needed}")
        for server_only in ("fastapi", "mangum", "uvicorn"):
            if server_only in required_names:
                _fail(f"server dependency {server_only} is required by the base SDK")
            if not any(
                _requirement_name(item) == server_only and 'extra == "server"' in item
                for item in requires
            ):
                _fail(f"wheel metadata is missing server extra dependency {server_only}")
        _run(
            [
                str(python),
                "-I",
                "-c",
                (
                    "import importlib.util; "
                    "assert all(importlib.util.find_spec(name) is None "
                    "for name in ('fastapi', 'mangum', 'uvicorn')); "
                    "import vautyn.sdk, vautyn.transport, vautyn.identity"
                ),
            ],
            cwd=install_cwd,
            env=env,
        )

        consumer_dir = workspace / "consumer"
        consumer_dir.mkdir()
        consumer_copy = consumer_dir / CONSUMER.name
        shutil.copy2(CONSUMER, consumer_copy)
        consumer_env = _child_env(venv_dir, python)
        consumer_env.pop("PYTHONPATH", None)
        consumer_env.pop("PYTHONHOME", None)
        result = _run(
            [
                str(python),
                "-I",
                str(consumer_copy),
                "--repo-root",
                str(REPO_ROOT),
            ],
            cwd=consumer_dir,
            env=consumer_env,
        )
        try:
            report = json.loads(result.stdout)
        except json.JSONDecodeError:
            _fail(f"consumer did not print JSON\n{result.stdout}\n{result.stderr}")

        sdk_file = Path(report["sdk_file"]).resolve()
        transport_file = Path(report["transport_file"]).resolve()
        venv_root = venv_dir.resolve()
        if not sdk_file.is_relative_to(venv_root) or not transport_file.is_relative_to(
            venv_root
        ):
            _fail("installed modules are not inside the temporary environment")
        repo_src = (REPO_ROOT / "src").resolve()
        if repo_src in sdk_file.parents or sdk_file.is_relative_to(repo_src):
            _fail("consumer imported repository source")

        summary = {
            "distribution": "vautyn",
            "version": version_line.strip(),
            "python": report["python"].split()[0],
            "wheel": str(wheel),
            "sha256": digest,
            "sdk_file": str(sdk_file),
            "transport_file": str(transport_file),
            "pip_check": check.stdout.strip() or "No broken requirements found.",
            "requires_dist": requires,
            "dispatches": report["dispatches"],
            "wheel_files": names,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        print(
            f"Independent SDK install verified: vautyn {version_line.strip()} "
            f"sha256:{digest}",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
