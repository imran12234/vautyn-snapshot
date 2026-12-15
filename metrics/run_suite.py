"""Capture commands, environment, complete stdout/stderr, and test evidence."""
from pathlib import Path
import datetime
import hashlib
import json
import os
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "metrics" / "raw" / "suite"


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    commands = [
        ([sys.executable, "metrics/observe_tests.py", str(OUTPUT)], ROOT, "python-tests.txt"),
        (["npm", "test", "--", "--reporter=verbose"], ROOT / "web", "web-tests.txt"),
    ]
    manifest = {"started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "python": sys.version, "platform": platform.platform(),
                "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                "commands": [], "source_sha256": {}}
    for folder in ["src", "tests", "scripts", "metrics"]:
        for path in sorted((ROOT / folder).rglob("*.py")):
            if "raw" not in path.parts:
                manifest["source_sha256"][str(path.relative_to(ROOT))] = hashlib.sha256(path.read_bytes()).hexdigest()
    for args, cwd, filename in commands:
        print("RUN", args, "cwd=", cwd, flush=True)
        with (OUTPUT / filename).open("w") as log:
            result = subprocess.run(args, cwd=cwd, stdout=log, stderr=subprocess.STDOUT)
        manifest["commands"].append({"argv": args, "cwd": str(cwd), "exit_code": result.returncode, "raw_output": filename})
        (OUTPUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        print("EXIT", result.returncode, "OUTPUT", filename, flush=True)
    return int(any(c["exit_code"] for c in manifest["commands"]))


if __name__ == "__main__":
    raise SystemExit(main())
