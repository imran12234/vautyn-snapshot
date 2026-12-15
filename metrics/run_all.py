"""Run every measurement, retain failures, and regenerate the audited report."""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    statuses = []
    for script, logfile in [("run_suite.py", "suite-output.txt"),
                            ("measure.py", "measure-output.txt"),
                            ("report.py", "report-output.txt")]:
        command = [sys.executable, "metrics/" + script]
        print("RUN", " ".join(command), flush=True)
        with (ROOT / "metrics" / logfile).open("w") as output:
            result = subprocess.run(command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT)
        statuses.append(result.returncode)
        print("EXIT", result.returncode, "OUTPUT metrics/" + logfile, flush=True)
    return int(any(statuses))


if __name__ == "__main__":
    raise SystemExit(main())
