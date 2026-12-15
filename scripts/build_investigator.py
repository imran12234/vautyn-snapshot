#!/usr/bin/env python3
"""Build or verify the reproducible investigator Lambda ZIP."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_lambda import INVESTIGATOR_PROFILE, build, verify_artifact


def main() -> int:
    artifact = (ROOT / INVESTIGATOR_PROFILE.default_output_relative).resolve()
    if "--verify" in sys.argv:
        verify_artifact(ROOT, artifact, INVESTIGATOR_PROFILE)
        print(f"verified {artifact}")
    else:
        build(ROOT, artifact, INVESTIGATOR_PROFILE)
        print(artifact)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
