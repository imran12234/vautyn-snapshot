"""Milestone 3 local packaging and hygiene checks."""

from __future__ import annotations

from pathlib import Path
import re

import pytest

from scripts.build_lambda import (
    COLLECTOR_APPLICATION_MODULES,
    INVESTIGATOR_APPLICATION_MODULES,
)

ROOT = Path(__file__).resolve().parents[1]
WEB_SRC = ROOT / "web" / "src"


def test_collector_package_excludes_investigator_modules() -> None:
    names = set(COLLECTOR_APPLICATION_MODULES)
    assert "session_read.py" not in names
    assert "investigator_api.py" not in names
    assert "investigator_handler.py" not in names
    assert "api.py" in names
    investigator = set(INVESTIGATOR_APPLICATION_MODULES)
    assert "investigator_handler.py" in investigator
    assert "api.py" not in investigator
    assert "ingest.py" not in investigator


def _has_s3_url(text: str) -> bool:
    return bool(re.search(r"https?://[^\s\"<>]*s3[.-][^\s\"<>]*amazonaws\.com", text))


def test_web_source_has_no_credentials_or_download_urls() -> None:
    forbidden = (
        "AKIA",
        "ASIA",
        "SECRET_ACCESS_KEY",
        "X-Amz-Security-Token",
        "https://s3.amazonaws.com",
        "http://s3.amazonaws.com",
    )
    for path in WEB_SRC.rglob("*"):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in text, f"{path} contains {token}"
        assert not _has_s3_url(text), f"{path} contains an S3 download URL"
        assert "VITE_" not in text


@pytest.mark.parametrize("text, forbidden", [
    ("s3.amazonaws.com", False),
    ("https://s3.amazonaws.com", True),
    ("http://s3.amazonaws.com/bucket/key", True),
    ("https://bucket.s3.amazonaws.com/key", True),
    ("https://s3.us-east-1.amazonaws.com/bucket/key", True),
    ("https://bucket.s3-us-west-2.amazonaws.com/key", True),
])
def test_s3_metadata_is_allowed_but_download_endpoints_are_rejected(text, forbidden):
    assert _has_s3_url(text) is forbidden
