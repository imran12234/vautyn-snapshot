"""Fail-closed evidence mapping; no historical artifacts or AWS required."""
import copy
import xml.etree.ElementTree as ET

import pytest

from scripts.audit_part4_closeout import REQUIREMENTS, history, map_tests, validate_history


def xml_cases():
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", failures="0", errors="0", skipped="0")
    for module, name in sorted({s for selectors in REQUIREMENTS.values() for s in selectors}):
        ET.SubElement(suite, "testcase", classname="tests." + module, name=name)
    return root, suite


def test_all_mapped_tests_needed():
    root, _ = xml_cases()
    report = map_tests(ET.tostring(root), 0)
    assert all(r["status"] == "supported_locally" for r in report["requirements"])


def test_missing_required_test_does_not_pass():
    root, suite = xml_cases()
    suite.remove(suite[0])
    report = map_tests(ET.tostring(root), 0)
    assert any(r["status"] == "not_verified" for r in report["requirements"])


@pytest.mark.parametrize("problem", ["failure", "error", "skipped"])
def test_bad_parameter_variant_is_not_hidden(problem):
    root, suite = xml_cases()
    duplicate = copy.deepcopy(suite[0])
    duplicate.set("name", duplicate.get("name") + "[bad-variant]")
    ET.SubElement(duplicate, problem)
    suite.append(duplicate)
    report = map_tests(ET.tostring(root), 0)
    assert not report["clean_exit_no_skips"]
    assert all(r["status"] == "not_verified" for r in report["requirements"])


def test_nonzero_exit_never_supported():
    root, _ = xml_cases()
    assert not map_tests(ET.tostring(root), 1)["clean_exit_no_skips"]


def test_collection_error_or_no_tests_never_pass():
    with pytest.raises(ValueError):
        map_tests('<testsuites><testsuite errors="1" /></testsuites>', 1)


def test_wrong_module_name_cannot_fill_required_selector():
    root, suite = xml_cases()
    suite[0].set("classname", "tests.unrelated")
    assert any(r["status"] == "not_verified" for r in map_tests(ET.tostring(root), 0)["requirements"])


def test_missing_journal_is_missing_not_documented_pass(tmp_path):
    records, hashes = history(tmp_path)
    assert all(r["status"] == "missing_evidence" for r in records)
    assert hashes == {}


@pytest.mark.parametrize("verdict", ["failed_shutdown", "blocked", "incomplete"])
def test_historical_failure_cannot_pass(verdict):
    with pytest.raises(ValueError):
        validate_history("replay", {"acceptance": verdict})


def test_replay_cannot_be_relabelled_fresh():
    journal = {"acceptance": "passed", "shutdown": {"status": "passed", "mapping_state": "Disabled"}, "observation": {"status": "passed"}, "run_kind": "fresh-live"}
    with pytest.raises(ValueError):
        validate_history("replay", journal)
