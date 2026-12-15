"""Offline checks for the one-shot release harness; never call AWS."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from scripts import release_harness as harness


ACCOUNT = "623242866475"
SESSION = "v" + "a" * 32
SPAN = "01M3QN35T4JC7TQHPB2TEK5AJT"
EVENT = "2468ca79-ce2b-486e-a52e-f61c98b9793e"
REQUEST = "3a56d700-b9ea-4891-bd4e-5d3fa1c22029"


def _journal(tmp_path: Path) -> harness.Journal:
    return harness.Journal(tmp_path, "offline-test", "a" * 40)


def _quickstart_copy(tmp_path: Path) -> Path:
    target = tmp_path / "quickstart.md"
    target.write_text(harness.QUICKSTART.read_text())
    return target


def _fake_shell(blocks: harness.QuickstartBlocks, journal: harness.Journal) -> None:
    assert "session = Session()" in blocks.agent
    journal.data["ids"].update(
        session_id=SESSION, span_id=SPAN, iam_request_id=REQUEST
    )
    journal.data["collector"] = {
        "outcome": "accepted", "reason": "accepted", "status_code": 201
    }
    journal.data["wheel_sha256"] = "b" * 64
    journal.data["live_action"] = "executed"
    journal.iam_monotonic = 100.0
    journal.step("section3_run", section3_done_at=harness.utc_now())


def _session_response() -> dict[str, Any]:
    return {
        "aws_account": ACCOUNT,
        "session_id": SESSION,
        "items": [
            {"kind": "span", "span_id": SPAN, "session_id": SESSION},
            {
                "kind": "correlation", "event_id": EVENT, "session_id": SESSION,
                "aws_observation": {"event_id": EVENT},
                "attribution": {
                    "terminal": True, "status": "match", "matched_span_id": SPAN,
                },
            },
        ],
    }


def _event_response() -> dict[str, Any]:
    return {
        "aws_account": ACCOUNT,
        "event_id": EVENT,
        "session_link": {"status": "linked", "session_id": SESSION},
        "policy_findings": {
            "status": "stored",
            "findings": [{
                "outcome": "within_boundary",
                "aws_observation": {
                    "account": ACCOUNT, "event_id": EVENT,
                    "source_identity": SESSION,
                },
            }],
        },
    }


class FakeInvestigator:
    def __init__(self, account: str, region: str, url: str) -> None:
        assert (account, region, url) == (ACCOUNT, "us-east-1", "https://api.example.test")
        self.calls: list[str] = []
        self.closed = False

    def get(self, path: str) -> tuple[int, dict[str, Any] | None]:
        self.calls.append(path)
        if path.startswith("/sessions/"):
            return 200, _session_response()
        if path.startswith("/events/"):
            return 200, _event_response()
        raise AssertionError("unexpected investigator route")

    def close(self) -> None:
        self.closed = True


def test_parse_current_doc_and_fail_if_structure_changes() -> None:
    contents = harness.QUICKSTART.read_text()
    parsed = harness.parse_quickstart(contents)
    assert parsed.region == "us-east-1"
    assert parsed.run.strip() == harness.RUN_LINE
    assert parsed.agent.count("attach_role_policy(") == 1
    with pytest.raises(harness.HarnessError):
        harness.parse_quickstart(contents.replace("```python", "```py", 1))
    with pytest.raises(harness.HarnessError):
        harness.parse_quickstart(contents.replace(harness.RUN_LINE, harness.RUN_LINE + "\n" + harness.RUN_LINE))
    with pytest.raises(harness.HarnessError):
        harness.parse_quickstart(contents.replace("## 2. Build", "## 5. Build"))


def test_quickstart_export_check_stops_failed_terraform_outputs() -> None:
    blocks = harness.parse_quickstart(harness.QUICKSTART.read_text())
    assert ': "${VAUTYN_AGENT_ROLE_ARN:?}"' in blocks.exports
    commands = harness.re.sub(r"terraform -chdir=infra output -raw [a-z_]+", "false", blocks.exports)
    result = subprocess.run(
        ["bash", "-c", "set -euo pipefail\n" + commands],
        env={"PATH": os.environ["PATH"]}, capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "VAUTYN_AGENT_ROLE_ARN" in result.stderr


def test_command_log_redacts_secrets_and_has_owner_only_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AWS_SESSION_TOKEN", "SENSITIVE_SESSION_TOKEN_VALUE")
    journal = _journal(tmp_path)
    journal.output("pip failed: token=SENSITIVE_SESSION_TOKEN_VALUE")
    journal.output("see https://example.test/path?X-Amz-Signature=secret")
    journal.output("normal SDK import OK")
    recorded = journal.log_path.read_text()
    assert "SENSITIVE_SESSION_TOKEN_VALUE" not in recorded
    assert "X-Amz-Signature" not in recorded
    assert "normal SDK import OK" in recorded
    assert recorded == capsys.readouterr().out
    assert stat.S_IMODE(journal.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(journal.log_path.stat().st_mode) == 0o600


def test_shell_script_keeps_doc_blocks_verbatim_and_runs_agent_once() -> None:
    blocks = harness.parse_quickstart(harness.QUICKSTART.read_text())
    script = harness._shell_script(blocks, "TEST_MARKER")
    assert script.startswith("set -euo pipefail\n")
    assert script.index(blocks.exports) < script.index(blocks.install)
    assert script.index(blocks.install) < script.index(blocks.agent.rstrip("\n"))
    assert script.index(blocks.agent.rstrip("\n")) < script.index(blocks.run)
    assert script.count(blocks.run) == 1


def test_document_blocks_run_in_one_shell_and_save_agent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """An offline surrogate checks export persistence and one Python run."""
    directory = tmp_path / "fresh install"
    blocks = harness.QuickstartBlocks(
        exports="export HARNESS_TEST_EXPORT=from_section_one\n",
        install=(
            f"export VAUTYN_QS_DIR='{directory}'\n"
            'mkdir -p "$VAUTYN_QS_DIR/wheel"\n'
            'printf wheel > "$VAUTYN_QS_DIR/wheel/vautyn-offline.whl"\n'
        ),
        agent=(
            "import os\n"
            "assert os.environ['HARNESS_TEST_EXPORT'] == 'from_section_one'\n"
            f"print('session_id: {SESSION}')\n"
            f"print('span_id: {SPAN}')\n"
            "print('collector: accepted accepted 201')\n"
            f"print('IAM request ID: {REQUEST}')\n"
        ),
        run='python3 "$VAUTYN_QS_DIR/quickstart-agent.py"\n',
        region="us-east-1",
    )
    journal = _journal(tmp_path)
    harness._run_document(blocks, journal)
    assert (directory / "quickstart-agent.py").read_text() == blocks.agent
    assert journal.data["ids"]["iam_request_id"] == REQUEST
    assert journal.data["wheel_sha256"] == harness.hashlib.sha256(b"wheel").hexdigest()
    assert [step for step in journal.data["steps"] if step == "section3_run"] == ["section3_run"]
    assert journal.data["live_action"] == "executed"
    assert "collector: accepted accepted 201" in journal.log_path.read_text()
    assert "IAM request ID:" in capsys.readouterr().out


def test_document_failure_logs_section_and_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    blocks = harness.QuickstartBlocks(
        exports="export HARNESS_TEST_EXPORT=ready\n",
        install="false\n",
        agent="print('must not run')\n",
        run="python3 ignored.py\n",
        region="us-east-1",
    )
    journal = _journal(tmp_path)
    with pytest.raises(harness.HarnessError, match="status 1"):
        harness._run_document(blocks, journal)
    output = journal.log_path.read_text()
    assert "section=section2" in output
    assert "exit=1" in output
    assert "section=section2" in capsys.readouterr().out
    assert journal.data["live_action"] == "not_started"


def test_preflight_blocks_disabled_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeSession:
        def __init__(self, region_name: str) -> None:
            assert region_name == "us-east-1"

        def client(self, name: str) -> Any:
            if name == "sts":
                return SimpleNamespace(get_caller_identity=lambda: {"Account": ACCOUNT})
            if name == "lambda":
                return SimpleNamespace(
                    list_event_source_mappings=lambda **_: {
                        "EventSourceMappings": [{
                            "State": "Disabled",
                            "EventSourceArn": f"arn:aws:sqs:us-east-1:{ACCOUNT}:vautyn-correlation",
                        }]
                    }
                )
            raise AssertionError("preflight should stop before other clients")

    import boto3

    monkeypatch.setattr(boto3, "Session", FakeSession)
    with pytest.raises(harness.PreconditionError, match="mapping"):
        harness._aws_preflight("us-east-1")


@pytest.mark.parametrize("broken", ["target", "mode", None])
def test_preflight_checks_target_and_policy_mode(
    monkeypatch: pytest.MonkeyPatch, broken: str | None
) -> None:
    import boto3

    queue_arn = f"arn:aws:sqs:us-east-1:{ACCOUNT}:vautyn-correlation"

    class FakeSession:
        def __init__(self, region_name: str) -> None:
            assert region_name == "us-east-1"

        def client(self, name: str) -> Any:
            if name == "sts":
                return SimpleNamespace(get_caller_identity=lambda: {"Account": ACCOUNT})
            if name == "lambda":
                return SimpleNamespace(
                    list_event_source_mappings=lambda **_: {
                        "EventSourceMappings": [{
                            "State": "Enabled", "EventSourceArn": queue_arn,
                        }]
                    },
                    get_function_configuration=lambda **_: {
                        "Environment": {
                            "Variables": {
                                "VAUTYN_POLICY_PROCESSING": (
                                    "disabled" if broken == "mode" else "required"
                                )
                            }
                        }
                    },
                )
            if name == "events":
                return SimpleNamespace(
                    list_targets_by_rule=lambda **_: {
                        "Targets": [{
                            "Id": "vautyn-correlation-queue",
                            "Arn": "wrong" if broken == "target" else queue_arn,
                        }]
                    }
                )
            raise AssertionError("unexpected AWS client")

    monkeypatch.setattr(boto3, "Session", FakeSession)
    if broken:
        with pytest.raises(harness.PreconditionError):
            harness._aws_preflight("us-east-1")
    else:
        assert harness._aws_preflight("us-east-1") == ACCOUNT


def test_investigator_assumes_role_and_signs_read_only_get(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import boto3
    import httpx

    calls: list[tuple[str, Any]] = []
    responses: list[Any] = [httpx.ReadTimeout("simulated"), 429, 200]

    def assume_role(**kwargs: Any) -> dict[str, Any]:
        calls.append(("assume_role", kwargs))
        return {
            "Credentials": {
                "AccessKeyId": "ASIATEST", "SecretAccessKey": "secret-in-memory",
                "SessionToken": "token-in-memory",
            }
        }

    class FakeHttpClient:
        def __init__(self, **kwargs: Any) -> None:
            assert kwargs["follow_redirects"] is False

        def get(self, url: str, *, headers: Mapping[str, str]) -> Any:
            calls.append(("get", (url, headers)))
            response = responses.pop(0)
            if isinstance(response, Exception):
                raise response
            return SimpleNamespace(status_code=response, json=lambda: {"ok": True})

        def close(self) -> None:
            pass

    monkeypatch.setattr(boto3, "client", lambda name, **_: SimpleNamespace(assume_role=assume_role))
    monkeypatch.setattr(httpx, "Client", FakeHttpClient)
    investigator = harness.Investigator(ACCOUNT, "us-east-1", "https://api.example.test")
    try:
        with pytest.raises(harness.TransientReadError, match="transport"):
            investigator.get("/sessions/example/events")
        with pytest.raises(harness.TransientReadError, match="429"):
            investigator.get("/sessions/example/events")
        assert investigator.get("/sessions/example/events") == (200, {"ok": True})
    finally:
        investigator.close()
    assert calls[0][1]["RoleArn"] == f"arn:aws:iam::{ACCOUNT}:role/vautyn-investigator-role-tf"
    assert len(calls) == 4
    assert all(
        call[1][0] == "https://api.example.test/sessions/example/events"
        and call[1][1]["Authorization"].startswith("AWS4-HMAC-SHA256 ")
        for call in calls[1:]
    )


@pytest.mark.parametrize(
    ("stage", "expected"),
    [
        ("confirm", "blocked_precondition"),
        ("preflight", "blocked_precondition"),
        ("shell", "failed"),
        ("shell_after_action", "unresolved"),
        ("poll", "unresolved"),
        ("interrupt", "interrupted"),
        ("interrupt_after_action", "interrupted"),
        ("doc", "failed"),
    ],
)
def test_journal_has_final_status_on_every_exit(
    tmp_path: Path, stage: str, expected: str
) -> None:
    quickstart = _quickstart_copy(tmp_path)
    if stage == "doc":
        quickstart.write_text("changed structure")

    def preflight(_: str) -> str:
        if stage == "preflight":
            raise RuntimeError("AWS unavailable")
        return ACCOUNT

    def execute(_: harness.QuickstartBlocks, journal: harness.Journal) -> None:
        if stage == "shell":
            raise RuntimeError("pip failed")
        if stage == "shell_after_action":
            journal.update(stage="section3_agent", live_action="possibly_executed")
            raise harness.HarnessError("quickstart shell exited with status 1")
        if stage == "interrupt":
            raise KeyboardInterrupt
        if stage == "interrupt_after_action":
            journal.update(stage="section3_agent", live_action="possibly_executed")
            raise KeyboardInterrupt
        _fake_shell(_, journal)

    class BadInvestigator(FakeInvestigator):
        def get(self, path: str) -> tuple[int, dict[str, Any] | None]:
            raise RuntimeError("API failed")

    status, path = harness.run_live(
        confirm=stage != "confirm", quickstart=quickstart,
        journal_dir=tmp_path / "journals", preflight=preflight,
        execute_document=execute,
        investigator_factory=BadInvestigator if stage == "poll" else FakeInvestigator,
        output=lambda _: "https://api.example.test", monotonic=lambda: 100.0,
    )
    journal = json.loads(path.read_text())
    assert status == expected == journal["status"]
    assert journal["finished_at"]
    assert journal["label"] == "live"
    assert journal["stage"]
    if stage == "preflight":
        assert "AWS preflight" in journal["reason"]
    if stage == "shell_after_action":
        assert journal["live_action"] == "possibly_executed"
        assert "section3_agent" in journal["reason"]
        assert "quickstart shell exited" in journal["reason"]
    if stage == "poll":
        assert journal["live_action"] == "executed"
        assert "session_poll" in journal["reason"]
    if stage == "interrupt_after_action":
        assert journal["live_action"] == "possibly_executed"
        assert "section3_agent" in journal["reason"]
    assert "SecretAccessKey" not in path.read_text()


def test_investigator_is_ready_before_the_agent(
    tmp_path: Path,
) -> None:
    order: list[str] = []

    def output(name: str) -> str:
        assert name == "investigator_api_url"
        order.append("output")
        return "https://api.example.test"

    class PreparedInvestigator(FakeInvestigator):
        def __init__(self, account: str, region: str, url: str) -> None:
            order.append("assume_investigator")
            super().__init__(account, region, url)

    def execute(blocks: harness.QuickstartBlocks, journal: harness.Journal) -> None:
        order.append("agent")
        assert order == ["preflight", "output", "assume_investigator", "agent"]
        _fake_shell(blocks, journal)

    status, path = harness.run_live(
        confirm=True, quickstart=_quickstart_copy(tmp_path),
        journal_dir=tmp_path / "journals",
        preflight=lambda _: order.append("preflight") or ACCOUNT,
        execute_document=execute, investigator_factory=PreparedInvestigator,
        output=output, monotonic=lambda: 100.0,
    )
    assert status == "passed"
    assert "investigator_ready" in json.loads(path.read_text())["steps"]


def test_investigator_setup_failure_blocks_before_action(
    tmp_path: Path,
) -> None:
    def bad_factory(*_: Any) -> Any:
        raise RuntimeError("simulated STS failure")

    def should_not_run(*_: Any) -> None:
        raise AssertionError("agent must not run")

    status, path = harness.run_live(
        confirm=True, quickstart=_quickstart_copy(tmp_path),
        journal_dir=tmp_path / "journals", preflight=lambda _: ACCOUNT,
        execute_document=should_not_run, investigator_factory=bad_factory,
        output=lambda _: "https://api.example.test",
    )
    record = json.loads(path.read_text())
    assert status == record["status"] == "blocked_precondition"
    assert record["live_action"] == "not_started"
    assert "investigator role assumption failed" in record["reason"]


def test_precondition_message_is_preserved_in_journal(tmp_path: Path) -> None:
    def blocked(_: str) -> str:
        raise harness.PreconditionError("worker policy processing is not required")

    status, path = harness.run_live(
        confirm=True, quickstart=_quickstart_copy(tmp_path),
        journal_dir=tmp_path / "journals", preflight=blocked,
        execute_document=lambda *_: pytest.fail("agent must not run"),
    )
    record = json.loads(path.read_text())
    assert status == "blocked_precondition"
    assert record["reason"] == "worker policy processing is not required"
    assert record["live_action"] == "not_started"


def test_transient_reads_recover_during_session_and_event_polls(
    tmp_path: Path,
) -> None:
    now = [100.0]

    class FlakyInvestigator(FakeInvestigator):
        def __init__(self, account: str, region: str, url: str) -> None:
            super().__init__(account, region, url)
            self.session_calls = 0
            self.event_calls = 0

        def get(self, path: str) -> tuple[int, dict[str, Any] | None]:
            if path.startswith("/sessions/"):
                self.session_calls += 1
                if self.session_calls == 1:
                    raise harness.TransientReadError("investigator API HTTP 503")
                return 200, _session_response()
            self.event_calls += 1
            if self.event_calls == 1:
                raise harness.TransientReadError("investigator API HTTP 429")
            return 200, _event_response()

    status, path = harness.run_live(
        confirm=True, quickstart=_quickstart_copy(tmp_path),
        journal_dir=tmp_path / "journals", preflight=lambda _: ACCOUNT,
        execute_document=_fake_shell, investigator_factory=FlakyInvestigator,
        output=lambda _: "https://api.example.test",
        monotonic=lambda: now[0],
        sleep=lambda seconds: now.__setitem__(0, now[0] + seconds),
    )
    record = json.loads(path.read_text())
    assert status == record["status"] == "passed"
    assert record["transient_reads"] == 2
    assert record["last_transient_read"] == "investigator API HTTP 429"


def test_wrong_persisted_identity_is_failed_not_unresolved(tmp_path: Path) -> None:
    class WrongInvestigator(FakeInvestigator):
        def get(self, path: str) -> tuple[int, dict[str, Any] | None]:
            payload = _session_response()
            payload["aws_account"] = "000000000000"
            return 200, payload

    status, path = harness.run_live(
        confirm=True, quickstart=_quickstart_copy(tmp_path),
        journal_dir=tmp_path / "journals", preflight=lambda _: ACCOUNT,
        execute_document=_fake_shell, investigator_factory=WrongInvestigator,
        output=lambda _: "https://api.example.test", monotonic=lambda: 100.0,
    )
    record = json.loads(path.read_text())
    assert status == "failed" == record["status"]
    assert record["live_action"] == "executed"
    assert "session response identity mismatch" in record["reason"]


@pytest.mark.parametrize("transient", [False, True])
def test_poll_timeout_is_unresolved(tmp_path: Path, transient: bool) -> None:
    quickstart = _quickstart_copy(tmp_path)
    now = [100.0]
    calls = [0]

    class EmptyInvestigator(FakeInvestigator):
        def get(self, path: str) -> tuple[int, dict[str, Any] | None]:
            calls[0] += 1
            if transient:
                raise harness.TransientReadError("investigator API HTTP 503")
            return 404, None

    status, path = harness.run_live(
        confirm=True, quickstart=quickstart, journal_dir=tmp_path / "journals",
        preflight=lambda _: ACCOUNT, execute_document=_fake_shell,
        investigator_factory=EmptyInvestigator,
        output=lambda _: "https://api.example.test",
        monotonic=lambda: now[0], sleep=lambda seconds: now.__setitem__(0, now[0] + seconds),
    )
    record = json.loads(path.read_text())
    assert status == "unresolved" == record["status"]
    assert calls[0] > 1
    assert record["live_action"] == "executed"
    assert "session_poll" in record["reason"]
    if transient:
        assert record["transient_reads"] == calls[0]
    assert "no_match" not in json.dumps(record)


def test_stubbed_doc_agent_and_investigator_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Execute the unchanged Python fence with fake STS, IAM and collector."""
    import boto3
    from vautyn.transport import CollectorTransport, DeliveryResult

    calls: list[tuple[str, Any]] = []

    class Frozen:
        access_key = "ASIATEST"
        secret_key = "secret-in-memory"
        token = "token-in-memory"

    class AssumedSession:
        def __init__(self, **kwargs: Any) -> None:
            calls.append(("assumed_credentials", sorted(kwargs)))

        def get_credentials(self) -> Any:
            return SimpleNamespace(get_frozen_credentials=lambda: Frozen())

        def client(self, name: str) -> Any:
            assert name == "iam"

            def attach_role_policy(**kwargs: Any) -> dict[str, Any]:
                calls.append(("iam", kwargs))
                return {"ResponseMetadata": {"RequestId": REQUEST}}

            return SimpleNamespace(attach_role_policy=attach_role_policy)

    def assume_role(**kwargs: Any) -> dict[str, Any]:
        calls.append(("sts", kwargs))
        session_id = kwargs["SourceIdentity"]
        return {
            "SourceIdentity": session_id,
            "AssumedRoleUser": {
                "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/vautyn-agent-role-tf/{session_id}"
            },
            "Credentials": {
                "AccessKeyId": "ASIATEST", "SecretAccessKey": "secret-in-memory",
                "SessionToken": "token-in-memory",
            },
        }

    monkeypatch.setattr(boto3, "client", lambda name, **_: SimpleNamespace(assume_role=assume_role))
    monkeypatch.setattr(boto3, "Session", AssumedSession)

    def send(_: CollectorTransport, call: Any) -> DeliveryResult:
        calls.append(("collector", call))
        return DeliveryResult(
            "accepted", "accepted", call.session_id, call.span_id, status_code=201
        )

    monkeypatch.setattr(CollectorTransport, "send", send)
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("VAUTYN_TARGET_ROLE_NAME", "vautyn-attribution-target-tf")
    monkeypatch.setenv(
        "VAUTYN_DENY_ONLY_POLICY_ARN",
        f"arn:aws:iam::{ACCOUNT}:policy/vautyn-attribution-deny-only",
    )
    monkeypatch.setenv("VAUTYN_AGENT_ROLE_ARN", f"arn:aws:iam::{ACCOUNT}:role/vautyn-agent-role-tf")
    monkeypatch.setenv("VAUTYN_COLLECTOR_URL", "https://collector.example.test")

    class DocInvestigator:
        def __init__(self, account: str, region: str, url: str) -> None:
            assert account == ACCOUNT
            self.closed = False

        def get(self, path: str) -> tuple[int, dict[str, Any] | None]:
            if path.startswith("/sessions/"):
                payload = _session_response()
                payload["session_id"] = calls_session[0]
                payload["items"][0]["session_id"] = calls_session[0]
                payload["items"][0]["span_id"] = calls_span[0]
                payload["items"][1]["session_id"] = calls_session[0]
                payload["items"][1]["attribution"]["matched_span_id"] = calls_span[0]
                return 200, payload
            payload = _event_response()
            payload["session_link"]["session_id"] = calls_session[0]
            payload["policy_findings"]["findings"][0]["aws_observation"]["source_identity"] = calls_session[0]
            return 200, payload

        def close(self) -> None:
            self.closed = True

    calls_session = [""]
    calls_span = [""]

    def execute(blocks: harness.QuickstartBlocks, journal: harness.Journal) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            exec(compile(blocks.agent, "quickstart-agent.py", "exec"), {"__name__": "__main__"})
        for line in output.getvalue().splitlines():
            harness._parse_agent_line(line, journal)
        calls_session[0] = journal.data["ids"]["session_id"]
        calls_span[0] = journal.data["ids"]["span_id"]
        journal.data["wheel_sha256"] = "b" * 64
        journal.iam_monotonic = 100.0
        journal.step("section3_run", section3_done_at=harness.utc_now())

    status, path = harness.run_live(
        confirm=True, quickstart=_quickstart_copy(tmp_path),
        journal_dir=tmp_path / "journals", preflight=lambda _: ACCOUNT,
        execute_document=execute, investigator_factory=DocInvestigator,
        output=lambda _: "https://api.example.test", monotonic=lambda: 100.0,
    )
    record = json.loads(path.read_text())
    assert status == "passed" == record["status"]
    assert [name for name, _ in calls] == ["sts", "assumed_credentials", "collector", "iam"]
    sts = calls[0][1]
    assert sts["RoleSessionName"] == sts["SourceIdentity"] == calls_session[0]
    assert calls[3][1] == {
        "RoleName": "vautyn-attribution-target-tf",
        "PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/vautyn-attribution-deny-only",
    }
    assert record["ids"]["event_id"] == EVENT
    assert record["attribution"]["matched_span_id"] == calls_span[0]
    assert record["policy"]["outcomes"] == ["within_boundary"]
    assert "secret-in-memory" not in path.read_text()
    assert "token-in-memory" not in path.read_text()


@pytest.fixture(autouse=True)
def isolate_committed_input_check(request: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    # Other harness tests exercise later stages with injected offline operations.
    if not request.node.name.startswith("test_committed_inputs"):
        monkeypatch.setattr(harness, "_require_committed_live_inputs", lambda: None)


@pytest.mark.parametrize("change", ["unstaged", "staged", "untracked", "rename_out", "rename_in", "unrelated", "clean", "field_module", "field_fixture"])
def test_committed_inputs_git_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init")
    for name in ["src/module.py", "pyproject.toml", "docs/quickstart.md", "scripts/release_harness.py", "other.txt"]:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("initial\n")
    git("add", ".")
    git("-c", "user.name=Offline Test", "-c", "user.email=offline@example.test", "commit", "-m", "initial")
    monkeypatch.setattr(harness, "ROOT", tmp_path)
    if change in {"unstaged", "staged"}:
        (tmp_path / "docs/quickstart.md").write_text("changed\n")
        if change == "staged":
            git("add", "docs/quickstart.md")
    elif change == "untracked":
        (tmp_path / "src/new file.py").write_text("new")
    elif change == "rename_out":
        git("mv", "src/module.py", "outside.py")
    elif change == "rename_in":
        git("mv", "other.txt", "src/new.py")
    elif change == "unrelated":
        (tmp_path / "other.txt").write_text("changed")
    elif change in {"field_module", "field_fixture"}:
        path = tmp_path / ("scripts/field_test.py" if change == "field_module" else "tests/scenarios/field-v1.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("uncommitted field input")
    if change in {"clean", "unrelated"}:
        harness._require_committed_live_inputs()
    else:
        with pytest.raises(harness.PreconditionError, match="differ from HEAD"):
            harness._require_committed_live_inputs()
        status, journal_path = harness.run_live(
            confirm=True, journal_dir=tmp_path / "journals",
            preflight=lambda _: pytest.fail("must fail before AWS preflight"),
        )
        assert status == "blocked_precondition"
        assert json.loads(journal_path.read_text())["live_action"] == "not_started"
