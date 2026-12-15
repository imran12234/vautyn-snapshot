"""Local preview launcher must own a fresh investigator API."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_milestone3_local.py"
SPEC = importlib.util.spec_from_file_location("run_milestone3_local", SCRIPT)
launcher = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = launcher
SPEC.loader.exec_module(launcher)

SOURCE = SCRIPT.read_text(encoding="utf-8")


@pytest.fixture
def dist_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    dist = tmp_path / "part5-2-investigator-ui"
    dist.mkdir()
    (dist / "index.html").write_text("<!doctype html>", encoding="utf-8")
    monkeypatch.setenv("VAUTYN_UI_DIST", str(dist))
    monkeypatch.delenv("VAUTYN_API_PORT", raising=False)
    monkeypatch.delenv("VAUTYN_UI_PORT", raising=False)
    return dist


def test_source_does_not_reuse_or_kill_foreign_processes() -> None:
    assert "Reusing investigator API" not in SOURCE
    assert "os.kill" not in SOURCE
    assert "SIGKILL" not in SOURCE
    assert "lsof" not in SOURCE


def test_occupied_api_port_prevents_startup_and_reuse(
    dist_dir: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    start = MagicMock()
    stop = MagicMock()
    announce = MagicMock()
    bind = MagicMock()
    monkeypatch.setattr(launcher, "port_occupied", lambda host, port: port == 8000)
    monkeypatch.setattr(launcher, "start_investigator_api", start)
    monkeypatch.setattr(launcher, "stop_investigator_api", stop)
    monkeypatch.setattr(launcher, "announce_preview", announce)
    monkeypatch.setattr(launcher, "bind_ui_server", bind)

    with pytest.raises(SystemExit, match="will not reuse") as caught:
        launcher.main()

    message = str(caught.value)
    assert "VAUTYN_API_PORT" in message
    assert "Stop your known local preview" in message
    start.assert_not_called()
    bind.assert_not_called()
    announce.assert_not_called()
    stop.assert_not_called()
    printed = capsys.readouterr().out
    assert "Timeline:" not in printed
    assert "Reusing" not in printed


def test_free_api_port_starts_the_current_investigator_api(
    dist_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, object] = {}

    class FakeConfig:
        def __init__(self, app: str, host: str, port: int, log_level: str = "info") -> None:
            captured["app"] = app
            captured["host"] = host
            captured["port"] = port
            captured["log_level"] = log_level
            self.app = app
            self.host = host
            self.port = port

    class FakeServer:
        def __init__(self, config: FakeConfig) -> None:
            self.config = config
            self.should_exit = False

        def run(self) -> None:
            return None

    class FakeThread:
        def __init__(self, target, name=None, daemon=None) -> None:  # noqa: ANN001
            self.target = target
            self.name = name
            self.daemon = daemon
            self.started = False

        def start(self) -> None:
            self.started = True

        def join(self, timeout=None) -> None:  # noqa: ANN001
            return None

        def is_alive(self) -> bool:
            return self.started

    monkeypatch.setattr(launcher.uvicorn, "Config", FakeConfig)
    monkeypatch.setattr(launcher.uvicorn, "Server", FakeServer)
    monkeypatch.setattr(launcher.threading, "Thread", FakeThread)
    monkeypatch.setattr(launcher, "port_occupied", lambda host, port: False)
    monkeypatch.setattr(launcher, "wait_for_api", lambda owned, host, port: True)
    monkeypatch.setattr(launcher, "bind_ui_server", lambda host, port, dist: MagicMock())
    monkeypatch.setattr(launcher, "run_ui_server", lambda web: None)
    monkeypatch.setattr(launcher, "announce_preview", lambda *args: None)

    assert launcher.main() == 0
    assert captured["app"] == "vautyn.investigator_api:app"
    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 8000


def test_api_startup_failure_does_not_announce_ui(
    dist_dir: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    owned = SimpleNamespace(server=MagicMock(), thread=MagicMock())
    start = MagicMock(return_value=owned)
    stop = MagicMock()
    bind = MagicMock()
    announce = MagicMock()
    monkeypatch.setattr(launcher, "port_occupied", lambda host, port: False)
    monkeypatch.setattr(launcher, "start_investigator_api", start)
    monkeypatch.setattr(launcher, "wait_for_api", lambda *args, **kwargs: False)
    monkeypatch.setattr(launcher, "stop_investigator_api", stop)
    monkeypatch.setattr(launcher, "bind_ui_server", bind)
    monkeypatch.setattr(launcher, "announce_preview", announce)

    with pytest.raises(SystemExit, match="investigator API did not start"):
        launcher.main()

    start.assert_called_once_with("127.0.0.1", 8000)
    bind.assert_not_called()
    announce.assert_not_called()
    stop.assert_called_once_with(owned)
    assert "Timeline:" not in capsys.readouterr().out


def test_occupied_ui_port_cleans_up_this_invocation_api(
    dist_dir: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    owned = SimpleNamespace(server=MagicMock(), thread=MagicMock())
    stop = MagicMock()
    announce = MagicMock()
    monkeypatch.setattr(launcher, "port_occupied", lambda host, port: False)
    monkeypatch.setattr(launcher, "start_investigator_api", lambda host, port: owned)
    monkeypatch.setattr(launcher, "wait_for_api", lambda *args, **kwargs: True)
    monkeypatch.setattr(
        launcher,
        "bind_ui_server",
        MagicMock(side_effect=OSError("Address already in use")),
    )
    monkeypatch.setattr(launcher, "stop_investigator_api", stop)
    monkeypatch.setattr(launcher, "announce_preview", announce)
    monkeypatch.setattr(launcher, "run_ui_server", MagicMock())

    with pytest.raises(SystemExit, match="VAUTYN_UI_PORT") as caught:
        launcher.main()

    assert "already in use" in str(caught.value)
    announce.assert_not_called()
    stop.assert_called_once_with(owned)
    assert "Timeline:" not in capsys.readouterr().out


def test_normal_shutdown_stops_only_this_invocation_api(
    dist_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    owned = SimpleNamespace(server=MagicMock(), thread=MagicMock())
    stop = MagicMock()
    web = MagicMock()
    monkeypatch.setattr(launcher, "port_occupied", lambda host, port: False)
    monkeypatch.setattr(launcher, "start_investigator_api", lambda host, port: owned)
    monkeypatch.setattr(launcher, "wait_for_api", lambda *args, **kwargs: True)
    monkeypatch.setattr(launcher, "bind_ui_server", lambda host, port, dist: web)
    monkeypatch.setattr(launcher, "stop_investigator_api", stop)
    monkeypatch.setattr(launcher, "announce_preview", lambda *args: None)
    monkeypatch.setattr(launcher, "run_ui_server", lambda server: None)

    assert launcher.main() == 0
    stop.assert_called_once_with(owned)
    assert stop.call_args.args == (owned,)


def test_custom_ports_and_ui_dist_are_preserved(
    dist_dir: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("VAUTYN_API_PORT", "8123")
    monkeypatch.setenv("VAUTYN_UI_PORT", "4199")
    owned = SimpleNamespace(server=MagicMock(), thread=MagicMock())
    start = MagicMock(return_value=owned)
    bind = MagicMock(return_value=MagicMock())
    stop = MagicMock()
    monkeypatch.setattr(launcher, "port_occupied", lambda host, port: False)
    monkeypatch.setattr(launcher, "start_investigator_api", start)
    monkeypatch.setattr(launcher, "wait_for_api", lambda *args, **kwargs: True)
    monkeypatch.setattr(launcher, "bind_ui_server", bind)
    monkeypatch.setattr(launcher, "stop_investigator_api", stop)
    monkeypatch.setattr(launcher, "run_ui_server", lambda web: None)

    assert launcher.main() == 0
    start.assert_called_once_with("127.0.0.1", 8123)
    bind.assert_called_once_with("127.0.0.1", 4199, dist_dir.resolve())
    stop.assert_called_once_with(owned)
    output = capsys.readouterr().out
    assert "Timeline: http://127.0.0.1:4199/" in output
    assert str(dist_dir.resolve()) in output
    assert "http://127.0.0.1:8123/sessions/{session_id}/events" in output


def test_stop_investigator_api_only_signals_owned_server() -> None:
    thread = MagicMock()
    server = MagicMock()
    server.should_exit = False
    launcher.stop_investigator_api(launcher.OwnedApi(server=server, thread=thread))
    assert server.should_exit is True
    thread.join.assert_called_once_with(timeout=launcher.API_STOP_JOIN_SECONDS)
    thread.kill.assert_not_called()
