#!/usr/bin/env python3
"""Serve the local Milestone 3 investigator API and timeline.

Browser traffic never sees investigator secrets. This process signs API
calls on 127.0.0.1 only. Do not deploy this helper. This invocation
starts and owns the current investigator API. It does not reuse, replace,
or terminate another process.
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
from dataclasses import dataclass
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.httpsession import URLLib3Session

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
API_HOST = "127.0.0.1"
DEFAULT_API_PORT = 8000
DEFAULT_UI_PORT = 4173
API_READY_ATTEMPTS = 50
API_READY_DELAY_SECONDS = 0.1
API_STOP_JOIN_SECONDS = 5


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} is required")
    return value


def configured_api_port() -> int:
    return int(os.environ.get("VAUTYN_API_PORT", str(DEFAULT_API_PORT)))


def configured_ui_port() -> int:
    return int(os.environ.get("VAUTYN_UI_PORT", str(DEFAULT_UI_PORT)))


def port_occupied(host: str, port: int) -> bool:
    with socket.socket() as probe:
        return probe.connect_ex((host, port)) == 0


class TimelineHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, directory: str, **kwargs):
        super().__init__(*args, directory=directory, **kwargs)

    def log_message(self, format: str, *args: object) -> None:
        super().log_message(format, *args)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path.startswith("/api/"):
            self._proxy(parsed.path[len("/api"):] + (f"?{parsed.query}" if parsed.query else ""))
            return
        if parsed.path == "/" or not Path(self.directory, parsed.path.lstrip("/")).exists():
            self.path = "/index.html"
        super().do_GET()

    def _proxy(self, path: str) -> None:
        api_port = configured_api_port()
        url = f"http://{API_HOST}:{api_port}{path}"
        body = b""
        digest = __import__("hashlib").sha256(body).hexdigest()
        headers = {
            "Host": f"{API_HOST}:{api_port}",
            "X-Amz-Content-Sha256": digest,
        }
        request = AWSRequest(method="GET", url=url, data=body, headers=headers)
        credentials = Credentials(
            _require("VAUTYN_INVESTIGATOR_ACCESS_KEY_ID"),
            _require("VAUTYN_INVESTIGATOR_SECRET_ACCESS_KEY"),
        )
        SigV4Auth(
            credentials,
            _require("VAUTYN_INVESTIGATOR_SIGV4_SERVICE"),
            _require("VAUTYN_INVESTIGATOR_SIGV4_REGION"),
        ).add_auth(request)
        prepared = {key: str(value) for key, value in request.headers.items()}
        session = URLLib3Session()
        response = session.send(request.prepare())
        self.send_response(response.status_code)
        content_type = response.headers.get("Content-Type", "application/json")
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response.content)


def apply_local_env() -> None:
    os.environ.setdefault("VAUTYN_INVESTIGATOR_AUTH_MODE", "local_shared")
    os.environ.setdefault("VAUTYN_INVESTIGATOR_ACCESS_KEY_ID", "AKIDLOCALINVESTIGATOR")
    os.environ.setdefault(
        "VAUTYN_INVESTIGATOR_SECRET_ACCESS_KEY",
        "local-investigator-secret-not-for-react",
    )
    os.environ.setdefault("VAUTYN_INVESTIGATOR_SIGV4_REGION", "us-east-1")
    os.environ.setdefault("VAUTYN_INVESTIGATOR_SIGV4_SERVICE", "execute-api")
    os.environ.setdefault("VAUTYN_ACCESS_KEY_ID", "AKIDLOCALCOLLECTOR")
    os.environ.setdefault("VAUTYN_SECRET_ACCESS_KEY", "local-collector-secret")
    os.environ.setdefault("VAUTYN_AWS_ACCOUNT", "123456789012")
    os.environ.setdefault("VAUTYN_SESSION_STORE", "fixtures")
    os.environ.setdefault("VAUTYN_TABLE", "vautyn-spans")


def ui_dist() -> Path:
    override = os.environ.get("VAUTYN_UI_DIST")
    return Path(override).resolve() if override else ROOT / "web" / "dist"


@dataclass
class OwnedApi:
    """Investigator API started by this preview invocation."""

    server: uvicorn.Server
    thread: threading.Thread


def start_investigator_api(host: str, port: int) -> OwnedApi:
    config = uvicorn.Config(
        "vautyn.investigator_api:app",
        host=host,
        port=port,
        log_level="info",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(
        target=server.run,
        name="vautyn-local-investigator-api",
        daemon=False,
    )
    thread.start()
    return OwnedApi(server=server, thread=thread)


def wait_for_api(
    owned: OwnedApi,
    host: str,
    port: int,
    attempts: int = API_READY_ATTEMPTS,
    delay: float = API_READY_DELAY_SECONDS,
) -> bool:
    for _ in range(attempts):
        listening = port_occupied(host, port)
        if listening:
            return True
        if not owned.thread.is_alive():
            return False
        time.sleep(delay)
    return False


def stop_investigator_api(owned: OwnedApi) -> None:
    owned.server.should_exit = True
    owned.thread.join(timeout=API_STOP_JOIN_SECONDS)


def bind_ui_server(host: str, port: int, dist: Path) -> ThreadingHTTPServer:
    class BoundTimelineHandler(TimelineHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(dist), **kwargs)

    return ThreadingHTTPServer((host, port), BoundTimelineHandler)


def run_ui_server(web: ThreadingHTTPServer) -> None:
    try:
        web.serve_forever()
    except KeyboardInterrupt:
        web.shutdown()


def announce_preview(host: str, ui_port: int, api_port: int, dist: Path) -> None:
    print(f"Timeline: http://{host}:{ui_port}/")
    print(f"UI dist:  {dist}")
    print(f"API:      http://{host}:{api_port}/sessions/{{session_id}}/events")
    print("Investigator secrets stay in this process. They are not in the UI.")


def occupied_api_message(host: str, port: int) -> str:
    return (
        f"API port {port} on {host} is already in use. This preview will not "
        "reuse another process. Stop your known local preview or set "
        "VAUTYN_API_PORT to a free port."
    )


def occupied_ui_message(host: str, port: int) -> str:
    return (
        f"UI port {port} on {host} is already in use. Stop your known local "
        "preview or set VAUTYN_UI_PORT to a free port."
    )


def main() -> int:
    apply_local_env()
    dist = ui_dist()
    if not dist.is_dir():
        raise SystemExit(
            f"{dist} is missing; run `npm --prefix web ci && npm --prefix web run build` "
            "or set VAUTYN_UI_DIST to a verification build directory"
        )

    api_port = configured_api_port()
    ui_port = configured_ui_port()
    if port_occupied(API_HOST, api_port):
        raise SystemExit(occupied_api_message(API_HOST, api_port))

    owned: OwnedApi | None = None
    try:
        owned = start_investigator_api(API_HOST, api_port)
        if not wait_for_api(owned, API_HOST, api_port):
            raise SystemExit(
                f"investigator API did not start on http://{API_HOST}:{api_port}"
            )
        try:
            web = bind_ui_server(API_HOST, ui_port, dist)
        except OSError as exc:
            raise SystemExit(occupied_ui_message(API_HOST, ui_port)) from exc
        announce_preview(API_HOST, ui_port, api_port, dist)
        run_ui_server(web)
        return 0
    finally:
        if owned is not None:
            stop_investigator_api(owned)


if __name__ == "__main__":
    raise SystemExit(main())
