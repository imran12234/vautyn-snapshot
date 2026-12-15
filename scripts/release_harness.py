#!/usr/bin/env python3
"""Release harness. The live-quickstart mode is deliberately opt-in."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import quote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
QUICKSTART = ROOT / "docs" / "quickstart.md"
JOURNAL_DIR = ROOT / "build" / "acceptance"
POLL_SECONDS = 30
TIMEOUT_SECONDS = 25 * 60
FINAL_STATUSES = frozenset(
    {"passed", "failed", "blocked_precondition", "unresolved", "interrupted"}
)
RUN_LINE = (
    '"$VAUTYN_QS_DIR/agent-venv/bin/python" '
    '"$VAUTYN_QS_DIR/quickstart-agent.py"'
)
FIELDS = {
    "session_id": re.compile(r"^session_id: (v[0-9a-f]{32})$"),
    "span_id": re.compile(r"^span_id: ([A-Za-z0-9]{26})$"),
    "collector": re.compile(r"^collector: (accepted|rejected|uncertain) ([a-z_]+) (\d+|None)$"),
    "iam_request_id": re.compile(r"^IAM request ID: ([A-Za-z0-9-]+)$"),
}
URL_PATTERN = re.compile(r"https?://[^\s'\"<>]+")
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(authorization|aws_secret_access_key|aws_session_token|"
    r"x-amz-security-token|accesskeyid|secretaccesskey|sessiontoken|"
    r"password|secret|token)\s*[:=]\s*[^\s,;]+"
)
AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")


class HarnessError(RuntimeError):
    """A local or remote verification step failed."""


class PreconditionError(HarnessError):
    """Live processing was not verified as ready; no agent action may run."""


class TransientReadError(HarnessError):
    """An investigator read may succeed on a later poll."""


class WrongResult(HarnessError):
    """Persisted evidence contradicts the captured run identity."""


@dataclass(frozen=True)
class QuickstartBlocks:
    exports: str
    install: str
    agent: str
    run: str
    region: str


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sanitize_output(line: str, secret_values: tuple[str, ...]) -> str:
    """Keep command errors without writing known credentials or signed URLs."""
    if re.search(r"(?i)authorization\s*[:=]|x-amz-(signature|security-token)", line):
        return "[REDACTED_AUTH_LINE]"
    for secret in secret_values:
        line = line.replace(secret, "[REDACTED]")

    def redact_url(match: re.Match[str]) -> str:
        value = match.group(0)
        try:
            parts = urlsplit(value)
        except ValueError:
            return "[REDACTED_URL]"
        if parts.username or parts.password or parts.query:
            return "[REDACTED_URL]"
        return value

    line = URL_PATTERN.sub(redact_url, line)
    line = SECRET_ASSIGNMENT.sub(lambda match: f"{match.group(1)}=[REDACTED]", line)
    return AWS_ACCESS_KEY.sub("[REDACTED]", line)


def parse_quickstart(contents: str) -> QuickstartBlocks:
    """Select only the four reviewed blocks; fail closed on structural edits."""
    sections = re.split(r"(?m)^## (\d+)\. [^\n]+\n", contents)
    if len(sections) < 7:
        raise HarnessError("quickstart section structure changed")
    by_number: dict[str, str] = {}
    for number, body in zip(sections[1::2], sections[2::2], strict=True):
        if number in by_number:
            raise HarnessError("duplicate quickstart section")
        by_number[number] = body
    if not {"1", "2", "3"}.issubset(by_number):
        raise HarnessError("quickstart sections 1-3 are required")

    def blocks(number: str) -> list[tuple[str, str]]:
        body = by_number[number]
        found = re.findall(r"(?ms)^```(sh|python)\n(.*?)^```\s*$", body)
        if body.count("```") != 2 * len(found):
            raise HarnessError(f"quickstart section {number} has changed fences")
        return found

    first, second, third = blocks("1"), blocks("2"), blocks("3")
    if [kind for kind, _ in first] != ["sh"]:
        raise HarnessError("quickstart section 1 export block changed")
    if [kind for kind, _ in second] != ["sh"]:
        raise HarnessError("quickstart section 2 install block changed")
    if [kind for kind, _ in third] != ["python", "sh"]:
        raise HarnessError("quickstart section 3 code blocks changed")
    exports, install, agent, run = first[0][1], second[0][1], third[0][1], third[1][1]
    match = re.search(r"(?m)^export AWS_REGION=([a-z0-9-]+)$", exports)
    if match is None or "VAUTYN_AGENT_ROLE_ARN" not in exports:
        raise HarnessError("quickstart AWS exports changed")
    if "export VAUTYN_QS_DIR=" not in install or "pip wheel" not in install:
        raise HarnessError("quickstart wheel-install structure changed")
    if run.strip() != RUN_LINE:
        raise HarnessError("quickstart agent run command changed")
    # The reviewed example performs one top-level IAM call. A structural code
    # change requires a harness review before any live execution.
    import ast

    tree = ast.parse(agent)
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "attach_role_policy"
    ]
    if len(calls) != 1 or not any(
        isinstance(node, ast.Assign) and node.value is calls[0] for node in tree.body
    ):
        raise HarnessError("quickstart must contain one top-level IAM call")
    return QuickstartBlocks(exports, install, agent, run, match.group(1))


class Journal:
    def __init__(self, directory: Path, run_id: str, commit: str) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / f"release-harness-{run_id}.json"
        self.log_path = self.path.with_suffix(".log")
        self.secret_values = tuple(
            sorted(
                {
                    value
                    for name, value in os.environ.items()
                    if re.search(r"(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)", name, re.I)
                    and len(value) >= 6
                },
                key=len,
                reverse=True,
            )
        )
        self.data: dict[str, Any] = {
            "run_id": run_id,
            "label": "live",
            "mode": "live-quickstart",
            "status": "running",
            "live_action": "not_started",
            "stage": "initialization",
            "started_at": utc_now(),
            "git_commit": commit,
            "quickstart_sha256": None,
            "wheel_sha256": None,
            "timings": {},
            "ids": {},
            "collector": {},
            "attribution": {},
            "policy": {},
            "steps": [],
            "command_log": self.log_path.name,
        }
        self.iam_monotonic: float | None = None
        self.action_monotonic: float | None = None
        fd = os.open(self.log_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(self.data, stream, indent=2, sort_keys=True)
            stream.write("\n")

    def update(self, **values: Any) -> None:
        self.data.update(values)
        temporary = self.path.with_suffix(".tmp")
        fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(self.data, stream, indent=2, sort_keys=True)
            stream.write("\n")
        os.replace(temporary, self.path)

    def step(self, name: str, **timing: Any) -> None:
        self.data["steps"].append(name)
        self.data["timings"].update(timing)
        self.update()

    def output(self, line: str) -> None:
        safe = sanitize_output(line, self.secret_values)
        print(safe, flush=True)
        fd = os.open(self.log_path, os.O_WRONLY | os.O_APPEND)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(safe + "\n")

    def finish(self, status: str, reason: str | None = None) -> None:
        if status not in FINAL_STATUSES and not (status == "completed" and self.data.get("mode") in {"field-test", "binding-probe"}):
            raise ValueError("invalid final status")
        self.data["status"] = status
        self.data["finished_at"] = utc_now()
        if reason:
            self.data["reason"] = reason
        self.update()


def _aws_preflight(region: str) -> str:
    import boto3

    session = boto3.Session(region_name=region)
    try:
        account = session.client("sts").get_caller_identity()["Account"]
    except Exception as exc:
        raise PreconditionError(
            f"STS caller identity read failed: {type(exc).__name__}"
        ) from exc
    if not re.fullmatch(r"[0-9]{12}", account):
        raise PreconditionError("AWS account was not identified")
    arn = f"arn:aws:sqs:{region}:{account}:vautyn-correlation"
    try:
        mappings = session.client("lambda").list_event_source_mappings(
            FunctionName="vautyn-correlation-worker", EventSourceArn=arn
        )
    except Exception as exc:
        raise PreconditionError(
            f"Lambda correlation mapping read failed: {type(exc).__name__}"
        ) from exc
    selected = mappings.get("EventSourceMappings", [])
    if (
        len(selected) != 1
        or selected[0].get("State") != "Enabled"
        or selected[0].get("EventSourceArn") != arn
    ):
        raise PreconditionError("correlation mapping is not uniquely Enabled")
    if mappings.get("NextMarker"):
        raise PreconditionError("mapping preflight was incomplete")
    try:
        targets = session.client("events").list_targets_by_rule(
            Rule="vautyn-iam-attach-role-policy"
        )
    except Exception as exc:
        raise PreconditionError(
            f"EventBridge target read failed: {type(exc).__name__}"
        ) from exc
    if targets.get("NextToken"):
        raise PreconditionError("EventBridge target preflight was incomplete")
    found = [
        item for item in targets.get("Targets", [])
        if item.get("Id") == "vautyn-correlation-queue"
    ]
    if len(found) != 1 or found[0].get("Arn") != arn:
        raise PreconditionError("correlation EventBridge target is absent")
    try:
        config = session.client("lambda").get_function_configuration(
            FunctionName="vautyn-correlation-worker"
        )
    except Exception as exc:
        raise PreconditionError(
            f"Lambda worker configuration read failed: {type(exc).__name__}"
        ) from exc
    mode = config.get("Environment", {}).get("Variables", {}).get(
        "VAUTYN_POLICY_PROCESSING"
    )
    if mode != "required":
        raise PreconditionError("worker policy processing is not required")
    return account


def _shell_script(blocks: QuickstartBlocks, marker: str) -> str:
    # The four doc blocks remain unchanged and in order. Only markers and the
    # documented save-to-file operation are inserted between them.
    delimiter = f"VAUTYN_AGENT_{marker}"
    if delimiter in blocks.agent:
        raise HarnessError("quickstart code collides with heredoc delimiter")
    return "\n".join(
        [
            "set -euo pipefail",
            "VAUTYN_HARNESS_SECTION=section1",
            "trap 'code=$?; printf \"harness command failed: section=%s line=%s exit=%s\\n\" \"$VAUTYN_HARNESS_SECTION\" \"$LINENO\" \"$code\"' ERR",
            blocks.exports,
            f"printf '%s\\n' '{marker}|section1'",
            "VAUTYN_HARNESS_SECTION=section2",
            blocks.install,
            f"printf '%s|section2|%s\\n' '{marker}' \"$VAUTYN_QS_DIR\"",
            f"cat > \"$VAUTYN_QS_DIR/quickstart-agent.py\" <<'{delimiter}'",
            blocks.agent.rstrip("\n"),
            delimiter,
            f"printf '%s\\n' '{marker}|agent_saved'",
            "VAUTYN_HARNESS_SECTION=section3",
            f"printf '%s\\n' '{marker}|section3_start'",
            blocks.run,
            f"printf '%s\\n' '{marker}|section3'",
            "",
        ]
    )


def _parse_agent_line(line: str, journal: Journal) -> None:
    for name, pattern in FIELDS.items():
        match = pattern.fullmatch(line)
        if not match:
            continue
        if name == "collector":
            if journal.data["collector"]:
                raise HarnessError("duplicate collector outcome in agent output")
            journal.data["collector"] = {
                "outcome": match.group(1),
                "reason": match.group(2),
                "status_code": None if match.group(3) == "None" else int(match.group(3)),
            }
        else:
            if name in journal.data["ids"]:
                raise HarnessError(f"duplicate {name} in agent output")
            journal.data["ids"][name] = match.group(1)
        if name == "iam_request_id":
            journal.data["timings"]["iam_completed_at"] = utc_now()
            journal.iam_monotonic = time.monotonic()
            journal.data["live_action"] = "executed"
        journal.update()
        return


def _run_document(blocks: QuickstartBlocks, journal: Journal) -> None:
    marker = f"VAUTYN_HARNESS_{uuid.uuid4().hex}"
    script = _shell_script(blocks, marker)
    section_started = time.monotonic()
    journal.update(
        stage="section1_exports",
        timings={**journal.data["timings"], "section1_started_at": utc_now()},
    )
    process = subprocess.Popen(
        ["bash", "-c", script],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
    try:
        assert process.stdout is not None
        for raw in process.stdout:
            line = raw.rstrip("\r\n")
            if line == f"{marker}|section1":
                ended = time.monotonic()
                journal.step(
                    "section1_exports", section1_done_at=utc_now(),
                    section1_seconds=ended - section_started,
                    section2_started_at=utc_now(),
                )
                journal.data["stage"] = "section2_install"
                journal.update()
                journal.output("Section 1 exports complete; building and installing SDK wheel.")
                section_started = ended
            elif line.startswith(f"{marker}|section2|"):
                directory = Path(line.split("|", 2)[2])
                if not directory.is_absolute():
                    raise HarnessError("quickstart temporary directory is not absolute")
                wheels = list((directory / "wheel").glob("vautyn-*.whl"))
                if len(wheels) != 1:
                    raise HarnessError("quickstart produced no unique wheel")
                ended = time.monotonic()
                journal.step(
                    "section2_install", section2_done_at=utc_now(),
                    section2_seconds=ended - section_started,
                )
                section_started = ended
                journal.update(wheel_sha256=hashlib.sha256(wheels[0].read_bytes()).hexdigest())
                journal.data["stage"] = "section3_agent_save"
                journal.update()
                journal.output("Section 2 install complete; saving documented agent.")
            elif line == f"{marker}|agent_saved":
                journal.step(
                    "section3_agent_saved", agent_saved_at=utc_now(),
                    agent_save_seconds=time.monotonic() - section_started,
                )
            elif line == f"{marker}|section3_start":
                section_started = time.monotonic()
                journal.data["live_action"] = "possibly_executed"
                journal.data["stage"] = "section3_agent"
                journal.step("section3_started", section3_started_at=utc_now())
                journal.output("Running the documented agent once.")
            elif line == f"{marker}|section3":
                journal.step(
                    "section3_run", section3_done_at=utc_now(),
                    section3_seconds=time.monotonic() - section_started,
                )
            else:
                _parse_agent_line(line, journal)
                journal.output(line)
        result = process.wait()
        if result != 0:
            raise HarnessError(
                f"quickstart shell exited with status {result}; see {journal.log_path.name}"
            )
    except BaseException:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
        raise
    ids = journal.data["ids"]
    if not all(k in ids for k in ("session_id", "span_id", "iam_request_id")):
        raise HarnessError("quickstart agent output is incomplete")
    if journal.data["collector"] != {
        "outcome": "accepted", "reason": "accepted", "status_code": 201
    }:
        raise HarnessError("quickstart did not receive a fresh collector receipt")


def _terraform_output(name: str) -> str:
    result = subprocess.run(
        ["terraform", "-chdir=infra", "output", "-raw", name],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    return result.stdout.strip()


class Investigator:
    def __init__(self, account: str, region: str, url: str) -> None:
        import boto3
        import httpx

        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.query or parts.fragment:
            raise HarnessError("investigator API URL is invalid")
        self.base = url.rstrip("/")
        self.region = region
        role_arn = f"arn:aws:iam::{account}:role/vautyn-investigator-role-tf"
        response = boto3.client("sts", region_name=region).assume_role(
            RoleArn=role_arn, RoleSessionName=f"vautyn-harness-{uuid.uuid4().hex[:16]}"
        )
        self.credentials = response["Credentials"]
        self.client = httpx.Client(timeout=10, trust_env=False, follow_redirects=False)

    def close(self) -> None:
        self.client.close()

    def get(self, path: str) -> tuple[int, dict[str, Any] | None]:
        import httpx
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.credentials import Credentials

        url = self.base + path
        request = AWSRequest(
            method="GET", url=url, data=b"",
            headers={"X-Amz-Content-Sha256": hashlib.sha256(b"").hexdigest()},
        )
        keys = self.credentials
        SigV4Auth(
            Credentials(keys["AccessKeyId"], keys["SecretAccessKey"], keys["SessionToken"]),
            "execute-api", self.region,
        ).add_auth(request)
        try:
            response = self.client.get(url, headers=dict(request.headers.items()))
        except httpx.RequestError as exc:
            raise TransientReadError("investigator API transport error") from exc
        if response.status_code == 404:
            return 404, None
        if response.status_code == 429 or response.status_code >= 500:
            raise TransientReadError(f"investigator API HTTP {response.status_code}")
        if response.status_code != 200:
            raise HarnessError(f"investigator API HTTP {response.status_code}")
        data = response.json()
        if not isinstance(data, dict):
            raise HarnessError("investigator API returned malformed JSON")
        return 200, data


def _terminal_session(
    payload: Mapping[str, Any], account: str, session_id: str, span_id: str
) -> dict[str, Any] | None:
    if payload.get("aws_account") != account or payload.get("session_id") != session_id:
        raise WrongResult("session response identity mismatch")
    items = payload.get("items")
    if not isinstance(items, list):
        raise HarnessError("session response items are malformed")
    spans = [x for x in items if isinstance(x, dict) and x.get("kind") == "span" and x.get("span_id") == span_id]
    if len(spans) != 1 or spans[0].get("session_id") != session_id:
        raise HarnessError("captured span is absent from session response")
    correlations = [x for x in items if isinstance(x, dict) and x.get("kind") == "correlation"]
    if len(correlations) > 1:
        raise HarnessError("multiple correlations need explicit inspection")
    if not correlations:
        return None
    corr = correlations[0]
    if corr.get("session_id") != session_id:
        raise WrongResult("correlation session mismatch")
    attribution = corr.get("attribution")
    if not isinstance(attribution, dict) or attribution.get("terminal") is not True:
        return None
    event_id = corr.get("event_id")
    if not isinstance(event_id, str) or not re.fullmatch(r"[A-Za-z0-9_+=,.@-]{1,128}", event_id):
        raise HarnessError("terminal correlation has no valid event ID")
    if corr.get("aws_observation", {}).get("event_id") != event_id:
        raise WrongResult("correlation event ID mismatch")
    return corr


def poll_for_correlation(
    get: Callable[[str], tuple[int, dict[str, Any] | None]],
    *, account: str, session_id: str, span_id: str, deadline: float,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    on_transient: Callable[[str], None] = lambda _: None,
) -> dict[str, Any] | None:
    path = f"/sessions/{quote(session_id, safe='')}/events"
    while True:
        if monotonic() >= deadline:
            return None
        try:
            status, payload = get(path)
            if status == 200 and payload is not None:
                result = _terminal_session(payload, account, session_id, span_id)
                if result is not None:
                    return result
            elif status != 404:
                raise HarnessError("investigator session read failed")
        except TransientReadError as exc:
            on_transient(str(exc))
        remaining = deadline - monotonic()
        if remaining <= 0:
            return None
        sleep(min(POLL_SECONDS, remaining))


def poll_for_event(
    get: Callable[[str], tuple[int, dict[str, Any] | None]],
    *, event_id: str, deadline: float,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    on_transient: Callable[[str], None] = lambda _: None,
) -> dict[str, Any] | None:
    path = f"/events/{quote(event_id, safe='')}/findings"
    while True:
        if monotonic() >= deadline:
            return None
        try:
            status, payload = get(path)
            if status == 200 and payload is not None:
                return payload
            if status != 404:
                raise HarnessError("investigator event read failed")
        except TransientReadError as exc:
            on_transient(str(exc))
        remaining = deadline - monotonic()
        if remaining <= 0:
            return None
        sleep(min(POLL_SECONDS, remaining))


def _check_event(
    payload: Mapping[str, Any], *, account: str, event_id: str,
    session_id: str, span_id: str,
) -> list[str]:
    if payload.get("aws_account") != account or payload.get("event_id") != event_id:
        raise WrongResult("event response identity mismatch")
    link = payload.get("session_link")
    if not isinstance(link, dict) or link.get("status") != "linked":
        raise HarnessError("event session link is unavailable")
    if link.get("session_id") != session_id:
        raise WrongResult("event links to a different session")
    policy = payload.get("policy_findings")
    if not isinstance(policy, dict) or policy.get("status") != "stored":
        raise HarnessError("event policy findings are unavailable")
    findings = policy.get("findings")
    if not isinstance(findings, list) or not findings:
        raise HarnessError("event policy findings are empty")
    outcomes: list[str] = []
    for finding in findings:
        if not isinstance(finding, dict):
            raise HarnessError("event finding is malformed")
        observation = finding.get("aws_observation")
        if not isinstance(observation, dict) or any(
            observation.get(key) != expected for key, expected in (
                ("account", account), ("event_id", event_id),
                ("source_identity", session_id),
            )
        ):
            raise WrongResult("finding AWS observation identity mismatch")
        outcome = finding.get("outcome")
        if outcome not in {"within_boundary", "violation", "cannot_evaluate"}:
            raise HarnessError("finding policy outcome is invalid")
        outcomes.append(outcome)
    # Span identity is independently checked in the session correlation.
    if not re.fullmatch(r"[A-Za-z0-9]{26}", span_id):
        raise HarnessError("captured span ID is invalid")
    return outcomes


def _require_committed_live_inputs() -> None:
    """Check both sides of renames and every untracked file without path quoting."""
    try:
        result = subprocess.check_output(
            ["git", "status", "--porcelain=v1", "-z", "--untracked-files=all"],
            cwd=ROOT,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise PreconditionError("could not verify committed live inputs") from exc
    entries = result.split(b"\0")
    index = 0
    while index < len(entries) and entries[index]:
        entry = entries[index]
        paths = [entry[3:]]
        if b"R" in entry[:2] or b"C" in entry[:2]:
            index += 1
            paths.append(entries[index])
        if any(
            path.startswith(b"src/")
            or path.startswith(b"tests/scenarios/")
            or path in {
                b"pyproject.toml", b"docs/quickstart.md", b"scripts/release_harness.py",
                b"scripts/field_test.py", b"scripts/binding_probe.py",
                b"tests/fixtures/binding-probe-private-policy.json",
                b"docs/v0.3-plan.md", b"docs/v0.3-persistence.md",
            }
            for path in paths
        ):
            raise PreconditionError("live inputs differ from HEAD; commit reviewed changes first")
        index += 1


def run_live(
    *, confirm: bool, quickstart: Path = QUICKSTART, journal_dir: Path = JOURNAL_DIR,
    preflight: Callable[[str], str] = _aws_preflight,
    execute_document: Callable[[QuickstartBlocks, Journal], None] = _run_document,
    investigator_factory: Callable[[str, str, str], Any] = Investigator,
    output: Callable[[str], str] = _terraform_output,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[str, Path]:
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    journal = Journal(journal_dir, uuid.uuid4().hex, commit)
    status = "failed"
    reason: str | None = None
    investigator: Any = None
    try:
        if not confirm:
            raise PreconditionError("--confirm-live-aws-action is required")
        journal.update(stage="committed_inputs")
        _require_committed_live_inputs()
        journal.update(stage="document_parse")
        contents = quickstart.read_bytes()
        journal.update(quickstart_sha256=hashlib.sha256(contents).hexdigest())
        blocks = parse_quickstart(contents.decode("utf-8"))
        journal.step("document_parsed", document_parsed_at=utc_now())
        journal.update(stage="aws_preflight")
        try:
            account = preflight(blocks.region)
        except KeyboardInterrupt:
            raise
        except PreconditionError:
            raise
        except Exception as exc:
            raise PreconditionError(
                f"AWS preflight could not verify readiness: {type(exc).__name__}"
            ) from exc
        journal.data["ids"]["aws_account"] = account
        journal.step("preflight_passed", preflight_done_at=utc_now())
        journal.update(stage="investigator_setup")
        try:
            api_url = output("investigator_api_url")
        except Exception as exc:
            raise PreconditionError(
                f"investigator_api_url output is unavailable: {type(exc).__name__}"
            ) from exc
        if not api_url:
            raise PreconditionError("investigator_api_url output is empty")
        try:
            investigator = investigator_factory(account, blocks.region, api_url)
        except KeyboardInterrupt:
            raise
        except HarnessError as exc:
            raise PreconditionError(f"investigator setup failed: {exc}") from exc
        except Exception as exc:
            raise PreconditionError(
                f"investigator role assumption failed: {type(exc).__name__}"
            ) from exc
        journal.step("investigator_ready", investigator_ready_at=utc_now())
        execute_document(blocks, journal)
        ids = journal.data["ids"]
        if not all(key in ids for key in ("session_id", "span_id", "iam_request_id")):
            raise HarnessError("agent did not report all required IDs")
        if journal.data["collector"].get("outcome") != "accepted" or journal.data["collector"].get("status_code") != 201:
            raise HarnessError("agent did not receive a fresh collector receipt")
        if journal.iam_monotonic is None:
            raise HarnessError("IAM completion time was not captured")
        deadline = journal.iam_monotonic + TIMEOUT_SECONDS
        journal.update(stage="session_poll")

        def on_transient(message: str) -> None:
            journal.data["transient_reads"] = journal.data.get("transient_reads", 0) + 1
            journal.data["last_transient_read"] = message
            journal.update()
            journal.output(f"Investigator read retry: {message}")

        def wait_for_result(seconds: float) -> None:
            journal.data["poll_waits"] = journal.data.get("poll_waits", 0) + 1
            journal.update()
            journal.output(
                f"{journal.data['stage']}: waiting {seconds:.0f}s; "
                f"{max(0, deadline - monotonic()):.0f}s remain"
            )
            sleep(seconds)

        corr = poll_for_correlation(
            investigator.get, account=account, session_id=ids["session_id"],
            span_id=ids["span_id"], deadline=deadline,
            monotonic=monotonic, sleep=wait_for_result, on_transient=on_transient,
        )
        if corr is None:
            status, reason = "unresolved", "session_poll: no terminal correlation by the 25-minute deadline"
        else:
            event_id = corr["event_id"]
            journal.data["ids"]["event_id"] = event_id
            attribution = corr["attribution"]
            journal.data["attribution"] = {
                "status": attribution["status"],
                "matched_span_id": attribution.get("matched_span_id"),
            }
            journal.step("correlation_found", correlation_found_at=utc_now())
            journal.update(stage="event_lookup")
            event = poll_for_event(
                investigator.get, event_id=event_id, deadline=deadline,
                monotonic=monotonic, sleep=wait_for_result, on_transient=on_transient,
            )
            if event is None:
                status, reason = "unresolved", "event_lookup: finding unavailable by the 25-minute deadline"
            else:
                outcomes = _check_event(
                    event, account=account, event_id=event_id,
                    session_id=ids["session_id"], span_id=ids["span_id"],
                )
                journal.data["policy"] = {"outcomes": outcomes}
                journal.step("event_lookup_validated", event_lookup_done_at=utc_now())
                if attribution["status"] == "match" and attribution.get("matched_span_id") == ids["span_id"] and all(x == "within_boundary" for x in outcomes):
                    status = "passed"
                else:
                    status, reason = "failed", "terminal result differs from expected match and policy"
    except PreconditionError as exc:
        status, reason = "blocked_precondition", str(exc)
    except KeyboardInterrupt:
        status, reason = "interrupted", f"{journal.data['stage']}: SIGINT"
    except WrongResult as exc:
        status, reason = "failed", f"{journal.data['stage']}: {exc}"
    except Exception as exc:
        detail = str(exc) if isinstance(exc, HarnessError) else type(exc).__name__
        status = "unresolved" if journal.data["live_action"] != "not_started" else "failed"
        reason = f"{journal.data['stage']}: {detail}"
    finally:
        try:
            if investigator is not None:
                investigator.close()
        finally:
            journal.finish(status, reason)
    return status, journal.path



@dataclass(frozen=True)
class S3RunConfig:
    region: str
    bucket: str
    role_arn: str
    collector_url: str
    case: str


def s3_session_policy(bucket: str, *, denied: bool) -> str:
    """Restrict the temporary session to collector invocation and this bucket."""
    resource = f"arn:aws:s3:::{bucket}"
    statements = [
        {"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:PutBucketPolicy", "Resource": resource},
    ]
    if denied:
        statements.append({"Effect": "Deny", "Action": "s3:PutBucketPolicy", "Resource": resource})
    return json.dumps({"Version": "2012-10-17", "Statement": statements}, separators=(",", ":"))


def s3_test_policy(bucket: str) -> dict[str, Any]:
    """Deny insecure transport; never grant public access in this test policy."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*",
            "Action": "s3:*", "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }


def _assume_s3_session(session_id: str, config: S3RunConfig) -> Any:
    import boto3

    response = boto3.client("sts", region_name=config.region).assume_role(
        RoleArn=config.role_arn, RoleSessionName=session_id, SourceIdentity=session_id,
        Policy=s3_session_policy(config.bucket, denied=config.case == "denied"),
    )
    credentials = response["Credentials"]
    return boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"], region_name=config.region,
    )


def _run_s3_action(
    config: S3RunConfig, journal: Journal, *,
    assume_session: Callable[[str, S3RunConfig], Any] = _assume_s3_session,
    transport_factory: Callable[..., Any] | None = None,
    session_factory: Callable[[], Any] | None = None,
    monotonic: Callable[[], float] = time.monotonic,
) -> None:
    from botocore.exceptions import ClientError
    from vautyn.bucket_policy import bucket_policy_sha256
    from vautyn.sdk import Session
    from vautyn.transport import CollectorTransport

    session = (session_factory or Session)()
    aws = assume_session(session.session_id, config)

    def signing_credentials():
        frozen = aws.get_credentials().get_frozen_credentials()
        return {"AccessKeyId": frozen.access_key, "SecretAccessKey": frozen.secret_key, "SessionToken": frozen.token}

    call = session.start_tool_call(
        tool_name="aws_s3_put_bucket_policy", arguments={"Bucket": config.bucket, "Policy": s3_test_policy(config.bucket)},
        instruction="Put the deny-insecure-transport policy on the disposable release bucket",
    )
    collector = (transport_factory or CollectorTransport)(
        collector_url=config.collector_url, region=config.region, credentials=signing_credentials,
    )
    journal.data["ids"].update(session_id=session.session_id, span_id=call.span_id)
    journal.update(stage="collector_delivery", bucket_policy_sha256=bucket_policy_sha256(call.arguments["Policy"]))
    delivery = collector.send(call)
    journal.update(collector={"outcome": delivery.outcome, "reason": delivery.reason, "status_code": delivery.status_code})
    if delivery.outcome != "accepted" or delivery.status_code != 201:
        raise HarnessError("No fresh collector receipt; S3 action was not executed")

    journal.update(stage="s3_action", live_action="possibly_executed")
    error_code = None
    try:
        # SDK capture stores canonical JSON text. Send precisely that policy to AWS.
        response = aws.client("s3").put_bucket_policy(Bucket=config.bucket, Policy=call.arguments["Policy"])
    except ClientError as exc:
        response = exc.response
        code = response.get("Error", {}).get("Code")
        error_code = code if code in {"AccessDenied", "NoSuchBucket", "MalformedPolicy", "InvalidBucketName"} else "UnexpectedAwsError"
    journal.action_monotonic = monotonic()
    request_id = response.get("ResponseMetadata", {}).get("RequestId")
    if not isinstance(request_id, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,128}", request_id):
        raise HarnessError("S3 response has no usable request ID")
    journal.data["ids"]["s3_request_id"] = request_id
    journal.update(live_action="executed", s3_error_code=error_code)
    journal.step("s3_action_completed", s3_completed_at=utc_now())
    expected_error = "AccessDenied" if config.case == "denied" else None
    if error_code != expected_error:
        raise HarnessError("S3 response differs from the selected success/denied case")


def _s3_config(
    *, case: str, region: str, bucket: str | None,
    output: Callable[[str], str], environment: Mapping[str, str],
) -> S3RunConfig:
    from vautyn.bucket_policy import validate_bucket_name

    if case not in {"success", "denied"}:
        raise PreconditionError("S3 case must be success or denied")
    if not re.fullmatch(r"[a-z]{2}-[a-z]+-\d+", region):
        raise PreconditionError("S3 region is invalid")
    deployed_bucket = output("s3_acceptance_bucket_name")
    selected = bucket or environment.get("VAUTYN_S3_BUCKET_NAME") or deployed_bucket
    try:
        validate_bucket_name(deployed_bucket)
        validate_bucket_name(selected)
    except ValueError as exc:
        raise PreconditionError("The deployed throwaway S3 bucket is unavailable") from exc
    if selected != deployed_bucket:
        raise PreconditionError("S3 target must equal the deployed throwaway acceptance bucket")
    role = environment.get("VAUTYN_AGENT_ROLE_ARN") or output("agent_role_arn")
    if not isinstance(role, str) or not re.fullmatch(r"arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+", role):
        raise PreconditionError("The S3 quickstart supports agent role ARNs in the aws partition only")
    collector = environment.get("VAUTYN_COLLECTOR_URL") or output("collector_url")
    parts = urlsplit(collector)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise PreconditionError("Collector URL is invalid")
    return S3RunConfig(region, selected, role, collector, case)


def _check_s3_result(
    corr: Mapping[str, Any], event: Mapping[str, Any], *,
    config: S3RunConfig, journal: Journal, account: str,
) -> None:
    ids = journal.data["ids"]
    outcomes = _check_event(event, account=account, event_id=ids["event_id"], session_id=ids["session_id"], span_id=ids["span_id"])
    findings = event["policy_findings"]["findings"]
    reasons = [finding.get("reason") for finding in findings]
    journal.update(policy={"outcomes": outcomes, "reasons": reasons})
    if any(outcome != "cannot_evaluate" for outcome in outcomes) or any(reason != "unsupported_action" for reason in reasons):
        raise HarnessError("S3 policy evaluation must remain cannot_evaluate / unsupported_action")
    attribution = corr["attribution"]
    aws = corr.get("aws_observation", {})
    journal.update(attribution={"status": attribution["status"], "matched_span_id": attribution.get("matched_span_id")}, aws_error_code=aws.get("error_code"))
    if attribution["status"] != "match" or attribution.get("matched_span_id") != ids["span_id"]:
        raise HarnessError("S3 event was not attributed to the captured span")
    expected_error = "AccessDenied" if config.case == "denied" else None
    expected = {
        "event_source": "s3.amazonaws.com", "event_name": "PutBucketPolicy",
        "bucket_name": config.bucket, "bucket_policy_sha256": journal.data["bucket_policy_sha256"],
        "error_code": expected_error,
    }
    if any(aws.get(key) != value for key, value in expected.items()):
        raise WrongResult("Independent S3 observation differs from the selected case")


def run_live_s3(
    *, confirm: bool, case: str, region: str = "us-east-1", bucket: str | None = None,
    journal_dir: Path = JOURNAL_DIR, preflight: Callable[[str], str] = _aws_preflight,
    execute: Callable[[S3RunConfig, Journal], None] = _run_s3_action,
    investigator_factory: Callable[[str, str, str], Any] = Investigator,
    output: Callable[[str], str] = _terraform_output, environment: Mapping[str, str] | None = None,
    monotonic: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
) -> tuple[str, Path]:
    """Opt-in one-shot S3 run; callers must never repeat an uncertain action."""
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    journal = Journal(journal_dir, uuid.uuid4().hex, commit)
    journal.update(mode="live-s3", case=case, quickstart_sha256=hashlib.sha256(QUICKSTART.read_bytes()).hexdigest())
    status, reason = "failed", None
    investigator = None
    try:
        if not confirm:
            raise PreconditionError("--confirm-live-aws-action is required")
        _require_committed_live_inputs()
        journal.update(stage="s3_target_preflight")
        config = _s3_config(case=case, region=region, bucket=bucket, output=output, environment=os.environ if environment is None else environment)
        journal.update(bucket=config.bucket, stage="aws_preflight")
        account = preflight(region)
        if config.role_arn.split(":")[4] != account:
            raise PreconditionError("Agent role and preflight AWS account differ")
        journal.data["ids"]["aws_account"] = account
        journal.update(stage="investigator_setup")
        investigator = investigator_factory(account, region, output("investigator_api_url"))
        journal.step("investigator_ready", investigator_ready_at=utc_now())
        execute(config, journal)
        if journal.action_monotonic is None or not all(key in journal.data["ids"] for key in ("session_id", "span_id", "s3_request_id")):
            raise HarnessError("S3 action evidence is incomplete")
        if journal.data["collector"] != {"outcome": "accepted", "reason": "accepted", "status_code": 201}:
            raise HarnessError("S3 run did not receive a fresh collector receipt")
        deadline = journal.action_monotonic + TIMEOUT_SECONDS
        ids = journal.data["ids"]

        def on_transient(message: str) -> None:
            journal.data["transient_reads"] = journal.data.get("transient_reads", 0) + 1
            journal.update(last_transient_read=message)
            journal.output(f"Investigator read retry: {message}")

        journal.update(stage="session_poll")
        corr = poll_for_correlation(investigator.get, account=account, session_id=ids["session_id"], span_id=ids["span_id"], deadline=deadline, monotonic=monotonic, sleep=sleep, on_transient=on_transient)
        if corr is None:
            status, reason = "unresolved", "session_poll: no terminal correlation by the 25-minute deadline"
        else:
            ids["event_id"] = corr["event_id"]
            journal.step("correlation_found", correlation_found_at=utc_now())
            journal.update(stage="event_lookup")
            event = poll_for_event(investigator.get, event_id=ids["event_id"], deadline=deadline, monotonic=monotonic, sleep=sleep, on_transient=on_transient)
            if event is None:
                status, reason = "unresolved", "event_lookup: finding unavailable by the 25-minute deadline"
            else:
                _check_s3_result(corr, event, config=config, journal=journal, account=account)
                journal.step("event_lookup_validated", event_lookup_done_at=utc_now())
                status = "passed"
    except PreconditionError as exc:
        status, reason = "blocked_precondition", str(exc)
    except KeyboardInterrupt:
        status, reason = "interrupted", f"{journal.data['stage']}: SIGINT"
    except (WrongResult, HarnessError) as exc:
        status, reason = "failed", f"{journal.data['stage']}: {exc}"
    except Exception as exc:
        status = "unresolved" if journal.data["live_action"] != "not_started" else "failed"
        reason = f"{journal.data['stage']}: {type(exc).__name__}"
    finally:
        try:
            if investigator is not None:
                investigator.close()
        finally:
            journal.finish(status, reason)
    return status, journal.path


def read_status(*, sqs: Any, lambda_client: Any, events: Any, cloudwatch: Any,
                project: str = "vautyn", window_minutes: int = 15,
                now: datetime | None = None) -> dict[str, Any]:
    """Read configuration and approximate metrics; never consume queue messages.

    SQS NumberOfMessagesSent excludes automatic DLQ transfers. Depth changes
    measure net growth, not gross arrivals. Missing observations remain unknown.
    """
    from datetime import timedelta
    import math
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", project) or not 5 <= window_minutes <= 1440:
        raise ValueError("invalid project or metric window")
    end = now or datetime.now(timezone.utc)
    start = end - timedelta(minutes=window_minutes)
    function = f"{project}-correlation-worker"
    depths = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
              "ApproximateNumberOfMessagesDelayed"]
    queues: dict[str, Any] = {}
    for kind, name in (("queue", f"{project}-correlation"), ("dlq", f"{project}-correlation-dlq")):
        url = sqs.get_queue_url(QueueName=name)["QueueUrl"]
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn", *depths])["Attributes"]
        values = [attrs.get(key) for key in depths]
        backlog = sum(int(value) for value in values) if all(isinstance(value, str) and value.isdecimal() for value in values) else None
        queues[kind] = {"name": name, "arn": attrs.get("QueueArn"), "approximate_current_backlog": backlog}
    def pages(client: Any, method: str, key: str, token_key: str, **kwargs: Any) -> list[Any]:
        items: list[Any] = []
        token = None
        seen: set[str] = set()
        while True:
            request = dict(kwargs)
            if token:
                request[token_key] = token
            response = getattr(client, method)(**request)
            items.extend(response.get(key, []))
            token = response.get("NextMarker" if token_key == "Marker" else "NextToken")
            if not token:
                return items
            if token in seen:
                raise HarnessError("repeated pagination token")
            seen.add(token)
    arn = queues["queue"]["arn"]
    mappings = pages(lambda_client, "list_event_source_mappings", "EventSourceMappings", "Marker",
                     FunctionName=function, EventSourceArn=arn) if arn else []
    states = [item.get("State", "Unknown") for item in mappings if item.get("EventSourceArn") == arn]
    processing = states[0] if len(states) == 1 else "Unknown"
    environment = lambda_client.get_function_configuration(FunctionName=function).get("Environment", {})
    variables = environment.get("Variables", {})
    mode = variables.get("VAUTYN_POLICY_PROCESSING")
    policy = "unknown" if environment.get("Error") else ("disabled" if mode is None else mode if mode in {"disabled", "required"} else "unknown")
    targets = pages(events, "list_targets_by_rule", "Targets", "NextToken", Rule=f"{project}-iam-attach-role-policy")
    ingress = any(item.get("Arn") == arn and item.get("Id") == f"{project}-correlation-queue" for item in targets) if arn else None
    queries = []
    for metric_id, metric, name in [("age", "ApproximateAgeOfOldestMessage", queues["queue"]["name"]),
            ("visible", "ApproximateNumberOfMessagesVisible", queues["dlq"]["name"]),
            ("inflight", "ApproximateNumberOfMessagesNotVisible", queues["dlq"]["name"]),
            ("delayed", "ApproximateNumberOfMessagesDelayed", queues["dlq"]["name"])]:
        queries.append({"Id": metric_id, "MetricStat": {"Metric": {"Namespace": "AWS/SQS", "MetricName": metric,
            "Dimensions": [{"Name": "QueueName", "Value": name}]}, "Period": 60,
            "Stat": "Maximum" if metric_id == "age" else "Average"}, "ReturnData": True})
    rows = pages(cloudwatch, "get_metric_data", "MetricDataResults", "NextToken", MetricDataQueries=queries,
                 StartTime=start, EndTime=end, ScanBy="TimestampAscending")
    series: dict[str, dict[datetime, float]] = {query["Id"]: {} for query in queries}
    bad: set[str] = set()
    for row in rows:
        key = row.get("Id")
        if key not in series:
            continue
        timestamps, values = row.get("Timestamps", []), row.get("Values", [])
        if row.get("StatusCode") != "Complete" or len(timestamps) != len(values):
            bad.add(key)
            continue
        for timestamp, value in zip(timestamps, values):
            if not isinstance(timestamp, datetime) or timestamp.tzinfo is None or not isinstance(value, (float, int)) or isinstance(value, bool) or not math.isfinite(value) or value < 0:
                bad.add(key)
                continue
            if start <= timestamp <= end:
                if timestamp in series[key] and series[key][timestamp] != value:
                    bad.add(key)
                series[key][timestamp] = value
    age = None
    if series["age"] and "age" not in bad:
        timestamp = max(series["age"])
        age = {"seconds": series["age"][timestamp], "observed_at": timestamp.isoformat()}
    growth = None
    keys = ("visible", "inflight", "delayed")
    common = set.intersection(*(set(series[key]) for key in keys))
    if not bad.intersection(keys) and len(common) >= 2:
        first, last = min(common), max(common)
        baseline = sum(series[key][first] for key in keys)
        latest = sum(series[key][last] for key in keys)
        growth = {"baseline_at": first.isoformat(), "baseline_backlog": baseline,
                  "latest_at": last.isoformat(), "latest_backlog": latest, "net_change": latest - baseline}
    return {"processing": processing, "mapping_states": states, "eventbridge_queue_target_present": ingress,
            "policy_mode": policy, "queue": queues["queue"], "dlq": queues["dlq"],
            "metric_window": {"start": start.isoformat(), "end": end.isoformat(), "period_seconds": 60},
            "queue_age": age, "dlq_observed_net_growth": growth, "dlq_gross_new_arrivals": None,
            "metric_note": "Approximate gauges; net growth is not gross arrivals. Automatic DLQ transfers are excluded from NumberOfMessagesSent. Null means unknown or missing data."}


def run_status(*, region: str, project: str, window_minutes: int) -> dict[str, Any]:
    """Explicit read-only CLI boundary. Offline tests inject clients above."""
    if not re.fullmatch(r"[a-z]{2}-[a-z]+-\d+", region):
        raise ValueError("invalid region")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", project) or not 5 <= window_minutes <= 1440:
        raise ValueError("invalid project or metric window")
    import boto3
    session = boto3.Session(region_name=region)
    return read_status(sqs=session.client("sqs"), lambda_client=session.client("lambda"),
                       events=session.client("events"), cloudwatch=session.client("cloudwatch"),
                       project=project, window_minutes=window_minutes)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    live = sub.add_parser("live-quickstart", help="execute the reviewed IAM quickstart once")
    live.add_argument("--confirm-live-aws-action", action="store_true")
    s3 = sub.add_parser("live-s3", help="one authorized PutBucketPolicy attempt on the deployed throwaway bucket")
    s3.add_argument("--case", required=True, choices=["success", "denied"])
    s3.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    s3.add_argument("--bucket", help="must equal the deployed s3_acceptance_bucket_name output")
    s3.add_argument("--confirm-live-aws-action", action="store_true")
    field = sub.add_parser("field-test", help="run the frozen 25-call field measurement (owner authorization required)")
    field.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    field.add_argument("--seed", type=int, default=0, help="seed for a new F10 list; rescore preserves the journal seed")
    field.add_argument("--confirm-live-aws-action", action="store_true")
    field.add_argument("--rescore", type=Path, help="read-only recollection of an existing journal; never dispatch AWS calls")
    probe = sub.add_parser("binding-probe", help="bounded CloudTrail binding evidence probe (owner approval required)")
    probe.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    probe.add_argument("--confirm-live-aws-action", action="store_true")
    status_parser = sub.add_parser("status", help="read configuration and approximate queue metrics without consuming messages")
    status_parser.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    status_parser.add_argument("--project", default="vautyn")
    status_parser.add_argument("--window-minutes", type=int, default=15)
    args = parser.parse_args(argv)
    if args.mode == "status":
        try:
            print(json.dumps(run_status(region=args.region, project=args.project, window_minutes=args.window_minutes), indent=2))
            return 0
        except Exception as exc:
            print(json.dumps({"status": "unknown", "reason": type(exc).__name__}))
            return 1
    if args.mode == "binding-probe":
        if __package__:
            from scripts.binding_probe import run_binding_probe
        else:
            from binding_probe import run_binding_probe
        status, path = run_binding_probe(confirm=args.confirm_live_aws_action, region=args.region)
    elif args.mode == "field-test":
        # Support both direct script execution and import through the tests.
        if __package__:
            from scripts.field_test import rescore_field_test, run_field_test
        else:
            from field_test import rescore_field_test, run_field_test
        if args.rescore:
            if args.confirm_live_aws_action:
                parser.error("--rescore cannot be combined with --confirm-live-aws-action")
            status, path = rescore_field_test(args.rescore, region=args.region)
        else:
            status, path = run_field_test(confirm=args.confirm_live_aws_action,
                                          region=args.region, seed=args.seed)
    elif args.mode == "live-s3":
        status, path = run_live_s3(confirm=args.confirm_live_aws_action, case=args.case, region=args.region, bucket=args.bucket)
    else:
        status, path = run_live(confirm=args.confirm_live_aws_action)
    if args.mode == "field-test":
        totals = json.loads(Path(path).read_text()).get("correctness_totals", {})
        print(f"{status}: {path}; correctness_totals={json.dumps(totals, sort_keys=True)}")
    else:
        print(f"{status}: {path}")
    return 0 if status == "passed" or (args.mode in {"field-test", "binding-probe"} and status == "completed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
