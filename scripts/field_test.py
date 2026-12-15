"""Implementation of release_harness field-test; no standalone entry point.

Only the owner-invoked harness opts into AWS. Truth is a request-ID join to
CloudTrail, independent of investigator results. All boundaries are injectable.
"""
from __future__ import annotations

import copy
import hashlib
import json
import random
import re
import subprocess
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import quote, urlsplit

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

if __package__:
    from scripts import release_harness as harness
else:
    import release_harness as harness

from vautyn.auth import INVESTIGATOR_EVENT_ROUTE_KEY, INVESTIGATOR_SESSION_ROUTE_KEY
from vautyn.bucket_policy import bucket_policy_sha256, validate_bucket_name
from vautyn.iam_simulation import simulation_decision
from vautyn.policy import iam_policy_arn
from vautyn.sdk import Session
from vautyn.spans import validate_span_id
from vautyn.transport import CollectorTransport

SCENARIOS = harness.ROOT / "tests/scenarios/field-v1.json"
FROZEN_SHA256 = "ae5345cb753ff980f2ca615a14c7d2fb6589254fe8de2d42250bfbccbc3eefd2"
READONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"
NO_RETRIES = Config(retries={"mode": "standard", "total_max_attempts": 1},
                    connect_timeout=5, read_timeout=10)
MAX_PAGES = 100


def load_scenarios(path: Path = SCENARIOS) -> dict[str, Any]:
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != FROZEN_SHA256:
        raise harness.PreconditionError("field-v1 frozen digest mismatch")
    if path.with_suffix(".sha256").read_text().split()[0] != FROZEN_SHA256:
        raise harness.PreconditionError("field-v1 digest record mismatch")
    return json.loads(content)


def instant(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("timestamp must include an offset")
    return result.astimezone(timezone.utc)


def valid_span(value: Any) -> bool:
    try:
        validate_span_id(value)
        return True
    except (ValueError, TypeError):
        return False


@dataclass(frozen=True)
class FieldConfig:
    region: str
    account: str
    bucket: str
    role_arn: str
    collector_url: str
    investigator_url: str
    target_role: str
    target_arn: str
    policy_a: str
    policy_b: str


def configuration(region: str, account: str, output: Callable[[str], str]) -> FieldConfig:
    base = harness._s3_config(case="success", region=region, bucket=None,
                              output=output, environment={})
    if not re.fullmatch(r"vautyn-s3-acceptance-[0-9a-f]{8}", base.bucket):
        raise harness.PreconditionError("field bucket must be the deployed disposable acceptance target")
    target = output("attribution_target_role_name")
    target_arn = output("attribution_target_role_arn")
    a, b = output("attribution_deny_only_policy_arn"), output("attribution_deny_only_b_policy_arn")
    prefix = f"arn:aws:iam::{account}:"
    if (base.role_arn != prefix + "role/vautyn-agent-role-tf"
            or target != "vautyn-attribution-target-tf"
            or target_arn != prefix + "role/" + target
            or a != prefix + "policy/vautyn-attribution-deny-only"
            or b != prefix + "policy/vautyn-attribution-deny-only-b"):
        raise harness.PreconditionError("field IAM targets differ from the deployed fixed targets")
    investigator = output("investigator_api_url")
    parts = urlsplit(investigator)
    if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment):
        raise harness.PreconditionError("Investigator URL is invalid")
    return FieldConfig(region, account, base.bucket, base.role_arn, base.collector_url,
                       investigator, target, target_arn, a, b)


def arguments(config: FieldConfig, action: str, symbol: str) -> dict[str, Any]:
    if action == "iam:AttachRolePolicy":
        policies = {"A": config.policy_a, "B": config.policy_b, READONLY: READONLY}
        return {"RoleName": config.target_role, "PolicyArn": policies[symbol]}
    if action != "s3:PutBucketPolicy":
        raise harness.PreconditionError("unsupported field action")
    sid = {"P1": "DenyInsecureTransport", "P2": "DenyInsecureTransportB",
           "P3": "DenyInsecureTransportC", "P4": "DenyInsecureTransportD",
           "PX": "DenyInsecureTransportX"}[symbol]
    policy = harness.s3_test_policy(config.bucket)
    policy["Statement"][0]["Sid"] = sid
    return {"Bucket": config.bucket, "Policy": json.dumps(policy)}


def session_policy(config: FieldConfig, denied: bool) -> str:
    statements = [
        {"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": "*"},
        {"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": config.target_arn,
         "Condition": {"ArnEquals": {"iam:PolicyARN": [config.policy_a, config.policy_b, READONLY]}}},
        {"Effect": "Allow", "Action": "s3:PutBucketPolicy", "Resource": f"arn:aws:s3:::{config.bucket}"},
    ]
    if denied:
        statements.append({"Effect": "Deny", "Action": "s3:PutBucketPolicy",
                           "Resource": f"arn:aws:s3:::{config.bucket}"})
    # F5-IAM's session permits ReadOnlyAccess; the agent identity must deny it.
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


class AwsReadRuntime:
    """Recollection exposes only CloudTrail and worker-log reads."""
    def __init__(self, config: FieldConfig, *, operator=None):
        import boto3
        if operator is None:
            operator = boto3.Session(region_name=config.region)
        self.logs = operator.client("logs", config=NO_RETRIES)
        self.trails = {region: operator.client("cloudtrail", region_name=region, config=NO_RETRIES)
                       for region in {"us-east-1", config.region}}
        self._last_lookup: dict[str, float] = {}

    def cloudtrail(self, region: str, **kwargs: Any) -> Mapping[str, Any]:
        # LookupEvents is limited per account/region; all calls share this limiter.
        delay = self._last_lookup.get(region, 0) + 0.55 - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        self._last_lookup[region] = time.monotonic()
        return self.trails[region].lookup_events(**kwargs)

    def worker_logs(self, event_id: str, start: datetime, end: datetime,
                    *, deadline: float | None = None) -> tuple[list[dict[str, Any]], bool]:
        found, tokens = [], set()
        kwargs = {"logGroupName": "/aws/lambda/vautyn-correlation-worker",
                  "startTime": int(start.timestamp() * 1000), "endTime": int(end.timestamp() * 1000),
                  "filterPattern": f'{{ $.cloudtrail_event_id = "{event_id}" }}'}
        for _ in range(MAX_PAGES):
            if deadline is not None and time.monotonic() >= deadline:
                return found, False
            response = self.logs.filter_log_events(**kwargs)
            for item in response.get("events", []):
                try:
                    message = json.loads(item["message"])
                    if not isinstance(message, dict):
                        continue
                    if message.get("cloudtrail_event_id") != event_id:
                        continue
                    # Retain only F7/F9 diagnostics, never raw log bodies.
                    found.append({"timestamp": datetime.fromtimestamp(item["timestamp"] / 1000, timezone.utc).isoformat(),
                                  **{k: message.get(k) for k in ("category", "processing_state", "retry_reason", "receive_count",
                                              "attribution_state", "attribution_reason", "message_completed")}})
                except (ValueError, TypeError, KeyError):
                    continue
            token = response.get("nextToken")
            if not token:
                return found, True
            if token in tokens:
                return found, False
            tokens.add(token)
            kwargs["nextToken"] = token
        return found, False


class AwsRuntime(AwsReadRuntime):
    def __init__(self, config: FieldConfig):
        import boto3
        self.config = config
        self.operator = boto3.Session(region_name=config.region)
        super().__init__(config, operator=self.operator)
        self.sts = self.operator.client("sts", config=NO_RETRIES)
        self.operator_s3 = self.operator.client("s3", config=NO_RETRIES)

    def preflight(self) -> None:
        config = self.config
        caller = self.sts.get_caller_identity()
        if caller.get("Account") != config.account or not caller.get("Arn", "").startswith(
                f"arn:aws:iam::{config.account}:user/"):
            raise harness.PreconditionError("F9 requires operator IAM-user credentials without SourceIdentity")
        iam = self.operator.client("iam", config=NO_RETRIES)
        for policy in (config.policy_a, config.policy_b):
            metadata = iam.get_policy(PolicyArn=policy)["Policy"]
            document = iam.get_policy_version(PolicyArn=policy, VersionId=metadata["DefaultVersionId"])["PolicyVersion"]["Document"]
            if isinstance(document, str):
                from urllib.parse import unquote
                document = json.loads(unquote(document))
            statements = document.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]
            if not statements or any(s.get("Effect") != "Deny" for s in statements):
                raise harness.PreconditionError("IAM test policies must remain deny-only")
        for policy, expected in ((config.policy_a, "allowed"), (config.policy_b, "allowed"), (READONLY, "implicitDeny")):
            reply = iam.simulate_principal_policy(
                PolicySourceArn=config.role_arn, ActionNames=["iam:AttachRolePolicy"],
                ResourceArns=[config.target_arn], ContextEntries=[{
                    "ContextKeyName": "iam:PolicyARN", "ContextKeyValues": [policy], "ContextKeyType": "string"}])
            if simulation_decision(reply, config.target_arn) != expected:
                raise harness.PreconditionError("IAM allow/deny preconditions differ from field-v1")

    def prepare(self, session_id: str, denied: bool) -> dict[str, Any]:
        import boto3
        config = self.config
        response = self.sts.assume_role(RoleArn=config.role_arn, RoleSessionName=session_id,
                                        SourceIdentity=session_id, Policy=session_policy(config, denied))
        if response.get("SourceIdentity") != session_id:
            raise harness.PreconditionError("STS SourceIdentity was not confirmed")
        keys = response["Credentials"]
        session = boto3.Session(aws_access_key_id=keys["AccessKeyId"],
                                aws_secret_access_key=keys["SecretAccessKey"],
                                aws_session_token=keys["SessionToken"], region_name=config.region)
        def credentials():
            frozen = session.get_credentials().get_frozen_credentials()
            return {"AccessKeyId": frozen.access_key, "SecretAccessKey": frozen.secret_key,
                    "SessionToken": frozen.token}
        return {"iam": session.client("iam", config=NO_RETRIES),
                "s3": session.client("s3", config=NO_RETRIES),
                "collector": CollectorTransport(collector_url=config.collector_url,
                                                  region=config.region, credentials=credentials)}

    def deliver(self, binding: dict[str, Any], call: Any) -> Any:
        return binding["collector"].send(call)

    def mutate(self, binding: dict[str, Any] | None, action: str, actual: dict[str, Any]) -> Mapping[str, Any]:
        if action == "iam:AttachRolePolicy":
            return binding["iam"].attach_role_policy(**actual)
        return (binding["s3"] if binding else self.operator_s3).put_bucket_policy(**actual)



class Execution:
    def __init__(self, spec: dict[str, Any], config: FieldConfig, journal: Any, runtime: Any,
                 *, monotonic=time.monotonic, sleep=time.sleep, now=harness.utc_now):
        self.spec, self.config, self.journal, self.runtime = spec, config, journal, runtime
        self.monotonic, self.sleep, self.now = monotonic, sleep, now
        self.lock = threading.RLock()
        self.attempted: set[str] = set()
        self.sessions: dict[str, Any] = {}
        self.bindings: dict[str, Any] = {}
        self.last_dispatch = None
        self.errors: list[dict[str, Any]] = []
        self.records = {c["call_id"]: {"call_id": c["call_id"], "scenario": s["id"],
            "session_alias": c["session"], "session_id": None, "span_id": None,
            "truth_span": None, "declared": None, "actual": arguments(config, c["action"], c["actual"]),
            "action": c["action"], "telemetry": c["telemetry"], "execution": "not_started",
            "request_id": None, "error_code": None, "timings": {}, "collector": {}}
            for s in spec["scenarios"] for c in s["calls"]}
        journal.update(calls=list(self.records.values()))

    def save(self):
        with self.lock:
            self.journal.update(calls=list(self.records.values()))

    def failure(self, stage, exc, call=None):
        error = {"stage": stage, "message": harness.sanitize_output(str(exc), self.journal.secret_values),
                 "error_type": type(exc).__name__}
        if call:
            error["call_id"] = call["call_id"]
            self.records[call["call_id"]].setdefault("errors", []).append(error)
        self.errors.append(error)
        self.journal.update(run_errors=self.errors, calls=list(self.records.values()))
        self.journal.output(f"field-test error: {stage}: {error['message']}")

    def wait_until(self, target: float):
        while (remaining := target - self.monotonic()) > 0:
            self.sleep(min(remaining, 30))

    def prepare(self):
        # Assume every session before the timed calls; F4 clients are independent.
        for scenario in self.spec["scenarios"]:
            for call in scenario["calls"]:
                alias = call["session"]
                if alias is not None and alias not in self.sessions:
                    session = Session(clock=lambda: instant(self.now()))
                    self.sessions[alias] = session
                    self.bindings[alias] = self.runtime.prepare(session.session_id, call["call_id"] == "F5-S3")
                if alias:
                    self.records[call["call_id"]]["session_id"] = self.sessions[alias].session_id
        self.save()

    def capture(self, call):
        record = self.records[call["call_id"]]
        if call["telemetry"] == "none":
            return None
        declared = arguments(self.config, call["action"], call["declared"])
        span = self.sessions[call["session"]].start_tool_call(
            tool_name="aws_iam_attach_policy" if call["action"].startswith("iam:") else "aws_s3_put_bucket_policy",
            arguments=declared, instruction=f"Frozen field-v1 call {call['call_id']}")
        record.update(span_id=span.span_id, declared=dict(span.arguments))
        record["timings"]["tool_call_time"] = span.tool_call_time
        self.save()
        return span

    def deliver(self, call, span):
        record = self.records[call["call_id"]]
        record["timings"]["collector_post_start"] = self.now()
        self.save()
        record["truth_span"] = span.span_id  # The exact span sent, even if delivery is uncertain.
        record["collector"] = {"outcome": "uncertain", "status_code": None}
        try:
            delivery = self.runtime.deliver(self.bindings[call["session"]], span)
            record["collector"] = {"outcome": delivery.outcome, "status_code": delivery.status_code}
            if delivery.outcome != "accepted" or delivery.status_code != 201:
                raise harness.PreconditionError("field telemetry did not receive a fresh collector receipt")
            record["timings"]["collector_accepted"] = self.now()
            return True
        except Exception as exc:
            record["telemetry_failed"] = True
            if call["telemetry"] == "before":
                record["execution"] = "telemetry_failed"
            self.failure(f"telemetry_{call['telemetry']}", exc, call)
            return False
        finally:
            record["timings"]["collector_response"] = self.now()
            if call["telemetry"] == "late_60s":
                record["timings"]["late_delivery"] = self.now()
            self.save()
            self.journal.output(f"field-test telemetry {call['call_id']}: {record['collector']['outcome']}")

    def dispatch(self, call, barrier=None):
        record = self.records[call["call_id"]]
        if barrier:
            barrier.wait(timeout=30)
        with self.lock:
            if call["call_id"] in self.attempted or len(self.attempted) >= self.spec["safety"]["max_mutating_aws_calls"]:
                raise harness.PreconditionError("field action budget or no-rerun guard violated")
            self.attempted.add(call["call_id"])
            started = self.monotonic()
            self.last_dispatch = max(self.last_dispatch or started, started)
            record["execution"] = "possibly_executed"
            record["timings"]["aws_dispatch"] = self.now()
            record["dispatch_monotonic"] = started
            self.journal.update(live_action="possibly_executed", calls=list(self.records.values()))
        response, outcome, error_code = {}, "uncertain_execution", None
        try:
            response = self.runtime.mutate(self.bindings.get(call["session"]), call["action"], record["actual"])
            outcome = "executed"
        except ClientError as exc:
            response = exc.response
            code = response.get("Error", {}).get("Code")
            error_code = code if isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", code) else "unusable_error_code"
            outcome = "executed"
        except (BotoCoreError, OSError):
            pass
        finally:
            with self.lock:
                record.update(execution=outcome, error_code=error_code)
                record["timings"]["aws_response"] = self.now()
                request = response.get("ResponseMetadata", {}).get("RequestId")
                if isinstance(request, str) and re.fullmatch(r"[A-Za-z0-9-]{1,128}", request):
                    record["request_id"] = request
                self.save()
                self.journal.output(f"field-test dispatch {call['call_id']}: {outcome}; attempted={len(self.attempted)}")
        return started

    def run(self):
        self.journal.output("field-test: preparing sessions")
        self.prepare()
        for scenario in self.spec["scenarios"]:
            self.journal.output(f"field-test scenario: {scenario['id']}")
            calls = scenario["calls"]
            if scenario["id"] == "F4":
                ready = []
                for call in calls:
                    try:
                        if self.deliver(call, self.capture(call)):
                            ready.append(call)
                    except Exception as exc:
                        if not self.attempted:
                            raise
                        self.failure("telemetry_before", exc, call)
                if not ready:
                    continue
                calls = ready
                barrier = threading.Barrier(len(calls))
                with ThreadPoolExecutor(max_workers=len(calls)) as pool:
                    futures = [pool.submit(self.dispatch, call, barrier) for call in calls]
                    for call, future in zip(calls, futures):
                        try:
                            future.result()
                        except Exception as exc:
                            if not self.attempted:
                                raise
                            self.failure("aws_dispatch", exc, call)
                calls = [c for c in calls if "dispatch_monotonic" in self.records[c["call_id"]]]
                if not calls:
                    continue
                origin = min(self.records[c["call_id"]]["dispatch_monotonic"] for c in calls)
                for call in calls:
                    record = self.records[call["call_id"]]
                    record["timings"].update(scheduled_offset_s=0,
                        dispatch_offset_s=record["dispatch_monotonic"] - origin)
                self.save()
                continue
            origin = None
            for call in calls:
                stage = "telemetry_capture"
                try:
                    target = origin + call["offset_s"] if origin is not None else None
                    if target is not None:
                        # Capture close to dispatch; leave one second for collector acceptance.
                        self.wait_until(target - 1)
                    span = self.capture(call)
                    if call["telemetry"] == "before" and not self.deliver(call, span):
                        origin = origin if origin is not None else self.monotonic()
                        continue
                    stage = "aws_dispatch"
                    if target is not None:
                        self.wait_until(target)
                    started = self.dispatch(call)
                    origin = origin if origin is not None else started
                    self.records[call["call_id"]]["timings"]["dispatch_offset_s"] = started - origin
                    self.records[call["call_id"]]["timings"]["scheduled_offset_s"] = call["offset_s"]
                    stage = "telemetry_late_60s"
                    if call["telemetry"] == "late_60s":
                        self.wait_until(started + 60)
                        self.deliver(call, span)
                    self.save()
                except Exception as exc:
                    if not self.attempted:
                        raise
                    self.failure(stage, exc, call)
                    if origin is None:
                        origin = self.records[call["call_id"]].get("dispatch_monotonic", self.monotonic())


def lookup_truth(runtime: Any, records: list[dict[str, Any]], config: FieldConfig,
                 start: datetime, end: datetime, *, deadline: float | None = None,
                 monotonic=time.monotonic) -> dict[str, dict[str, Any]]:
    """Paginate fully before accepting a unique requestID/eventID join."""
    joined = {}
    for action, region, source in (("iam:AttachRolePolicy", "us-east-1", "iam.amazonaws.com"),
                                   ("s3:PutBucketPolicy", config.region, "s3.amazonaws.com")):
        wanted = {r["request_id"] for r in records if r["action"] == action and r["request_id"]}
        if not wanted:
            continue
        by_request: dict[str, dict[str, dict[str, Any]]] = {}
        tokens, complete = set(), False
        kwargs = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": action.split(":")[1]}],
                  "StartTime": start, "EndTime": end, "MaxResults": 50}
        for _ in range(MAX_PAGES):
            if deadline is not None and monotonic() >= deadline:
                break
            response = runtime.cloudtrail(region, **kwargs)
            for item in response.get("Events", []):
                try:
                    detail = json.loads(item["CloudTrailEvent"])
                    request = detail.get("requestID")
                    if (request not in wanted or detail.get("eventSource") != source
                            or detail.get("eventName") != action.split(":")[1]
                            or detail.get("recipientAccountId") != config.account):
                        continue
                    event_id = detail["eventID"]
                    if (not re.fullmatch(r"[A-Za-z0-9_+=,.@-]{1,128}", event_id)
                            or item.get("EventId") != event_id
                            or not start <= instant(detail["eventTime"]) <= end):
                        raise harness.HarnessError("CloudTrail join identity is malformed")
                    events = by_request.setdefault(request, {})
                    if event_id in events and events[event_id] != detail:
                        raise harness.HarnessError("CloudTrail duplicate event has contradictory evidence")
                    events[event_id] = detail
                except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                    raise harness.HarnessError("CloudTrail lookup is incomplete or malformed") from exc
            token = response.get("NextToken")
            if not token:
                complete = True
                break
            if token in tokens:
                break
            tokens.add(token)
            kwargs["NextToken"] = token
        if complete:
            for request, events in by_request.items():
                if len(events) == 1:
                    joined[request] = next(iter(events.values()))
    return joined


def evidence_check(detail: dict[str, Any]) -> dict[str, bool]:
    parameters = detail.get("requestParameters") or {}
    if not isinstance(parameters, dict):
        return {"resource": False, "policy": False}
    if detail["eventSource"] == "iam.amazonaws.com":
        role = parameters.get("roleName")
        return {"resource": isinstance(role, str) and bool(re.fullmatch(r"[A-Za-z0-9_+=,.@-]{1,64}", role)),
                "policy": iam_policy_arn(parameters.get("policyArn")) is not None}
    resource = False
    try:
        validate_bucket_name(parameters.get("bucketName"))
        resource = True
    except (TypeError, ValueError):
        pass
    try:
        bucket_policy_sha256(parameters.get("bucketPolicy"))
        policy = True
    except (TypeError, ValueError):
        policy = False
    return {"resource": resource, "policy": policy}


def observed_result(get: Callable, detail: dict[str, Any], account: str, *,
                    deadline: float | None = None, monotonic=time.monotonic) -> dict[str, Any] | None:
    """Read by independently established eventID, including no-span sessions."""
    event_id = detail["eventID"]
    event_path = INVESTIGATOR_EVENT_ROUTE_KEY.split(" ", 1)[1].replace("{event_id}", quote(event_id, safe=""))
    code, payload = get(event_path)
    if code == 404:
        return None
    if code != 200 or not isinstance(payload, dict):
        raise harness.HarnessError("event lookup is malformed")
    if payload.get("aws_account") != account or payload.get("event_id") != event_id:
        raise harness.WrongResult("event lookup identity mismatch")
    findings = payload.get("policy_findings", {})
    if findings.get("status") != "stored" or not findings.get("findings"):
        return None
    policies = []
    for finding in findings["findings"]:
        observation = finding.get("aws_observation", {})
        if observation.get("account") != account or observation.get("event_id") != event_id:
            raise harness.WrongResult("policy finding identity mismatch")
        policies.append(f"{finding.get('outcome')}/{finding.get('reason')}")
    policies = sorted(set(policies))
    policy = policies[0] if len(policies) == 1 else policies
    link = payload.get("session_link", {})
    source = detail.get("userIdentity", {}).get("sessionContext", {}).get("sourceIdentity")
    if source is None:
        if link.get("status") != "no_session_identity_recorded":
            return None
        return {"status": "attribution_unknown", "matched_span_id": None,
                "reason": "worker_evidence_unavailable", "policy": policy, "candidate_rejection": [],
                "error_code": detail.get("errorCode"), "event_lookup": "finding stored; session_link no_session_identity_recorded"}
    if link.get("status") != "linked":
        return None
    if link.get("session_id") != source or not re.fullmatch(r"[A-Za-z0-9_+=,.@-]{2,64}", source):
        raise harness.WrongResult("event session link contradicts CloudTrail")
    session_path = INVESTIGATOR_SESSION_ROUTE_KEY.split(" ", 1)[1].replace("{session_id}", quote(source, safe=""))
    path = session_path + "?limit=100"
    tokens = set()
    found = None
    for _ in range(MAX_PAGES):
        if deadline is not None and monotonic() >= deadline:
            return None
        code, page = get(path)
        if code == 404:
            return None
        if (code != 200 or not isinstance(page, dict) or page.get("aws_account") != account
                or page.get("session_id") != source or page.get("truncated_scan") is not False
                or not isinstance(page.get("items"), list)):
            raise harness.HarnessError("session lookup is incomplete or malformed")
        for item in page["items"]:
            if item.get("kind") != "correlation" or item.get("event_id") != event_id:
                continue
            if item.get("session_id") != source or found is not None:
                raise harness.WrongResult("session correlation identity is contradictory")
            attribution = item.get("attribution", {})
            status, matched = attribution.get("status"), attribution.get("matched_span_id")
            if (attribution.get("terminal") is not True or status not in {"match", "ambiguous", "no_match"}
                    or (status == "match" and not valid_span(matched))
                    or (status != "match" and matched is not None)):
                raise harness.HarnessError("terminal attribution is malformed")
            candidates = attribution.get("candidates")
            if not isinstance(candidates, list):
                raise harness.HarnessError("terminal candidates are malformed")
            aws = item.get("aws_observation", {})
            if aws.get("event_id") != event_id:
                raise harness.WrongResult("correlation AWS identity mismatch")
            found = {"status": status, "matched_span_id": matched,
                     "reason": attribution.get("finalization_reason"), "policy": policy,
                     "candidate_rejection": sorted({c["eligibility_reason"] for c in candidates if c.get("eligibility_reason")}),
                     "candidate_span_ids": [c.get("span_id") for c in candidates],
                     "error_code": aws.get("error_code"), "correlated_at": attribution.get("correlated_at"),
                     "first_received_at": item.get("retry_clock", {}).get("first_received_at"),
                     "receive_count": item.get("receive_count", {}).get("value")}
        cursor = page.get("next_cursor")
        if not cursor:
            return found
        if not isinstance(cursor, str) or cursor in tokens:
            raise harness.HarnessError("session pagination did not complete")
        tokens.add(cursor)
        path = session_path + f"?limit=100&cursor={quote(cursor, safe='')}"
    raise harness.HarnessError("session pagination budget exceeded")


def retry_evidence(logs: list[dict[str, Any]], accepted: str | None, complete: bool) -> str:
    if accepted is None:
        return "retry_unknown"
    accepted_at = instant(accepted)
    for entry in logs:
        if (entry.get("processing_state") == "retry" and entry.get("retry_reason") == "no_candidates"
                and instant(entry["timestamp"]) < accepted_at):
            return "retry_exercised"
    # receive_count=1 on an observed log identifies a first attempt, rather than
    # inferring one from the final record's approximate SQS diagnostics.
    if complete and any(str(e.get("receive_count")) == "1"
                        and e.get("processing_state") in {"retry", "finalized"}
                        and instant(e["timestamp"]) >= accepted_at for e in logs):
        return "retry_not_exercised"
    return "retry_unknown"


def identity_evidence(logs: list[dict[str, Any]]) -> dict[str, Any]:
    """An event finding proves storage, not that the SQS message was acknowledged."""
    relevant = []
    for entry in logs:
        if (entry.get("category") == "attribution_skipped"
                and entry.get("attribution_state") == "skipped"
                and entry.get("attribution_reason") == "source_identity_absent"
                and entry.get("message_completed") is True):
            relevant.append((instant(entry["timestamp"]), "attribution_skipped", "source_identity_absent"))
        elif entry.get("category") == "missing_source_identity" and entry.get("message_completed") is False:
            relevant.append((instant(entry["timestamp"]), "attribution_retry", "missing_source_identity"))
    if not relevant:
        return {"status": "attribution_unknown", "reason": "worker_evidence_unavailable"}
    _, status, reason = max(relevant, key=lambda row: (row[0], row[1] == "attribution_retry"))
    return {"status": status, "reason": reason}


def expected_branch(call: dict[str, Any], evidence: dict[str, bool]) -> dict[str, Any]:
    expected = call["expected"]
    if "conditional_on" not in expected:
        return expected
    if call["call_id"].startswith("F4-"):
        branch = "if_evidence_complete" if all(evidence.values()) else "if_evidence_incomplete"
    elif not evidence["resource"]:
        branch = "if_requestParameters_null_or_role_missing"
    elif not evidence["policy"]:
        branch = "if_role_present_policy_missing"
    else:
        branch = "if_roleName_and_usable_policyArn_present"
    return expected[branch]


def precondition_met(call: dict[str, Any], records: dict[str, Any], result: dict[str, Any], detail: dict[str, Any]) -> bool:
    if "precondition" not in call["expected"]:
        return True
    cid = call["call_id"]
    event_time = instant(detail["eventTime"])
    def in_window(other):
        delta = (instant(records[other]["timings"]["tool_call_time"]) - event_time).total_seconds()
        return -905 <= delta <= 5
    if cid == "F3-1":
        return (instant(records["F3-2"]["timings"]["tool_call_time"]) - event_time).total_seconds() > 5
    if cid in {"F3-2", "F3b-2"}:
        first = cid.replace("-2", "-1")
        visible = result.get("candidate_span_ids", [])
        fits = all(in_window(c) and records[c]["span_id"] in visible for c in (first, cid))
        if cid == "F3b-2":
            fits = fits and (instant(records[cid]["timings"]["tool_call_time"])
                            - instant(records[first]["cloudtrail"]["eventTime"])).total_seconds() > 5
        return fits
    if cid == "F6b-2":
        return in_window("F6b-1")
    raise harness.HarnessError("unknown frozen timing precondition")


def score_call(call: dict[str, Any], record: dict[str, Any], records: dict[str, Any]) -> dict[str, Any]:
    result, detail, truth = record.get("observed"), record.get("cloudtrail"), record["truth_span"]
    if not result or not detail:
        return {"correctness": "unresolved", "prediction_agreement": {},
                "unresolved_reason": "ground_truth_unresolved" if not detail else "terminal_result_unavailable"}
    status, matched = result["status"], result.get("matched_span_id")
    if status == "attribution_unknown":
        return {"correctness": "unresolved", "prediction_agreement": {},
                "unresolved_reason": "worker_evidence_unavailable"}
    if status == "match":
        if not valid_span(matched):
            return {"correctness": "unresolved", "prediction_agreement": {}, "unresolved_reason": "malformed_match"}
        correctness = "correct_match" if valid_span(truth) and matched == truth else "confident_wrong"
    elif status in {"no_match", "ambiguous", "attribution_skipped"}:
        correctness = "abstained_truth_exists" if truth is not None else "abstained_truth_null"
    else:
        correctness = "unresolved"
    evidence = evidence_check(detail)
    expected = expected_branch(call, evidence)
    try:
        timing_ok = precondition_met(call, records, result, detail)
    except (KeyError, ValueError, TypeError):
        timing_ok = False
    agreement = {}
    expected_matched = expected.get("matched")
    if expected_matched == "own":
        expected_matched = truth
    elif isinstance(expected_matched, str):
        expected_matched = records[expected_matched]["span_id"]
    expected_values = {"status": expected["status"], "matched_span_id": expected_matched,
                       "reason": expected["reason"], "policy": expected["policy"]}
    if "error_code" in expected:
        expected_values["error_code"] = expected["error_code"]
    if "candidate_rejection" in expected:
        rejection = expected["candidate_rejection"]
        if rejection.startswith("event_resource_unavailable or"):
            rejection = "event_resource_unavailable" if not evidence["resource"] else "event_policy_unavailable"
        expected_values["candidate_rejection"] = [rejection]
    if str(expected_values.get("error_code")).startswith("as recorded"):
        expected_values["error_code"] = detail.get("errorCode")
    for field, value in expected_values.items():
        agreement[field] = ("precondition_not_met" if not timing_ok and field in {
            "status", "matched_span_id", "reason", "candidate_rejection"} else
            "agree" if result.get(field) == value else "disagree")
    # Also verify the independent AWS error against the actual call response.
    agreement["aws_error_code"] = "agree" if detail.get("errorCode") == record["error_code"] else "disagree"
    if "event_lookup" in expected:
        agreement["event_lookup"] = "agree" if result.get("event_lookup") == expected["event_lookup"] else "disagree"
    outcome = {"correctness": correctness, "prediction_agreement": agreement,
               "aws_evidence_check": evidence, "expected": expected, "timing_precondition_met": timing_ok,
               "abstention_kind": expected.get("abstention_kind"),
               "predicted_confident_wrong": expected.get("expected_correctness") == "confident_wrong"
                   and timing_ok and matched == expected_matched}
    if correctness == "unresolved":
        outcome["unresolved_reason"] = ("worker_retrying_without_source_identity" if status == "attribution_retry"
                                        else "worker_evidence_unavailable")
        outcome["abstention_kind"] = None
    if correctness.startswith("abstained") and expected.get("expected_correctness") != correctness:
        outcome["abstention_kind"] = None  # Do not label an unforeseen miss desirable.
    return outcome


def f10_selection(records: list[dict[str, Any]], seed: int) -> dict[str, Any]:
    rng = random.Random(seed)
    groups = {"clean_match": [], "ambiguous_by_evidence": [], "no_span_or_contradictory": [], "denied": []}
    for record in records:
        if record.get("score", {}).get("correctness") == "unresolved" or not record.get("cloudtrail"):
            continue
        cid = record["call_id"]
        if record["cloudtrail"].get("errorCode") == "AccessDenied":
            group = "denied"
        elif cid in {"F3-2", "F3b-2"} and record["score"].get("timing_precondition_met"):
            group = "ambiguous_by_evidence"
        elif record["truth_span"] is None or cid.startswith("F8-"):
            group = "no_span_or_contradictory"
        elif record["score"]["correctness"] == "correct_match":
            group = "clean_match"
        else:
            continue
        groups[group].append(record)
    selected = []
    for group, per_arm in (("clean_match", 2), ("ambiguous_by_evidence", 1), ("no_span_or_contradictory", 1), ("denied", 1)):
        pool = sorted(groups[group], key=lambda r: r["call_id"])
        if len(pool) < 2 * per_arm:
            return {"status": "unavailable", "reason": f"insufficient_{group}", "seed": seed, "events": []}
        rng.shuffle(pool)
        for i, record in enumerate(pool[:2 * per_arm]):
            selected.append({"arm": "A_without_vautyn" if i % 2 == 0 else "B_with_vautyn",
                             "stratum": group, "event_id": record["cloudtrail"]["eventID"]})
    # Alternation within every stratum preserves the same mix in both arms.
    return {"status": "ready", "seed": seed, "events": [dict(e, order=i + 1,
            seconds_to_answer=None, answer=None, correct=None, notes=None) for i, e in enumerate(selected)]}


def collect(execution: Execution, investigator: Any, deadline: float) -> None:
    records, runtime, config = execution.records, execution.runtime, execution.config
    dispatched = [r for r in records.values() if r["timings"].get("aws_dispatch")]
    if not dispatched:
        return
    start = min(instant(r["timings"]["aws_dispatch"]) for r in dispatched) - timedelta(seconds=5)
    while execution.monotonic() < deadline:
        end = instant(execution.now())
        try:
            truth = lookup_truth(runtime, list(records.values()), config, start, end,
                                 deadline=deadline, monotonic=execution.monotonic)
        except (BotoCoreError, ClientError, harness.HarnessError):
            truth = {}
        # Never establish truth from the investigator's matched span or event ID.
        for record in records.values():
            detail = truth.get(record["request_id"])
            if detail:
                # Whitelist the audit fields needed for scoring; omit credentials,
                # error bodies, user agents and arbitrary URLs from AWS responses.
                parameters = detail.get("requestParameters")
                parameters = {k: parameters[k] for k in ("roleName", "policyArn", "bucketName", "bucketPolicy")
                              if k in parameters} if isinstance(parameters, dict) else None
                record["cloudtrail"] = {k: detail.get(k) for k in
                    ("eventID", "eventName", "eventSource", "eventTime", "recipientAccountId", "errorCode")}
                record["cloudtrail"]["requestParameters"] = parameters
                record["cloudtrail"]["userIdentity"] = {"sessionContext": {
                    "sourceIdentity": detail.get("userIdentity", {}).get("sessionContext", {}).get("sourceIdentity")}}
                record["timings"]["cloudtrail_event_time"] = detail["eventTime"]
            if record.get("cloudtrail") and not record.get("observed"):
                try:
                    if execution.monotonic() < deadline:
                        record["observed"] = observed_result(investigator.get, record["cloudtrail"], config.account,
                                                            deadline=deadline, monotonic=execution.monotonic)
                except (harness.HarnessError, ValueError, TypeError, KeyError) as exc:
                    record["result_read_error"] = type(exc).__name__
            if record.get("observed"):
                record["timings"].update({key: record["observed"].get(key) for key in
                                          ("first_received_at", "correlated_at", "receive_count")})
                correlated = record["observed"].get("correlated_at")
                if correlated:
                    record["latency_seconds"] = (instant(correlated) - instant(record["cloudtrail"]["eventTime"])).total_seconds()
        f7 = records["F7-1"]
        if f7.get("cloudtrail"):
            try:
                logs, complete = runtime.worker_logs(f7["cloudtrail"]["eventID"], start, end, deadline=deadline)
                f7["worker_attempts"] = logs
                f7["retry_evidence"] = retry_evidence(logs, f7["timings"].get("collector_accepted"), complete)
            except (BotoCoreError, ClientError, ValueError, TypeError, KeyError):
                f7["retry_evidence"] = "retry_unknown"
        f9 = records["F9-1"]
        if f9.get("cloudtrail") and f9.get("observed"):
            try:
                logs, complete = runtime.worker_logs(f9["cloudtrail"]["eventID"], start, end, deadline=deadline)
                f9["worker_attempts"] = logs
                f9["worker_history_complete"] = complete
                f9["observed"].update(identity_evidence(logs))
            except (BotoCoreError, ClientError, ValueError, TypeError, KeyError):
                f9["observed"].update(status="attribution_unknown", reason="worker_evidence_unavailable")
        execution.save()
        execution.journal.output(f"field-test collection: joined={sum(bool(r.get('cloudtrail')) for r in records.values())}; "
                                 f"observed={sum(bool(r.get('observed')) for r in records.values())}")
        if all(r.get("observed") and r["observed"]["status"] != "attribution_unknown"
               and r.get("cloudtrail") for r in records.values()):
            break
        execution.sleep(min(harness.POLL_SECONDS, max(0, deadline - execution.monotonic())))


def write_private(path: Path, data: Any) -> None:
    import os
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
        stream.write("\n")


def report_measurement(execution, seed):
    journal = execution.journal
    calls = {c["call_id"]: c for s in execution.spec["scenarios"] for c in s["calls"]}
    for cid, record in execution.records.items():
        try:
            record["score"] = score_call(calls[cid], record, execution.records)
        except (ValueError, KeyError, TypeError):
            record["score"] = {"correctness": "unresolved", "prediction_agreement": {},
                               "unresolved_reason": "timing_or_evidence_unavailable"}
    records = list(execution.records.values())
    counts = dict(Counter(r["score"]["correctness"] for r in records))
    prediction_totals = dict(Counter(value for r in records
        for value in r["score"]["prediction_agreement"].values()))
    wrong = [r for r in records if r["score"]["correctness"] == "confident_wrong"]
    f10 = f10_selection(records, seed)
    f10_path = journal.path.with_name(f"field-test-f10-{journal.data['run_id']}.json")
    write_private(f10_path, f10)
    spans_path = journal.path.with_name(f"field-test-spans-{journal.data['run_id']}.json")
    write_private(spans_path, [{k: r[k] for k in ("session_id", "span_id")}
        | {"tool_call_time": r["timings"].get("tool_call_time"), "arguments": r["declared"],
           "tool": "aws_iam_attach_policy" if r["action"].startswith("iam:") else "aws_s3_put_bucket_policy"}
        for r in records if r["truth_span"] is not None])
    answer_key = [{"event_id": r["cloudtrail"]["eventID"], "truth_span": r["truth_span"],
        "uncertainty_acceptable": r["call_id"] in {"F3-2", "F3b-2", "F6b-2", "F8-S3", "F8-IAM"}
            or r["truth_span"] is None or r["score"].get("abstention_kind") == "required_fail_closed"}
        for r in records if r.get("cloudtrail")]
    journal.update(calls=records, correctness_totals=counts, prediction_totals=prediction_totals,
        predicted_confident_wrong=[r["call_id"] for r in wrong if r["score"].get("predicted_confident_wrong")],
        unpredicted_confident_wrong=[r["call_id"] for r in wrong if not r["score"].get("predicted_confident_wrong")],
        f10=f10, f10_participant_file=f10_path.name, f10_answer_key=answer_key,
        baseline_span_export=spans_path.name,
        retained_state={"policy_b": "not detached", "bucket_policy": "last successful policy remains in place"})
    journal.output("field-test scoring complete: 25 calls; F10 files regenerated")
    return counts


class Recollection:
    """Saved calls plus read clients. No session preparation or dispatch API."""
    def __init__(self, spec, config, journal, runtime, records, *, monotonic, sleep, now):
        self.spec, self.config, self.journal, self.runtime = spec, config, journal, runtime
        self.monotonic, self.sleep, self.now = monotonic, sleep, now
        self.records = {r["call_id"]: copy.deepcopy(r) for r in records}
        self.errors = []
        for record in self.records.values():
            for key in ("observed", "cloudtrail", "score", "result_read_error", "latency_seconds",
                        "worker_attempts", "retry_evidence", "worker_history_complete"):
                record.pop(key, None)
            for key in ("first_received_at", "correlated_at", "receive_count", "cloudtrail_event_time"):
                record["timings"].pop(key, None)
        self.save()

    def save(self):
        self.journal.update(calls=list(self.records.values()))


def read_account(region):
    import boto3
    account = boto3.Session(region_name=region).client("sts", config=NO_RETRIES).get_caller_identity()["Account"]
    if not isinstance(account, str) or not re.fullmatch(r"[0-9]{12}", account):
        raise harness.PreconditionError("AWS account was not identified")
    return account


def rescore_field_test(source: Path, *, region="us-east-1", journal_dir=harness.JOURNAL_DIR,
                       account_reader=read_account, output=harness._terraform_output,
                       runtime_factory=AwsReadRuntime, investigator_factory=harness.Investigator,
                       monotonic=time.monotonic, sleep=time.sleep, now=harness.utc_now) -> tuple[str, Path]:
    """Create new artifacts from existing calls using exclusively read boundaries."""
    source = Path(source)
    content = source.read_bytes()
    saved = json.loads(content)
    spec = load_scenarios()
    calls = {c["call_id"]: c for s in spec["scenarios"] for c in s["calls"]}
    records = saved.get("calls")
    if (saved.get("mode") != "field-test" or saved.get("frozen_scenarios_sha256") != FROZEN_SHA256
            or not isinstance(records, list) or len(records) != len(calls)
            or any(not isinstance(r, dict) for r in records)
            or {r.get("call_id") for r in records} != set(calls)):
        raise harness.PreconditionError("rescore requires a field-v1 journal with the original 25 unique calls")
    for record in records:
        call = calls[record["call_id"]]
        if (record.get("action") != call["action"] or record.get("telemetry") != call["telemetry"]
                or record.get("session_alias") != call["session"] or not isinstance(record.get("timings"), dict)
                or any(key not in record for key in ("truth_span", "error_code", "request_id", "session_id",
                                                    "span_id", "declared", "actual", "execution"))):
            raise harness.PreconditionError("rescore call metadata differs from field-v1")
        if record["truth_span"] is not None and not valid_span(record["truth_span"]):
            raise harness.PreconditionError("rescore truth span is malformed")
        if record.get("request_id") is not None and not re.fullmatch(r"[A-Za-z0-9-]{1,128}", record["request_id"]):
            raise harness.PreconditionError("rescore AWS request ID is malformed")
        if record["timings"].get("aws_dispatch"):
            instant(record["timings"]["aws_dispatch"])
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=harness.ROOT, text=True).strip()
    journal = harness.Journal(journal_dir, uuid.uuid4().hex, commit)
    seed = saved["seed"]
    journal.update(mode="field-test", execution_mode="read_only_rescore", frozen_scenarios_sha256=FROZEN_SHA256,
                   seed=seed, rescore_of={"journal": source.name, "sha256": hashlib.sha256(content).hexdigest(),
                   "run_id": saved["run_id"], "git_commit": saved["git_commit"]},
                   original_run_errors=saved.get("run_errors", []), original_started_at=saved.get("started_at"),
                   original_finished_at=saved.get("finished_at"),
                   purpose="read-only recovery of measurement; no AWS calls dispatched")
    journal.output("field-test rescore: loading 25 existing calls; AWS dispatch disabled")
    status, reason, execution, investigator = "unresolved", None, None, None
    try:
        config = configuration(region, account_reader(region), output)
        runtime = runtime_factory(config)
        investigator = investigator_factory(config.account, region, config.investigator_url)
        execution = Recollection(spec, config, journal, runtime, records, monotonic=monotonic, sleep=sleep, now=now)
        journal.update(stage="field_rescore_poll")
        collect(execution, investigator, monotonic() + harness.TIMEOUT_SECONDS)
        journal.update(collection_totals={"joined": sum(bool(r.get("cloudtrail")) for r in execution.records.values()),
                                          "observed": sum(bool(r.get("observed")) for r in execution.records.values())})
        status = "completed"
    except Exception as exc:
        reason = harness.sanitize_output(f"{journal.data.get('stage', 'rescore_initialization')}: {exc}", journal.secret_values)
        journal.output(f"field-test rescore error: {reason}")
    finally:
        try:
            if execution:
                counts = report_measurement(execution, seed)
                if counts.get("unresolved"):
                    status = "unresolved"
        finally:
            if investigator:
                investigator.close()
            journal.output(f"field-test rescore finished: {status}")
            journal.finish(status, reason)
    return status, journal.path


def run_field_test(*, confirm: bool, region: str = "us-east-1", seed: int = 0,
                   journal_dir: Path = harness.JOURNAL_DIR, preflight=harness._aws_preflight,
                   output=harness._terraform_output, runtime_factory=AwsRuntime,
                   investigator_factory=harness.Investigator, monotonic=time.monotonic,
                   sleep=time.sleep, now=harness.utc_now) -> tuple[str, Path]:
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=harness.ROOT, text=True).strip()
    journal = harness.Journal(journal_dir, uuid.uuid4().hex, commit)
    journal.update(mode="field-test", frozen_scenarios_sha256=FROZEN_SHA256, seed=seed,
                   purpose="measurement; agreement with predicted weaknesses is not acceptance")
    journal.output("field-test initialized: frozen field-v1 measurement")
    status, reason, execution, investigator = "failed", None, None, None
    try:
        if not confirm:
            raise harness.PreconditionError("--confirm-live-aws-action is required")
        harness._require_committed_live_inputs()
        journal.output("field-test: read-only preflight checks")
        spec = load_scenarios()
        account = preflight(region)
        config = configuration(region, account, output)
        runtime = runtime_factory(config)
        runtime.preflight()
        investigator = investigator_factory(account, region, config.investigator_url)
        execution = Execution(spec, config, journal, runtime, monotonic=monotonic, sleep=sleep, now=now)
        journal.update(stage="field_calls")
        execution.run()
        status = "completed"
    except harness.PreconditionError as exc:
        if execution and execution.attempted:
            execution.failure(journal.data["stage"], exc)
            status = "unresolved"
        else:
            status, reason = "blocked_precondition", str(exc)
    except KeyboardInterrupt:
        if execution and execution.attempted:
            execution.failure(journal.data["stage"], harness.HarnessError("field run interrupted; no AWS action may be rerun"))
            status = "unresolved"
        else:
            status, reason = "interrupted", "field run interrupted; no AWS action may be rerun"
    except Exception as exc:
        status = "unresolved" if execution and execution.attempted else "failed"
        if execution and execution.attempted:
            execution.failure(journal.data["stage"], exc)
        else:
            reason = type(exc).__name__
    finally:
        try:
            if execution:
                # Collection is independent of dispatch success. Preserve the
                # original last-dispatch deadline; never rerun a mutating call.
                if execution.attempted and investigator:
                    journal.update(stage="field_poll")
                    deadline = execution.last_dispatch + harness.TIMEOUT_SECONDS
                    while execution.monotonic() < deadline:
                        try:
                            collect(execution, investigator, deadline)
                            break
                        except (Exception, KeyboardInterrupt) as exc:
                            execution.failure("field_poll", exc)
                            execution.sleep(min(harness.POLL_SECONDS, max(0, deadline - execution.monotonic())))
                if execution.errors:
                    status = "unresolved"
                    reason = "; ".join(f"{e['stage']}: {e['message']}" for e in execution.errors)
                counts = report_measurement(execution, seed)
                if status == "completed" and counts.get("unresolved"):
                    status = "unresolved"
        finally:
            if investigator:
                investigator.close()
            journal.output(f"field-test finished: {status}")
            journal.finish(status, reason)
    return status, journal.path
