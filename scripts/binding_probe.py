"""Offline-testable binding probe; invoked only by release_harness.

No collector, investigator, processing enablement, resource setup, or cleanup.
Future live invocation requires explicit owner approval and the CLI confirmation.
CloudTrail collection polls up to the deadline; arrival time is not promised.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Mapping

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ParamValidationError

if __package__:
    from scripts import release_harness as harness
    from scripts.field_test import instant, lookup_truth
else:
    import release_harness as harness
    from field_test import instant, lookup_truth

from vautyn.iam_simulation import simulation_decision
from vautyn.spans import generate_span_id, validate_span_id

FIXTURE = harness.ROOT / "tests/fixtures/binding-probe-private-policy.json"
READONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"
NO_RETRIES = Config(retries={"mode": "standard", "total_max_attempts": 1},
                    connect_timeout=5, read_timeout=10)
MAX_MUTATIONS = 4
MAX_STS = 10
WARM_SAMPLES = 4  # Three actions + four samples + caller + non-assumable + invalid ARN = 10.
INVALID_ROLE_ARN = "invalid-role-arn-for-binding-probe"
REQUEST_ID = re.compile(r"^[A-Za-z0-9_+=.-]{1,128}$")
ERROR_CODE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")


@dataclass(frozen=True)
class ProbeConfig:
    region: str
    account: str
    bucket: str
    role_arn: str
    target_role: str
    target_arn: str


def configuration(region: str, output: Callable[[str], str]) -> ProbeConfig:
    if not re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]+", region):
        raise harness.PreconditionError("invalid AWS region")
    role = output("agent_role_arn")
    match = re.fullmatch(r"arn:aws:iam::([0-9]{12}):role/vautyn-agent-role-tf", role)
    bucket = output("s3_acceptance_bucket_name")
    target, target_arn = output("attribution_target_role_name"), output("attribution_target_role_arn")
    if (not match or not re.fullmatch(r"vautyn-s3-acceptance-[0-9a-f]{8}", bucket)
            or target != "vautyn-attribution-target-tf"
            or target_arn != f"arn:aws:iam::{match[1]}:role/{target}"):
        raise harness.PreconditionError("probe requires the exact deployed disposable targets and agent role")
    return ProbeConfig(region, match[1], bucket, role, target, target_arn)


def private_policy(bucket: str, fixture: Path = FIXTURE) -> dict[str, Any]:
    """Only this private, deny-only template may become the bucket policy."""
    document = json.loads(fixture.read_text())
    expected = {
        "Version": "2012-10-17", "Statement": [{
            "Sid": "BindingProbeDenyInsecureTransport", "Effect": "Deny", "Principal": "*",
            "Action": "s3:*", "Resource": ["arn:aws:s3:::${BUCKET}", "arn:aws:s3:::${BUCKET}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }
    if document != expected:
        raise harness.PreconditionError("private deny-only policy fixture differs from the reviewed shape")
    return json.loads(json.dumps(document).replace("${BUCKET}", bucket))


def explicit_deny_policy(config: ProbeConfig) -> str:
    resource = f"arn:aws:s3:::{config.bucket}"
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:PutBucketPolicy", "Resource": resource},
        {"Effect": "Deny", "Action": "s3:PutBucketPolicy", "Resource": resource},
    ]}, separators=(",", ":"))


class Budget:
    """Reserve before attempting a request, including uncertain execution."""
    def __init__(self, journal):
        self.journal = journal
        self.sts = 0
        self.mutations: set[str] = set()
        self.lock = threading.Lock()

    def reserve_sts(self):
        with self.lock:
            if self.sts >= MAX_STS:
                raise harness.PreconditionError("STS request cap reached")
            self.sts += 1
            self.save()

    def reserve_mutation(self, call_id):
        with self.lock:
            if call_id in self.mutations:
                raise harness.PreconditionError("mutation already attempted; rerun forbidden")
            if len(self.mutations) >= MAX_MUTATIONS:
                raise harness.PreconditionError("mutating request cap reached")
            self.mutations.add(call_id)
            self.save()

    def save(self):
        self.journal.update(budget={"sts_attempts": self.sts, "mutation_attempts": len(self.mutations),
                                   "max_sts": MAX_STS, "max_mutations": MAX_MUTATIONS})


def error_fields(exc: Exception) -> dict[str, Any]:
    """Never persist an SDK error body, credentials, or a signed URL."""
    result: dict[str, Any] = {"error_type": type(exc).__name__}
    response = getattr(exc, "response", {})
    if isinstance(response, Mapping):
        error = response.get("Error", {})
        code = error.get("Code") if isinstance(error, Mapping) else None
        if isinstance(code, str) and ERROR_CODE.fullmatch(code):
            result["error_code"] = code
        metadata = response.get("ResponseMetadata", {})
        request = metadata.get("RequestId") if isinstance(metadata, Mapping) else None
        if isinstance(request, str) and REQUEST_ID.fullmatch(request):
            result["request_id"] = request
    return result


@dataclass(repr=False)
class BoundSession:
    aws: Any
    label: str


class AwsRuntime:
    """Explicit SDK boundary; mutation clients use only assumed agent credentials."""
    def __init__(self, config, budget, journal, *, monotonic=time.monotonic,
                 sleep=time.sleep, now=harness.utc_now, session_factory=None):
        import boto3
        self.config, self.budget, self.journal = config, budget, journal
        self.monotonic, self.sleep, self.now = monotonic, sleep, now
        self.session_factory = session_factory or boto3.Session
        self.operator = self.session_factory(region_name=config.region)
        # Restrict this new session before credentials resolve: role/process/SSO
        # providers could perform uncounted STS requests outside Budget.
        resolver = self.operator._session.get_component("credential_provider")
        resolver.providers = [p for p in resolver.providers
                              if p.METHOD in {"env", "shared-credentials-file", "config-file"}]
        if self.operator.get_credentials() is None:
            raise harness.PreconditionError("direct non-refreshing operator credentials are required")
        self.iam = self.operator.client("iam", config=NO_RETRIES)
        self._sts = None
        self._assumptions = 0
        self.samples: list[dict[str, Any]] = []
        self.trails: dict[str, Any] = {}
        self._last_lookup: dict[str, float] = {}

    def preflight(self):
        # This read happens before the first STS measurement, and before any mutation.
        response = self.iam.simulate_principal_policy(
            PolicySourceArn=self.config.role_arn, ActionNames=["iam:AttachRolePolicy"],
            ResourceArns=[self.config.target_arn], ContextEntries=[{
                "ContextKeyName": "iam:PolicyARN", "ContextKeyValues": [READONLY],
                "ContextKeyType": "string",
            }],
        )
        decision = simulation_decision(response, self.config.target_arn)
        if decision != "implicitDeny":
            raise harness.PreconditionError("ReadOnlyAccess must be implicitly denied on the exact target")
        self.journal.update(iam_preflight={"target_role_arn": self.config.target_arn,
            "policy_arn": READONLY, "decision": decision, "role_arn": self.config.role_arn})
        # Prevent S3 regional redirects from turning one SDK attempt into another write.
        self.journal.update(stage="bucket_preflight")
        s3 = self.operator.client("s3", config=NO_RETRIES)
        reply = s3.head_bucket(Bucket=self.config.bucket, ExpectedBucketOwner=self.config.account)
        observed_region = reply.get("BucketRegion") or reply.get("ResponseMetadata", {}).get("HTTPHeaders", {}).get("x-amz-bucket-region")
        if observed_region != self.config.region:
            raise harness.PreconditionError("disposable bucket region differs from the selected region")
        self.journal.update(bucket_preflight={"bucket": self.config.bucket, "expected_owner": self.config.account,
                                              "region": observed_region})

    def _sts_client(self):
        start = self.monotonic()
        if self._sts is None:
            self._sts = self.operator.client("sts", region_name=self.config.region,
                endpoint_url=f"https://sts.{self.config.region}.amazonaws.com", config=NO_RETRIES)
        return self._sts, (self.monotonic() - start) * 1000

    def _sts_request(self, operation, purpose, **kwargs):
        self.budget.reserve_sts()
        client, construction = self._sts_client()
        cold = operation == "assume_role" and self._assumptions == 0
        if operation == "assume_role":
            self._assumptions += 1
        sample = {"operation": operation, "purpose": purpose, "started_at": self.now(),
            "temperature": "cold" if cold else "warm", "client_construction_ms": construction,
            "role_session_name": kwargs.get("RoleSessionName"), "requested_role_arn": kwargs.get("RoleArn"),
            "source_identity_supplied": "SourceIdentity" in kwargs,
            "session_policy": json.loads(kwargs["Policy"]) if "Policy" in kwargs else None,
            "error_type": None}
        self.samples.append(sample)
        self.journal.update(sts_samples=self.samples)
        start = self.monotonic()
        try:
            return getattr(client, operation)(**kwargs)
        except Exception as exc:
            sample.update(error_fields(exc))
            raise
        finally:
            sample["request_ms"] = (self.monotonic() - start) * 1000
            sample["total_ms"] = construction + sample["request_ms"]
            sample["finished_at"] = self.now()
            self.journal.update(sts_samples=self.samples)

    def prepare(self, label, purpose, *, denied=False):
        arguments = {"RoleArn": self.config.role_arn, "RoleSessionName": label, "DurationSeconds": 900}
        if denied:
            arguments["Policy"] = explicit_deny_policy(self.config)
        response = self._sts_request("assume_role", purpose, **arguments)
        assumed = response.get("AssumedRoleUser", {})
        expected = f"arn:aws:sts::{self.config.account}:assumed-role/vautyn-agent-role-tf/{label}"
        principal = assumed.get("AssumedRoleId")
        if (assumed.get("Arn") != expected or not isinstance(principal, str)
                or not principal.endswith(":" + label) or response.get("SourceIdentity") is not None):
            raise harness.PreconditionError("STS identity differs from the requested no-SourceIdentity binding")
        keys = response.get("Credentials", {})
        if any(not isinstance(keys.get(k), str) or not keys[k] for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")):
            raise harness.PreconditionError("STS credentials unavailable")
        aws = self.session_factory(aws_access_key_id=keys["AccessKeyId"],
            aws_secret_access_key=keys["SecretAccessKey"], aws_session_token=keys["SessionToken"],
            region_name=self.config.region)
        return BoundSession(aws, label)

    def verify_operator(self):
        caller = self._sts_request("get_caller_identity", "operator_identity")
        if (caller.get("Account") != self.config.account or not isinstance(caller.get("Arn"), str)
                or not caller["Arn"].startswith(f"arn:aws:iam::{self.config.account}:user/")):
            raise harness.PreconditionError("probe requires direct operator IAM-user credentials in the deployed account")
        self.journal.update(operator_arn=caller["Arn"])

    def mutate(self, binding, action, arguments):
        service, method = {"s3:PutBucketPolicy": ("s3", "put_bucket_policy"),
                           "iam:AttachRolePolicy": ("iam", "attach_role_policy")}[action]
        region = "us-east-1" if service == "iam" else self.config.region
        client = binding.aws.client(service, region_name=region, config=NO_RETRIES)
        return getattr(client, method)(**arguments)

    def invalid_role(self, label):
        try:
            self._sts_request("assume_role", "invalid_role_arn", RoleArn=INVALID_ROLE_ARN,
                              RoleSessionName=label, DurationSeconds=900)
        except (ClientError, ParamValidationError) as exc:
            return error_fields(exc)
        raise harness.HarnessError("invalid role ARN unexpectedly succeeded")

    def non_assumable_role(self, label):
        proof = {"role_arn": self.config.target_arn, "dispatch_count": 0}
        try:
            self._sts_request("assume_role", "non_assumable_role", RoleArn=self.config.target_arn,
                              RoleSessionName=label, DurationSeconds=900)
        except ClientError as exc:
            proof.update(error_fields(exc))
            self.journal.update(non_assumable_role_probe=proof)
            if proof.get("error_code") != "AccessDenied":
                raise harness.WrongResult("non-assumable role did not return AccessDenied") from None
            return
        proof["outcome"] = "unexpected_success"
        self.journal.update(non_assumable_role_probe=proof)
        raise harness.WrongResult("non-assumable role unexpectedly succeeded; no dispatch")

    def cloudtrail(self, region, **kwargs):
        delay = self._last_lookup.get(region, 0) + 0.55 - self.monotonic()
        if delay > 0:
            self.sleep(delay)
        self._last_lookup[region] = self.monotonic()
        if region not in self.trails:
            self.trails[region] = self.operator.client("cloudtrail", region_name=region, config=NO_RETRIES)
        return self.trails[region].lookup_events(**kwargs)


def chaining_requirements(config: ProbeConfig) -> dict[str, Any]:
    return {
        "status": "not_executed_separate_owner_approval_required",
        "current_probe_target": config.role_arn,
        "required_changes": [
            "Create a disposable parent role trusted only by the operator, allowing AssumeRole and SetSourceIdentity.",
            "Allow the operator to assume that parent role with SourceIdentity if not already permitted.",
            "Give the parent role only sts:AssumeRole and sts:SetSourceIdentity on the exact target execution role.",
            "Add the exact parent role principal and both STS actions to the target trust policy; preserve existing trust.",
        ],
        "production_target": "Use the dedicated binding role once separately approved and created; it does not exist for this probe.",
        "aws_changes_performed": False,
    }


class Execution:
    def __init__(self, config, policy, journal, budget, runtime, *, span_factory=generate_span_id,
                 monotonic=time.monotonic, sleep=time.sleep, now=harness.utc_now):
        self.config, self.policy, self.journal, self.budget, self.runtime = config, policy, journal, budget, runtime
        self.span_factory, self.monotonic, self.sleep, self.now = span_factory, monotonic, sleep, now
        self.labels: set[str] = set()
        self.records: list[dict[str, Any]] = []
        self.last_dispatch: float | None = None

    def label(self):
        span = self.span_factory()
        validate_span_id(span)
        label = "vb1-" + span
        if label in self.labels:
            raise harness.PreconditionError("probe span IDs must be unique")
        self.labels.add(label)
        return label

    def save(self):
        self.journal.update(calls=self.records)

    def dispatch(self, call_id, action, arguments, binding, *, denied):
        record = {"call_id": call_id, "action": action, "role_session_name": binding.label,
            "role_arn": self.config.role_arn, "arguments": arguments, "expected_denied": denied,
            "execution": "not_started", "request_id": None, "error_code": None,
            "timings": {}, "cloudtrail": None, "cloudtrail_joined": False,
            "cloudtrail_observations": [], "observation_errors": [], "observation_mismatches": []}
        self.records.append(record)
        self.save()
        self.budget.reserve_mutation(call_id)
        self.last_dispatch = self.monotonic()
        record["execution"] = "uncertain_execution"
        record["timings"]["dispatch_started"] = self.now()
        self.journal.update(stage=f"dispatch_{call_id}", live_action="possibly_executed")
        self.save()
        try:
            response = self.runtime.mutate(binding, action, arguments)
            request = response.get("ResponseMetadata", {}).get("RequestId")
            if isinstance(request, str) and REQUEST_ID.fullmatch(request):
                record["request_id"] = request
            record["execution"] = "aws_response"
        except ClientError as exc:
            record.update(error_fields(exc))
            record["execution"] = "aws_error_response"
        except Exception as exc:
            record.update(error_fields(exc))
            raise
        finally:
            record["timings"]["response_finished"] = self.now()
            self.save()
        code = record["error_code"]
        if not record["request_id"]:
            raise harness.HarnessError("AWS response has no usable request ID")
        if (denied and code not in {"AccessDenied", "AccessDeniedException"}) or (not denied and code is not None):
            raise harness.WrongResult("AWS result differs from the selected success or denied probe")
        self.journal.output(f"binding-probe {call_id}: one AWS attempt recorded")

    def run(self):
        body = json.dumps(self.policy, separators=(",", ":"))
        for call_id, action, arguments, denied in [
            ("s3_success", "s3:PutBucketPolicy", {"Bucket": self.config.bucket, "Policy": body, "ExpectedBucketOwner": self.config.account}, False),
            ("s3_explicit_deny", "s3:PutBucketPolicy", {"Bucket": self.config.bucket, "Policy": body, "ExpectedBucketOwner": self.config.account}, True),
            ("iam_implicit_deny", "iam:AttachRolePolicy", {"RoleName": self.config.target_role, "PolicyArn": READONLY}, True),
        ]:
            self.journal.update(stage=f"assume_{call_id}")
            binding = self.runtime.prepare(self.label(), call_id, denied=call_id == "s3_explicit_deny")
            if not self.records:
                self.runtime.verify_operator()  # Before the first target mutation.
            self.dispatch(call_id, action, arguments, binding, denied=denied)
            del binding
        self.journal.update(stage="sts_timing")
        for index in range(WARM_SAMPLES):
            binding = self.runtime.prepare(self.label(), f"timing_{index + 1}")
            del binding
        self.journal.update(stage="non_assumable_role")
        self.runtime.non_assumable_role(self.label())
        self.journal.update(stage="invalid_role_arn")
        self.journal.update(invalid_role_probe=self.runtime.invalid_role(self.label()),
                            invalid_role_dispatch_count=0)


def observation(detail: Mapping[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Keep selected facts even when identity fields have unexpected shapes."""
    errors = []

    def mapping(value, path):
        if not isinstance(value, Mapping):
            errors.append({"field": path, "error_type": "invalid_shape", "expected": "object",
                           "observed_type": type(value).__name__})
            return {}
        return value

    def scalar(value, path):
        if value is None or isinstance(value, str):
            return value
        errors.append({"field": path, "error_type": "invalid_shape", "expected": "string or null",
                       "observed_type": type(value).__name__})
        # Never embed an unexpected object that might contain credentials.
        return value if isinstance(value, (bool, int)) else None

    user = mapping(detail.get("userIdentity", {}), "userIdentity")
    context = mapping(user.get("sessionContext", {}), "userIdentity.sessionContext")
    issuer = mapping(context.get("sessionIssuer", {}), "userIdentity.sessionContext.sessionIssuer")
    params = detail.get("requestParameters")
    presence = "absent" if "requestParameters" not in detail else "null" if params is None else "object" if isinstance(params, dict) else "non_object"
    selected = {"event_id": detail["eventID"], "request_id": detail["requestID"],
        "event_time": detail["eventTime"], "event_source": detail["eventSource"], "event_name": detail["eventName"],
        "recipient_account_id": detail["recipientAccountId"],
        "error_code": scalar(detail.get("errorCode"), "errorCode"),
        "user_identity": {output: scalar(user.get(key), "userIdentity." + key)
            for output, key in (("arn", "arn"), ("principal_id", "principalId"),
                                ("account_id", "accountId"), ("type", "type"))},
        "session_issuer": {key: scalar(issuer.get(key), "userIdentity.sessionContext.sessionIssuer." + key)
                           for key in ("arn", "principalId", "accountId", "type")},
        "source_identity": scalar(context.get("sourceIdentity"), "userIdentity.sessionContext.sourceIdentity"),
        "source_identity_present": "sourceIdentity" in context, "request_parameters_presence": presence}
    return selected, errors


def verify_observation(record, observed, config):
    """Return field-level disagreements; collection must not stop on them."""
    label = record["role_session_name"]
    user, issuer = observed["user_identity"], observed["session_issuer"]
    expected_arn = f"arn:aws:sts::{config.account}:assumed-role/vautyn-agent-role-tf/{label}"
    principal = user["principal_id"]
    suffix = principal.rsplit(":", 1)[1] if isinstance(principal, str) and ":" in principal else None
    checks = [
        ("user_identity.arn", expected_arn, user["arn"]),
        ("user_identity.account_id", config.account, user["account_id"]),
        ("user_identity.type", "AssumedRole", user["type"]),
        ("user_identity.principal_id_session_name", label, suffix),
        ("session_issuer.arn", config.role_arn, issuer["arn"]),
        ("session_issuer.accountId", config.account, issuer["accountId"]),
        ("source_identity", None, observed["source_identity"]),
        ("error_code", record["error_code"], observed["error_code"]),
    ]
    return [{"field": field, "expected": expected, "observed": actual}
            for field, expected, actual in checks if expected != actual]


def append_unique(record, key, values):
    retained = record.setdefault(key, [])
    for value in values:
        if value not in retained:
            retained.append(value)


def collect(execution, deadline):
    known = [r for r in execution.records if r["request_id"]]
    if not known:
        return
    start = min(instant(r["timings"]["dispatch_started"]) for r in known) - timedelta(seconds=5)
    execution.journal.output("binding-probe CloudTrail: polling up to the deadline; no arrival-time promise")
    while execution.monotonic() < deadline:
        end = instant(execution.now()) + timedelta(seconds=5)
        try:
            truth = lookup_truth(execution.runtime, known, execution.config, start, end,
                                 deadline=deadline, monotonic=execution.monotonic)
        except (ClientError, BotoCoreError) as exc:
            fields = error_fields(exc)
            execution.journal.update(collection_read_error=fields)
            if isinstance(exc, ClientError) and fields.get("error_code") not in {
                    "Throttling", "ThrottlingException", "ServiceUnavailableException", "InternalError"}:
                raise
            execution.sleep(min(harness.POLL_SECONDS, max(0, deadline - execution.monotonic())))
            continue
        for record in known:
            detail = truth.get(record["request_id"])
            # Retain earlier facts, but never count an absent/non-unique join
            # in this complete lookup as confirmed merely because it was earlier.
            record["cloudtrail_joined"] = detail is not None
            if detail is not None:
                try:
                    selected, errors = observation(detail)
                    record["cloudtrail"] = selected
                    append_unique(record, "cloudtrail_observations", [selected])
                    append_unique(record, "observation_errors", errors)
                    append_unique(record, "observation_mismatches", verify_observation(record, selected, execution.config))
                except (KeyError, TypeError, ValueError, AttributeError) as exc:
                    # The strict join has succeeded even if a later selector
                    # cannot interpret optional observation fields.
                    partial = {output: detail[key] for output, key in (
                        ("event_id", "eventID"), ("request_id", "requestID"),
                        ("event_time", "eventTime"), ("event_source", "eventSource"),
                        ("event_name", "eventName"), ("recipient_account_id", "recipientAccountId"))}
                    record["cloudtrail"] = partial
                    append_unique(record, "cloudtrail_observations", [partial])
                    append_unique(record, "observation_errors", [{"field": "observation", "error_type": type(exc).__name__}])
            execution.save()
        if all(r.get("cloudtrail_joined") for r in known):
            return
        execution.sleep(min(harness.POLL_SECONDS, max(0, deadline - execution.monotonic())))


def run_binding_probe(*, confirm, region="us-east-1", journal_dir=harness.JOURNAL_DIR,
                      output=harness._terraform_output, runtime_factory=AwsRuntime,
                      span_factory=generate_span_id, monotonic=time.monotonic,
                      sleep=time.sleep, now=harness.utc_now):
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=harness.ROOT, text=True).strip()
    journal = harness.Journal(journal_dir, uuid.uuid4().hex, commit)
    journal.update(mode="binding-probe", purpose="CloudTrail identity and STS feasibility only; no pipeline attribution",
        calls=[], sts_samples=[],
        collection_policy={"seconds_after_last_dispatch": harness.TIMEOUT_SECONDS, "arrival_time_guaranteed": False},
        budget={"sts_attempts": 0, "mutation_attempts": 0,
                                        "max_sts": MAX_STS, "max_mutations": MAX_MUTATIONS},
        timing_scope="First AssumeRole on a fresh regional STS client is cold; IAM preflight has already run. Other calls are warm. This is not full-process cold-start or executor-overhead measurement.")
    journal.output("binding-probe initialized; live invocation requires explicit owner approval")
    execution = None
    status, reason = "failed", None
    try:
        if not confirm:
            raise harness.PreconditionError("--confirm-live-aws-action is required")
        journal.update(stage="committed_inputs")
        harness._require_committed_live_inputs()
        config = configuration(region, output)
        policy = private_policy(config.bucket)
        journal.update(inputs_sha256={str(path.relative_to(harness.ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (Path(__file__), FIXTURE, Path(harness.__file__), harness.ROOT / "scripts/field_test.py")},
            configuration=config.__dict__, chaining_requirements=chaining_requirements(config))
        budget = Budget(journal)
        runtime = runtime_factory(config, budget, journal, monotonic=monotonic, sleep=sleep, now=now)
        journal.update(stage="iam_preflight")
        runtime.preflight()
        execution = Execution(config, policy, journal, budget, runtime, span_factory=span_factory,
                              monotonic=monotonic, sleep=sleep, now=now)
        execution.run()
        status = "completed"
    except harness.PreconditionError as exc:
        journal.update(run_error={"stage": journal.data["stage"], **error_fields(exc)})
        status = "unresolved" if execution and execution.budget.mutations else "blocked_precondition"
        reason = str(exc)
    except KeyboardInterrupt:
        status, reason = "interrupted", "probe interrupted; no mutation may be rerun"
    except Exception as exc:
        journal.update(run_error={"stage": journal.data["stage"], **error_fields(exc)})
        uncertain = execution and any(r["execution"] == "uncertain_execution" for r in execution.records)
        status = "unresolved" if uncertain else "failed"
        reason = type(exc).__name__
    finally:
        if execution and execution.last_dispatch is not None and status != "interrupted":
            try:
                journal.update(stage="cloudtrail_collection")
                collect(execution, execution.last_dispatch + harness.TIMEOUT_SECONDS)
                if status == "completed":
                    if any(r.get("observation_mismatches") or r.get("observation_errors") for r in execution.records):
                        status, reason = "failed", "CloudTrail observation mismatches or parsing errors; all available calls retained"
                    elif any(not r.get("cloudtrail_joined") for r in execution.records):
                        status, reason = "unresolved", "CloudTrail request-ID join incomplete or non-unique"
            except KeyboardInterrupt:
                status, reason = "interrupted", "collection interrupted; no mutation may be rerun"
            except Exception as exc:
                journal.update(collection_error=error_fields(exc))
                if status == "completed":
                    status = "failed" if isinstance(exc, harness.WrongResult) else "unresolved"
                    reason = type(exc).__name__
        action_state = "not_started"
        if execution and execution.budget.mutations:
            action_state = "possibly_executed" if any(
                r["execution"] == "uncertain_execution" for r in execution.records) else "executed"
        journal.update(live_action=action_state,
            collection_totals={"attempted": len(execution.budget.mutations) if execution else 0,
            "joined": sum(bool(r.get("cloudtrail_joined")) for r in execution.records) if execution else 0},
            observation_totals={
                "mismatched_calls": sum(bool(r.get("observation_mismatches")) for r in execution.records) if execution else 0,
                "parsing_error_calls": sum(bool(r.get("observation_errors")) for r in execution.records) if execution else 0},
            retained_state="The private deny-only bucket policy remains; no cleanup or IAM change is performed.")
        journal.output(f"binding-probe finished: {status}")
        journal.finish(status, reason)
    return status, journal.path
