"""Binding probe tests: all AWS boundaries are stubbed; no live execution."""
from __future__ import annotations

import copy
import json
import stat
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

from scripts import binding_probe as probe
from scripts import release_harness as harness

COMMITTED_CHECK = harness._require_committed_live_inputs

ACCOUNT = "123456789012"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/vautyn-agent-role-tf"
TARGET = f"arn:aws:iam::{ACCOUNT}:role/vautyn-attribution-target-tf"
BUCKET = "vautyn-s3-acceptance-01234567"
OUTPUTS = {"agent_role_arn": ROLE, "attribution_target_role_name": "vautyn-attribution-target-tf",
           "attribution_target_role_arn": TARGET, "s3_acceptance_bucket_name": BUCKET}
SECRET = "temporary-secret-which-must-never-appear"
TOKEN = "temporary-session-token-which-must-never-appear"


@pytest.fixture(autouse=True)
def no_live_boundaries(monkeypatch):
    monkeypatch.setattr("boto3.Session", Mock(side_effect=AssertionError("unstubbed AWS session")))
    monkeypatch.setattr("boto3.client", Mock(side_effect=AssertionError("unstubbed AWS client")))
    monkeypatch.setattr("httpx.Client", Mock(side_effect=AssertionError("HTTP is outside this probe")))
    monkeypatch.setattr(harness, "_require_committed_live_inputs", lambda: None)


class Clock:
    def __init__(self):
        self.value = 0.0
        self.origin = datetime(2026, 10, 7, 12, tzinfo=timezone.utc)

    def monotonic(self):
        return self.value

    def sleep(self, seconds):
        assert 0 <= seconds <= 30
        self.value += seconds

    def now(self):
        return (self.origin + timedelta(seconds=self.value)).isoformat()


class Platform:
    def __init__(self, clock):
        self.clock = clock
        self.clients, self.assumptions, self.actions, self.lookups = [], [], [], []
        self.credentials, self.events = {}, []
        self.simulation = "implicitDeny"
        self.timeout_at = None
        self.unexpected_at = None
        self.source_identity = None
        self.join_identity = None
        self.join_identity_at = None
        self.incomplete = False
        self.paginate = False
        self.invalid_success = False
        self.non_assumable_success = False
        self.non_assumable_code = "AccessDenied"
        self.operator_is_user = True
        self.simulated = None
        self.caller_reads = 0
        self.bucket_region = "us-east-1"
        self.bucket_probe = None
        self.provider_methods = ["env", "shared-credentials-file", "config-file", "assume-role", "custom-process", "sso", "iam-role"]
        self.no_static_credentials = False

    def session(self, **kwargs):
        key = kwargs.get("aws_access_key_id")
        label = self.credentials.get(key)
        assert key is None or label is not None
        if key:
            assert kwargs["aws_secret_access_key"] == SECRET
            assert kwargs["aws_session_token"] == TOKEN
        platform = self

        class Session:
            def __init__(self):
                self.resolver = SimpleNamespace(providers=[SimpleNamespace(METHOD=m) for m in platform.provider_methods])
                self._session = SimpleNamespace(get_component=lambda name: self.resolver)

            def get_credentials(self):
                assert [p.METHOD for p in self.resolver.providers] == ["env", "shared-credentials-file", "config-file"]
                return None if platform.no_static_credentials else SimpleNamespace(method="shared-credentials-file")

            def client(self, service, **options):
                assert options["config"].retries["total_max_attempts"] == 1
                assert options["config"].connect_timeout == 5
                platform.clients.append((service, label, options))
                platform.clock.value += .005
                if label:
                    assert service in {"iam", "s3"}
                    return SimpleNamespace(put_bucket_policy=lambda **args: platform.mutate(label, "s3:PutBucketPolicy", args),
                        attach_role_policy=lambda **args: platform.mutate(label, "iam:AttachRolePolicy", args))
                if service == "iam":
                    return SimpleNamespace(simulate_principal_policy=platform.simulate)
                if service == "s3":
                    def head(**args):
                        platform.bucket_probe = args
                        return {"BucketRegion": platform.bucket_region}
                    return SimpleNamespace(head_bucket=head)
                if service == "sts":
                    assert options["endpoint_url"] == "https://sts.us-east-1.amazonaws.com"
                    return SimpleNamespace(assume_role=platform.assume, get_caller_identity=platform.caller)
                if service == "cloudtrail":
                    return SimpleNamespace(lookup_events=platform.lookup)
                raise AssertionError("unexpected service: " + service)

        return Session()

    def simulate(self, **args):
        self.simulated = args
        return {"EvaluationResults": [{"EvalActionName": "iam:AttachRolePolicy", "EvalResourceName": TARGET,
                                       "EvalDecision": self.simulation}]}

    def caller(self):
        self.caller_reads += 1
        self.clock.value += .02
        kind = "user/operator" if self.operator_is_user else "role/operator"
        return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:{kind}"}

    def assume(self, **args):
        assert "SourceIdentity" not in args
        assert args["DurationSeconds"] == 900
        self.assumptions.append(copy.deepcopy(args))
        self.clock.value += .05
        if args["RoleArn"] == probe.INVALID_ROLE_ARN and not self.invalid_success:
            raise ClientError({"Error": {"Code": "ValidationError", "Message": SECRET + TOKEN},
                "ResponseMetadata": {"RequestId": "invalid-request"}}, "AssumeRole")
        if args["RoleArn"] == TARGET and not self.non_assumable_success:
            raise ClientError({"Error": {"Code": self.non_assumable_code, "Message": SECRET + TOKEN},
                "ResponseMetadata": {"RequestId": "non-assumable-request"}}, "AssumeRole")
        label = args["RoleSessionName"]
        key = "ASIA" + str(len(self.assumptions)).zfill(16)
        self.credentials[key] = label
        response = {"AssumedRoleUser": {"Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/vautyn-agent-role-tf/{label}",
            "AssumedRoleId": "AROAEXAMPLE:" + label},
            "Credentials": {"AccessKeyId": key, "SecretAccessKey": SECRET, "SessionToken": TOKEN}}
        if self.source_identity:
            response["SourceIdentity"] = self.source_identity
        return response

    def mutate(self, label, action, args):
        # Only credentials minted for this call reach the target client.
        assert self.caller_reads == 1 and label in self.credentials.values()
        self.actions.append((label, action, copy.deepcopy(args)))
        index = len(self.actions)
        self.clock.value += .02
        denied = action.startswith("iam:") or bool(next(a for a in self.assumptions if a["RoleSessionName"] == label).get("Policy"))
        if index == self.unexpected_at:
            denied = not denied
        code = "AccessDenied" if denied else None
        context = {"sessionIssuer": {"arn": ROLE, "accountId": ACCOUNT, "principalId": "AROAEXAMPLE", "type": "Role"}}
        event = {"eventID": f"event-{index}", "requestID": f"request-{index}", "recipientAccountId": ACCOUNT,
            "eventSource": "iam.amazonaws.com" if action.startswith("iam:") else "s3.amazonaws.com",
            "eventName": action.split(":")[1], "eventTime": self.clock.now(),
            "requestParameters": None if action.startswith("iam:") else {"bucketName": args["Bucket"]},
            "userIdentity": {"type": "AssumedRole", "accountId": ACCOUNT,
                "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/vautyn-agent-role-tf/{(self.join_identity or label) if self.join_identity_at in (None, index) else label}",
                "principalId": "AROAEXAMPLE:" + label, "accessKeyId": next(k for k,v in self.credentials.items() if v == label),
                "sessionContext": context}}
        if code:
            event["errorCode"] = code
        self.events.append(event)
        if index == self.timeout_at:
            raise ReadTimeoutError(endpoint_url="https://signed.invalid/?X-Amz-Signature=" + SECRET)
        metadata = {"RequestId": f"request-{index}"}
        if code:
            raise ClientError({"Error": {"Code": code, "Message": SECRET + TOKEN}, "ResponseMetadata": metadata}, action)
        return {"ResponseMetadata": metadata}

    def lookup(self, **args):
        self.lookups.append(copy.deepcopy(args))
        name = args["LookupAttributes"][0]["AttributeValue"]
        events = [e for e in self.events if e["eventName"] == name] if not self.incomplete else []
        if self.paginate and "NextToken" not in args:
            return {"Events": [], "NextToken": "second"}
        return {"Events": [{"EventId": e["eventID"], "CloudTrailEvent": json.dumps(e)} for e in events]}


def run_probe(tmp_path, monkeypatch, platform=None, **kwargs):
    clock = platform.clock if platform else Clock()
    platform = platform or Platform(clock)
    def runtime(config, budget, journal, **timing):
        return probe.AwsRuntime(config, budget, journal, session_factory=platform.session, **timing)
    status, path = probe.run_binding_probe(confirm=True, journal_dir=tmp_path,
        output=OUTPUTS.__getitem__, runtime_factory=runtime, monotonic=clock.monotonic,
        sleep=clock.sleep, now=clock.now, **kwargs)
    return status, json.loads(path.read_text()), platform, path


def test_complete_probe_uses_agent_sessions_and_independent_cloudtrail(tmp_path, monkeypatch):
    status, report, platform, path = run_probe(tmp_path, monkeypatch)
    assert status == "completed" and report["status"] == status and report["finished_at"]
    assert report["live_action"] == "executed"
    assert report["budget"] == {"max_sts": 10, "max_mutations": 4, "sts_attempts": 10, "mutation_attempts": 3}
    assert report["collection_totals"] == {"attempted": 3, "joined": 3}
    assert [r["error_code"] for r in report["calls"]] == [None, "AccessDenied", "AccessDenied"]
    assert [r["cloudtrail"]["request_parameters_presence"] for r in report["calls"]] == ["object", "object", "null"]
    assert all(r["cloudtrail"]["source_identity_present"] is False for r in report["calls"])
    assert all(r["cloudtrail"]["session_issuer"]["arn"] == ROLE for r in report["calls"])
    assert all(r["request_id"] == r["cloudtrail"]["request_id"] for r in report["calls"])
    assert platform.simulated["ContextEntries"][0]["ContextKeyValues"] == [probe.READONLY]
    assert platform.simulated["ResourceArns"] == [TARGET]
    assert platform.actions[2][2] == {"RoleName": "vautyn-attribution-target-tf", "PolicyArn": probe.READONLY}
    assert platform.actions[0][2] == platform.actions[1][2]
    assert platform.bucket_probe == {"Bucket": BUCKET, "ExpectedBucketOwner": ACCOUNT}
    assert platform.actions[0][2]["ExpectedBucketOwner"] == ACCOUNT
    assert "Policy" not in platform.assumptions[0] and "Policy" not in platform.assumptions[2]
    assert platform.assumptions[1]["Policy"] == probe.explicit_deny_policy(probe.configuration("us-east-1", OUTPUTS.__getitem__))
    assert report["non_assumable_role_probe"] == {"role_arn": TARGET, "dispatch_count": 0,
        "error_type": "ClientError", "error_code": "AccessDenied", "request_id": "non-assumable-request"}
    assert platform.assumptions[-2]["RoleArn"] == TARGET
    assert len([s for s in report["sts_samples"] if s["purpose"].startswith("timing_")]) == 4
    assert report["collection_policy"]["arrival_time_guaranteed"] is False
    assert report["invalid_role_probe"]["error_type"] == "ClientError"
    assert report["invalid_role_dispatch_count"] == 0
    assert report["sts_samples"][0]["temperature"] == "cold"
    assert all(s["temperature"] == "warm" for s in report["sts_samples"][1:])
    assert all(s["request_ms"] >= 0 and s["client_construction_ms"] >= 0 for s in report["sts_samples"])
    assert {s for s,_,_ in platform.clients} == {"iam", "sts", "s3", "cloudtrail"}
    saved = path.read_text() + path.with_suffix(".log").read_text()
    assert SECRET not in saved and TOKEN not in saved and "ASIA" not in saved and "X-Amz-Signature" not in saved
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert report["chaining_requirements"]["aws_changes_performed"] is False


@pytest.mark.parametrize("decision", ["allowed", "explicitDeny"])
def test_denial_drift_stops_before_any_sts_or_mutation(tmp_path, monkeypatch, decision):
    platform = Platform(Clock()); platform.simulation = decision
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "blocked_precondition" and not platform.actions and not platform.assumptions
    assert report["budget"]["sts_attempts"] == 0


def test_timeout_is_never_rerun_and_preserves_prior_results(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.timeout_at = 2
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "unresolved" and len(platform.actions) == 2
    assert report["live_action"] == "possibly_executed"
    assert report["calls"][0]["cloudtrail"]["event_id"] == "event-1"
    assert report["calls"][1]["execution"] == "uncertain_execution"
    assert report["calls"][1]["error_type"] == "ReadTimeoutError"
    assert report["budget"]["mutation_attempts"] == 2


def test_unexpected_iam_success_stops_and_still_collects_all_dispatched_calls(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.unexpected_at = 3
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "failed" and len(platform.actions) == 3
    assert report["collection_totals"] == {"attempted": 3, "joined": 3}
    assert len(platform.assumptions) == 3  # no extra timing or failure probe after unexpected outcome


def test_wrong_cloudtrail_identity_is_a_failure_not_a_pending_result(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.join_identity = "another-label"
    status, report, _, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "failed" and report["collection_totals"]["joined"] == 3
    assert all(r["observation_mismatches"] for r in report["calls"])
    assert "collection_error" not in report


def test_join_waits_for_complete_pagination(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.paginate = True
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "completed" and report["collection_totals"]["joined"] == 3
    assert any(r.get("NextToken") == "second" for r in platform.lookups)


def test_unavailable_truth_expires_without_mutating_again(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.incomplete = True
    monkeypatch.setattr(harness, "TIMEOUT_SECONDS", 35)
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "unresolved" and len(platform.actions) == 3 and report["collection_totals"]["joined"] == 0
    assert platform.clock.value >= 35


def test_inherited_source_identity_is_rejected_before_dispatch(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.source_identity = "human-source"
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "blocked_precondition" and not platform.actions
    assert report["budget"]["sts_attempts"] == 1


def test_parent_credentials_must_be_operator_user(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.operator_is_user = False
    status, _, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "blocked_precondition" and not platform.actions


def test_invalid_role_unexpected_success_fails_without_additional_dispatch(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.invalid_success = True
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "failed" and len(platform.actions) == 3 and report["budget"]["sts_attempts"] == 10


def test_confirmation_gate_constructs_no_runtime(tmp_path):
    factory = Mock(side_effect=AssertionError("AWS boundary reached"))
    status, path = probe.run_binding_probe(confirm=False, journal_dir=tmp_path, runtime_factory=factory)
    assert status == "blocked_precondition" and not factory.called
    assert json.loads(path.read_text())["finished_at"]


def test_committed_inputs_gate_precedes_all_aws(tmp_path, monkeypatch):
    def dirty(): raise harness.PreconditionError("dirty")
    monkeypatch.setattr(harness, "_require_committed_live_inputs", dirty)
    factory = Mock()
    status, _ = probe.run_binding_probe(confirm=True, journal_dir=tmp_path, runtime_factory=factory)
    assert status == "blocked_precondition" and not factory.called


def test_fixture_rejects_public_grant_and_targets_only_the_disposable_bucket(tmp_path):
    rendered = probe.private_policy(BUCKET)
    statement = rendered["Statement"][0]
    assert statement["Effect"] == "Deny" and statement["Resource"] == [f"arn:aws:s3:::{BUCKET}", f"arn:aws:s3:::{BUCKET}/*"]
    changed = json.loads(probe.FIXTURE.read_text()); changed["Statement"][0]["Effect"] = "Allow"
    path = tmp_path / "unsafe.json"; path.write_text(json.dumps(changed))
    with pytest.raises(harness.PreconditionError): probe.private_policy(BUCKET, path)


def test_caps_and_no_rerun_guard_reserve_before_execution(tmp_path):
    journal = harness.Journal(tmp_path, "caps", "a" * 40)
    budget = probe.Budget(journal)
    for _ in range(10): budget.reserve_sts()
    with pytest.raises(harness.PreconditionError): budget.reserve_sts()
    for i in range(4): budget.reserve_mutation(str(i))
    with pytest.raises(harness.PreconditionError): budget.reserve_mutation("4")
    with pytest.raises(harness.PreconditionError): budget.reserve_mutation("0")
    assert budget.sts == 10 and len(budget.mutations) == 4


def test_cli_routes_to_binding_probe_and_completed_exit_is_zero(tmp_path, monkeypatch, capsys):
    callback = Mock(return_value=("completed", tmp_path / "report.json"))
    monkeypatch.setattr(probe, "run_binding_probe", callback)
    assert harness.main(["binding-probe", "--confirm-live-aws-action"]) == 0
    callback.assert_called_once_with(confirm=True, region="us-east-1")
    assert "completed" in capsys.readouterr().out


@pytest.mark.parametrize("path", ["scripts/binding_probe.py", "tests/fixtures/binding-probe-private-policy.json",
                                  "docs/v0.3-plan.md", "docs/v0.3-persistence.md"])
def test_new_input_paths_are_covered_by_committed_check(path, monkeypatch):
    monkeypatch.setattr(harness.subprocess, "check_output", lambda *a, **kw: b"?? " + path.encode() + b"\0")
    with pytest.raises(harness.PreconditionError): COMMITTED_CHECK()


def test_non_unique_cloudtrail_request_join_is_unresolved(tmp_path, monkeypatch):
    platform = Platform(Clock())
    original = platform.lookup
    def duplicate(**args):
        reply = original(**args)
        if reply["Events"]:
            item = copy.deepcopy(reply["Events"][0])
            detail = json.loads(item["CloudTrailEvent"])
            detail["eventID"] += "-other"
            item["EventId"] = detail["eventID"]
            item["CloudTrailEvent"] = json.dumps(detail)
            reply["Events"].append(item)
        return reply
    platform.lookup = duplicate
    monkeypatch.setattr(harness, "TIMEOUT_SECONDS", 35)
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "unresolved" and len(platform.actions) == 3
    assert report["collection_totals"]["joined"] < 3


def test_read_throttle_retries_only_cloudtrail(tmp_path, monkeypatch):
    platform = Platform(Clock())
    original = platform.lookup
    count = 0
    def throttle(**args):
        nonlocal count
        count += 1
        if count == 1:
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": SECRET}}, "LookupEvents")
        return original(**args)
    platform.lookup = throttle
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "completed" and len(platform.actions) == 3
    assert report["collection_read_error"]["error_code"] == "ThrottlingException"


def test_interrupt_during_collection_still_finishes_journal(tmp_path, monkeypatch):
    platform = Platform(Clock())
    platform.lookup = Mock(side_effect=KeyboardInterrupt())
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "interrupted" and report["finished_at"] and len(platform.actions) == 3


def test_wrong_bucket_region_blocks_before_assumption_or_write(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.bucket_region = "us-west-2"
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "blocked_precondition" and not platform.assumptions and not platform.actions
    assert report["budget"]["sts_attempts"] == 0


def test_automatic_role_providers_cannot_make_uncounted_sts_calls(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.no_static_credentials = True
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "blocked_precondition" and not platform.clients
    assert not platform.assumptions and not platform.actions and report["budget"]["sts_attempts"] == 0


def test_first_identity_mismatch_keeps_all_three_independent_observations(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.join_identity = "unexpected-label"; platform.join_identity_at = 1
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    first, second, third = report["calls"]
    assert status == "failed" and report["collection_totals"] == {"attempted": 3, "joined": 3}
    assert [r["cloudtrail"]["event_id"] for r in report["calls"]] == ["event-1", "event-2", "event-3"]
    assert all(len(r["cloudtrail_observations"]) == 1 for r in report["calls"])
    assert first["observation_mismatches"] == [{"field": "user_identity.arn",
        "expected": f"arn:aws:sts::{ACCOUNT}:assumed-role/vautyn-agent-role-tf/{first['role_session_name']}",
        "observed": f"arn:aws:sts::{ACCOUNT}:assumed-role/vautyn-agent-role-tf/unexpected-label"}]
    assert not second["observation_mismatches"] and not third["observation_mismatches"]
    assert report["observation_totals"] == {"mismatched_calls": 1, "parsing_error_calls": 0}
    assert len(platform.actions) == 3 and report["budget"]["sts_attempts"] == 10


def test_observation_parsing_error_keeps_join_and_other_calls(tmp_path, monkeypatch):
    platform = Platform(Clock())
    original = platform.lookup
    def malformed_identity(**args):
        reply = original(**args)
        for item in reply["Events"]:
            detail = json.loads(item["CloudTrailEvent"])
            if detail["eventID"] == "event-1":
                detail["userIdentity"] = None
                item["CloudTrailEvent"] = json.dumps(detail)
        return reply
    platform.lookup = malformed_identity
    status, report, _, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "failed" and report["collection_totals"]["joined"] == 3
    assert report["calls"][0]["cloudtrail"]["event_id"] == "event-1"
    assert report["calls"][0]["observation_errors"] == [{"field": "userIdentity", "error_type": "invalid_shape",
        "expected": "object", "observed_type": "NoneType"}]
    assert all(not r["observation_errors"] and not r["observation_mismatches"] for r in report["calls"][1:])
    assert report["observation_totals"]["parsing_error_calls"] == 1


def test_non_assumable_role_unexpected_success_fails_without_dispatch(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.non_assumable_success = True
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "failed" and report["non_assumable_role_probe"]["outcome"] == "unexpected_success"
    assert report["non_assumable_role_probe"]["dispatch_count"] == 0
    assert len(platform.actions) == 3 and report["budget"]["sts_attempts"] == 9
    assert not any(a["RoleArn"] == probe.INVALID_ROLE_ARN for a in platform.assumptions)
    assert all(label != platform.assumptions[-1]["RoleSessionName"] for label,_,_ in platform.actions)
    assert report["collection_totals"]["joined"] == 3


def test_non_assumable_role_unexpected_error_is_recorded_and_fails(tmp_path, monkeypatch):
    platform = Platform(Clock()); platform.non_assumable_code = "ThrottlingException"
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "failed" and report["non_assumable_role_probe"]["error_code"] == "ThrottlingException"
    assert len(platform.actions) == 3 and report["collection_totals"]["joined"] == 3


def test_earlier_unique_join_cannot_hide_later_non_unique_join(tmp_path, monkeypatch):
    platform = Platform(Clock())
    original = platform.lookup
    counts = {}
    def changing_history(**args):
        name = args["LookupAttributes"][0]["AttributeValue"]
        counts[name] = counts.get(name, 0) + 1
        reply = original(**args)
        if counts[name] == 1:
            reply["Events"] = reply["Events"][:1] if name == "PutBucketPolicy" else []
        elif name == "PutBucketPolicy":
            duplicate = copy.deepcopy(reply["Events"][0])
            detail = json.loads(duplicate["CloudTrailEvent"])
            detail["eventID"] = "contradicting-event"
            duplicate["EventId"] = detail["eventID"]
            duplicate["CloudTrailEvent"] = json.dumps(detail)
            reply["Events"].append(duplicate)
        return reply
    platform.lookup = changing_history
    monkeypatch.setattr(harness, "TIMEOUT_SECONDS", 35)
    status, report, platform, _ = run_probe(tmp_path, monkeypatch, platform)
    assert status == "unresolved" and len(platform.actions) == 3
    assert report["calls"][0]["cloudtrail"]["event_id"] == "event-1"  # retained evidence
    assert report["calls"][0]["cloudtrail_joined"] is False  # no false confirmation
    assert report["collection_totals"]["joined"] == 2


def test_selector_exception_retains_join_facts_and_continues(tmp_path, monkeypatch):
    original = probe.observation
    def broken_selector(detail):
        if detail["eventID"] == "event-1":
            raise ValueError("malformed optional observation")
        return original(detail)
    monkeypatch.setattr(probe, "observation", broken_selector)
    status, report, _, _ = run_probe(tmp_path, monkeypatch)
    assert status == "failed" and report["collection_totals"]["joined"] == 3
    assert report["calls"][0]["cloudtrail"]["event_id"] == "event-1"
    assert report["calls"][0]["observation_errors"] == [{"field": "observation", "error_type": "ValueError"}]
    assert all(r["cloudtrail"]["user_identity"]["arn"] for r in report["calls"][1:])
