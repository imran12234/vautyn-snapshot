"""Offline field measurement: no AWS credentials, network, or live actions."""
from __future__ import annotations

import copy
import json
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

from scripts import field_test as field
from scripts import release_harness as harness
from vautyn.auth import INVESTIGATOR_EVENT_ROUTE_KEY, INVESTIGATOR_SESSION_ROUTE_KEY

ACCOUNT = "123456789012"
PREFIX = f"arn:aws:iam::{ACCOUNT}:"
BUCKET = "vautyn-s3-acceptance-01234567"
OUTPUTS = {"s3_acceptance_bucket_name": BUCKET, "agent_role_arn": PREFIX + "role/vautyn-agent-role-tf",
    "collector_url": "https://collector.example.test", "investigator_api_url": "https://api.example.test",
    "attribution_target_role_name": "vautyn-attribution-target-tf",
    "attribution_target_role_arn": PREFIX + "role/vautyn-attribution-target-tf",
    "attribution_deny_only_policy_arn": PREFIX + "policy/vautyn-attribution-deny-only",
    "attribution_deny_only_b_policy_arn": PREFIX + "policy/vautyn-attribution-deny-only-b"}
SPAN = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
OTHER = "01ARZ3NDEKTSV4RRFFQ69G5FAW"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(harness, "_require_committed_live_inputs", lambda: None)
    monkeypatch.setattr("boto3.client", Mock(side_effect=AssertionError("un-stubbed AWS client")))
    monkeypatch.setattr("boto3.Session", Mock(side_effect=AssertionError("un-stubbed AWS session")))
    monkeypatch.setattr("httpx.Client", Mock(side_effect=AssertionError("un-stubbed HTTP client")))


class Clock:
    def __init__(self):
        self.value = 0.0
        self.origin = datetime(2026, 10, 3, 12, tzinfo=timezone.utc)

    def monotonic(self):
        return self.value

    def sleep(self, seconds):
        assert 0 <= seconds <= 30
        self.value += seconds

    def now(self):
        return (self.origin + timedelta(seconds=self.value)).isoformat()


class Runtime:
    """Independent audit stub plus deterministic remote attribution responses."""
    def __init__(self, config, clock):
        self.config, self.clock = config, clock
        self.spec = field.load_scenarios()
        self.calls = {c["call_id"]: c for s in self.spec["scenarios"] for c in s["calls"]}
        self.aliases = list(dict.fromkeys(c["session"] for c in self.calls.values() if c["session"]))
        self.prepared, self.spans, self.events = {}, {}, {}
        self.attempts, self.lookups = [], []
        self.counts = Counter()
        self.f4_barrier = threading.Barrier(3)
        self.lock = threading.Lock()

    def preflight(self):
        pass

    def prepare(self, sid, denied):
        alias = self.aliases[len(self.prepared)]
        self.prepared[alias] = {"session_id": sid, "alias": alias, "denied": denied}
        return self.prepared[alias]

    def deliver(self, binding, span):
        cid = span.instruction.split()[-1]
        self.spans[cid] = span
        return SimpleNamespace(outcome="accepted", status_code=201)

    def mutate(self, binding, action, actual):
        alias = binding["alias"] if binding else None
        with self.lock:
            self.counts[alias] += 1
            calls = [c for c in self.calls.values() if c["session"] == alias]
            call = calls[self.counts[alias] - 1]
            cid = call["call_id"]
            self.attempts.append(cid)
        if cid.startswith("F4-"):
            self.f4_barrier.wait(timeout=3)  # Fails if the harness serializes F4.
        denied = cid in {"F5-S3", "F5-IAM"}
        parameters = ({"roleName": actual["RoleName"], "policyArn": actual["PolicyArn"]}
                      if action.startswith("iam:") else {"bucketName": actual["Bucket"], "bucketPolicy": json.loads(actual["Policy"])})
        if cid == "F5-IAM":
            parameters = None
        event = {"eventID": f"field-{cid}", "requestID": f"request-{cid}", "eventTime": self.clock.now(),
                 "eventName": action.split(":")[1], "eventSource": "iam.amazonaws.com" if action.startswith("iam:") else "s3.amazonaws.com",
                 "recipientAccountId": ACCOUNT, "requestParameters": parameters,
                 "userIdentity": {"sessionContext": {"sourceIdentity": binding["session_id"]}} if binding else {}}
        if denied:
            event["errorCode"] = "AccessDenied"
        self.events[cid] = event
        response = {"ResponseMetadata": {"RequestId": f"request-{cid}"}}
        if denied:
            response["Error"] = {"Code": "AccessDenied", "Message": "ASIA0000000000000000 do not persist"}
            raise ClientError(response, action.split(":")[1])
        return response

    def cloudtrail(self, region, **kwargs):
        self.lookups.append((region, kwargs))
        name = kwargs["LookupAttributes"][0]["AttributeValue"]
        events = [e for e in self.events.values() if e["eventName"] == name]
        split = len(events) // 2
        selected = events[split:] if "NextToken" in kwargs else events[:split]
        response = {"Events": [{"EventId": e["eventID"], "CloudTrailEvent": json.dumps(e)} for e in selected]}
        if "NextToken" not in kwargs:
            response["NextToken"] = "page-two"
        return response

    def worker_logs(self, event_id, start, end, *, deadline=None):
        if event_id == "field-F9-1":
            return [{"timestamp": self.events["F9-1"]["eventTime"], "category": "attribution_skipped",
                     "attribution_state": "skipped", "attribution_reason": "source_identity_absent",
                     "message_completed": True, "receive_count": 1}], True
        assert event_id == "field-F7-1"
        timestamp = field.instant(self.events["F7-1"]["eventTime"]) + timedelta(seconds=1)
        return [{"timestamp": timestamp.isoformat(), "processing_state": "retry",
                 "retry_reason": "no_candidates", "receive_count": 1}], True

    def correlation(self, cid):
        event, call = self.events[cid], self.calls[cid]
        expected = field.expected_branch(call, field.evidence_check(event))
        # Fixed remote answers are fixtures; they do not establish ground truth.
        status = expected["status"]
        matched = self.spans[cid].span_id if status == "match" and cid != "F6b-2" else None
        if cid == "F6b-2":
            matched = self.spans["F6b-1"].span_id
        candidates = [span.span_id for k, span in self.spans.items() if self.calls[k]["session"] == call["session"]]
        rejection = expected.get("candidate_rejection")
        return {"kind": "correlation", "event_id": event["eventID"],
                "session_id": event["userIdentity"]["sessionContext"]["sourceIdentity"],
                "aws_observation": {"event_id": event["eventID"], "error_code": event.get("errorCode")},
                "attribution": {"status": status, "terminal": True, "matched_span_id": matched,
                    "finalization_reason": expected["reason"], "correlated_at": self.clock.now(),
                    "candidates": [{"span_id": s, "eligibility_reason": rejection} for s in candidates]},
                "retry_clock": {"first_received_at": event["eventTime"]}, "receive_count": {"value": "2"}}

    def get(self, path):
        if path.startswith("/events/"):
            if not path.endswith("/findings"):
                return 404, {"message": "Not Found"}
            cid = path.removeprefix("/events/field-").removesuffix("/findings")
            event = self.events[cid]
            expected = field.expected_branch(self.calls[cid], field.evidence_check(event))
            outcome, reason = expected["policy"].split("/")
            sid = event["userIdentity"].get("sessionContext", {}).get("sourceIdentity")
            return 200, {"aws_account": ACCOUNT, "event_id": event["eventID"],
                "session_link": {"status": "linked" if sid else "no_session_identity_recorded", "session_id": sid},
                "policy_findings": {"status": "stored", "findings": [{"outcome": outcome, "reason": reason,
                    "aws_observation": {"account": ACCOUNT, "event_id": event["eventID"]}}]}}
        sid = path.split("/")[2]
        items = [self.correlation(cid) for cid, event in self.events.items()
                 if event["userIdentity"].get("sessionContext", {}).get("sourceIdentity") == sid]
        return 200, {"aws_account": ACCOUNT, "session_id": sid, "truncated_scan": False,
                     "items": items, "next_cursor": None}


def make_execution(tmp_path, runtime_class=Runtime):
    clock = Clock()
    config = field.configuration("us-east-1", ACCOUNT, OUTPUTS.__getitem__)
    runtime = runtime_class(config, clock)
    journal = harness.Journal(tmp_path, "offline", "0" * 40)
    execution = field.Execution(field.load_scenarios(), config, journal, runtime,
        monotonic=clock.monotonic, sleep=clock.sleep, now=clock.now)
    return execution, runtime, clock


def test_full_frozen_run_journals_truth_and_scores_all_25_without_network(tmp_path):
    clock = Clock()
    config = field.configuration("us-east-1", ACCOUNT, OUTPUTS.__getitem__)
    runtime = Runtime(config, clock)
    investigator = SimpleNamespace(get=runtime.get, close=Mock())
    status, path = field.run_field_test(confirm=True, journal_dir=tmp_path,
        preflight=lambda region: ACCOUNT, output=OUTPUTS.__getitem__, runtime_factory=lambda c: runtime,
        investigator_factory=lambda *args: investigator, monotonic=clock.monotonic, sleep=clock.sleep, now=clock.now, seed=37)
    report = json.loads(path.read_text())
    assert status == "completed"  # Measurement complete, despite predicted wrong attribution.
    assert len(runtime.attempts) == len(set(runtime.attempts)) == 25
    assert report["correctness_totals"] == {"correct_match": 17, "abstained_truth_exists": 5,
                                            "abstained_truth_null": 2, "confident_wrong": 1}
    assert report["predicted_confident_wrong"] == ["F6b-2"]
    assert report["unpredicted_confident_wrong"] == []
    records = {r["call_id"]: r for r in report["calls"]}
    assert records["F6b-2"]["truth_span"] is None
    assert records["F6b-2"]["observed"]["matched_span_id"] == records["F6b-1"]["truth_span"]
    assert records["F7-1"]["retry_evidence"] == "retry_exercised"
    assert (field.instant(records["F7-1"]["timings"]["collector_post_start"])
            - field.instant(records["F7-1"]["timings"]["aws_dispatch"])).total_seconds() == 60
    assert records["F5-IAM"]["error_code"] == "AccessDenied"
    assert records["F8-IAM"]["actual"]["PolicyArn"] == OUTPUTS["attribution_deny_only_b_policy_arn"]
    assert records["F8-IAM"]["declared"]["PolicyArn"] == OUTPUTS["attribution_deny_only_policy_arn"]
    assert all(r["score"].get("abstention_kind") == "required_fail_closed" for r in
               (records["F8-IAM"], records["F8-S3"], records["F5-IAM"]))
    assert all(all(v == "agree" for v in r["score"]["prediction_agreement"].values()) for r in records.values())
    assert records["F3-2"]["timings"]["dispatch_offset_s"] == 10
    assert records["F3b-2"]["timings"]["dispatch_offset_s"] == 120
    assert runtime.prepared["F5-s1"]["denied"]
    assert not runtime.prepared["F5-s2"]["denied"]
    assert all(region == "us-east-1" for region, _ in runtime.lookups)
    assert any("NextToken" in kwargs for _, kwargs in runtime.lookups)
    f10 = json.loads(path.with_name(report["f10_participant_file"]).read_text())
    assert len(f10["events"]) == len({e["event_id"] for e in f10["events"]}) == 10
    assert Counter(e["stratum"] for e in f10["events"] if e["arm"] == "A_without_vautyn") == Counter(
                   e["stratum"] for e in f10["events"] if e["arm"] == "B_with_vautyn")
    assert [e["arm"][0] for e in f10["events"]] == list("ABABABABAB")
    assert "truth_span" not in json.dumps(f10)
    export = path.with_name(report["baseline_span_export"]).read_text()
    assert "request_id" not in export and "request-F" not in export
    assert "ASIA0000000000000000" not in path.read_text()
    investigator.close.assert_called_once()


def test_confirmation_and_frozen_digest_block_before_any_remote_call(tmp_path):
    forbidden = Mock(side_effect=AssertionError("must not read AWS"))
    status, _ = field.run_field_test(confirm=False, journal_dir=tmp_path,
                                    preflight=forbidden, output=forbidden)
    assert status == "blocked_precondition"
    forbidden.assert_not_called()
    frozen = tmp_path / "field-v1.json"
    frozen.write_text("{}")
    frozen.with_suffix(".sha256").write_text(field.FROZEN_SHA256)
    with pytest.raises(harness.PreconditionError, match="digest mismatch"):
        field.load_scenarios(frozen)


def test_timeout_and_no_rerun_guard_preserve_uncertain_action(tmp_path):
    execution, runtime, _ = make_execution(tmp_path)
    execution.prepare()
    call = runtime.calls["F6a-1"]
    runtime.mutate = Mock(side_effect=ReadTimeoutError(endpoint_url="https://do-not-log.example"))
    execution.dispatch(call)
    record = execution.records["F6a-1"]
    assert record["execution"] == "uncertain_execution" and record["request_id"] is None
    with pytest.raises(harness.PreconditionError, match="no-rerun"):
        execution.dispatch(call)
    runtime.mutate.assert_called_once()
    assert "do-not-log" not in execution.journal.path.read_text()


def test_action_budget_and_unaccepted_before_telemetry_prevent_dispatch(tmp_path):
    execution, runtime, _ = make_execution(tmp_path)
    execution.prepare()
    call = runtime.calls["F1-1"]
    span = execution.capture(call)
    runtime.deliver = Mock(return_value=SimpleNamespace(outcome="uncertain", status_code=None))
    assert execution.deliver(call, span) is False
    assert execution.records[call["call_id"]]["execution"] == "telemetry_failed"
    assert runtime.attempts == []
    execution.attempted = {str(i) for i in range(25)}
    with pytest.raises(harness.PreconditionError, match="budget"):
        execution.dispatch(call)
    assert runtime.attempts == []


@pytest.mark.parametrize("status,truth,matched,expected", [
    ("match", SPAN, SPAN, "correct_match"), ("match", SPAN, OTHER, "confident_wrong"),
    ("match", None, SPAN, "confident_wrong"), ("match", None, None, "unresolved"),
    ("ambiguous", SPAN, None, "abstained_truth_exists"), ("ambiguous", None, None, "abstained_truth_null"),
    ("no_match", SPAN, None, "abstained_truth_exists"), ("no_match", None, None, "abstained_truth_null"),
    ("attribution_skipped", SPAN, None, "abstained_truth_exists"),
    ("attribution_skipped", None, None, "abstained_truth_null")])
def test_correctness_independent_of_prediction(status, truth, matched, expected):
    call = field.load_scenarios()["scenarios"][0]["calls"][0]
    record = {"truth_span": truth, "error_code": None,
        "cloudtrail": {"eventSource": "iam.amazonaws.com", "requestParameters": {"roleName": "role", "policyArn": READONLY}},
        "observed": {"status": status, "matched_span_id": matched, "reason": "unexpected", "policy": "within_boundary/approved_tuple"}}
    assert field.score_call(call, record, {})["correctness"] == expected


READONLY = field.READONLY


@pytest.mark.parametrize("parameters,rejection,status", [
    (None, "event_resource_unavailable", "no_match"), ({"roleName": "role"}, "event_policy_unavailable", "no_match"),
    ({"roleName": "role", "policyArn": READONLY}, None, "match")])
def test_iam_conditional_branch_requires_both_aws_fields(parameters, rejection, status):
    call = next(c for s in field.load_scenarios()["scenarios"] for c in s["calls"] if c["call_id"] == "F5-IAM")
    branch = field.expected_branch(call, field.evidence_check({"eventSource": "iam.amazonaws.com", "requestParameters": parameters}))
    assert branch["status"] == status
    assert branch.get("candidate_rejection") == rejection


def test_worker_retry_evidence_requires_logs_and_known_first_attempt():
    accepted = "2026-10-03T12:01:00Z"
    assert field.retry_evidence([], accepted, True) == "retry_unknown"
    assert field.retry_evidence([{"timestamp": "2026-10-03T12:00:01Z", "processing_state": "retry",
                                 "retry_reason": "no_candidates", "receive_count": 2}], accepted, False) == "retry_exercised"
    assert field.retry_evidence([{"timestamp": "2026-10-03T12:01:01Z", "processing_state": "finalized",
                                 "receive_count": 1}], accepted, True) == "retry_not_exercised"
    assert field.retry_evidence([{"timestamp": "2026-10-03T12:01:01Z", "processing_state": "finalized",
                                 "receive_count": 2}], accepted, True) == "retry_unknown"


def test_cloudtrail_join_is_unique_complete_and_independent(tmp_path):
    execution, runtime, clock = make_execution(tmp_path)
    execution.run()
    records = list(execution.records.values())
    start, end = clock.origin - timedelta(seconds=5), field.instant(clock.now())
    duplicate = copy.deepcopy(runtime.events["F6b-2"])
    duplicate["eventID"] = "different-event-same-request"
    runtime.events["duplicate"] = duplicate
    joined = field.lookup_truth(runtime, records, execution.config, start, end)
    assert "request-F6b-2" not in joined
    assert joined["request-F6b-1"]["eventID"] == "field-F6b-1"
    runtime.cloudtrail = Mock(return_value={"Events": [{"EventId": "field-F6b-1",
        "CloudTrailEvent": json.dumps(runtime.events["F6b-1"])}], "NextToken": "repeated"})
    assert field.lookup_truth(runtime, records, execution.config, start, end) == {}


def test_missing_audit_truth_stays_unresolved_despite_investigator_matches(tmp_path):
    execution, runtime, clock = make_execution(tmp_path)
    execution.run()
    runtime.cloudtrail = Mock(return_value={"Events": []})
    investigator = SimpleNamespace(get=Mock(side_effect=AssertionError("no truth; must not inspect Vautyn")))
    field.collect(execution, investigator, clock.monotonic() + 31)
    assert all(field.score_call(runtime.calls[cid], r, execution.records)["correctness"] == "unresolved"
               for cid, r in execution.records.items())
    investigator.get.assert_not_called()


def test_mutating_clients_have_one_attempt_and_session_policy_preserves_implicit_denial(monkeypatch):
    import boto3
    operator = Mock()
    assumed = Mock()
    operator.client.return_value.assume_role.return_value = {"SourceIdentity": "v" + "a" * 32,
        "Credentials": {"AccessKeyId": "not-logged", "SecretAccessKey": "not-logged", "SessionToken": "not-logged"}}
    monkeypatch.setattr(boto3, "Session", Mock(side_effect=[operator, assumed]))
    config = field.configuration("us-east-1", ACCOUNT, OUTPUTS.__getitem__)
    runtime = field.AwsRuntime(config)
    runtime.prepare("v" + "a" * 32, False)
    for calls in (operator.client.call_args_list, assumed.client.call_args_list):
        assert all(c.kwargs["config"].retries == {"mode": "standard", "total_max_attempts": 1} for c in calls)
    policy = json.loads(operator.client.return_value.assume_role.call_args.kwargs["Policy"])
    assert not any(s["Effect"] == "Deny" for s in policy["Statement"])
    iam = next(s for s in policy["Statement"] if s["Action"] == "iam:AttachRolePolicy")
    assert iam["Resource"] == config.target_arn
    assert iam["Condition"]["ArnEquals"]["iam:PolicyARN"] == [config.policy_a, config.policy_b, READONLY]


@pytest.mark.parametrize("parameters,rejection", [
    ({"bucketName": BUCKET}, "event_policy_unavailable"),
    ({"bucketPolicy": {"Statement": []}}, "event_resource_unavailable")])
def test_concurrent_s3_missing_evidence_fails_closed(parameters, rejection):
    call = next(c for s in field.load_scenarios()["scenarios"] for c in s["calls"] if c["call_id"] == "F4-1")
    evidence = field.evidence_check({"eventSource": "s3.amazonaws.com", "requestParameters": parameters})
    expected = field.expected_branch(call, evidence)
    assert expected["status"] == "no_match" and expected["abstention_kind"] == "required_fail_closed"
    record = {"truth_span": SPAN, "error_code": "OperationAborted",
        "cloudtrail": {"eventSource": "s3.amazonaws.com", "requestParameters": parameters, "errorCode": "OperationAborted"},
        "observed": {"status": "no_match", "matched_span_id": None, "reason": "candidates_not_attributed",
                     "candidate_rejection": [rejection], "policy": "cannot_evaluate/unsupported_action", "error_code": "OperationAborted"}}
    score = field.score_call(call, record, {})
    assert score["correctness"] == "abstained_truth_exists"
    assert score["prediction_agreement"]["candidate_rejection"] == "agree"


def test_timing_preconditions_do_not_hide_wrong_matches_or_policy_disagreement():
    call = next(c for s in field.load_scenarios()["scenarios"] for c in s["calls"] if c["call_id"] == "F3-2")
    record = {"truth_span": SPAN, "error_code": None,
        "cloudtrail": {"eventTime": "2026-10-03T12:00:00Z", "eventSource": "s3.amazonaws.com",
                      "requestParameters": {"bucketName": BUCKET, "bucketPolicy": harness.s3_test_policy(BUCKET)}},
        "observed": {"status": "match", "matched_span_id": OTHER, "reason": "match", "policy": "violation/unapproved_tuple"}}
    score = field.score_call(call, record, {})  # Missing timing precondition evidence.
    assert score["correctness"] == "confident_wrong"
    assert score["prediction_agreement"]["status"] == "precondition_not_met"
    assert score["prediction_agreement"]["policy"] == "disagree"
    assert not score["predicted_confident_wrong"]


def test_investigator_session_pagination_finds_event_not_just_first_span(tmp_path):
    execution, runtime, _ = make_execution(tmp_path)
    execution.run()
    detail = runtime.events["F6a-1"]  # A correlation without any span still must be read.
    original = runtime.get
    def get(path):
        code, data = original(path)
        if path.startswith("/sessions/") and "cursor=" not in path:
            data = dict(data, items=[], next_cursor="page/two")
        return code, data
    observed = field.observed_result(get, detail, ACCOUNT)
    assert observed["status"] == "no_match" and observed["reason"] == "no_candidates"
    def truncated(path):
        code, data = original(path)
        if path.startswith("/sessions/"):
            data = dict(data, truncated_scan=True)
        return code, data
    with pytest.raises(harness.HarnessError, match="incomplete"):
        field.observed_result(truncated, detail, ACCOUNT)


def test_balanced_selection_is_seeded_and_refuses_missing_strata(tmp_path):
    execution, runtime, clock = make_execution(tmp_path)
    execution.run()
    field.collect(execution, SimpleNamespace(get=runtime.get), clock.monotonic() + 100)
    for cid, record in execution.records.items():
        record["score"] = field.score_call(runtime.calls[cid], record, execution.records)
    records = list(execution.records.values())
    assert field.f10_selection(records, 29) == field.f10_selection(list(reversed(records)), 29)
    assert field.f10_selection(records, 29)["events"] != field.f10_selection(records, 42)["events"]
    assert field.f10_selection([r for r in records if r["call_id"] != "F5-IAM"], 29)["status"] == "unavailable"


def test_cloudtrail_sdk_stubber_validates_the_read_only_lookup(monkeypatch):
    import boto3
    from botocore.stub import Stubber
    # The underlying SDK receives an explicit synthetic credential provider;
    # Stubber consumes the request before any HTTP request can be sent.
    session = boto3.session.Session(aws_access_key_id="synthetic", aws_secret_access_key="synthetic", region_name="us-east-2")
    client = session.client("cloudtrail", config=field.NO_RETRIES)
    monkeypatch.setattr(boto3, "Session", lambda **kwargs: Mock(client=Mock(return_value=client)))
    config = field.configuration("us-east-2", ACCOUNT, OUTPUTS.__getitem__)
    runtime = field.AwsRuntime(config)
    start = datetime(2026, 10, 3, 12, tzinfo=timezone.utc)
    detail = {"eventID": "independent-event", "eventTime": start.isoformat(), "requestID": "independent-request",
              "recipientAccountId": ACCOUNT, "eventSource": "iam.amazonaws.com", "eventName": "AttachRolePolicy"}
    with Stubber(client) as stub:
        stub.add_response("lookup_events", {"Events": [{"EventId": "independent-event", "CloudTrailEvent": json.dumps(detail)}]},
                          {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "AttachRolePolicy"}],
                           "StartTime": start, "EndTime": start + timedelta(seconds=1), "MaxResults": 50})
        joined = field.lookup_truth(runtime, [{"action": "iam:AttachRolePolicy", "request_id": "independent-request"}],
                                   config, start, start + timedelta(seconds=1))
        assert joined["independent-request"]["eventID"] == "independent-event"
        stub.assert_no_pending_responses()


def test_cli_routes_field_mode_without_authorizing_a_run(monkeypatch, tmp_path):
    report = tmp_path / "synthetic-report.json"
    report.write_text('{}')
    run = Mock(return_value=("blocked_precondition", report))
    monkeypatch.setattr(field, "run_field_test", run)
    assert harness.main(["field-test", "--seed", "12"]) == 1
    assert run.call_args.kwargs == {"confirm": False, "region": "us-east-1", "seed": 12}


@pytest.mark.parametrize("cid", ["F1-3", "F4-2", "F7-1"])
@pytest.mark.parametrize("raises", [False, True])
def test_delivery_failure_preserves_remaining_calls_collection_and_scores(tmp_path, cid, raises):
    clock = Clock()
    config = field.configuration("us-east-1", ACCOUNT, OUTPUTS.__getitem__)
    runtime = Runtime(config, clock)
    if cid.startswith("F4-"):
        runtime.f4_barrier = threading.Barrier(2)
    original = runtime.deliver
    def deliver(binding, span):
        # Keep the uncertain delivery in the stub's evidence: the harness may
        # not assume a delivery failure means the collector never accepted it.
        result = original(binding, span)
        if span.instruction.split()[-1] == cid:
            if raises:
                raise OSError("collector unavailable")
            return SimpleNamespace(outcome="uncertain", status_code=503)
        return result
    runtime.deliver = deliver
    investigator = SimpleNamespace(get=runtime.get, close=Mock())
    status, path = field.run_field_test(confirm=True, journal_dir=tmp_path,
        preflight=lambda region: ACCOUNT, output=OUTPUTS.__getitem__, runtime_factory=lambda c: runtime,
        investigator_factory=lambda *args: investigator, monotonic=clock.monotonic, sleep=clock.sleep, now=clock.now)
    report = json.loads(path.read_text())
    records = {r["call_id"]: r for r in report["calls"]}
    assert status == report["status"] == "unresolved"
    assert records[cid]["telemetry_failed"] is True
    assert records[cid]["errors"][0]["stage"] == ("telemetry_late_60s" if cid == "F7-1" else "telemetry_before")
    assert "telemetry_" in report["reason"]
    assert runtime.lookups and "F9-1" in runtime.attempts
    assert len(runtime.attempts) == len(set(runtime.attempts)) == (25 if cid == "F7-1" else 24)
    if cid != "F7-1":
        assert cid not in runtime.attempts
        assert records[cid]["execution"] == "telemetry_failed"
        assert "aws_dispatch" not in records[cid]["timings"]
        assert records[cid]["score"]["correctness"] == "unresolved"
        assert clock.monotonic() == max(r.get("dispatch_monotonic", 0) for r in records.values()) + harness.TIMEOUT_SECONDS
    else:
        assert records[cid]["execution"] == "executed"
        assert records[cid]["retry_evidence"] == "retry_unknown"
    assert all(r["score"]["correctness"] != "unresolved" for c, r in records.items() if c != cid)
    assert sum(report["correctness_totals"].values()) == 25
    investigator.close.assert_called_once()


@pytest.mark.parametrize("error", [harness.PreconditionError("no-rerun guard violated"), ValueError("unexpected execution error")])
def test_unexpected_run_exception_after_dispatch_still_collects_and_scores(tmp_path, monkeypatch, error):
    clock = Clock()
    config = field.configuration("us-east-1", ACCOUNT, OUTPUTS.__getitem__)
    runtime = Runtime(config, clock)
    original = field.Execution.run
    def run(execution):
        original(execution)
        raise error
    monkeypatch.setattr(field.Execution, "run", run)
    status, path = field.run_field_test(confirm=True, journal_dir=tmp_path,
        preflight=lambda region: ACCOUNT, output=OUTPUTS.__getitem__, runtime_factory=lambda c: runtime,
        investigator_factory=lambda *args: SimpleNamespace(get=runtime.get, close=Mock()),
        monotonic=clock.monotonic, sleep=clock.sleep, now=clock.now)
    report = json.loads(path.read_text())
    assert status == "unresolved"
    assert report["reason"] == f"field_calls: {error}"
    assert runtime.lookups and len(runtime.attempts) == 25
    assert report["correctness_totals"].get("unresolved", 0) == 0
    assert sum(report["correctness_totals"].values()) == 25


def test_mid_run_guard_failure_does_not_stop_remaining_calls(tmp_path, monkeypatch):
    clock = Clock()
    config = field.configuration("us-east-1", ACCOUNT, OUTPUTS.__getitem__)
    runtime = Runtime(config, clock)
    original = field.Execution.dispatch
    def dispatch(execution, call, barrier=None):
        if call["call_id"] == "F1-3":
            raise harness.PreconditionError("no-rerun guard violated")
        return original(execution, call, barrier)
    monkeypatch.setattr(field.Execution, "dispatch", dispatch)
    status, path = field.run_field_test(confirm=True, journal_dir=tmp_path,
        preflight=lambda region: ACCOUNT, output=OUTPUTS.__getitem__, runtime_factory=lambda c: runtime,
        investigator_factory=lambda *args: SimpleNamespace(get=runtime.get, close=Mock()),
        monotonic=clock.monotonic, sleep=clock.sleep, now=clock.now)
    report = json.loads(path.read_text())
    assert status == "unresolved"
    assert report["reason"] == "aws_dispatch: no-rerun guard violated"
    assert len(runtime.attempts) == len(set(runtime.attempts)) == 24
    assert "F1-3" not in runtime.attempts and "F9-1" in runtime.attempts
    assert runtime.lookups and report["correctness_totals"]["unresolved"] == 1


def test_unexpected_collection_exception_retries_read_only_collection_to_deadline(tmp_path, monkeypatch):
    clock = Clock()
    config = field.configuration("us-east-1", ACCOUNT, OUTPUTS.__getitem__)
    runtime = Runtime(config, clock)
    original = field.collect
    calls = []
    def collect(execution, investigator, deadline):
        calls.append(deadline)
        if len(calls) == 1:
            raise RuntimeError("audit reader unavailable")
        return original(execution, investigator, deadline)
    monkeypatch.setattr(field, "collect", collect)
    status, path = field.run_field_test(confirm=True, journal_dir=tmp_path,
        preflight=lambda region: ACCOUNT, output=OUTPUTS.__getitem__, runtime_factory=lambda c: runtime,
        investigator_factory=lambda *args: SimpleNamespace(get=runtime.get, close=Mock()),
        monotonic=clock.monotonic, sleep=clock.sleep, now=clock.now)
    report = json.loads(path.read_text())
    assert status == "unresolved"
    assert report["reason"] == "field_poll: audit reader unavailable"
    assert len(calls) == 2 and calls[0] == calls[1]
    assert len(runtime.attempts) == len(set(runtime.attempts)) == 25
    assert sum(report["correctness_totals"].values()) == 25
    assert report["correctness_totals"].get("unresolved", 0) == 0


def test_completed_is_only_allowed_for_field_measurement(tmp_path):
    journal = harness.Journal(tmp_path, "status-test", "0" * 40)
    with pytest.raises(ValueError, match="invalid final status"):
        journal.finish("completed")
    journal.update(mode="field-test")
    journal.finish("completed")
    assert journal.data["status"] == "completed"


def test_field_console_prints_correctness_totals_without_answer_key(monkeypatch, tmp_path, capsys):
    report = tmp_path / "synthetic-report.json"
    totals = {"correct_match": 17, "confident_wrong": 1}
    report.write_text(json.dumps({"correctness_totals": totals, "f10_answer_key": ["private answer"]}))
    monkeypatch.setattr(field, "run_field_test", Mock(return_value=("completed", report)))
    assert harness.main(["field-test"]) == 0
    output = capsys.readouterr().out
    assert output.strip() == f'completed: {report}; correctness_totals={json.dumps(totals, sort_keys=True)}'
    assert "private answer" not in output and "f10_answer_key" not in output


def test_read_paths_follow_the_authenticated_investigator_routes(tmp_path):
    execution, runtime, clock = make_execution(tmp_path)
    execution.run()
    paths = []
    def get(path):
        paths.append(path)
        return runtime.get(path)
    detail = runtime.events["F1-1"]
    assert field.observed_result(get, detail, ACCOUNT)["status"] == "match"
    sid = detail["userIdentity"]["sessionContext"]["sourceIdentity"]
    assert paths == [INVESTIGATOR_EVENT_ROUTE_KEY.split(" ", 1)[1].replace("{event_id}", detail["eventID"]),
                     INVESTIGATOR_SESSION_ROUTE_KEY.split(" ", 1)[1].replace("{session_id}", sid) + "?limit=100"]


def test_f9_finding_does_not_infer_worker_acknowledgement(tmp_path):
    execution, runtime, clock = make_execution(tmp_path)
    execution.run()
    result = field.observed_result(runtime.get, runtime.events["F9-1"], ACCOUNT)
    assert result["status"] == "attribution_unknown"
    assert result["reason"] == "worker_evidence_unavailable"
    original = runtime.worker_logs
    def logs(event_id, *args, **kwargs):
        if event_id != "field-F9-1":
            return original(event_id, *args, **kwargs)
        return [{"timestamp": clock.now(), "category": "missing_source_identity",
                 "message_completed": False, "receive_count": 9}], True
    runtime.worker_logs = logs
    field.collect(execution, SimpleNamespace(get=runtime.get), clock.monotonic() + 50)
    record = execution.records["F9-1"]
    score = field.score_call(runtime.calls["F9-1"], record, execution.records)
    assert record["observed"]["status"] == "attribution_retry"
    assert record["observed"]["reason"] == "missing_source_identity"
    assert score["correctness"] == "unresolved"
    assert score["prediction_agreement"]["status"] == score["prediction_agreement"]["reason"] == "disagree"
    assert score["unresolved_reason"] == "worker_retrying_without_source_identity"


def test_f9_evidence_requires_exact_completed_worker_log_fields():
    retry = {"timestamp": "2026-10-03T12:00:00Z", "category": "missing_source_identity", "message_completed": False}
    skip = {"timestamp": "2026-10-03T12:01:00Z", "category": "attribution_skipped",
            "attribution_state": "skipped", "attribution_reason": "source_identity_absent", "message_completed": True}
    assert field.identity_evidence([])["status"] == "attribution_unknown"
    assert field.identity_evidence([dict(skip, message_completed=False)])["status"] == "attribution_unknown"
    assert field.identity_evidence([dict(skip, attribution_reason="other")])["status"] == "attribution_unknown"
    assert field.identity_evidence([skip, retry])["status"] == "attribution_skipped"
    assert field.identity_evidence([skip, dict(retry, timestamp="2026-10-03T12:02:00Z")])["status"] == "attribution_retry"


def saved_run(tmp_path):
    clock = Clock()
    config = field.configuration("us-east-1", ACCOUNT, OUTPUTS.__getitem__)
    runtime = Runtime(config, clock)
    _, path = field.run_field_test(confirm=True, journal_dir=tmp_path,
        preflight=lambda region: ACCOUNT, output=OUTPUTS.__getitem__, runtime_factory=lambda c: runtime,
        investigator_factory=lambda *args: SimpleNamespace(get=runtime.get, close=Mock()),
        monotonic=clock.monotonic, sleep=clock.sleep, now=clock.now, seed=37)
    return path, runtime, clock


@pytest.mark.parametrize("f9_retry", [False, True])
def test_rescore_recollects_existing_calls_without_mutating_or_changing_original(tmp_path, monkeypatch, f9_retry):
    source, runtime, clock = saved_run(tmp_path)
    saved = json.loads(source.read_text())
    # Reproduce the old report's unavailable results, without changing the
    # independently recorded request IDs, audit identities or execution times.
    for record in saved["calls"]:
        record.pop("observed", None)
        record["score"] = {"correctness": "unresolved", "prediction_agreement": {}}
    saved["correctness_totals"] = {"unresolved": 25}
    saved["f10"] = {"status": "unavailable", "events": []}
    source.write_text(json.dumps(saved))
    original_bytes = source.read_bytes()
    original_artifacts = {p: p.read_bytes() for p in tmp_path.glob("field-test-*.json")}
    attempted = list(runtime.attempts)
    forbidden = Mock(side_effect=AssertionError("rescore must never execute AWS calls"))
    for name in ("prepare", "deliver", "mutate", "preflight"):
        setattr(runtime, name, forbidden)
    for name in ("run", "prepare", "capture", "deliver", "dispatch"):
        monkeypatch.setattr(field.Execution, name, forbidden)
    monkeypatch.setattr(field, "AwsRuntime", forbidden)
    monkeypatch.setattr(harness, "_aws_preflight", forbidden)
    original_logs = runtime.worker_logs
    if f9_retry:
        def logs(event_id, *args, **kwargs):
            if event_id == "field-F9-1":
                return [{"timestamp": clock.now(), "category": "missing_source_identity",
                         "message_completed": False, "receive_count": 9}], True
            return original_logs(event_id, *args, **kwargs)
        runtime.worker_logs = logs
    reader = SimpleNamespace(cloudtrail=runtime.cloudtrail, worker_logs=runtime.worker_logs)
    investigator = SimpleNamespace(get=runtime.get, close=Mock())
    status, report_path = field.rescore_field_test(source, journal_dir=tmp_path / "rescore",
        account_reader=lambda region: ACCOUNT, output=OUTPUTS.__getitem__, runtime_factory=lambda c: reader,
        investigator_factory=lambda *args: investigator, monotonic=clock.monotonic, sleep=clock.sleep, now=clock.now)
    report = json.loads(report_path.read_text())
    assert status == ("unresolved" if f9_retry else "completed")
    assert report["execution_mode"] == "read_only_rescore" and report["live_action"] == "not_started"
    assert report["rescore_of"]["run_id"] == saved["run_id"]
    assert report["seed"] == 37 and len(report["calls"]) == 25
    assert source.read_bytes() == original_bytes
    assert all(p.read_bytes() == contents for p, contents in original_artifacts.items())
    assert runtime.attempts == attempted
    forbidden.assert_not_called()
    records = {r["call_id"]: r for r in report["calls"]}
    assert all(records[r["call_id"]]["request_id"] == r["request_id"] for r in saved["calls"])
    assert all(records[r["call_id"]]["timings"]["aws_dispatch"] == r["timings"]["aws_dispatch"] for r in saved["calls"])
    assert report["correctness_totals"].get("unresolved", 0) == (1 if f9_retry else 0)
    if f9_retry:
        assert records["F9-1"]["score"]["prediction_agreement"]["status"] == "disagree"
    assert report["f10"]["status"] == "ready" and len(report["f10"]["events"]) == 10
    participant = json.loads(report_path.with_name(report["f10_participant_file"]).read_text())
    assert "truth_span" not in json.dumps(participant) and "call_id" not in json.dumps(participant)
    log = report_path.with_suffix('.log').read_text()
    assert "rescore" in log and "collection: joined=25; observed=25" in log and "scoring complete" in log
    assert "request-F" not in log and SPAN not in log and "truth_span" not in log
    investigator.close.assert_called_once()


def test_rescore_rejects_duplicate_calls_before_network(tmp_path):
    source, runtime, clock = saved_run(tmp_path)
    saved = json.loads(source.read_text())
    saved["calls"][1] = saved["calls"][0]
    source.write_text(json.dumps(saved))
    forbidden = Mock(side_effect=AssertionError("no network for invalid journal"))
    with pytest.raises(harness.PreconditionError, match="25 unique"):
        field.rescore_field_test(source, account_reader=forbidden, runtime_factory=forbidden)
    forbidden.assert_not_called()


def test_rescore_cli_cannot_authorize_a_new_live_run(monkeypatch, tmp_path):
    source = tmp_path / "original.json"
    report = tmp_path / "rescored.json"
    report.write_text('{"correctness_totals": {"correct_match": 17}}')
    read = Mock(return_value=("completed", report))
    live = Mock(side_effect=AssertionError("live execution forbidden"))
    monkeypatch.setattr(field, "rescore_field_test", read)
    monkeypatch.setattr(field, "run_field_test", live)
    assert harness.main(["field-test", "--rescore", str(source)]) == 0
    read.assert_called_once_with(source, region="us-east-1")
    live.assert_not_called()
    with pytest.raises(SystemExit) as exc:
        harness.main(["field-test", "--rescore", str(source), "--confirm-live-aws-action"])
    assert exc.value.code == 2
    live.assert_not_called()


def test_rescore_runtime_exposes_only_read_services(monkeypatch):
    import boto3
    session = Mock()
    monkeypatch.setattr(boto3, "Session", Mock(return_value=session))
    runtime = field.AwsReadRuntime(field.configuration("us-east-1", ACCOUNT, OUTPUTS.__getitem__))
    assert {c.args[0] for c in session.client.call_args_list} == {"cloudtrail", "logs"}
    assert not any(hasattr(runtime, name) for name in ("mutate", "prepare", "deliver", "preflight"))


def test_live_command_log_records_progress_without_answers(tmp_path):
    source, _, _ = saved_run(tmp_path)
    log = source.with_suffix('.log').read_text()
    assert all(fragment in log for fragment in ("preparing sessions", "scenario: F1", "dispatch F9-1", "collection:", "scoring complete"))
    assert "request-F" not in log and "truth_span" not in log
