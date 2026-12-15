"""Local tests for Alpha 0.1 Part 4.1 policy-finding records and persistence.

Inputs are fictional. These tests do not call AWS, read live evidence, or
activate processing.
"""

from __future__ import annotations

import copy
import json
from dataclasses import fields, replace
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Mapping
from unittest.mock import MagicMock

import pytest
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.exceptions import ClientError, EndpointConnectionError, ReadTimeoutError

from scripts.build_lambda import (
    APPLICATION_MODULES,
    COLLECTOR_APPLICATION_MODULES,
    INVESTIGATOR_APPLICATION_MODULES,
)
from vautyn.boundary import parse_boundary
from vautyn.correlate import parse_event
from vautyn.evaluate import (
    REASON_NO_APPLICABLE_BOUNDARY,
    REASON_RESOURCE_MISSING,
    REASON_UNAPPROVED_TUPLE,
    evaluate_boundary,
)
from vautyn.policy_finding import (
    PolicyFindingIdentityError,
    PolicyFindingProvenanceError,
    PolicyFindingRecordError,
    StoredPolicyFinding,
    build_policy_finding_record,
    compute_semantic_digest,
    parse_stored_finding_item,
    stored_semantic_digest,
)
from vautyn.policy_finding_store import (
    DynamoPolicyFindingStore,
    PolicyFindingConflictError,
    PolicyFindingPersistenceError,
    PolicyFindingRecoveryError,
    PolicyFindingWriteRejected,
    PolicyFindingWriteUncertain,
)
from vautyn.score import select_match

ACCOUNT = "123456789012"
OTHER_ACCOUNT = "210987654321"
AGENT_ID = "iam-maintenance-agent"
EXEC_ROLE = "example-agent-role"
TARGET_ROLE = "example-target-role"
POLICY_A = "example-deny-only-a"
POLICY_B = "example-deny-only-b"
EVENT_ID = "00000000-1111-2222-3333-555555555555"
SOURCE_IDENTITY = "v-synthetic-evaluate-00000001"
EVALUATED_AT = datetime(2026, 9, 14, 12, 5, tzinfo=timezone.utc)
LATER_AT = datetime(2026, 9, 14, 12, 6, tzinfo=timezone.utc)
DENIED_FIXTURE = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "cloudtrail_attach_role_policy_request_parameters_null.json"
)


def role_arn(name: str, *, account: str = ACCOUNT) -> str:
    return f"arn:aws:iam::{account}:role/{name}"


def policy_arn(name: str, *, account: str = ACCOUNT) -> str:
    return f"arn:aws:iam::{account}:policy/{name}"


def valid_boundary_doc(**overrides: object) -> dict[str, object]:
    document: dict[str, object] = {
        "schema_version": 1,
        "agent_id": AGENT_ID,
        "boundary_version": 1,
        "execution_identity": {
            "account_id": ACCOUNT,
            "role_arn": role_arn(EXEC_ROLE),
        },
        "allow": [
            {
                "action": "iam:AttachRolePolicy",
                "role_arn": role_arn(TARGET_ROLE),
                "policy_arn": policy_arn(POLICY_A),
            }
        ],
    }
    document.update(overrides)
    return document


def parse_obj(document: dict[str, object]):
    return parse_boundary(json.dumps(document))


def detail_event(**overrides: object) -> dict[str, object]:
    event: dict[str, object] = {
        "eventVersion": "1.11",
        "userIdentity": {
            "type": "AssumedRole",
            "principalId": f"AROAEXAMPLEAGENTROLE:{SOURCE_IDENTITY}",
            "arn": (
                f"arn:aws:sts::{ACCOUNT}:assumed-role/{EXEC_ROLE}/{SOURCE_IDENTITY}"
            ),
            "accountId": ACCOUNT,
            "accessKeyId": "ASIAEXAMPLEACCESSKEY",
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "principalId": "AROAEXAMPLEAGENTROLE",
                    "arn": role_arn(EXEC_ROLE),
                    "accountId": ACCOUNT,
                    "userName": EXEC_ROLE,
                },
                "attributes": {
                    "creationDate": "2026-09-14T12:00:00Z",
                    "mfaAuthenticated": "false",
                },
                "sourceIdentity": SOURCE_IDENTITY,
            },
        },
        "eventTime": "2026-09-14T12:00:01Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "AttachRolePolicy",
        "awsRegion": "us-east-1",
        "requestParameters": {
            "roleName": TARGET_ROLE,
            "policyArn": policy_arn(POLICY_A),
        },
        "responseElements": None,
        "eventID": EVENT_ID,
        "eventType": "AwsApiCall",
        "recipientAccountId": ACCOUNT,
    }
    event.update(overrides)
    return event


def without_source_identity(event: Mapping[str, object]) -> dict[str, object]:
    payload = copy.deepcopy(dict(event))
    session = dict(payload["userIdentity"]["sessionContext"])
    session.pop("sourceIdentity", None)
    user = dict(payload["userIdentity"])
    user["sessionContext"] = session
    payload["userIdentity"] = user
    return payload


def record_for(event=None, document=None, *, evaluated_at=EVALUATED_AT, finding=None):
    return build_policy_finding_record(
        parse_obj(document or valid_boundary_doc()),
        event if event is not None else detail_event(),
        evaluated_at=evaluated_at,
        finding=finding,
    )


def client_error(code: str, *, request_id: str = "req-example-1") -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": code},
            "ResponseMetadata": {"RequestId": request_id},
        },
        "PutItem",
    )


def stored_kwargs(stored: StoredPolicyFinding) -> dict[str, Any]:
    return {field.name: getattr(stored, field.name) for field in fields(stored)}


def dynamodb_round_trip(item: dict[str, Any]) -> dict[str, Any]:
    serializer = TypeSerializer()
    deserializer = TypeDeserializer()
    encoded = {key: serializer.serialize(value) for key, value in item.items()}
    return {key: deserializer.deserialize(value) for key, value in encoded.items()}


class FakeTable:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], dict[str, Any]] = {}
        self.put_calls: list[dict[str, Any]] = []
        self.get_calls: list[dict[str, Any]] = []
        self.put_error: BaseException | None = None
        self.put_error_after_commit: BaseException | None = None
        self.get_error: BaseException | None = None
        self.get_response: dict[str, Any] | None = None

    def put_item(self, **kwargs: Any) -> None:
        self.put_calls.append(kwargs)
        item = kwargs["Item"]
        key = (item["PK"], item["SK"])
        if self.put_error_after_commit is not None and key not in self.items:
            self.items[key] = copy.deepcopy(item)
            raise self.put_error_after_commit
        if self.put_error is not None:
            raise self.put_error
        if kwargs.get("ConditionExpression") == "attribute_not_exists(SK)" and key in self.items:
            raise client_error("ConditionalCheckFailedException")
        self.items[key] = copy.deepcopy(item)

    def get_item(self, **kwargs: Any) -> dict[str, Any]:
        self.get_calls.append(kwargs)
        if self.get_error is not None:
            raise self.get_error
        if self.get_response is not None:
            return self.get_response
        key = (kwargs["Key"]["PK"], kwargs["Key"]["SK"])
        item = self.items.get(key)
        if item is None:
            return {}
        return {"Item": copy.deepcopy(item)}


def test_approved_tuple_is_within_boundary():
    stored = record_for()
    assert stored.outcome == "within_boundary"
    assert stored.reason == "approved_tuple"
    assert stored.severity is None
    assert stored.agent_id == AGENT_ID
    assert stored.boundary_applicable is True
    assert stored.observed_role_name == TARGET_ROLE
    assert stored.observed_policy_arn == policy_arn(POLICY_A)
    assert stored.pk == f"ACCOUNT#{ACCOUNT}"
    assert stored.sk.startswith(f"FINDING#{EVENT_ID}#us-east-1#VAUTYN-IAM-001#1#1#")


def test_unapproved_tuple_is_violation_with_evaluator_severity():
    event = detail_event(
        requestParameters={"roleName": TARGET_ROLE, "policyArn": policy_arn(POLICY_B)}
    )
    stored = record_for(event)
    finding = evaluate_boundary(parse_obj(valid_boundary_doc()), event)
    assert stored.outcome == "violation"
    assert stored.reason == REASON_UNAPPROVED_TUPLE
    assert stored.severity == finding.severity == "medium"


def test_missing_role_policy_evidence_cannot_evaluate():
    event = detail_event(requestParameters=None)
    stored = record_for(event)
    assert stored.outcome == "cannot_evaluate"
    assert stored.reason == REASON_RESOURCE_MISSING
    assert stored.missing_evidence == ("requestParameters",)
    assert stored.boundary_applicable is True
    assert stored.agent_id == AGENT_ID


def test_non_applicable_identity_does_not_assign_agent_as_caller():
    event = detail_event()
    user = copy.deepcopy(event["userIdentity"])
    user["sessionContext"]["sessionIssuer"]["arn"] = role_arn("other-role")
    user["sessionContext"]["sessionIssuer"]["userName"] = "other-role"
    event["userIdentity"] = user
    stored = record_for(event)
    assert stored.outcome == "cannot_evaluate"
    assert stored.reason == REASON_NO_APPLICABLE_BOUNDARY
    assert stored.agent_id is None
    assert stored.considered_agent_id == AGENT_ID
    assert stored.boundary_applicable is False
    assert "agent_id" not in stored.to_item()
    assert stored.to_item()["considered_agent_id"] == AGENT_ID


def test_identifiable_event_without_source_identity_can_persist():
    stored = record_for(without_source_identity(detail_event()))
    assert stored.source_identity is None
    assert stored.event_id == EVENT_ID
    assert stored.aws_account == ACCOUNT
    assert stored.outcome == "within_boundary"
    table = FakeTable()
    result = DynamoPolicyFindingStore(table).write(stored)
    assert result.status == "created"
    assert "source_identity" not in result.item


def test_missing_event_id_does_not_write():
    event = detail_event()
    event.pop("eventID")
    table = FakeTable()
    with pytest.raises(PolicyFindingIdentityError, match="eventID"):
        record_for(event)
    assert table.put_calls == []


def test_missing_account_does_not_write():
    event = detail_event()
    event.pop("recipientAccountId")
    with pytest.raises(PolicyFindingIdentityError, match="recipientAccountId"):
        record_for(event)


def test_supplied_finding_must_match_evaluation():
    other = evaluate_boundary(
        parse_obj(valid_boundary_doc()),
        detail_event(
            requestParameters={
                "roleName": TARGET_ROLE,
                "policyArn": policy_arn(POLICY_B),
            }
        ),
    )
    with pytest.raises(PolicyFindingProvenanceError, match="does not match"):
        record_for(finding=other)


def test_matching_supplied_finding_is_accepted():
    event = detail_event()
    boundary = parse_obj(valid_boundary_doc())
    finding = evaluate_boundary(boundary, event)
    stored = build_policy_finding_record(
        boundary, event, evaluated_at=EVALUATED_AT, finding=finding
    )
    assert stored.outcome == "within_boundary"


def test_naive_evaluated_at_is_rejected():
    with pytest.raises(PolicyFindingProvenanceError, match="timezone-aware"):
        record_for(evaluated_at=datetime(2026, 9, 14, 12, 5))


def test_first_conditional_write_creates_item():
    stored = record_for()
    table = FakeTable()
    result = DynamoPolicyFindingStore(table).write(stored)
    assert result.status == "created"
    assert table.put_calls[0]["ConditionExpression"] == "attribute_not_exists(SK)"
    assert (stored.pk, stored.sk) in table.items


def test_identical_duplicate_preserves_original_timestamp():
    first = record_for(evaluated_at=EVALUATED_AT)
    table = FakeTable()
    store = DynamoPolicyFindingStore(table)
    created = store.write(first)
    second = record_for(evaluated_at=LATER_AT)
    assert second.semantic_digest == first.semantic_digest
    assert second.evaluated_at != first.evaluated_at
    duplicate = store.write(second)
    assert duplicate.status == "already_present"
    assert duplicate.item["evaluated_at"] == created.item["evaluated_at"]
    assert duplicate.item["evaluated_at"] != second.evaluated_at
    assert len(table.put_calls) == 2
    assert table.get_calls[0]["ConsistentRead"] is True


def test_duplicate_with_only_new_evaluation_timestamp_is_not_conflict():
    table = FakeTable()
    store = DynamoPolicyFindingStore(table)
    store.write(record_for(evaluated_at=EVALUATED_AT))
    result = store.write(record_for(evaluated_at=LATER_AT))
    assert result.status == "already_present"


def test_same_identity_conflicting_outcome_preserves_original():
    stored = record_for()
    table = FakeTable()
    store = DynamoPolicyFindingStore(table)
    original = store.write(stored).item
    collided = copy.deepcopy(original)
    collided["outcome"] = "violation"
    collided["reason"] = REASON_UNAPPROVED_TUPLE
    collided["severity"] = "medium"
    collided["semantic_digest"] = compute_semantic_digest(collided)
    table.items[(stored.pk, stored.sk)] = collided
    with pytest.raises(PolicyFindingConflictError) as raised:
        store.write(stored)
    assert raised.value.stored["outcome"] == "violation"
    assert table.items[(stored.pk, stored.sk)]["outcome"] == "violation"
    assert table.items[(stored.pk, stored.sk)]["evaluated_at"] == original["evaluated_at"]


def test_different_boundary_revision_is_a_separate_finding():
    table = FakeTable()
    store = DynamoPolicyFindingStore(table)
    first = record_for()
    second_doc = valid_boundary_doc(boundary_version=2)
    second = record_for(document=second_doc)
    assert first.sk != second.sk
    assert store.write(first).status == "created"
    assert store.write(second).status == "created"
    assert len(table.items) == 2


def test_different_boundary_digest_is_a_separate_finding():
    table = FakeTable()
    store = DynamoPolicyFindingStore(table)
    first = record_for()
    other = valid_boundary_doc()
    other["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": role_arn(TARGET_ROLE),
            "policy_arn": policy_arn(POLICY_B),
        }
    ]
    second = record_for(document=other)
    assert first.considered_boundary_digest != second.considered_boundary_digest
    assert first.sk != second.sk
    assert store.write(first).status == "created"
    assert store.write(second).status == "created"


def test_different_rule_version_is_a_separate_finding(monkeypatch):
    first = record_for()
    monkeypatch.setattr("vautyn.evaluate.RULE_VERSION", 2)
    monkeypatch.setattr("vautyn.policy_finding.RULE_VERSION", 2)
    second = record_for()
    assert first.rule_version == 1
    assert second.rule_version == 2
    assert first.sk != second.sk
    table = FakeTable()
    store = DynamoPolicyFindingStore(table)
    assert store.write(first).status == "created"
    assert store.write(second).status == "created"


def test_cross_account_identity_isolation():
    home = record_for()
    foreign_doc = valid_boundary_doc()
    foreign_doc["execution_identity"] = {
        "account_id": OTHER_ACCOUNT,
        "role_arn": role_arn(EXEC_ROLE, account=OTHER_ACCOUNT),
    }
    foreign_doc["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": role_arn(TARGET_ROLE, account=OTHER_ACCOUNT),
            "policy_arn": policy_arn(POLICY_A, account=OTHER_ACCOUNT),
        }
    ]
    foreign_event = detail_event(
        recipientAccountId=OTHER_ACCOUNT,
        eventID="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    )
    foreign_event["userIdentity"] = copy.deepcopy(foreign_event["userIdentity"])
    foreign_event["userIdentity"]["accountId"] = OTHER_ACCOUNT
    foreign_event["userIdentity"]["arn"] = (
        f"arn:aws:sts::{OTHER_ACCOUNT}:assumed-role/{EXEC_ROLE}/{SOURCE_IDENTITY}"
    )
    issuer = foreign_event["userIdentity"]["sessionContext"]["sessionIssuer"]
    issuer["accountId"] = OTHER_ACCOUNT
    issuer["arn"] = role_arn(EXEC_ROLE, account=OTHER_ACCOUNT)
    foreign_event["requestParameters"] = {
        "roleName": TARGET_ROLE,
        "policyArn": policy_arn(POLICY_A, account=OTHER_ACCOUNT),
    }
    foreign = record_for(foreign_event, foreign_doc)
    assert foreign.pk != home.pk
    assert foreign.aws_account == OTHER_ACCOUNT
    table = FakeTable()
    store = DynamoPolicyFindingStore(table)
    store.write(home)
    store.write(foreign)
    assert (home.pk, home.sk) in table.items
    assert (foreign.pk, foreign.sk) in table.items


def test_conditional_write_race_returns_winner():
    stored = record_for()
    table = FakeTable()
    store = DynamoPolicyFindingStore(table)
    first = store.write(stored)
    second = store.write(stored)
    assert first.status == "created"
    assert second.status == "already_present"
    assert second.item["evaluated_at"] == first.item["evaluated_at"]


def test_collision_read_missing_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    table.put_error = client_error("ConditionalCheckFailedException")
    table.get_response = {}
    with pytest.raises(PolicyFindingRecoveryError, match="unavailable"):
        DynamoPolicyFindingStore(table).write(stored)


def test_malformed_collision_record_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    table.put_error = client_error("ConditionalCheckFailedException")
    table.get_response = {"Item": {"PK": stored.pk, "SK": stored.sk}}
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)


@pytest.mark.parametrize("code", ["AccessDenied", "AccessDeniedException"])
def test_permission_failure_is_confirmed_rejection(code):
    stored = record_for()
    table = FakeTable()
    table.put_error = client_error(code, request_id="req-denied-1")
    with pytest.raises(PolicyFindingPersistenceError) as raised:
        DynamoPolicyFindingStore(table).write(stored)
    assert isinstance(raised.value, PolicyFindingWriteRejected)
    assert raised.value.outcome == "confirmed_rejected"
    assert raised.value.error_code == code
    assert raised.value.request_id == "req-denied-1"
    assert "prevented" not in str(raised.value)
    assert table.get_calls == []
    assert len(table.put_calls) == 1


def test_ambiguous_service_failure_does_not_resend():
    stored = record_for()
    table = FakeTable()
    table.put_error = EndpointConnectionError(endpoint_url="https://example.invalid")
    store = DynamoPolicyFindingStore(table)
    with pytest.raises(PolicyFindingWriteUncertain, match="EndpointConnectionError") as raised:
        store.write(stored)
    assert raised.value.outcome == "uncertain"
    assert "prevented" not in str(raised.value)
    assert len(table.put_calls) == 1
    with pytest.raises(PolicyFindingPersistenceError):
        store.write(stored)
    assert len(table.put_calls) == 2


def test_defensive_copying_and_dynamodb_round_trip():
    stored = record_for()
    payload = stored.to_dict()
    payload["missing_evidence"].append("mutated")
    payload["outcome"] = "violation"
    item = stored.to_item()
    item["outcome"] = "violation"
    item["missing_evidence"].append("mutated")
    assert stored.outcome == "within_boundary"
    assert stored.missing_evidence == ()
    round_tripped = dynamodb_round_trip(stored.to_item())
    parsed = parse_stored_finding_item(round_tripped)
    assert parsed["semantic_digest"] == stored.semantic_digest
    assert parsed["outcome"] == "within_boundary"
    assert isinstance(round_tripped["schema_version"], Decimal)
    assert stored_semantic_digest(round_tripped) == stored.semantic_digest


def test_denied_fixture_policy_cannot_evaluate_attribution_stays_no_match():
    envelope = json.loads(DENIED_FIXTURE.read_text())
    detail = envelope["detail"]
    document = valid_boundary_doc()
    document["execution_identity"] = {
        "account_id": ACCOUNT,
        "role_arn": "arn:aws:iam::123456789012:role/vautyn-agent-role-tf",
    }
    stored = record_for(detail, document)
    assert stored.outcome == "cannot_evaluate"
    assert stored.reason == REASON_RESOURCE_MISSING
    parsed = parse_event(envelope)
    span = {
        "span_id": "01FIXTURESPANNULLPARAMS00001",
        "session_id": "vfixturedeniednullparams00000001",
        "source_identity": "vfixturedeniednullparams00000001",
        "canonical_service": "iam",
        "canonical_action": "AttachRolePolicy",
        "primary_resource": f"arn:aws:iam::{ACCOUNT}:role/vautyn-spike-target-tf",
        "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
        "normalizer_version": 2,
        "tool_call_time": "2026-09-11T05:06:38.024088Z",
        "aws_account": ACCOUNT,
    }
    result = select_match(parsed, [span])
    assert result.status == "no_match"
    assert result.candidates[0].eligibility_reason == "event_resource_unavailable"
    assert "status" not in stored.to_item()
    assert "matched_span_id" not in stored.to_item()


def test_importing_modules_does_not_construct_aws_clients():
    source = (
        Path(__file__).resolve().parents[1] / "src" / "vautyn" / "policy_finding.py"
    ).read_text()
    store_source = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "vautyn"
        / "policy_finding_store.py"
    ).read_text()
    assert "boto3" not in source
    assert "boto3" not in store_source
    assert "datetime.now" not in source


def test_policy_finding_modules_are_on_worker_not_collector_or_store_on_investigator():
    assert "policy_finding.py" in APPLICATION_MODULES
    assert "policy_finding_store.py" in APPLICATION_MODULES
    assert "policy_process.py" in APPLICATION_MODULES
    assert "evaluate.py" in APPLICATION_MODULES
    assert "boundary.py" in APPLICATION_MODULES
    assert "policy_finding.py" not in COLLECTOR_APPLICATION_MODULES
    assert "policy_finding_store.py" not in COLLECTOR_APPLICATION_MODULES
    assert "policy_process.py" not in COLLECTOR_APPLICATION_MODULES
    assert "evaluate.py" not in COLLECTOR_APPLICATION_MODULES
    assert "boundary.py" not in COLLECTOR_APPLICATION_MODULES
    assert "policy_finding.py" in INVESTIGATOR_APPLICATION_MODULES
    assert "evaluate.py" in INVESTIGATOR_APPLICATION_MODULES
    assert "boundary.py" in INVESTIGATOR_APPLICATION_MODULES
    assert "session_findings.py" in INVESTIGATOR_APPLICATION_MODULES
    assert "policy_finding_store.py" not in INVESTIGATOR_APPLICATION_MODULES
    assert "policy_process.py" not in INVESTIGATOR_APPLICATION_MODULES


def test_event_time_is_preserved_without_canonicalization():
    stored = record_for(detail_event(eventTime="2026-09-14T12:00:01Z"))
    assert stored.event_time == "2026-09-14T12:00:01Z"


def test_store_uses_injected_table_only():
    table = MagicMock()
    table.put_item.return_value = {}
    DynamoPolicyFindingStore(table).write(record_for())
    table.put_item.assert_called_once()
    assert table.put_item.call_args.kwargs["ConditionExpression"] == (
        "attribute_not_exists(SK)"
    )


def test_invalid_direct_construction_is_rejected():
    stored = record_for()
    kwargs = stored_kwargs(stored)
    kwargs["outcome"] = "invented_outcome"
    with pytest.raises(PolicyFindingRecordError, match="outcome"):
        StoredPolicyFinding(**kwargs)


def test_replace_with_invalid_outcome_is_rejected():
    stored = record_for()
    with pytest.raises(PolicyFindingRecordError, match="outcome"):
        replace(stored, outcome="invented_outcome")


INVALID_ENUM_VALUES = (
    pytest.param([], id="list"),
    pytest.param({}, id="dict"),
    pytest.param(None, id="none"),
    pytest.param(1, id="int"),
    pytest.param(True, id="bool"),
    pytest.param("invented_value", id="unsupported_string"),
)


@pytest.mark.parametrize("field", ["outcome", "reason"])
@pytest.mark.parametrize("value", INVALID_ENUM_VALUES)
def test_invalid_enum_construction_and_replace_raise_record_error(field, value):
    stored = record_for()
    kwargs = stored_kwargs(stored)
    kwargs[field] = value
    with pytest.raises(PolicyFindingRecordError, match=field) as constructed:
        StoredPolicyFinding(**kwargs)
    assert not isinstance(constructed.value, TypeError)
    with pytest.raises(PolicyFindingRecordError, match=field) as replaced:
        replace(stored, **{field: value})
    assert not isinstance(replaced.value, TypeError)


@pytest.mark.parametrize("field", ["outcome", "reason"])
@pytest.mark.parametrize("value", INVALID_ENUM_VALUES)
def test_invalid_enum_bypass_is_rejected_before_database_call(field, value):
    stored = record_for()
    object.__setattr__(stored, field, value)
    table = FakeTable()
    with pytest.raises(PolicyFindingRecordError, match=field) as raised:
        DynamoPolicyFindingStore(table).write(stored)
    assert not isinstance(raised.value, TypeError)
    assert table.put_calls == []
    assert table.get_calls == []
    assert table.items == {}


def test_replace_with_inconsistent_identity_is_rejected():
    stored = record_for()
    with pytest.raises(PolicyFindingRecordError, match="identity"):
        replace(stored, event_id="00000000-0000-0000-0000-000000000099")


def test_stale_semantic_digest_after_meaningful_change_is_rejected():
    stored = record_for()
    with pytest.raises(PolicyFindingRecordError, match="semantic_digest"):
        replace(
            stored,
            outcome="violation",
            reason=REASON_UNAPPROVED_TUPLE,
            severity="medium",
        )


def test_boolean_versions_are_rejected():
    stored = record_for()
    kwargs = stored_kwargs(stored)
    kwargs["schema_version"] = True
    with pytest.raises(PolicyFindingRecordError, match="schema_version"):
        StoredPolicyFinding(**kwargs)
    kwargs = stored_kwargs(stored)
    kwargs["rule_version"] = True
    with pytest.raises(PolicyFindingRecordError, match="rule_version"):
        StoredPolicyFinding(**kwargs)


def test_evidence_collections_are_defensively_copied():
    stored = record_for(detail_event(requestParameters=None))
    missing = list(stored.missing_evidence)
    rebuilt = StoredPolicyFinding(
        **{**stored_kwargs(stored), "missing_evidence": missing}
    )
    missing.append("mutated")
    assert rebuilt.missing_evidence == ("requestParameters",)
    payload = rebuilt.to_dict()
    payload["missing_evidence"].append("mutated")
    item = rebuilt.to_item()
    item["missing_evidence"].append("mutated")
    assert rebuilt.missing_evidence == ("requestParameters",)
    assert rebuilt.to_dict()["missing_evidence"] == ["requestParameters"]


def test_setattr_bypass_is_rejected_before_put_item():
    stored = record_for()
    object.__setattr__(stored, "outcome", "invented_outcome")
    table = FakeTable()
    with pytest.raises(PolicyFindingRecordError, match="outcome"):
        DynamoPolicyFindingStore(table).write(stored)
    assert table.put_calls == []
    assert table.items == {}


def test_stale_digest_bypass_is_not_repaired_or_written():
    stored = record_for()
    object.__setattr__(stored, "event_time", "2026-01-01T00:00:00Z")
    table = FakeTable()
    with pytest.raises(PolicyFindingRecordError, match="semantic_digest"):
        DynamoPolicyFindingStore(table).write(stored)
    assert table.put_calls == []


def test_valid_builder_output_still_serializes_and_persists():
    stored = record_for()
    payload = stored.to_dict()
    item = stored.to_item()
    assert payload["outcome"] == "within_boundary"
    assert item["PK"] == stored.pk
    table = FakeTable()
    result = DynamoPolicyFindingStore(table).write(stored)
    assert result.status == "created"
    assert table.items[(stored.pk, stored.sk)]["semantic_digest"] == stored.semantic_digest


def test_collision_invalid_evaluated_at_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    table.items[(stored.pk, stored.sk)]["evaluated_at"] = "not-a-timestamp"
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(record_for(evaluated_at=LATER_AT))
    assert table.items[(stored.pk, stored.sk)]["evaluated_at"] == "not-a-timestamp"
    assert len(table.put_calls) == 2


def test_collision_naive_evaluated_at_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    table.items[(stored.pk, stored.sk)]["evaluated_at"] = "2026-09-14T12:05:00"
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)


def test_collision_missing_evaluated_at_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    del table.items[(stored.pk, stored.sk)]["evaluated_at"]
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)


def test_collision_wrongly_typed_evaluated_at_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    table.items[(stored.pk, stored.sk)]["evaluated_at"] = 1757846700
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)


def test_collision_inconsistent_keys_are_recovery_error():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    table.items[(stored.pk, stored.sk)]["event_id"] = (
        "00000000-0000-0000-0000-000000000099"
    )
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)


def test_collision_inconsistent_finding_id_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    table.items[(stored.pk, stored.sk)]["finding_id"] = "ACCOUNT#123\nFINDING#other"
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)


def test_collision_invalid_provenance_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    table.items[(stored.pk, stored.sk)]["considered_agent_id"] = "not a valid agent"
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)


def test_collision_invalid_version_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    table.items[(stored.pk, stored.sk)]["schema_version"] = True
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)


def test_collision_invalid_enum_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    table.items[(stored.pk, stored.sk)]["outcome"] = "match"
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)


@pytest.mark.parametrize("field", ["outcome", "reason"])
@pytest.mark.parametrize("value", INVALID_ENUM_VALUES)
def test_collision_invalid_enum_type_is_recovery_error_without_repair(
    field, value
):
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    original = copy.deepcopy(table.items[(stored.pk, stored.sk)])
    table.items[(stored.pk, stored.sk)][field] = value
    puts_before = len(table.put_calls)
    with pytest.raises(PolicyFindingRecoveryError) as raised:
        DynamoPolicyFindingStore(table).write(stored)
    assert type(raised.value) is PolicyFindingRecoveryError
    assert isinstance(raised.value.__cause__, PolicyFindingRecordError)
    assert not isinstance(raised.value.__cause__, TypeError)
    assert len(table.put_calls) == puts_before + 1
    assert table.items[(stored.pk, stored.sk)][field] == value
    assert table.items[(stored.pk, stored.sk)]["evaluated_at"] == original[
        "evaluated_at"
    ]
    assert table.items[(stored.pk, stored.sk)]["semantic_digest"] == original[
        "semantic_digest"
    ]


def test_collision_invalid_semantic_digest_is_recovery_error():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    table.items[(stored.pk, stored.sk)]["semantic_digest"] = "0" * 64
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)


def test_collision_wrong_getitem_identity_is_recovery_error():
    stored = record_for()
    other = record_for(
        detail_event(eventID="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    )
    table = FakeTable()
    table.put_error = client_error("ConditionalCheckFailedException")
    table.get_response = {"Item": other.to_item()}
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)
    assert (stored.pk, stored.sk) not in table.items
    assert len(table.put_calls) == 1


def test_recovery_failure_does_not_repair_write():
    stored = record_for()
    table = FakeTable()
    DynamoPolicyFindingStore(table).write(stored)
    original = copy.deepcopy(table.items[(stored.pk, stored.sk)])
    table.items[(stored.pk, stored.sk)]["evaluated_at"] = "not-a-timestamp"
    puts_before = len(table.put_calls)
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)
    assert len(table.put_calls) == puts_before + 1
    assert table.items[(stored.pk, stored.sk)]["evaluated_at"] == "not-a-timestamp"
    assert table.items[(stored.pk, stored.sk)]["outcome"] == original["outcome"]


def test_read_timeout_after_dispatch_is_uncertain():
    stored = record_for()
    table = FakeTable()
    table.put_error = ReadTimeoutError(endpoint_url="https://example.invalid")
    with pytest.raises(PolicyFindingWriteUncertain) as raised:
        DynamoPolicyFindingStore(table).write(stored)
    assert raised.value.outcome == "uncertain"
    assert raised.value.error_code == "ReadTimeoutError"
    assert "prevented" not in str(raised.value)
    assert len(table.put_calls) == 1


def test_unknown_service_error_is_uncertain_not_not_written():
    stored = record_for()
    table = FakeTable()
    table.put_error = client_error("InternalServerError", request_id="req-500-1")
    with pytest.raises(PolicyFindingWriteUncertain) as raised:
        DynamoPolicyFindingStore(table).write(stored)
    assert isinstance(raised.value, PolicyFindingPersistenceError)
    assert raised.value.outcome == "uncertain"
    assert raised.value.error_code == "InternalServerError"
    assert raised.value.request_id == "req-500-1"
    assert "prevented" not in str(raised.value)
    assert "not written" not in str(raised.value).lower()
    assert len(table.put_calls) == 1


def test_unknown_error_code_defaults_to_uncertain():
    stored = record_for()
    table = FakeTable()
    table.put_error = client_error("SomeFutureServiceError")
    with pytest.raises(PolicyFindingWriteUncertain) as raised:
        DynamoPolicyFindingStore(table).write(stored)
    assert raised.value.outcome == "uncertain"
    assert raised.value.error_code == "SomeFutureServiceError"
    assert len(table.put_calls) == 1


def test_local_invalid_record_performs_no_request():
    stored = record_for()
    object.__setattr__(stored, "reason", "invented_reason")
    table = FakeTable()
    with pytest.raises(PolicyFindingRecordError):
        DynamoPolicyFindingStore(table).write(stored)
    assert table.put_calls == []
    assert table.get_calls == []


def test_committed_write_then_timeout_retry_is_already_present():
    stored = record_for(evaluated_at=EVALUATED_AT)
    table = FakeTable()
    table.put_error_after_commit = ReadTimeoutError(
        endpoint_url="https://example.invalid"
    )
    store = DynamoPolicyFindingStore(table)
    with pytest.raises(PolicyFindingWriteUncertain):
        store.write(stored)
    assert len(table.put_calls) == 1
    original = copy.deepcopy(table.items[(stored.pk, stored.sk)])
    table.put_error_after_commit = None
    retry = store.write(record_for(evaluated_at=LATER_AT))
    assert retry.status == "already_present"
    assert retry.item["evaluated_at"] == original["evaluated_at"]
    assert table.items[(stored.pk, stored.sk)] == original
    assert len(table.put_calls) == 2


def test_recovery_error_is_not_a_write_outcome_error():
    stored = record_for()
    table = FakeTable()
    table.put_error = client_error("ConditionalCheckFailedException")
    table.get_response = {"Item": {"PK": stored.pk, "SK": stored.sk}}
    with pytest.raises(PolicyFindingRecoveryError):
        DynamoPolicyFindingStore(table).write(stored)
    assert not isinstance(PolicyFindingRecoveryError(), PolicyFindingPersistenceError)
