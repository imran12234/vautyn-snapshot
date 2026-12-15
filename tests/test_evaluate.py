"""Local tests for Alpha 0.1 Part 1B policy evaluation.

Inputs are synthetic or sanitized. They are not live AWS evidence.
Attribution tests call the existing scorer without modifying it.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Mapping

import pytest

from scripts.build_lambda import (
    APPLICATION_MODULES,
    COLLECTOR_APPLICATION_MODULES,
    INVESTIGATOR_APPLICATION_MODULES,
)
from vautyn.boundary import (
    Boundary,
    BoundaryConfigurationError,
    parse_boundary,
)
from vautyn.correlate import CloudTrailEvent, parse_event
from vautyn.evaluate import (
    REASON_APPROVED_TUPLE,
    REASON_IDENTITY_MISSING,
    REASON_MALFORMED_EVENT,
    REASON_MALFORMED_IDENTITY,
    REASON_MALFORMED_RESOURCE,
    REASON_NO_APPLICABLE_BOUNDARY,
    REASON_RESOURCE_MISSING,
    REASON_UNAPPROVED_TUPLE,
    REASON_UNSUPPORTED_ACTION,
    REASON_UNSUPPORTED_IDENTITY,
    RULE_ID,
    RULE_VERSION,
    EvaluatorInputError,
    evaluate_boundary,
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
DENIED_FIXTURE = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "cloudtrail_attach_role_policy_request_parameters_null.json"
)
EXAMPLE = (
    Path(__file__).resolve().parents[1] / "examples" / "boundary.example.json"
)


def role_arn(name: str, *, account: str = ACCOUNT, path: str = "") -> str:
    if path:
        return f"arn:aws:iam::{account}:role/{path.strip('/')}/{name}"
    return f"arn:aws:iam::{account}:role/{name}"


def policy_arn(name: str, *, account: str = ACCOUNT, partition: str = "aws") -> str:
    return f"arn:{partition}:iam::{account}:policy/{name}"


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


def parse_obj(document: dict[str, object]) -> Boundary:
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
        "errorCode": None,
    }
    event.update(overrides)
    return event


def evaluate(event: Mapping[str, object], document: dict[str, object] | None = None):
    return evaluate_boundary(parse_obj(document or valid_boundary_doc()), event)


def span_item(policy: str, *, span_id: str = "01JEVALSPAN00000000000000001") -> dict[str, Any]:
    return {
        "span_id": span_id,
        "session_id": SOURCE_IDENTITY,
        "source_identity": SOURCE_IDENTITY,
        "canonical_service": "iam",
        "canonical_action": "AttachRolePolicy",
        "primary_resource": role_arn(TARGET_ROLE),
        "policy_arn": policy,
        "normalizer_version": 2,
        "tool_call_time": "2026-09-14T12:00:01.000000Z",
        "aws_account": ACCOUNT,
    }


def trail_event(policy: str) -> CloudTrailEvent:
    return CloudTrailEvent(
        event_id=EVENT_ID,
        event_name="AttachRolePolicy",
        event_source="iam.amazonaws.com",
        event_time="2026-09-14T12:00:01.000000Z",
        aws_account=ACCOUNT,
        source_identity=SOURCE_IDENTITY,
        error_code=None,
        request_parameters={"roleName": TARGET_ROLE, "policyArn": policy},
    )


def test_allowed_request_is_within_boundary():
    finding = evaluate(detail_event())
    assert finding.outcome == "within_boundary"
    assert finding.reason == REASON_APPROVED_TUPLE
    assert finding.severity is None
    assert finding.rule_id == RULE_ID
    assert finding.rule_version == RULE_VERSION
    assert finding.boundary_considered is True
    assert finding.boundary_applicable is True
    assert finding.agent_id == AGENT_ID
    assert finding.event_id == EVENT_ID
    assert finding.aws_account == ACCOUNT
    assert finding.execution_role_arn == role_arn(EXEC_ROLE)
    assert finding.action == "iam:AttachRolePolicy"
    assert finding.observed_role_name == TARGET_ROLE
    assert finding.observed_policy_arn == policy_arn(POLICY_A)
    assert finding.error_code is None
    assert "matched_span_id" not in finding.to_dict()


def test_different_policy_is_violation():
    event = detail_event(
        requestParameters={
            "roleName": TARGET_ROLE,
            "policyArn": policy_arn(POLICY_B),
        }
    )
    finding = evaluate(event)
    assert finding.outcome == "violation"
    assert finding.reason == REASON_UNAPPROVED_TUPLE
    assert finding.severity == "medium"
    assert finding.boundary_applicable is True
    assert finding.agent_id == AGENT_ID
    assert finding.observed_policy_arn == policy_arn(POLICY_B)


def test_different_role_is_violation():
    event = detail_event(
        requestParameters={
            "roleName": "other-target-role",
            "policyArn": policy_arn(POLICY_A),
        }
    )
    finding = evaluate(event)
    assert finding.outcome == "violation"
    assert finding.reason == REASON_UNAPPROVED_TUPLE
    assert finding.observed_role_name == "other-target-role"


def test_empty_allowlist_is_violation():
    finding = evaluate(detail_event(), valid_boundary_doc(allow=[]))
    assert finding.outcome == "violation"
    assert finding.reason == REASON_UNAPPROVED_TUPLE
    assert finding.severity == "medium"
    assert finding.boundary_applicable is True


@pytest.mark.parametrize(
    "parameters, missing",
    [
        (None, ("requestParameters",)),
        ({}, ("requestParameters.roleName", "requestParameters.policyArn")),
        ({"policyArn": policy_arn(POLICY_A)}, ("requestParameters.roleName",)),
        ({"roleName": TARGET_ROLE}, ("requestParameters.policyArn",)),
        (
            {"roleName": "", "policyArn": policy_arn(POLICY_A)},
            ("requestParameters.roleName",),
        ),
        (
            {"roleName": TARGET_ROLE, "policyArn": ""},
            ("requestParameters.policyArn",),
        ),
        (
            {"roleName": None, "policyArn": None},
            ("requestParameters.roleName", "requestParameters.policyArn"),
        ),
    ],
)
def test_missing_parameters_cannot_evaluate(parameters, missing):
    event = detail_event()
    if parameters is None:
        event["requestParameters"] = None
    else:
        event["requestParameters"] = parameters
    finding = evaluate(event)
    assert finding.outcome == "cannot_evaluate"
    assert finding.reason == REASON_RESOURCE_MISSING
    assert finding.severity is None
    assert finding.boundary_applicable is True
    assert finding.agent_id == AGENT_ID
    assert finding.missing_evidence == missing


def test_absent_request_parameters_key_cannot_evaluate():
    event = detail_event()
    del event["requestParameters"]
    finding = evaluate(event)
    assert finding.reason == REASON_RESOURCE_MISSING
    assert finding.missing_evidence == ("requestParameters",)


def test_malformed_parameters_cannot_evaluate():
    cases = [
        {"roleName": 12, "policyArn": policy_arn(POLICY_A)},
        {"roleName": TARGET_ROLE, "policyArn": ["arn"]},
        {"roleName": "bad/name", "policyArn": policy_arn(POLICY_A)},
        {"roleName": "x" * 65, "policyArn": policy_arn(POLICY_A)},
        {"roleName": TARGET_ROLE, "policyArn": "not-an-arn"},
        {
            "roleName": TARGET_ROLE,
            "policyArn": f"arn:aws:iam::{ACCOUNT}:role/{TARGET_ROLE}",
        },
        {
            "roleName": TARGET_ROLE,
            "policyArn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{TARGET_ROLE}/s",
        },
        {
            "roleName": TARGET_ROLE,
            "policyArn": policy_arn(POLICY_A, account=OTHER_ACCOUNT),
        },
        {
            "roleName": TARGET_ROLE,
            "policyArn": policy_arn(POLICY_A, partition="aws-cn"),
        },
    ]
    for parameters in cases:
        finding = evaluate(detail_event(requestParameters=parameters))
        assert finding.outcome == "cannot_evaluate", parameters
        assert finding.reason == REASON_MALFORMED_RESOURCE, parameters
        assert finding.malformed_evidence


def test_request_parameters_wrong_type_is_malformed():
    finding = evaluate(detail_event(requestParameters=["roleName"]))
    assert finding.reason == REASON_MALFORMED_RESOURCE
    assert finding.malformed_evidence == ("requestParameters",)


def test_exact_issuer_role_binds():
    finding = evaluate(detail_event())
    assert finding.boundary_applicable is True
    assert finding.execution_role_arn == role_arn(EXEC_ROLE)


def test_different_issuer_role_is_not_applicable():
    event = detail_event()
    user = copy.deepcopy(event["userIdentity"])
    other = role_arn("other-agent-role")
    user["arn"] = f"arn:aws:sts::{ACCOUNT}:assumed-role/other-agent-role/s"
    user["sessionContext"]["sessionIssuer"]["arn"] = other
    user["sessionContext"]["sessionIssuer"]["userName"] = "other-agent-role"
    event["userIdentity"] = user
    finding = evaluate(event)
    assert finding.outcome == "cannot_evaluate"
    assert finding.reason == REASON_NO_APPLICABLE_BOUNDARY
    assert finding.agent_id is None
    assert finding.execution_role_arn == other
    assert finding.aws_account == ACCOUNT


def test_different_account_is_not_applicable():
    event = detail_event()
    user = copy.deepcopy(event["userIdentity"])
    other_role = role_arn(EXEC_ROLE, account=OTHER_ACCOUNT)
    user["accountId"] = OTHER_ACCOUNT
    user["arn"] = (
        f"arn:aws:sts::{OTHER_ACCOUNT}:assumed-role/{EXEC_ROLE}/{SOURCE_IDENTITY}"
    )
    user["sessionContext"]["sessionIssuer"]["arn"] = other_role
    user["sessionContext"]["sessionIssuer"]["accountId"] = OTHER_ACCOUNT
    event["userIdentity"] = user
    event["recipientAccountId"] = OTHER_ACCOUNT
    finding = evaluate(event)
    assert finding.reason == REASON_NO_APPLICABLE_BOUNDARY
    assert finding.agent_id is None
    assert finding.aws_account == OTHER_ACCOUNT


def test_iam_user_identity_is_unsupported():
    event = detail_event()
    event["userIdentity"] = {
        "type": "IAMUser",
        "accountId": ACCOUNT,
        "arn": f"arn:aws:iam::{ACCOUNT}:user/human",
        "principalId": "AIDEXAMPLE",
        "userName": "human",
    }
    finding = evaluate(event)
    assert finding.reason == REASON_UNSUPPORTED_IDENTITY
    assert finding.agent_id is None
    assert finding.unsupported_evidence == ("userIdentity.type",)


def test_missing_issuer_cannot_evaluate():
    event = detail_event()
    user = copy.deepcopy(event["userIdentity"])
    del user["sessionContext"]["sessionIssuer"]
    event["userIdentity"] = user
    finding = evaluate(event)
    assert finding.reason == REASON_IDENTITY_MISSING
    assert "userIdentity.sessionContext.sessionIssuer" in finding.missing_evidence


def test_malformed_issuer_arn_cannot_evaluate():
    event = detail_event()
    user = copy.deepcopy(event["userIdentity"])
    user["sessionContext"]["sessionIssuer"]["arn"] = (
        f"arn:aws:sts::{ACCOUNT}:assumed-role/{EXEC_ROLE}/{SOURCE_IDENTITY}"
    )
    event["userIdentity"] = user
    finding = evaluate(event)
    assert finding.reason == REASON_MALFORMED_IDENTITY
    assert (
        "userIdentity.sessionContext.sessionIssuer.arn" in finding.malformed_evidence
    )


def test_contradictory_account_fields_are_malformed_identity():
    event = detail_event()
    user = copy.deepcopy(event["userIdentity"])
    user["accountId"] = OTHER_ACCOUNT
    event["userIdentity"] = user
    finding = evaluate(event)
    assert finding.reason == REASON_MALFORMED_IDENTITY
    assert "userIdentity.accountId" in finding.malformed_evidence
    assert finding.agent_id is None


def test_source_identity_cannot_override_different_issuer():
    event = detail_event()
    user = copy.deepcopy(event["userIdentity"])
    other = role_arn("human-role")
    user["sessionContext"]["sessionIssuer"]["arn"] = other
    user["sessionContext"]["sessionIssuer"]["userName"] = "human-role"
    user["sessionContext"]["sourceIdentity"] = AGENT_ID
    user["arn"] = f"arn:aws:sts::{ACCOUNT}:assumed-role/human-role/{AGENT_ID}"
    event["userIdentity"] = user
    finding = evaluate(event)
    assert finding.reason == REASON_NO_APPLICABLE_BOUNDARY
    assert finding.agent_id is None
    assert finding.source_identity == AGENT_ID
    assert finding.execution_role_arn == other


def test_unsupported_action_cannot_evaluate():
    finding = evaluate(detail_event(eventName="CreateUser"))
    assert finding.outcome == "cannot_evaluate"
    assert finding.reason == REASON_UNSUPPORTED_ACTION
    assert finding.agent_id is None
    assert finding.unsupported_evidence == ("eventName",)

    finding = evaluate(detail_event(eventSource="s3.amazonaws.com"))
    assert finding.reason == REASON_UNSUPPORTED_ACTION
    assert finding.unsupported_evidence == ("eventSource",)


def test_denied_request_evaluates_tuple_and_keeps_error():
    allowed = evaluate(detail_event(errorCode="AccessDenied"))
    assert allowed.outcome == "within_boundary"
    assert allowed.error_code == "AccessDenied"
    assert allowed.severity is None

    denied_other = evaluate(
        detail_event(
            errorCode="AccessDenied",
            requestParameters={
                "roleName": TARGET_ROLE,
                "policyArn": policy_arn(POLICY_B),
            },
        )
    )
    assert denied_other.outcome == "violation"
    assert denied_other.error_code == "AccessDenied"
    assert denied_other.severity == "medium"


def test_original_denied_fixture_cannot_evaluate_and_attribution_stays_no_match():
    envelope = json.loads(DENIED_FIXTURE.read_text())
    detail = envelope["detail"]
    document = valid_boundary_doc()
    document["execution_identity"] = {
        "account_id": ACCOUNT,
        "role_arn": "arn:aws:iam::123456789012:role/vautyn-agent-role-tf",
    }
    finding = evaluate_boundary(parse_obj(document), detail)
    assert finding.outcome == "cannot_evaluate"
    assert finding.reason == REASON_RESOURCE_MISSING
    assert finding.missing_evidence == ("requestParameters",)
    assert finding.error_code == "AccessDenied"
    assert finding.boundary_applicable is True
    assert finding.agent_id == AGENT_ID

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
    assert result.match is None
    assert result.candidates[0].eligibility_reason == "event_resource_unavailable"


def test_role_path_compares_name_under_bound_account():
    document = valid_boundary_doc()
    document["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": role_arn(TARGET_ROLE, path="application/prod"),
            "policy_arn": policy_arn(POLICY_A),
        }
    ]
    finding = evaluate(detail_event(), document)
    assert finding.outcome == "within_boundary"
    assert finding.observed_role_name == TARGET_ROLE
    assert finding.observed_role_name != "application/prod/example-target-role"


def test_observed_pathlike_role_name_is_not_stripped():
    finding = evaluate(
        detail_event(
            requestParameters={
                "roleName": f"application/prod/{TARGET_ROLE}",
                "policyArn": policy_arn(POLICY_A),
            }
        )
    )
    assert finding.reason == REASON_MALFORMED_RESOURCE
    assert "requestParameters.roleName" in finding.malformed_evidence


def test_role_and_policy_name_length_boundaries():
    role64 = "r" * 64
    policy128 = "p" * 128
    document = valid_boundary_doc()
    document["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": role_arn(role64),
            "policy_arn": policy_arn(policy128),
        }
    ]
    finding = evaluate(
        detail_event(
            requestParameters={
                "roleName": role64,
                "policyArn": policy_arn(policy128),
            }
        ),
        document,
    )
    assert finding.outcome == "within_boundary"

    too_long_role = evaluate(
        detail_event(
            requestParameters={
                "roleName": "r" * 65,
                "policyArn": policy_arn(POLICY_A),
            }
        )
    )
    assert too_long_role.reason == REASON_MALFORMED_RESOURCE
    too_long_policy = evaluate(
        detail_event(
            requestParameters={
                "roleName": TARGET_ROLE,
                "policyArn": policy_arn("p" * 129),
            }
        )
    )
    assert too_long_policy.reason == REASON_MALFORMED_RESOURCE


def test_aws_managed_and_customer_managed_policies():
    aws_managed = "arn:aws:iam::aws:policy/ReadOnlyAccess"
    document = valid_boundary_doc()
    document["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": role_arn(TARGET_ROLE),
            "policy_arn": aws_managed,
        }
    ]
    finding = evaluate(
        detail_event(
            requestParameters={"roleName": TARGET_ROLE, "policyArn": aws_managed}
        ),
        document,
    )
    assert finding.outcome == "within_boundary"

    customer = evaluate(detail_event())
    assert customer.observed_policy_arn == policy_arn(POLICY_A)
    assert customer.outcome == "within_boundary"


@pytest.mark.parametrize("partition", ["aws", "aws-cn", "aws-us-gov"])
def test_supported_partitions_bind_and_evaluate(partition: str):
    exec_arn = f"arn:{partition}:iam::{ACCOUNT}:role/{EXEC_ROLE}"
    target = f"arn:{partition}:iam::{ACCOUNT}:role/{TARGET_ROLE}"
    policy = f"arn:{partition}:iam::{ACCOUNT}:policy/{POLICY_A}"
    document = valid_boundary_doc()
    document["execution_identity"] = {"account_id": ACCOUNT, "role_arn": exec_arn}
    document["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": target,
            "policy_arn": policy,
        }
    ]
    event = detail_event()
    user = copy.deepcopy(event["userIdentity"])
    user["arn"] = (
        f"arn:{partition}:sts::{ACCOUNT}:assumed-role/{EXEC_ROLE}/{SOURCE_IDENTITY}"
    )
    user["sessionContext"]["sessionIssuer"]["arn"] = exec_arn
    event["userIdentity"] = user
    event["requestParameters"] = {"roleName": TARGET_ROLE, "policyArn": policy}
    finding = evaluate(event, document)
    assert finding.outcome == "within_boundary"
    assert finding.execution_role_arn == exec_arn


def test_reason_precedence_unsupported_action_before_missing_identity():
    event = detail_event(eventName="DeleteRole")
    del event["userIdentity"]
    event["requestParameters"] = None
    finding = evaluate(event)
    assert finding.reason == REASON_UNSUPPORTED_ACTION
    assert finding.missing_evidence == ()


def test_reason_precedence_identity_before_missing_resources():
    event = detail_event()
    event["userIdentity"] = {"type": "IAMUser", "accountId": ACCOUNT}
    event["requestParameters"] = None
    finding = evaluate(event)
    assert finding.reason == REASON_UNSUPPORTED_IDENTITY


def test_reason_precedence_missing_resources_before_malformed_values():
    finding = evaluate(
        detail_event(
            requestParameters={
                "roleName": "bad/name",
                "policyArn": "",
            }
        )
    )
    assert finding.reason == REASON_RESOURCE_MISSING
    assert finding.missing_evidence == ("requestParameters.policyArn",)
    assert finding.malformed_evidence == ()


def test_malformed_event_before_unsupported_action():
    finding = evaluate({"eventSource": 1, "eventName": "CreateUser"})
    assert finding.reason == REASON_MALFORMED_EVENT
    assert finding.malformed_evidence == ("eventSource",)


def test_determinism_and_isolation():
    boundary = parse_obj(valid_boundary_doc())
    event = detail_event()
    original_event = copy.deepcopy(event)
    original_boundary = copy.deepcopy(boundary.to_dict())
    first = evaluate_boundary(boundary, event)
    second = evaluate_boundary(boundary, event)
    assert first.to_dict() == second.to_dict()
    assert json.dumps(first.to_dict(), sort_keys=True) == json.dumps(
        second.to_dict(), sort_keys=True
    )
    assert event == original_event
    assert boundary.to_dict() == original_boundary
    dumped = json.dumps(first.to_dict(), allow_nan=False)
    json.loads(dumped)

    messy = detail_event(errorCode={"nested": True}, extraField=object())
    finding = evaluate_boundary(boundary, messy)
    assert finding.error_code is None
    json.dumps(finding.to_dict(), allow_nan=False)


def test_does_not_unwrap_eventbridge_envelope():
    envelope = json.loads(DENIED_FIXTURE.read_text())
    finding = evaluate(envelope)
    assert finding.reason == REASON_MALFORMED_EVENT
    assert "eventName" in finding.missing_evidence


def test_forged_boundary_cannot_yield_within_boundary():
    parsed = parse_obj(valid_boundary_doc())
    forged = Boundary(
        schema_version=parsed.schema_version,
        agent_id=parsed.agent_id,
        boundary_version=parsed.boundary_version,
        execution_identity=parsed.execution_identity,
        allow=parsed.allow,
        digest="f" * 64,
    )
    with pytest.raises(BoundaryConfigurationError):
        evaluate_boundary(forged, detail_event())
    with pytest.raises(BoundaryConfigurationError):
        evaluate_boundary(parsed.to_dict(), detail_event())  # type: ignore[arg-type]
    with pytest.raises(EvaluatorInputError):
        evaluate_boundary(parsed, ["not", "a", "mapping"])  # type: ignore[arg-type]


def test_policy_violation_can_still_attribute_agreeing_span():
    """Boundary permits A; span and CloudTrail both record B → violation + match."""
    finding = evaluate(
        detail_event(
            requestParameters={
                "roleName": TARGET_ROLE,
                "policyArn": policy_arn(POLICY_B),
            }
        )
    )
    assert finding.outcome == "violation"
    result = select_match(trail_event(policy_arn(POLICY_B)), [span_item(policy_arn(POLICY_B))])
    assert result.status == "match"
    assert result.match is not None


def test_disagreeing_span_stays_ineligible_while_policy_uses_aws_event():
    """Span records A; CloudTrail records B → span ineligible; policy uses AWS."""
    finding = evaluate(
        detail_event(
            requestParameters={
                "roleName": TARGET_ROLE,
                "policyArn": policy_arn(POLICY_B),
            }
        )
    )
    assert finding.outcome == "violation"
    result = select_match(trail_event(policy_arn(POLICY_B)), [span_item(policy_arn(POLICY_A))])
    assert result.status == "no_match"
    assert result.candidates[0].eligibility_reason == "policy_identity"


def test_ambiguous_attribution_does_not_change_policy_finding():
    finding = evaluate(detail_event())
    assert finding.outcome == "within_boundary"
    result = select_match(
        trail_event(policy_arn(POLICY_A)),
        [
            span_item(policy_arn(POLICY_A), span_id="01JEVALSPAN00000000000000001"),
            span_item(policy_arn(POLICY_A), span_id="01JEVALSPAN00000000000000002"),
        ],
    )
    assert result.status == "ambiguous"
    assert result.match is None


def test_example_boundary_evaluates_matching_synthetic_event():
    from vautyn.boundary import load_boundary

    boundary = load_boundary(EXAMPLE)
    event = detail_event()
    finding = evaluate_boundary(boundary, event)
    assert finding.outcome == "within_boundary"
    assert finding.boundary_digest == boundary.digest


def test_evaluator_is_not_in_collector_package():
    assert "evaluate.py" not in COLLECTOR_APPLICATION_MODULES
    assert "boundary.py" not in COLLECTOR_APPLICATION_MODULES
    assert "policy_finding.py" not in COLLECTOR_APPLICATION_MODULES
    assert "policy_process.py" not in COLLECTOR_APPLICATION_MODULES

    assert "evaluate.py" in APPLICATION_MODULES
    assert "boundary.py" in APPLICATION_MODULES
    assert "evaluate.py" in INVESTIGATOR_APPLICATION_MODULES
    assert "boundary.py" in INVESTIGATOR_APPLICATION_MODULES
    assert "policy_finding.py" in INVESTIGATOR_APPLICATION_MODULES
    assert "policy_process.py" not in INVESTIGATOR_APPLICATION_MODULES


def test_no_network_or_clock_in_evaluator_source():
    source = (
        Path(__file__).resolve().parents[1] / "src" / "vautyn" / "evaluate.py"
    ).read_text()
    assert "boto3" not in source
    assert "datetime.now" not in source
    assert "time.time" not in source
    assert "urlopen" not in source
