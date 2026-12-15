"""Synthetic, self-contained checks for the review-only Case E plan classifier."""

import copy
import json

import pytest

from scripts.validate_case_e_iam_plan import (
    GRANT, GRANT_NAME, PERMISSION, ROLE, ROLE_NAME, TRUST,
    CaseEPlanError, classify_case_e_iam_plan, require_case_e_iam_preserved,
)


def fixture_plan():
    role = {"name": ROLE_NAME, "path": "/", "assume_role_policy": json.dumps(TRUST)}
    grant = {"name": GRANT_NAME, "role": ROLE_NAME, "policy": json.dumps(PERMISSION)}
    preserved_b = {"name": "vautyn-attribution-deny-only-b", "path": "/",
                   "policy": json.dumps({"Version": "2012-10-17", "Statement": [{
                       "Sid": "ExplicitDenyAll", "Effect": "Deny", "Action": "*", "Resource": "*"}]})}
    preserved_grant = {"name": "vautyn-attribution-attach", "role": "vautyn-agent-role-tf",
                       "policy": json.dumps({"Version": "2012-10-17", "Statement": [{
                           "Sid": "AttachExactDenyOnlyPolicy", "Effect": "Allow",
                           "Action": "iam:AttachRolePolicy",
                           "Resource": "arn:aws:iam::623242866475:role/vautyn-attribution-target-tf",
                           "Condition": {"ArnEquals": {"iam:PolicyARN": [
                               "arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only",
                               "arn:aws:iam::623242866475:policy/vautyn-attribution-deny-only-b"]}}}]})}
    resources = [
        {"address": ROLE, "values": role}, {"address": GRANT, "values": grant},
        {"address": "aws_iam_policy.attribution_deny_only_b[0]", "values": preserved_b},
        {"address": "aws_iam_role_policy.agent_attribution_attach[0]", "values": preserved_grant},
        {"address": "aws_lambda_event_source_mapping.correlation", "values": {"enabled": False}},
        {"address": "aws_lambda_function.correlation_worker", "values": {
            "source_code_hash": "yaGD0PdoWMdu6qjyM6A/fifr/LccOxchxwjEhE8/9Ho=",
            "environment": [{"variables": {"VAUTYN_POLICY_PROCESSING": "required",
                                            "VAUTYN_BOUNDARY_PATH": "/var/task/boundaries/vautyn-iam-001.json"}}]}},
    ]
    variables = {name: {"value": value} for name, value in {
        "attribution_acceptance_enabled": True, "attribution_case_b_enabled": True,
        "attribution_case_e_enabled": True, "correlation_pipeline_enabled": False,
        "correlation_mapping_only_enabled": False, "correlation_policy_processing": "required",
        "correlation_boundary_path": "/var/task/boundaries/vautyn-iam-001.json",
        "correlation_concurrency_mode": "demo_shared", "collector_ingress_enabled": True,
        "investigator_hosting_enabled": True}.items()}
    return {"format_version": "1.2", "variables": variables, "output_changes": {},
            "resource_changes": [{"address": address, "change": {
                "actions": ["create"], "after": copy.deepcopy(values), "after_unknown": {}}}
                for address, values in ((ROLE, role), (GRANT, grant))],
            "planned_values": {"root_module": {"resources": resources}}}


def test_exact_case_e_prerequisites_ready():
    assert classify_case_e_iam_plan(fixture_plan()) == "case_e_exact_iam_prerequisites_ready"


def preserved_plan_with_provider_projection():
    plan = fixture_plan()
    for entry in plan["resource_changes"]:
        entry["change"]["actions"] = ["no-op"]
    role = next(item["values"] for item in plan["planned_values"]["root_module"]["resources"]
                if item["address"] == ROLE)
    role.update(permissions_boundary="", managed_policy_arns=[], inline_policy=[
        {"name": GRANT_NAME, "policy": json.dumps(PERMISSION)}])
    for entry in plan["resource_changes"]:
        planned = next(item["values"] for item in plan["planned_values"]["root_module"]["resources"]
                       if item["address"] == entry["address"])
        entry["change"]["after"] = copy.deepcopy(planned)
    return plan


def test_preserved_case_e_role_accepts_exact_provider_projection():
    require_case_e_iam_preserved(preserved_plan_with_provider_projection())


@pytest.mark.parametrize("mutate", [
    lambda role: role.update(permissions_boundary="arn:aws:iam::623242866475:policy/other"),
    lambda role: role.update(managed_policy_arns=["arn:aws:iam::aws:policy/AdministratorAccess"]),
    lambda role: role["inline_policy"].append({"name": "extra", "policy": json.dumps(PERMISSION)}),
    lambda role: role["inline_policy"][0].update(name="other"),
    lambda role: role["inline_policy"][0].update(policy=json.dumps({"Version": "2012-10-17", "Statement": []})),
])
def test_preserved_case_e_role_rejects_broadened_projection(mutate):
    plan = preserved_plan_with_provider_projection()
    role = next(item["values"] for item in plan["planned_values"]["root_module"]["resources"]
                if item["address"] == ROLE)
    mutate(role)
    with pytest.raises(CaseEPlanError):
        require_case_e_iam_preserved(plan)


@pytest.mark.parametrize("mutate", [
    lambda change: change["after"].update(permissions_boundary="arn:aws:iam::623242866475:policy/other"),
    lambda change: change["after"]["inline_policy"].append(
        {"name": "extra", "policy": json.dumps(PERMISSION)}),
    lambda change: change["after_unknown"].update(permissions_boundary=True),
    lambda change: change["after_unknown"].update(inline_policy=True),
    lambda change: change.update(actions=["update"]),
])
def test_preserved_case_e_change_rejects_unknown_or_contradictory_after(mutate):
    plan = preserved_plan_with_provider_projection()
    change = next(entry["change"] for entry in plan["resource_changes"]
                  if entry["address"] == ROLE)
    mutate(change)
    with pytest.raises(CaseEPlanError):
        require_case_e_iam_preserved(plan)


@pytest.mark.parametrize("address,field,mutate", [
    (ROLE, "assume_role_policy", lambda d: d["Statement"][0]["Principal"].update(AWS="*")),
    (ROLE, "assume_role_policy", lambda d: d["Statement"][0].update(Action=["sts:AssumeRole", "sts:SetSourceIdentity"])),
    (GRANT, "policy", lambda d: d["Statement"][0].update(Action="iam:*")),
    (GRANT, "policy", lambda d: d["Statement"][0].update(Resource="*")),
    (GRANT, "policy", lambda d: d["Statement"][0].pop("Condition")),
    (GRANT, "policy", lambda d: d["Statement"][0]["Condition"]["ArnEquals"].update(**{"iam:PolicyARN": "*"})),
])
def test_rejects_extra_or_broadened_iam(address, field, mutate):
    plan = fixture_plan()
    change = next(x for x in plan["resource_changes"] if x["address"] == address)
    document = json.loads(change["change"]["after"][field])
    mutate(document)
    change["change"]["after"][field] = json.dumps(document)
    with pytest.raises(CaseEPlanError):
        classify_case_e_iam_plan(plan)


@pytest.mark.parametrize("mutation", [
    lambda p: p["resource_changes"][0]["change"]["after_unknown"].update(assume_role_policy=True),
    lambda p: p["resource_changes"][0]["change"]["after_unknown"].update(permissions_boundary=True),
    lambda p: p["resource_changes"][1]["change"]["after_unknown"].update(policy=True),
    lambda p: p["planned_values"]["root_module"]["resources"][0]["values"].update(name="another"),
    lambda p: p["resource_changes"].append({"address": "aws_iam_role.agent", "change": {"actions": ["update"]}}),
    lambda p: p["output_changes"].update(extra={"actions": ["create"]}),
    lambda p: p["variables"]["attribution_case_b_enabled"].update(value=False),
    lambda p: p["planned_values"]["root_module"]["resources"][4]["values"].update(enabled=True),
    lambda p: p["planned_values"]["root_module"]["resources"][5]["values"].update(source_code_hash="old"),
])
def test_rejects_unknown_drift_or_disagreement(mutation):
    plan = fixture_plan()
    mutation(plan)
    with pytest.raises((CaseEPlanError, ValueError)):
        classify_case_e_iam_plan(plan)
