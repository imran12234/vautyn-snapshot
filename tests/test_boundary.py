"""Local tests for operator-authored boundary configuration (Alpha 0.1 Part 1A)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vautyn.boundary import (
    SCHEMA_VERSION,
    SUPPORTED_ACTION,
    Boundary,
    BoundaryConfigurationError,
    BoundaryFileError,
    load_boundary,
    parse_boundary,
)

ACCOUNT = "123456789012"
UNIQUE = "VAUTYN_BOUNDARY_UNIQUE_TOKEN_9f3c1e2a"
EXAMPLE = (
    Path(__file__).resolve().parents[1] / "examples" / "boundary.example.json"
)


def valid(**overrides: object) -> dict[str, object]:
    document: dict[str, object] = {
        "schema_version": 1,
        "agent_id": "iam-maintenance-agent",
        "boundary_version": 1,
        "execution_identity": {
            "account_id": ACCOUNT,
            "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-agent-role",
        },
        "allow": [
            {
                "action": "iam:AttachRolePolicy",
                "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
                "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a",
            }
        ],
    }
    document.update(overrides)
    return document


def parse_obj(document: dict[str, object]) -> Boundary:
    return parse_boundary(json.dumps(document))


def parse_error(document: object) -> BoundaryConfigurationError:
    with pytest.raises(BoundaryConfigurationError) as caught:
        if isinstance(document, str):
            parse_boundary(document)
        else:
            parse_boundary(json.dumps(document))
    return caught.value


def test_example_file_loads_as_valid_customer_managed_policy():
    boundary = load_boundary(EXAMPLE)
    assert boundary.schema_version == SCHEMA_VERSION
    assert boundary.agent_id == "iam-maintenance-agent"
    assert boundary.boundary_version == 1
    assert boundary.execution_identity.account_id == ACCOUNT
    assert boundary.allow[0].action == SUPPORTED_ACTION
    assert boundary.allow[0].policy_arn.endswith("example-deny-only-a")
    assert "AdministratorAccess" not in boundary.allow[0].policy_arn
    assert len(boundary.digest) == 64


def test_valid_aws_managed_policy():
    document = valid()
    document["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
            "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
        }
    ]
    boundary = parse_obj(document)
    assert boundary.allow[0].policy_arn == "arn:aws:iam::aws:policy/ReadOnlyAccess"


def test_valid_role_and_policy_paths():
    document = valid()
    document["execution_identity"] = {
        "account_id": ACCOUNT,
        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/service-role/example-agent-role",
    }
    document["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": f"arn:aws:iam::{ACCOUNT}:role/application/component/example-target-role",
            "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/team/security/example-deny-only-a",
        },
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
            "policy_arn": "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
        },
    ]
    boundary = parse_obj(document)
    assert "/service-role/" in boundary.execution_identity.role_arn
    assert "/application/component/" in boundary.allow[0].role_arn
    assert "/team/security/" in boundary.allow[0].policy_arn
    assert boundary.execution_identity.role_arn.endswith("example-agent-role")


def test_empty_allowlist_is_valid_and_not_unrestricted():
    boundary = parse_obj(valid(allow=[]))
    assert boundary.allow == ()
    assert boundary.digest != parse_obj(valid()).digest


@pytest.mark.parametrize(
    "document,path",
    [
        ({k: v for k, v in valid().items() if k != "schema_version"}, "schema_version"),
        ({k: v for k, v in valid().items() if k != "agent_id"}, "agent_id"),
        ({k: v for k, v in valid().items() if k != "boundary_version"}, "boundary_version"),
        ({k: v for k, v in valid().items() if k != "execution_identity"}, "execution_identity"),
        ({k: v for k, v in valid().items() if k != "allow"}, "allow"),
        (
            valid(
                **{
                    "execution_identity": {
                        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-agent-role"
                    }
                }
            ),
            "execution_identity.account_id",
        ),
        (
            valid(
                **{
                    "execution_identity": {
                        "account_id": ACCOUNT,
                    }
                }
            ),
            "execution_identity.role_arn",
        ),
        (
            valid(
                allow=[
                    {
                        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
                        "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a",
                    }
                ]
            ),
            "allow[0].action",
        ),
        (
            valid(
                allow=[
                    {
                        "action": "iam:AttachRolePolicy",
                        "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a",
                    }
                ]
            ),
            "allow[0].role_arn",
        ),
        (
            valid(
                allow=[
                    {
                        "action": "iam:AttachRolePolicy",
                        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
                    }
                ]
            ),
            "allow[0].policy_arn",
        ),
    ],
)
def test_missing_fields(document: dict[str, object], path: str):
    error = parse_error(document)
    assert path in str(error)
    assert "missing" in str(error)


@pytest.mark.parametrize(
    "document,path",
    [
        ({**valid(), "extra": 1}, "extra"),
        (
            valid(
                **{
                    "execution_identity": {
                        "account_id": ACCOUNT,
                        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-agent-role",
                        "label": "no",
                    }
                }
            ),
            "execution_identity.label",
        ),
        (
            valid(
                allow=[
                    {
                        "action": "iam:AttachRolePolicy",
                        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
                        "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a",
                        "note": UNIQUE,
                    }
                ]
            ),
            "allow[0].note",
        ),
    ],
)
def test_unknown_fields(document: dict[str, object], path: str):
    error = parse_error(document)
    assert path in str(error)
    assert "unknown field" in str(error)
    assert UNIQUE not in str(error)


def test_duplicate_keys_at_each_nesting_level():
    base = json.dumps(valid())
    cases = [
        ('"schema_version": 1', '"schema_version": 1, "schema_version": 1'),
        (
            '"account_id": "123456789012"',
            '"account_id": "123456789012", "account_id": "123456789012"',
        ),
        (
            '"action": "iam:AttachRolePolicy"',
            '"action": "iam:AttachRolePolicy", "action": "iam:AttachRolePolicy"',
        ),
    ]
    paths = ["schema_version", "execution_identity.account_id", "allow[0].action"]
    for old, new, path in zip((c[0] for c in cases), (c[1] for c in cases), paths):
        error = parse_error(base.replace(old, new, 1))
        assert path in str(error)
        assert "duplicate key" in str(error)


@pytest.mark.parametrize("text", ["", "{", "null", "[]", '"object"', "1", "true"])
def test_invalid_json_and_non_object_top_level(text: str):
    error = parse_error(text)
    assert UNIQUE not in str(error)
    message = str(error)
    assert "invalid JSON" in message or "JSON object" in message


def test_wrong_types_including_boolean_versions():
    assert "integer" in str(parse_error(valid(schema_version=True)))
    assert "integer" in str(parse_error(valid(boundary_version=False)))
    assert "integer" in str(parse_error(valid(schema_version=1.0)))
    assert "string" in str(parse_error(valid(agent_id=1)))
    assert "string" in str(
        parse_error(
            valid(
                **{
                    "execution_identity": {
                        "account_id": 123456789012,
                        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-agent-role",
                    }
                }
            )
        )
    )
    assert "array" in str(parse_error(valid(allow={})))


@pytest.mark.parametrize(
    "account",
    ["123", "12345678901a", "123456789012 ", " 123456789012", ""],
)
def test_invalid_account_ids(account: str):
    error = parse_error(
        valid(
            **{
                "execution_identity": {
                    "account_id": account,
                    "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-agent-role",
                }
            }
        )
    )
    assert "execution_identity.account_id" in str(error)


@pytest.mark.parametrize(
    "role_arn,reason",
    [
        (f"arn:aws:iam::{ACCOUNT}:user/example-agent-role", "role ARN"),
        (f"arn:aws:s3:::{ACCOUNT}:role/example-agent-role", "IAM ARN"),
        (
            f"arn:aws:sts::{ACCOUNT}:assumed-role/example-agent-role/session",
            "assumed-role",
        ),
        (f"arn:aws:iam:us-east-1:{ACCOUNT}:role/example-agent-role", "region"),
        ("arn:aws:iam::aws:role/example-agent-role", "12-digit"),
    ],
)
def test_invalid_arn_resource_types(role_arn: str, reason: str):
    error = parse_error(
        valid(
            **{
                "execution_identity": {
                    "account_id": ACCOUNT,
                    "role_arn": role_arn,
                }
            }
        )
    )
    assert "execution_identity.role_arn" in str(error)
    assert reason in str(error)


@pytest.mark.parametrize(
    "field,value",
    [
        ("action", "iam:*"),
        ("action", "*"),
        ("role_arn", f"arn:aws:iam::{ACCOUNT}:role/*"),
        ("role_arn", f"arn:aws:iam::{ACCOUNT}:role/${{RoleNameWithPath}}"),
        ("policy_arn", f"arn:aws:iam::{ACCOUNT}:policy/{{policy}}"),
    ],
)
def test_wildcards_and_templates_are_rejected(field: str, value: str):
    entry = {
        "action": "iam:AttachRolePolicy",
        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
        "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a",
    }
    entry[field] = value
    error = parse_error(valid(allow=[entry]))
    assert "allow[0]" in str(error)


def test_account_and_partition_inconsistencies():
    other = valid()
    other["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": "arn:aws:iam::999999999999:role/example-target-role",
            "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a",
        }
    ]
    assert "execution account" in str(parse_error(other))

    foreign_policy = valid()
    foreign_policy["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
            "policy_arn": "arn:aws:iam::999999999999:policy/example-deny-only-a",
        }
    ]
    assert "policy account" in str(parse_error(foreign_policy))

    partition = valid()
    partition["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
            "policy_arn": f"arn:aws-us-gov:iam::{ACCOUNT}:policy/example-deny-only-a",
        }
    ]
    assert "partition" in str(parse_error(partition))

    identity = valid()
    identity["execution_identity"] = {
        "account_id": ACCOUNT,
        "role_arn": f"arn:aws:iam::999999999999:role/example-agent-role",
    }
    assert "execution account" in str(parse_error(identity))


def test_unsupported_action_and_schema_version():
    assert "unsupported action" in str(
        parse_error(
            valid(
                allow=[
                    {
                        "action": "iam:DetachRolePolicy",
                        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
                        "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a",
                    }
                ]
            )
        )
    )
    assert "schema version" in str(parse_error(valid(schema_version=2)))
    assert "positive integer" in str(parse_error(valid(boundary_version=0)))


def test_duplicate_allow_tuples_are_rejected():
    entry = {
        "action": "iam:AttachRolePolicy",
        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
        "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a",
    }
    error = parse_error(valid(allow=[entry, dict(entry)]))
    assert "allow[1]" in str(error)
    assert "duplicate allow tuple" in str(error)


def test_hash_is_stable_across_whitespace_key_order_and_allow_order():
    first = parse_obj(valid())
    compact = (
        '{"boundary_version":1,"schema_version":1,"agent_id":"iam-maintenance-agent",'
        f'"execution_identity":{{"role_arn":"arn:aws:iam::{ACCOUNT}:role/example-agent-role",'
        f'"account_id":"{ACCOUNT}"}},"allow":['
        f'{{"policy_arn":"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-b","action":'
        f'"iam:AttachRolePolicy","role_arn":"arn:aws:iam::{ACCOUNT}:role/example-target-b"}},'
        f'{{"action":"iam:AttachRolePolicy","role_arn":"arn:aws:iam::{ACCOUNT}:role/example-target-a",'
        f'"policy_arn":"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a"}}]}}'
    )
    pretty = json.dumps(
        {
            "schema_version": 1,
            "allow": [
                {
                    "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-a",
                    "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-a",
                    "action": "iam:AttachRolePolicy",
                },
                {
                    "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-b",
                    "action": "iam:AttachRolePolicy",
                    "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-b",
                },
            ],
            "execution_identity": {
                "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-agent-role",
                "account_id": ACCOUNT,
            },
            "agent_id": "iam-maintenance-agent",
            "boundary_version": 1,
        },
        indent=4,
    )
    assert parse_boundary(compact).digest == parse_boundary(pretty).digest
    assert first.digest != parse_boundary(pretty).digest


def test_digest_changes_for_material_configuration_changes():
    baseline = parse_obj(valid()).digest
    assert parse_obj(valid(boundary_version=2)).digest != baseline
    assert parse_obj(valid(agent_id="other-agent")).digest != baseline
    swapped = valid()
    swapped["execution_identity"] = {
        "account_id": ACCOUNT,
        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/other-agent-role",
    }
    assert parse_obj(swapped).digest != baseline
    extra = valid()
    extra["allow"] = [
        extra["allow"][0],
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
            "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/example-deny-only-b",
        },
    ]
    assert parse_obj(extra).digest != baseline


def test_model_immutability_and_serialization_isolation():
    boundary = parse_obj(valid())
    original_digest = boundary.digest
    serialized = boundary.to_dict()
    serialized["agent_id"] = "mutated-agent"
    serialized["allow"].append(
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": f"arn:aws:iam::{ACCOUNT}:role/other",
            "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/other",
        }
    )
    serialized["execution_identity"]["account_id"] = "999999999999"
    assert boundary.agent_id == "iam-maintenance-agent"
    assert len(boundary.allow) == 1
    assert boundary.execution_identity.account_id == ACCOUNT
    assert boundary.digest == original_digest
    with pytest.raises(AttributeError):
        boundary.agent_id = "x"  # type: ignore[misc]
    assert boundary.to_dict()["agent_id"] == "iam-maintenance-agent"


def test_errors_do_not_expose_complete_input_documents():
    bloated = valid()
    bloated["secret"] = UNIQUE * 8
    error = parse_error(bloated)
    assert UNIQUE not in str(error)
    assert json.dumps(bloated) not in str(error)
    invalid = "{" + UNIQUE
    assert UNIQUE not in str(parse_error(invalid))


def test_file_read_failure_is_distinct_and_preserves_cause(tmp_path: Path):
    missing = tmp_path / "absent.json"
    with pytest.raises(BoundaryFileError) as caught:
        load_boundary(missing)
    assert isinstance(caught.value.__cause__, FileNotFoundError)
    assert UNIQUE not in str(caught.value)


def test_identifiers_are_not_trimmed():
    padded = valid()
    padded["execution_identity"] = {
        "account_id": ACCOUNT,
        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-agent-role ",
    }
    error = parse_error(padded)
    assert "execution_identity.role_arn" in str(error)


def test_role_and_policy_names_and_paths_use_separate_limits():
    role64 = "r" * 64
    role65 = "r" * 65
    policy65 = "p" * 65
    policy128 = "p" * 128
    policy129 = "p" * 129
    path512 = "a" * 510
    path513 = "a" * 511

    ok = valid()
    ok["execution_identity"] = {
        "account_id": ACCOUNT,
        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/{path512}/{role64}",
    }
    ok["allow"] = [
        {
            "action": "iam:AttachRolePolicy",
            "role_arn": f"arn:aws:iam::{ACCOUNT}:role/example-target-role",
            "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/{policy65}",
        }
    ]
    boundary = parse_obj(ok)
    assert boundary.execution_identity.role_arn.endswith(role64)
    assert boundary.allow[0].policy_arn.endswith(policy65)

    named = valid()
    named["allow"][0]["policy_arn"] = f"arn:aws:iam::{ACCOUNT}:policy/{policy128}"
    assert parse_obj(named).allow[0].policy_arn.endswith(policy128)

    too_long_role = valid()
    too_long_role["execution_identity"] = {
        "account_id": ACCOUNT,
        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/{role65}",
    }
    assert "1-64" in str(parse_error(too_long_role))

    too_long_policy = valid()
    too_long_policy["allow"][0]["policy_arn"] = (
        f"arn:aws:iam::{ACCOUNT}:policy/{policy129}"
    )
    assert "1-128" in str(parse_error(too_long_policy))

    too_long_path = valid()
    too_long_path["execution_identity"] = {
        "account_id": ACCOUNT,
        "role_arn": f"arn:aws:iam::{ACCOUNT}:role/{path513}/agentrole",
    }
    assert "1-512" in str(parse_error(too_long_path))


def test_invalid_utf8_file_is_boundary_file_error(tmp_path: Path):
    bad = tmp_path / "invalid.json"
    bad.write_bytes(b"\xff\xfe" + UNIQUE.encode("ascii"))
    with pytest.raises(BoundaryFileError) as caught:
        load_boundary(bad)
    assert isinstance(caught.value.__cause__, UnicodeDecodeError)
    assert UNIQUE not in str(caught.value)


def test_require_validated_boundary_accepts_parsed_objects():
    from vautyn.boundary import require_validated_boundary

    boundary = parse_obj(valid())
    assert require_validated_boundary(boundary).digest == boundary.digest


def test_forged_boundary_is_rejected_without_repair():
    from vautyn.boundary import AllowTuple, ExecutionIdentity, require_validated_boundary

    parsed = parse_obj(valid())
    forged = Boundary(
        schema_version=parsed.schema_version,
        agent_id=parsed.agent_id,
        boundary_version=parsed.boundary_version,
        execution_identity=parsed.execution_identity,
        allow=parsed.allow,
        digest="0" * 64,
    )
    with pytest.raises(BoundaryConfigurationError, match="digest"):
        require_validated_boundary(forged)

    invalid = Boundary(
        schema_version=1,
        agent_id="not a valid id",
        boundary_version=1,
        execution_identity=ExecutionIdentity(account_id="1", role_arn="role"),
        allow=(AllowTuple("iam:AttachRolePolicy", "role", "policy"),),
        digest="0" * 64,
    )
    with pytest.raises(BoundaryConfigurationError):
        require_validated_boundary(invalid)

    with pytest.raises(BoundaryConfigurationError, match="validated Boundary"):
        require_validated_boundary(parsed.to_dict())
