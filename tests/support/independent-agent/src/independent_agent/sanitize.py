"""Keep credentials and signed-request material out of agent output."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

FORBIDDEN_KEY_TOKENS = frozenset(
    {
        "accesskeyid",
        "secretaccesskey",
        "sessiontoken",
        "authorization",
        "password",
        "credentials",
        "signedrequest",
        "token",
    }
)


def _key_token(key: object) -> str:
    return str(key).replace("_", "").replace("-", "").lower()


def contains_forbidden(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if _key_token(key) in FORBIDDEN_KEY_TOKENS:
                return True
            if contains_forbidden(item):
                return True
        return False
    if isinstance(value, list):
        return any(contains_forbidden(item) for item in value)
    return False


def public_dict(value: Mapping[str, Any]) -> dict[str, Any]:
    if contains_forbidden(value):
        raise ValueError("refusing to serialize credentials or secrets")
    return dict(value)
