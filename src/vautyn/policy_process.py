"""Opt-in policy finding step for the correlation worker.

This module does not implement a second evaluator or a second queue
consumer. Disabled mode is a no-op. Enabled mode builds findings through
build_policy_finding_record and persists them with an injected store.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from os import environ
from typing import Any, Literal

from vautyn.boundary import (
    Boundary,
    BoundaryConfigurationError,
    BoundaryFileError,
    load_boundary,
    require_validated_boundary,
)
from vautyn.policy_finding import (
    PolicyFindingIdentityError,
    build_policy_finding_record,
)
from vautyn.policy_finding_store import (
    DynamoPolicyFindingStore,
    PolicyFindingWriteResult,
)

PolicyMode = Literal["disabled", "required"]
POLICY_MODE_DISABLED: PolicyMode = "disabled"
POLICY_MODE_REQUIRED: PolicyMode = "required"
POLICY_PROCESSING_ENV = "VAUTYN_POLICY_PROCESSING"
BOUNDARY_PATH_ENV = "VAUTYN_BOUNDARY_PATH"

StoreFactory = Callable[[], DynamoPolicyFindingStore]


class PolicyProcessingConfigurationError(ValueError):
    """Policy processing mode or operator boundary is not usable."""


@dataclass(frozen=True)
class PolicyProcessingContext:
    """Resolved policy step. Constructed from operator configuration."""

    mode: PolicyMode
    boundary: Boundary | None = None
    store: DynamoPolicyFindingStore | None = None

    def __post_init__(self) -> None:
        if self.mode not in {POLICY_MODE_DISABLED, POLICY_MODE_REQUIRED}:
            raise PolicyProcessingConfigurationError(
                "VAUTYN_POLICY_PROCESSING is missing or invalid"
            )
        if self.mode == POLICY_MODE_DISABLED:
            if self.boundary is not None or self.store is not None:
                raise PolicyProcessingConfigurationError(
                    "disabled policy processing cannot carry a boundary"
                )
            return
        if self.boundary is None or self.store is None:
            raise PolicyProcessingConfigurationError(
                "required policy processing needs an operator boundary"
            )
        require_validated_boundary(self.boundary)

    @property
    def enabled(self) -> bool:
        return self.mode == POLICY_MODE_REQUIRED


def load_policy_processing_context(
    *,
    environ_map: Mapping[str, str] | None = None,
    boundary: Boundary | None = None,
    store: DynamoPolicyFindingStore | None = None,
    store_factory: StoreFactory | None = None,
    load_boundary_file: Callable[[str], Boundary] = load_boundary,
) -> PolicyProcessingContext:
    """Load opt-in policy configuration. Does not read SQS or telemetry."""
    env = environ if environ_map is None else environ_map
    mode = policy_mode(env.get(POLICY_PROCESSING_ENV))
    if mode == POLICY_MODE_DISABLED:
        return PolicyProcessingContext(mode=POLICY_MODE_DISABLED)
    if boundary is None:
        path = env.get(BOUNDARY_PATH_ENV)
        if not isinstance(path, str) or not path:
            raise PolicyProcessingConfigurationError(
                "VAUTYN_BOUNDARY_PATH is missing or invalid"
            )
        try:
            boundary = load_boundary_file(path)
        except BoundaryFileError as exc:
            raise PolicyProcessingConfigurationError(
                "operator boundary could not be read"
            ) from exc
        except BoundaryConfigurationError as exc:
            raise PolicyProcessingConfigurationError(
                "operator boundary is invalid"
            ) from exc
    resolved_store = store
    if resolved_store is None and store_factory is not None:
        resolved_store = store_factory()
    if resolved_store is None:
        raise PolicyProcessingConfigurationError(
            "required policy processing needs a finding store"
        )
    return PolicyProcessingContext(
        mode=POLICY_MODE_REQUIRED,
        boundary=boundary,
        store=resolved_store,
    )


def persist_operator_policy_finding(
    eventbridge: Mapping[str, Any],
    *,
    boundary: Boundary,
    store: DynamoPolicyFindingStore,
    evaluated_at: datetime,
) -> PolicyFindingWriteResult:
    """Evaluate and persist one finding. Does not run attribution."""
    detail = cloudtrail_detail(eventbridge)
    record = build_policy_finding_record(
        boundary,
        detail,
        evaluated_at=evaluated_at,
    )
    return store.write(record)


def policy_mode(value: object) -> PolicyMode:
    if value is None:
        return POLICY_MODE_DISABLED
    if value == POLICY_MODE_DISABLED:
        return POLICY_MODE_DISABLED
    if value == POLICY_MODE_REQUIRED:
        return POLICY_MODE_REQUIRED
    raise PolicyProcessingConfigurationError(
        "VAUTYN_POLICY_PROCESSING is missing or invalid"
    )


def cloudtrail_detail(eventbridge: Mapping[str, Any]) -> Mapping[str, object]:
    if not isinstance(eventbridge, Mapping):
        raise PolicyFindingIdentityError("event must be a CloudTrail detail object")
    detail = eventbridge.get("detail")
    if not isinstance(detail, Mapping):
        raise PolicyFindingIdentityError(
            "CloudTrail eventID is required and must not be manufactured"
        )
    return detail
