#!/usr/bin/env python3
"""Read-only rehearsal of Case E's exact post-shutdown broad inspection."""

from __future__ import annotations

import json
import sys
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import run_integrated_worker_acceptance as h
from scripts import run_part6_1_case_e_acceptance as case_e

CHECKS = (
    "caller_account_workspace", "operator_identity", "mapping", "correlation_target",
    "queue_counts", "worker_configuration", "worker_concurrency", "boundary",
    "iam_prerequisites",
)


def rehearse(*, artifact_dir: Path = h.JOURNAL_DIR,
             clients: Callable[[], Mapping[str, Any]] = case_e.case_e_clients,
             workspace: Callable[[], str] = h.terraform_workspace_name,
             inspect: Callable[..., Mapping[str, Any]] = case_e.inspect_live,
             clock: Callable[[], datetime] = h._utc_now) -> dict[str, Any]:
    """Call the same inspect_live(..., active=False) path used after shutdown."""
    started = clock()
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    journal = h.RunJournal.create_exclusive(
        artifact_dir, run_id,
        {"mode": "read_only_final_inspection_rehearsal", "case": "E",
         "not_case_e_acceptance": True, "status": "attempting",
         "started_at": h.isoformat_z(started),
         "expected": {"account": h.ACCOUNT, "region": h.REGION,
                      "workspace": h.EXPECTED_WORKSPACE,
                      "operator_arn": case_e.OPERATOR, "mapping_state": "Disabled",
                      "source": h.EMPTY_QUEUE, "dlq": h.REVIEWED_DLQ_BASELINE},
         "inspection_limits": {
             "sdk_total_max_attempts": 1, "connect_timeout_seconds": h.CONNECT_TIMEOUT,
             "read_timeout_seconds": h.READ_TIMEOUT,
             "eventbridge_targets": "all pages until no NextToken; repeated tokens fail; no fixed page cap",
             "iam_attachments": "all pages until IsTruncated=false; missing or repeated markers fail; no fixed page cap",
             "iam_inline_policies": "all pages until IsTruncated=false; missing or repeated markers fail; no fixed page cap",
         }},
        name=f"part6-1-case-e-final-inspection-rehearsal-{run_id}.json",
    )
    try:
        observed = inspect(clients(), workspace, active=False)
        iam = observed["iam"]
        journal.data["observed"] = {
            "account": h.ACCOUNT, "region": h.REGION,
            "workspace": h.EXPECTED_WORKSPACE, "operator_arn": case_e.OPERATOR,
            "mapping_state": observed["mapping_state"],
            "correlation_target_present": any(
                target.get("Arn") == h.EXPECTED_QUEUE_ARN for target in observed["targets"]),
            "eventbridge_target_count": len(observed["targets"]),
            "source": observed["source"], "dlq": observed["dlq"],
            "worker_code_sha256": observed["worker_code_sha256"],
            "boundary_digest": observed["boundary_digest"],
            "case_e_role_arn": iam["role_arn"],
            "case_e_trust_exact": iam["trust_exact"],
            "case_e_grant_exact": iam["grant_exact"],
            "agent_grant_exact": iam["agent_grant_exact"],
            "policy_a_exact": iam["policy_a_exact"],
            "policy_b_exact": iam["policy_b_exact"],
            "target_attachments": iam["target_attachments"],
            "iam_inline_pages": iam["inline_pages"],
            "iam_managed_pages": iam["managed_pages"],
            "iam_target_attachment_pages": iam["target_attachment_pages"],
        }
        journal.data["checks_completed"] = list(CHECKS)
        journal.data["status"] = "passed"
    except BaseException as exc:
        diagnostic = case_e.inspection_diagnostic(
            exc, check="broad_final_inspection", stage="read_only_rehearsal",
            status="incomplete" if isinstance(exc, (KeyboardInterrupt, SystemExit)) else "failed",
        )
        failed_check = diagnostic["check"]
        journal.data["checks_completed"] = list(CHECKS[:CHECKS.index(failed_check)]) if failed_check in CHECKS else []
        journal.data["diagnostic"] = diagnostic
        journal.data["status"] = diagnostic["status"]
    journal.data["completed_at"] = h.isoformat_z(clock())
    journal.persist()
    return journal.data


def main() -> int:
    try:
        result = rehearse()
    except BaseException as exc:
        print(f"Case E read-only rehearsal could not persist a result: {type(exc).__name__}",
              file=sys.stderr)
        return 1
    print(json.dumps({"status": result["status"], "artifact_path": result["journal_path"]}))
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
