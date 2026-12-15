"""Independent-agent CLI: mock cases by default, live only with both gates.

Default invocation prints a review plan. It does not resolve credentials,
construct AWS clients, or make requests. Live execution requires both
`--execute` and VAUTYN_INDEPENDENT_AGENT_LIVE_AUTHORIZED=1, plus a
validated operator acceptance context.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from independent_agent.live_scope import AUTHORIZED_ENV, CASE_B_AUTHORIZED_ENV, case_b_review_plan, review_plan
from independent_agent.mock_runtime import run_mock_case
from independent_agent.validation import AgentValidationError

CASES = ("mock-success", "mock-denied")
DEFAULT_JOURNAL_DIR = Path("build/acceptance")


def _isolate_process_env() -> None:
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    os.environ["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull
    os.environ["AWS_CONFIG_FILE"] = os.devnull
    for name in (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
    ):
        os.environ.pop(name, None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Independent agent runner. Default: review plan only. "
            "mock-success/mock-denied use fake credentials. Live AWS "
            "requires --execute, "
            f"{AUTHORIZED_ENV}=1, and --acceptance-context."
        )
    )
    parser.add_argument(
        "case",
        nargs="?",
        choices=CASES,
        help="mock-success: accepted telemetry and mocked IAM success; "
        "mock-denied: accepted telemetry and mocked AccessDenied",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help=(
            "Run the authorized live path. Refuses unless "
            f"{AUTHORIZED_ENV}=1 and --acceptance-context are also set. "
            "Case B also requires --case-b and "
            f"{CASE_B_AUTHORIZED_ENV}=1."
        ),
    )
    parser.add_argument(
        "--case-b",
        action="store_true",
        help=(
            "Part 6 Case B wrong-policy live path. Review-only unless "
            f"--execute, {CASE_B_AUTHORIZED_ENV}=1, and --acceptance-context "
            "are set. Does not change the approved-policy live path."
        ),
    )
    parser.add_argument(
        "--journal-dir",
        type=Path,
        default=DEFAULT_JOURNAL_DIR,
        help="Directory for the exclusive live journal (live --execute only)",
    )
    parser.add_argument(
        "--acceptance-context",
        type=Path,
        help=(
            "Operator inspection snapshot for the live acceptance path. "
            "Required with --execute. Mock cases do not use this file."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.execute and args.case:
        print("choose either a mock case or --execute, not both", file=sys.stderr)
        return 2
    if args.case and args.case_b:
        print("choose either a mock case or --case-b, not both", file=sys.stderr)
        return 2
    if args.case:
        _isolate_process_env()
        try:
            result = run_mock_case(args.case)
            print(json.dumps(result.to_dict(), indent=2))
            return 0
        except AgentValidationError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        except Exception:
            print("mock run failed; details withheld", file=sys.stderr)
            return 1
    if not args.execute:
        plan = case_b_review_plan() if args.case_b else review_plan()
        print(json.dumps(plan, indent=2))
        return 0
    required_env = CASE_B_AUTHORIZED_ENV if args.case_b else AUTHORIZED_ENV
    if os.environ.get(required_env) != "1":
        print(
            f"{required_env}=1 is required with --execute; "
            "refusing to assume the agent role, POST spans, or call IAM",
            file=sys.stderr,
        )
        return 2
    if args.acceptance_context is None:
        print(
            "acceptance context is required with --execute; "
            "refusing to start with an empty baseline",
            file=sys.stderr,
        )
        return 2
    from independent_agent.acceptance_context import load_acceptance_context
    from independent_agent.live_orchestrate import (
        LiveAcceptanceError,
        UncertainLiveError,
    )
    from independent_agent.live_runtime import run_authorized_live
    from independent_agent.journal import JournalError

    try:
        if args.case_b:
            result = run_authorized_live(
                journal_dir=args.journal_dir,
                context_path=args.acceptance_context,
                case_b=True,
            )
        else:
            context = load_acceptance_context(args.acceptance_context)
            result = run_authorized_live(journal_dir=args.journal_dir, context=context)
        print(json.dumps(result.to_dict(), indent=2))
        return 0
    except (LiveAcceptanceError, UncertainLiveError, JournalError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception:
        print("live run failed; details withheld", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
