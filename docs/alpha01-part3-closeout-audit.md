# Part 3 local closeout audit — 19 September 2026

**Audit completed; formal Part 3 closeout remains open.** Current local behavior and the original bounded live run are supported. A separate setup measurement is missing from the reviewed evidence, and two existing scope questions need an explicit resolution. This audit does not create a new live-run requirement or amend acceptance.

## Repeatable command

From the Vautyn checkout:

```sh
.venv/bin/python scripts/audit_part3_closeout.py --verify-local
```

Without `--verify-local`, the [audit script](../scripts/audit_part3_closeout.py) reads files only. With that flag, it additionally runs the independent agent's two mocked CLI cases and four focused test modules in its existing virtual environment. The subprocesses disable socket connections, ambient AWS configuration/credentials, metadata lookup and pytest plugin autoload. They never invoke a live acceptance harness. No installation or infrastructure provisioning occurs.

Each invocation creates a new directory under `build/acceptance/part3-closeout-<UTC>/`. An explicit `--output-dir` must not already exist. Exit code **1** means missing/invalid machine evidence or local verification failure; **2** means the evidence checks completed but closeout questions remain. Exit 2 is not a passing Part 3 verdict. The current audit deliberately cannot approve scope or manufacture setup timings. The sibling path is configurable with `--agent-root`.

## Evidence verified

The [report](../build/acceptance/part3-closeout-20260919/report.json) contains SHA-256 values for the evidence and current agent source. The local historical artifacts are present in this checkout; absence in a different checkout must be reported as missing evidence, not substituted with documentation.

- **Separate project and adapter:** the sibling agent has its own package metadata, orchestration, session adapter, IAM adapter and tool wrapper. Static imports from Vautyn are limited to `vautyn.sdk` and `vautyn.transport`. This is a deterministic test agent, not an LLM/framework autonomy demonstration. Static AST checks do not prove absence of arbitrary dynamic imports.
- **Bounded live task:** the operator, agent and context journals agree on session `v48450e2cfdb14a3386b267b8dc78deed`, span `01M2KN025T8006YPJJD1QT1FA9`, account/region, exact target and policy A. The agent recorded one AssumeRole, then one accepted 201 collector POST, then one successful AttachRolePolicy. Recorded timestamps follow that order. The target's deny-only attachment already existed; the action was an idempotent re-attach, not role cleanup, deletion, privilege escalation or a newly created attachment.
- **Independent evidence:** the agent's IAM request `dd226cb2-a401-4a29-8ca2-341c54536fed` agrees with the operator's CloudTrail observation for event `72aabfac-dee0-4411-8787-17dadd91b03e`. Collector key/version agree between journals. The historical operator checks recorded safe IAM configuration and processing off. This audit does not re-establish today's AWS state or redownload the S3 version.
- **Worker integration:** the Part 4.4 replay journal reports passed observation/shutdown. Its envelope hash matches the retained bytes and the later Case F journal. Case F's captured finding/correlation fields name the same event/session/span, `within_boundary / approved_tuple` and terminal `match`. These are retained captures; this audit checks their selected identity/outcome fields, not every DynamoDB schema field. The Part 4.4 journal alone does not contain full result records. Provenance remains preserved-event replay, not fresh automatic delivery.
- **SDK and failure behavior:** the preserved wheel hash matches `bca1b84a7ea86e4c4490b2dade9c3ee5f61caab9b55304d5877841554ff3ddfd`. Current tests verify SDK/transport imports from site-packages, success/denial/uncertain outcomes, input checks, capture ordering and no retry. Known tool failures are preserved as structured outcomes, not silently turned into success; this does not mean raw exception objects are rethrown unchanged.

## Current verification

- Audit regression tests: **15 passed**, using fabricated journal shapes rather than requiring live artifacts.
- Independent-agent tests: **32 passed, 0 skipped** across installation, orchestration, input validation and IAM response classification.
- Mock CLI: success and AccessDenied both passed; telemetry accepted/201 and `live_aws_executed=false` in both.
- All ten local artifact/chain/source checks reported supported. Historical artifact and current source hashes were preserved through the check.

The [mock outputs and JUnit report](../build/acceptance/part3-closeout-20260919/) are gitignored. They are fresh local verification, not a new installation or live-run record. No full Vautyn regression suite was needed: no production module changed.

## Remaining items and recommended resolution

1. **Bounded-task checkbox — scope decision.** The existing task has a named target, exact deny-only policy, one-call cap and operator authorization. It is reasonable to accept it as the Part 3 bounded task on the dedicated test target. The term “disposable IAM roles” does not itself prove lifecycle creation/deletion, and no such lifecycle occurred in this run. Confirm that the existing dedicated test-target task is the intended scope rather than silently adding cleanup work.
2. **SDK setup measurement — missing evidence.** The plan bundled installation instructions, dry runs and a separate SDK/infrastructure setup measurement into one checked item. The instructions and dry runs exist; no historical timing or effort breakdown was located in the Part 3 documents, sibling README or named journals reviewed here. The plan now separates those claims. A prospectively timed SDK setup can supply new evidence, explicitly labeled as a later repeat; original infrastructure effort cannot be recovered from a Terraform apply duration or invented retrospectively.
3. **Fresh automatic unique match — scope decision, not an established Part 3 gate.** The written finish condition is local mocked execution, compatible telemetry, preserved failures and SDK-only integration. Those capabilities are supported. A fresh agent-to-automatic-delivery unique-match run is not demonstrated by this replay, but should not become a mandatory Part 3 requirement without an explicit decision. Keep that provenance qualification separate from what the local finish condition actually says.

Recommended next step: accept the existing bounded-task scope and the written local finish condition, then record a separately timed SDK setup repeat with historical infrastructure effort explicitly unavailable. If exact historical setup effort is mandatory, retain that gap or approve an amendment. No new IAM action is justified solely by this audit.

Part 4 is not audited or closed here. The original denied-path match remains a broader Alpha gate. No historical journal, acceptance verdict, SDK wheel, independent-agent source or infrastructure was changed; no AWS call, commit or push occurred.
