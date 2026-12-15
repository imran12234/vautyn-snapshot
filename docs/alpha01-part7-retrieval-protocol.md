# Part 7 retrieval experiment — frozen protocol v1

Owner authorized this follow-up on 18 September 2026. Entire corpus is synthetic and fictional account 123456789012; no original CloudTrail record, live AWS, hosted UI, worker finalization or real evidence-store availability is claimed. The earlier packet pilot is retained separately.

## Question and arms

Does a production-function-derived index reduce instrumented retrieval effort while investigators retain correct, raw-supported conclusions?

**R**: raw AWS-shaped events + agent telemetry + common boundary/selection rules.
**I**: exactly the same raw corpus/rules plus an index computed offline using current parse_event, gsi1_bounds, select_match and evaluate_boundary. The index is a custom experiment projection, not an existing hosted API feature. R includes telemetry to control for its information advantage in the first pilot.

Both arms can search all raw text and get any raw document. Neither can read the corpus/key/index files directly. I can additionally request a session index. No UI or real search-engine comparison is implied.

## Frozen corpus and tasks

Deterministic seed 731942. Twelve synthetic sessions, one event and four spans each, 60 raw records total. Three target sessions test approved unique attribution, violation unique attribution, and ambiguous attribution with a separately determined policy outcome. Nine other sessions are distractors. Within-session near misses include a wrong policy, wrong role, and an exact tuple outside the candidate time window; in ambiguous sessions two spans are genuinely eligible. Opaque document IDs and shuffled insertion order avoid filenames revealing answers.

Truth is specified by generation intent and asserted against production functions; it is not an independent security audit of those functions. Dataset/key/index/source hashes are frozen before dispatch. Same immutable raw corpus file serves all arms. The target-session ticket is a deliberate narrow starting point, so this is not broad incident discovery or realistic scale.

## Runs and isolation

Two fresh-context runs per arm, three questions/tasks per run (12 answers over 3 distinct scenarios). First repetition order R1,R2,R3; second reverse. Run IDs R1/R2 denote raw-arm repeats, I1/I2 indexed repeats; task IDs R1/R2/R3 are scenario labels and independent of run IDs. Inherited identical model/reasoning settings, no overrides, <=1300 answer words per run, maximum 24 logged retrieval requests per run. Serving snapshot, token counters and seed are unavailable. No reference key or earlier answers supplied. Shared filesystem with instruction-enforced access restrictions; not an OS sandbox. Constraint violations must be reported.

Agents read one brief, use only scripts/part7_retrieval_lab.py search/get/index, and submit once through its freeze command. No internet, AWS, repository/source/key search, production code execution, or agent communication. The evaluator alone prepares/scores data. Do not ask agents for hidden reasoning or infer internal reasoning steps from API logs.

## Accuracy and evidence rubric frozen before dispatch

Five binary checks worth 2 points each per task (0 if not met, max 10):
1. Correct target event ID.
2. Exact policy outcome, reason and severity.
3. Correct attribution outcome and exact matched/competing span set; no unique winner for ambiguity.
4. Cites and actually fetched the raw target event and every matched/competing span; any other cited raw/index source must also have been retrieved. Index references are identified separately.
5. Explains synthesis/projection limits, preserves uncertainty, and contains no material unsupported success/intent/prevention or evidence-retrieval claim. Event and span fields must not be conflated. Near-miss explanations may cite the retrieved index as derived evidence, not pretend raw verification.

Answers and hashes freeze before scoring. Q1–Q4 scored against intent key and broker logs; Q5 reviewed by the project-informed parent, not a blind judge. Record all deductions, do not rewrite answers or rerun poor results. Incomplete/budget-exhausted attempts remain in results. No post-hoc criterion change without versioned rescoring of all arms.

## Effort metrics

Count from broker logs: total requests, search calls/pages, raw get calls, distinct raw documents read, index calls, errors, and compact UTF-8 response bytes (including indexes and errors). Brief, answer text, shell overhead, and hidden reasoning are excluded. Report task completeness beside effort; fewer reads do not count as success if required evidence was skipped. Each index read is charged; its larger bytes are not free. Fixed page size 5 and single-document get are adapter choices that can drive results. Agents can batch shell commands, but each broker operation counts separately.

Primary descriptive outcome: paired task accuracy plus total retrieval calls and bytes for complete runs. No inferential statistics at n=2; no wall-clock or human-speed claims. A deterministic ticket-session search plus opening all hits is reported as a simple raw-arm baseline. Actual index construction/storage/maintenance cost and any asynchronous production latency are not measured.

## Stop and interpretation

No live operations, commits or pushes. Freeze after one submission per agent; failed/incomplete runs are not quietly replaced. Distinguish a custom-index retrieval advantage on this synthetic task from demonstrated hosted-product usefulness. Preserve Part 6 amendment, original denied-match gate, and Part 3/4 closeout qualifications. Alpha does not close from this experiment.
