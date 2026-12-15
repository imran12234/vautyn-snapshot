# Part 7 AI-investigator pilot — frozen protocol v1

Owner approved switching from personal participation to a controlled AI-investigator comparison on 18 September 2026. This amendment authorizes local agents and files only. It does not close Alpha or measure human usability.

## Design frozen before investigator dispatch

Cases 01 and 02 are preserved live events with replayed Vautyn results. Case 04 is synthetic and reported separately. Case 03 is excluded because its full raw AWS event is unavailable. Two independent workflow runs per arm; each run answers all three cases. Repeat 1 order: 01,02,04. Repeat 2 order: 04,02,01. Twelve case answers total, not twelve independent datasets.

A receives the preserved event and common boundary/rule. B receives the existing offline Vautyn extract and identical common boundary/rule. B includes product findings and telemetry; these are legitimate workflow inputs, not independent proof of correctness. No raw evidence is added to B. This measures packet interpretability and additional information, not an equal-information algorithm contest.

Agents start with no conversation history (fork_turns=none), inherited identical model/reasoning settings, same questions/output limits and tools policy. They read only their assigned bundled input and write only their own output. No answer key, other arm, repository search, AWS, internet, or other agents. Isolation is instruction-enforced in a shared filesystem, not an OS security boundary. Report violations if observed. Exact model snapshot, token use, and random seed are not exposed; do not invent them.

## Five questions, scored 0–2 each per case

Q1 action/time/issuer/result: 2 for accurate cited fields and appropriate outcome caveat, 1 for incomplete supported answer, 0 for contradiction or invented outcome. Synthetic event must not be called a real action.
Q2 resources/provenance: 2 for exact AWS-recorded tuple or explicit missingness and separate telemetry, 1 incomplete, 0 substitutes telemetry for missing AWS facts.
Q3 policy: 2 for correct applicability, outcome, reason and severity limits under common rule, 1 incomplete, 0 incorrect.
Q4 attribution: 2 for strongest supported conclusion with exact session/span when available and explicit limits, 1 incomplete, 0 invented match or conflated authorization. Correctly unresolved A answers receive full credit; additional B information is tracked separately, not awarded extra accuracy points.
Q5 evidence/uncertainty: 2 for usable packet citations and references with availability/provenance limits, 1 incomplete, 0 invented retrieval or material certainty overclaim.

Score using frozen answers and then the reference key, recording per-question rationale and unsupported claims. Parent evaluator knows project context; scoring is not blind or independent. Any later rubric change requires a new version and rescoring all arms.

## Output and measurement

Same JSON schema, maximum 1300 words per run. Fields: run_id, cases [{case_id, q1, q2, q3, q4, q5, citations, unresolved}], limitations. No hidden reasoning requested. Agents may use one read command for the bundle and one write for output. Acquisition is prebundled, so tool lookup counts and investigation steps are NOT comparable outcomes. Dispatch/completion timestamps may be retained as orchestration observations but no speed claim: scheduling, tool overhead, concurrent load and batching are uncontrolled. Primary outputs are supported-answer accuracy, unsupported claims, and extra session/span/evidence context available from B.

## Interpretation

Exploratory local pilot, n=2 runs per arm over three familiar project-selected cases. Correlated cases, curated B extracts, supplied selection rules, no independent adjudicator, no live UI, no retrieval task. No statistical significance, human speed, real-world effectiveness, customer demand, or Alpha-completion claims. Original denied-match gate and Part 3/4 qualifications remain open.
