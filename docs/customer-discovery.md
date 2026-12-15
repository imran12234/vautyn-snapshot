# Customer discovery

Date: 12 September 2026.
Status: **no conversations have been held.** This file is a local
interview guide. It does not authorize outreach, email, publishing,
account creation, or a live demo to anyone outside the operator.

Do not invent customer evidence. Empty notes are the correct state
until a real conversation happens. Five conversations is the target,
not a completed count.

Vautyn attributes observed agent activity to independently delivered
AWS CloudTrail events. It does not prevent attacks, sit in the IAM
deny path, guarantee attribution, or independently validate everything
an agent submits.

## Demonstrated capabilities versus proposed work

Use this split in every conversation. Do not present the master plan
as complete.

**Demonstrated in the disposable operator account (processing is
currently Disabled):**

- Authenticated ingest of agent spans, immutable S3 evidence, and a
  DynamoDB projection.
- Terminal `match` for a successful, scoped `AttachRolePolicy` of a
  deny-only policy (`v6275e6533ee24722955c7e185bd11a06`).
- Terminal `ambiguous` for two live competing deny-only attaches
  (`v8cc00d1ab7dd4f119b6ebf48ac53e646`).
- Fail-closed `no_match` / `event_resource_unavailable` when CloudTrail
  omitted `requestParameters` on a denied AdministratorAccess attach
  (`v3e7e83aec4da47cc8f7856f3f961628d`). That is **not** the original
  denied-path match.
- Hosted investigator sign-in and a read-only timeline for those
  sessions.
- Duplicate-delivery `already_final`, delayed-telemetry recovery
  (synthetic event, live collector), and terminal `no_candidates`.

**Proposed or unproven:**

- That a cloud security or platform team will pay for, deploy, or keep
  Vautyn.
- Multi-account or multi-tenant isolation.
- Actions other than `iam:AttachRolePolicy`.
- The original Scenario 1 **match** on a denied AdministratorAccess
  attach. See [`denied-path-investigation.md`](denied-path-investigation.md).
- Enterprise identity, SSO, per-session ACLs, search, dashboards,
  remediation, or scale targets.
- That Vautyn shortens real investigations. That is a pilot question,
  not a demonstrated result.

Evidence and walkthrough: [`demo1.md`](demo1.md).
Pilot proposal: [`design-partner-pilot.md`](design-partner-pilot.md).

## Initial customer hypotheses

These are hypotheses to test. They are not segments with evidence.

### Hypothesis A — cloud security investigators

A cloud security or incident-response investigator who already uses
CloudTrail, IAM, and a SIEM cannot quickly answer: **which agent tool
call explains this AWS action?** They currently join STS session
names, agent logs, and CloudTrail by hand. They would use a
read-only timeline if matches, ambiguity, and missing evidence stayed
distinguishable.

Unknown: whether that join is frequent, painful, or already solved by
an existing agent-observability or SIEM workflow.

### Hypothesis B — platform teams operating agents with AWS write access

A platform or agent-operations team that grants agents AWS write
access needs a bounded way to show security which call produced a
specific attach, change, or denial. They would accept a narrow
non-production integration (one agent, one action) if setup stayed
small and they could shut it off.

Unknown: whether they own budget, whether security will allow
telemetry leaving the agent, and whether `AttachRolePolicy` is a
representative action for them.

## Outreach drafts (do not send)

Do not send these. They exist so a later human can copy, edit, and
send them. No names, companies, or implied replies belong here.

### Draft A — investigators

Subject: 20 minutes on reconstructing agent-related AWS activity

I am preparing a small, non-production evaluation of Vautyn, a
read-only investigation tool that correlates agent tool-call
telemetry with CloudTrail. It attributes observed activity. It does
not block IAM actions.

I would like 20 minutes about your most recent investigation that
involved an agent or automation with AWS credentials: what you had,
what you were missing, and how long the join took. I will not demo
unless you ask after that discussion.

No product commitment is implied.

### Draft B — platform teams

Subject: 20 minutes on agents that can write to AWS

I am speaking with platform teams that run agents with AWS write
access. I want to understand how you reconstruct which agent call
produced a specific CloudTrail event, and what would block a
two-week non-production trial.

Vautyn is a correlation and investigation tool, not a prevention
control. I will not demo first. If a later bounded pilot makes sense,
it would use a non-production account and a narrow action set.

## Interview guide (20 minutes, before any demo)

Ask these in order. Do not show the timeline, session IDs, or scores
until the interview is done and the person asks. A demo after leading
questions contaminates the notes.

Budget about three minutes per block. Stop at 20 minutes.

1. **Most recent relevant incident (4 minutes).**
   Walk me through the last time you had to explain an AWS action
   that might have come from an agent or other automation. What
   started it? What was the question you had to answer?
2. **Current tools (3 minutes).**
   Which logs, SIEM queries, CloudTrail views, or agent traces did
   you use? What already worked well enough?
3. **Missing evidence (3 minutes).**
   What did you not have? Session identity, tool arguments, the IAM
   principal, the target resource, timing, or something else?
4. **Investigation time (3 minutes).**
   Roughly how long did reconstruction take, and who did the work?
   What would “usefully faster” mean in that same case?
5. **Deployment constraints (4 minutes).**
   Could a collector run in a non-production AWS account you
   control? What telemetry must not leave the account? Which
   identity, retention, or review gates apply?
6. **Ownership and budget (3 minutes).**
   Who would own a two-week trial? Who would pay? What would make
   you decline even a free, isolated pilot?

If time remains, ask: “If I showed you a timeline after this call,
what would convince you it was answering your question rather than
narrating the agent’s story?”

### Questions that must come before a demo

- What does a correct answer look like for your last incident?
- When would you refuse to treat a high score as a unique match?
- Which of your current tools already join agent logs to CloudTrail?
- What data must never be stored by a vendor or a shared demo
  account?
- Who can create investigator users, and who cannot see agent
  instructions?

Do not ask “would it help if we showed the matching span?” before
they have described the gap themselves.

## Notes template

Copy one block per conversation. Fill only what was said. Mark
blanks as `not asked` or `not answered`. Do not upgrade a guess
into an observed problem.

```text
Conversation #:
Date:
Hypothesis: A investigator / B platform / both / unclear
Role / team:
Company (optional):
Consent to record: yes / no / not asked
Demo shown: no (default) / yes, after interview

Observed problems (paraphrase only what they described):
-

Direct quotes:
-

Assumptions (ours, not theirs):
-

Feature requests (theirs; not commitments):
-

Deployment constraints they stated:
-

Ownership / budget they stated:
-

Would they take a bounded non-prod pilot? yes / no / unknown
Why:

What would falsify the hypothesis we came in with:

Follow-up they asked for:
```

## Target and next human action

Target: **five** conversations, mixing both hypotheses if possible.
Qualification for a design partner is defined in
[`design-partner-pilot.md`](design-partner-pilot.md). It requires a
real conversation, not this template.

Next human action: a person reviews this guide, chooses five
people, and sends outreach themselves. This repository change does
not contact anyone.
