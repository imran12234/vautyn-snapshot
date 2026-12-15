# Vautyn: what to add next

19 September 2026. Repository and recorded-evidence review; recommendations, not an approved scope amendment or deployment. No AWS inspection was performed. Historical deployment state is not current-state verification.

## Recommendation

Fix the existing investigator read-path gap, then add **direct event/finding lookup**. It lets an investigator start with a CloudTrail event ID and inspect a stored policy finding even when attribution has no session correlation. Follow it with a portable evidence packet and a measured SDK setup guide. Keep the current logo and visual direction; additional redesign is not the bottleneck.

The website/app refresh is locally built and checked, but not published. Treat publishing that existing work as a release task, distinct from new features. The public site and authenticated investigator have different hosts and must keep their own entry points and configuration.

## What the deep dive established

- **Useful capabilities already exist:** independent-project SDK integration, versioned collector evidence, separate policy persistence, attribution with explicit uncertainty, authenticated investigator reads, and controlled live/replay/synthetic acceptance. Rebuilding these would duplicate work.
- **The investigator has one read route:** `GET /sessions/{session_id}/events` in [investigator_api.py](../src/vautyn/investigator_api.py). The account is taken from server configuration, not supplied as arbitrary caller scope.
- **Findings are only attached to correlation rows:** [session_findings.py](../src/vautyn/session_findings.py) skips other item kinds. The Case E worker intentionally persists a finding and skips attribution when SourceIdentity is absent. That finding has no session correlation to join, so it is invisible in this app. This is a confirmed product coverage gap, not a missing evaluator.
- **Finding lookup already has a suitable key:** `ACCOUNT#{account}` plus `FINDING#{event_id}#...`. Exact event lookup can reuse the validated, bounded, strongly consistent query without a new table index. This does not automatically provide event-to-correlation lookup, which uses different keys.
- **Session reads have a confirmed defensive-validation gap:** [query_session_partition](../src/vautyn/session_read.py) uses `response.get("Items") or []` and forwards continuation keys without shape, scope, repetition, page-count or elapsed-budget validation. Its 1,000-item cap is not a page/deadline cap.
- **Navigation is transient:** [App.tsx](../web/src/App.tsx) initializes selected session state empty and does not restore it from a URL or persisted selection. The in-page Refresh button reloads the session; browser reload does not preserve selection in this code. This is distinct from earlier user-reported hosted behavior.
- **Evidence is referenced, not downloadable:** the session presenter emits `presigned_url=None`; the timeline explicitly says it does not issue download URLs. Findings contain normalized observations and a semantic digest, not a complete original EventBridge body.
- **Retention is uneven:** [events.tf](../infra/events.tf) configures the probe log group for one day and also defines an S3 CloudTrail trail. Missing original EventBridge envelopes are a recorded problem. The existence of Terraform configuration does not establish which historical objects still exist in AWS.
- **There are no CloudWatch alarm/metric-filter/dashboard resources in the reviewed `infra/` files.** That is a repository observation, not a claim that no out-of-band AWS monitoring exists.

## Local reproduction of the read gap

Ran an inline Python check using `unittest.mock` to replace the DynamoDB resource; no AWS clients contacted services and no source files changed:

1. Response `{}` returned `([], False)`.
2. Response `{"Items": null}` returned `([], False)`.
3. Three empty pages with the same continuation key caused a fourth query. The test double deliberately raised on that fourth call to stop the reproduction.

Thus malformed/missing inspection can appear as a complete empty read, and repeated empty-page continuations have no application-level stop. This is not evidence that DynamoDB normally emits such responses or that production experienced a hang. It is a reproducible gap compared with the stronger existing finding-query contract.

## Build order and acceptance criteria

### 0. Harden the existing session read before expanding it

**Why:** users must be able to distinguish “not found” from “inspection failed.”

Validate response mappings, item lists, item shapes and continuation keys before using them. Bind keys to the requested session, reject repeats, bound pages and scheduling time, and retain explicit incomplete results at legitimate limits. Use a server-inspection error distinct from caller-input `SessionReadError`, because the API currently maps the latter to HTTP 400. Bound the per-request configuration as well; a scheduling budget is not cancellation of an in-flight SDK call.

**Done when:** missing/null/non-list Items, foreign/repeated keys, later-page errors and exhausted budgets have deterministic tested outcomes. A legitimate empty page with valid continuation can continue. An empty complete session stays a 404; malformed inspection is never a 404. Exactly-at-cap behavior is correct. Existing account isolation and findings behavior remain intact.

### 1. Add event lookup and a standalone finding page

**User flow:** paste a CloudTrail event ID, inspect all stored finding revisions for that event, and open its session when a validated relationship is available. An unrelated-identity event is inspectable without inventing a session.

Start with an authenticated, account-scoped endpoint such as `GET /events/{event_id}/findings`. Reuse `lookup_event_findings`, existing presentation/validation, revision order and incomplete/error semantics. Extend the exact authentication route allowlist, API Gateway route, Lambda invoke permission and investigator caller policy deliberately: adding a FastAPI decorator alone will fail today's session-only authentication contract.

First slice returns findings and nullable stored SourceIdentity. Do not promise complete correlation discovery: current correlations live under session keys, and no event-to-correlation index exists. Do not table-scan to guess one. Absence of SourceIdentity is not, by itself, durable proof that attribution was skipped; display “no session identity recorded” unless a persisted processing result supports the stronger statement.

**Done when:** Case E-shaped records render `cannot_evaluate / no_applicable_boundary` with no invented agent/session; multiple revisions remain visible; malformed/incomplete reads cannot become “not evaluated”; foreign-account and agent-credential access fails; no evaluator or AWS action runs during a read.

**Why first:** this is a concrete inability to inspect an outcome the system already produces. It is a bounded read feature, not an AI investigator expansion. It does not close the denied-match gate.

### 2. Make investigations resumable and portable

Add an authenticated deep link for the selected session/event, restore selection after browser reload/sign-in, and support back/forward navigation. Keep identifiers separate from authorization; include no tokens or signed URLs in a share link. Review URL/referrer exposure for identifiers.

Then add a versioned **evidence packet**: rendered conclusions, underlying returned records, revision identities, source references, collection/export timestamps, known omissions, completeness flags and a manifest of hashes. Start with export of authorized API projections, explicitly labeled as such. An export of only loaded pages must say “partial”; a full export must traverse bounded validated pagination.

Do not call this raw evidence retrieval until a separate backend can authorize and fetch the exact S3 object version. The investigator role currently has DynamoDB read permission, not evidence-bucket reads. Original AWS body, agent telemetry and derived findings must remain separate. Hashes prove byte identity, not independent truth.

**Done when:** export/import preserves decimal strings, every finding revision and provenance; partial/unavailable evidence is visible; secrets/tokens are excluded; a second checkout can verify the packet without reconstructing missing historical artifacts.

### 3. Improve discovery only after measuring a realistic starting point

After exact event lookup, consider recent findings with date, outcome and execution-role filters. An investigator often starts with a resource or time range rather than a known SDK session ID; that is a hypothesis to test, not demonstrated demand.

The existing GSI is sparse for tool-call spans, not findings or recent correlations. Design an account-scoped date/index access pattern before adding a “recent” screen. Do not implement unbounded scans or claim filters reduce DynamoDB read work. GSI reads are eventually consistent; label freshness and use an authoritative read before strong absence claims.

**Gate:** a prospectively specified task must show that browsing/filtering reduces useful retrieval effort with equal evidence and no loss of correctness. No made-up speed estimate or new benchmark run is part of this review.

### 4. Close SDK onboarding and formal scope gaps

Add a concise developer quickstart backed by a fresh, prospectively timed isolated installation and mock consumer. Measure SDK setup separately from infrastructure preparation, recording commands, failures and operator actions. The current package is a full application distribution; a supported minimal SDK extra/package is a later option if actual setup results justify it.

Do not advertise a `pip install` from a public registry unless publication and package identity are verified. The accepted artifact in the records is a preserved wheel. Include capture/send/outcome behavior and the actual supported API; no fabricated quickstart syntax.

The [Part 3 audit](alpha01-part3-closeout-audit.md) identifies missing setup measurement and scope decisions. The [Part 4 audit](alpha01-part4-closeout-audit.md) verifies the written local finish condition. Formal reconciliation is separate from implementation; no new live IAM call is justified solely by an undefined closeout label.

### 5. Make retention and processing health explicit

Prepare an evidence-retention decision covering original EventBridge envelopes, CloudTrail trail objects, collector versions, normalized findings and local acceptance artifacts. The one-day probe is not a durable acceptance archive. S3 CloudTrail records may help a bounded recovery investigation, but are not byte-identical EventBridge envelopes and cannot be relabeled as such.

Prepare read-only operational visibility for processing enabled/disabled, delivery age, worker errors, finding-write failures and DLQ changes. Distinguish an intentional inactive demo pipeline from an outage, and the existing DLQ baseline from newly arrived failures. Do not show a green “all processed” state based on one terminal correlation or an approximate zero queue count. No automatic activation, purge, redrive or remediation belongs in this slice.

## Public website additions

The new local page already covers SDK capture, independent policy findings, investigator experience, provenance and Alpha limitations. Next useful additions are a **verified developer quickstart**, an annotated evidence walkthrough with source labels, and a release note once both hosts are actually updated. Preserve the logo/colors. Avoid decorative dashboards, unsupported speed claims, customer logos, testimonials, pricing or “production-ready” labels without evidence.

Publishing should preserve the CloudFront sign-in callback/configuration and old hashed assets needed by cached clients. Do not upload the local preview's comment-only `config.js` over the hosted Cognito configuration.

## What not to add yet

- AI chat/autonomous investigation: the [equal-evidence experiment](alpha01-part7-retrieval-results.md) had identical correct answers and raw reads. Each indexed run used 21 rather than 18 requests and 17,294 rather than 11,973 response bytes. This small synthetic test is not a human usability study or proof that all indexing lacks value, but it supplies no reason to expand AI scope.
- More clouds, a broad detection library or remediation: these expand collection, permission and validation scope before the current investigation workflow is complete.
- A forced denied-path match: absent independent AWS resource evidence cannot be filled from agent claims. Keep the historical no_match and owner-approved Part 6 amendment intact. The separate Alpha/master-plan match gate requires authentic supporting evidence or an explicit requirements decision, not UI wording.
- A fleet-wide search/analytics platform as the first step: exact event lookup can close a real gap without that migration.

## External checks and limits

Official AWS documentation confirms that [DynamoDB Query](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Query.html) is partition-key based, pagination can continue after an empty filtered page, filters are applied after reading, and GSI reads are eventually consistent. These constraints inform the proposed bounded lookup and later discovery design.

[CloudTrail log-file documentation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/get-and-view-cloudtrail-log-files.html) describes delivery to the trail's S3 bucket. It supports archive inspection as a possible evidence source; it does not establish that this project's missing historical event or required fields are retained there.

**This review changed only analytical artifacts.** It ran the mocked read reproductions above, read code/docs and official AWS references, and did not run production acceptance, apply Terraform, query AWS, amend scope, or modify historical journals. Prior test/deployment results are attributed to their reports, not freshly repeated here.
