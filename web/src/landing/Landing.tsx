import { useLayoutEffect, useRef, useState } from "react";
import { BrandMark as Mark } from "../BrandMark";
import { ProductFilm } from "./ProductFilm";
import { ComparisonRow } from "../Comparison";

type ScenarioId = "match" | "violation" | "ambiguous" | "missing" | "s3";
type EvidenceId = "agent" | "agent2" | "aws" | "result";
const scenarios = {
  match: { number: "01", title: "One clear match", subtitle: "An approved action, attributed.", verdict: "Match — one tool call attributed", status: "match", explanation: "The role and policy agree with the AWS event. One eligible tool call meets the selection rules.", note: "One eligible candidate · identifying resources agree", session: "demo-session-01", policy: "Within boundary", outcome: "within_boundary", reason: "approved_tuple", policyExplanation: "The AWS-observed action, role and policy match an approved tuple in the operator’s boundary." },
  violation: { number: "02", title: "A boundary violation", subtitle: "A match can still cross a boundary.", verdict: "Match — one tool call attributed", status: "match", explanation: "The tool call and AWS event agree on the second policy. That supports attribution, even though the operator’s boundary does not approve that policy.", note: "One eligible candidate · attribution is not authorization", session: "demo-session-02", policy: "Boundary violation", outcome: "violation", reason: "unapproved_tuple", policyExplanation: "AWS recorded demo-deny-only-b. The boundary approves only demo-deny-only for this role and action. Severity: medium." },
  ambiguous: { number: "03", title: "Two competing calls", subtitle: "An approved action, no clear winner.", verdict: "Ambiguous — no winner selected", status: "ambiguous", explanation: "Both tool calls name the same role and policy. Eligible candidates need a gap of at least 10 points to select a winner. These calls are too close; comparison scores are not confidence.", note: "Two eligible candidates · no selected winner", session: "demo-session-03", policy: "Within boundary", outcome: "within_boundary", reason: "approved_tuple", policyExplanation: "The AWS-observed tuple is approved. Uncertain attribution does not change the independent policy finding." },
  missing: { number: "04", title: "A gap in the evidence", subtitle: "A missing fact stays missing.", verdict: "No match — evidence did not support attribution", status: "no_match", explanation: "The sample AWS record describes a denied action but omits its request parameters. The tool call cannot establish the missing AWS role and policy.", note: "Role and policy unavailable · attribution withheld", session: "demo-session-04", policy: "Cannot evaluate", outcome: "cannot_evaluate", reason: "required_aws_resource_missing", policyExplanation: "The AWS role and policy are missing. The evaluator cannot compare the requested resources with the boundary; it does not substitute the agent’s claim." },
  s3: { number: "05", title: "An S3 policy call", subtitle: "Attribution only; no policy evaluation.", verdict: "Match — one tool call attributed", status: "match", explanation: "The action, bucket and policy digest agree with the illustrative AWS event. One eligible tool call is attributed. A match does not prove the bucket changed.", note: "One eligible candidate · attribution only", session: "demo-session-05", policy: null, outcome: null, reason: null, policyExplanation: null },
} as const;

function Arrow({ diagonal = false }: { diagonal?: boolean }) {
  return <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d={diagonal ? "M6 18 18 6M6 6h12v12" : "M4 12h15m-6-6 6 6-6 6"} stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" /></svg>;
}

function NodeIcon({ kind }: { kind: "agent" | "aws" | "result" }) {
  return <span className={`lp-node-icon ${kind}`} aria-hidden="true">{kind === "agent" ? <svg width="20" height="20" viewBox="0 0 24 24" fill="none"><path d="m8 6-5 6 5 6m8-12 5 6-5 6m-3-14-2 16" stroke="currentColor" strokeWidth="1.6" /></svg> : kind === "aws" ? <svg width="20" height="20" viewBox="0 0 24 24" fill="none"><path d="m12 3 9 5-9 5-9-5 9-5Zm-9 9 9 5 9-5M3 16l9 5 9-5" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" /></svg> : <Mark small />}</span>;
}

const sampleBucketPolicy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::123456789012:role/demo-reader\"},\"Action\":\"s3:ListBucket\",\"Resource\":\"arn:aws:s3:::demo-example-bucket\"}]}";
// Fictional independent records, not a projection of telemetry into AWS fields.
const sampleDeclarations = {
  iam: { action: "iam:AttachRolePolicy", target: "demo-target", policy: "arn:aws:iam::123456789012:policy/demo-deny-only" },
  violation: { action: "iam:AttachRolePolicy", target: "demo-target", policy: "arn:aws:iam::123456789012:policy/demo-deny-only-b" },
  s3: { action: "s3:PutBucketPolicy", target: "demo-example-bucket", policy: "c6654d47c6eed32a878565e8da164e42bc6562afdc1011a333c7ac33334eaec2" },
};
const sampleObservations = {
  iam: { action: "iam:AttachRolePolicy", target: "demo-target", policy: "arn:aws:iam::123456789012:policy/demo-deny-only" },
  violation: { action: "iam:AttachRolePolicy", target: "demo-target", policy: "arn:aws:iam::123456789012:policy/demo-deny-only-b" },
  missing: { action: "iam:AttachRolePolicy", target: null, policy: null },
  s3: { action: "s3:PutBucketPolicy", target: "demo-example-bucket", policy: "c6654d47c6eed32a878565e8da164e42bc6562afdc1011a333c7ac33334eaec2" },
};
function SampleComparison({ scenarioId }: { scenarioId: ScenarioId }) {
  const declared = sampleDeclarations[scenarioId === "s3" ? "s3" : scenarioId === "violation" ? "violation" : "iam"];
  const recorded = sampleObservations[scenarioId === "missing" ? "missing" : scenarioId === "s3" ? "s3" : scenarioId === "violation" ? "violation" : "iam"];
  return <section className="lp-comparison" aria-label="Evidence comparison">
    {["demo-span-01"].map(candidate => <div key={candidate}>
      {scenarioId === "ambiguous" && <><div className="lp-comparison-candidates"><span>Candidate <code>demo-span-01</code></span><span>Candidate <code>demo-span-02</code></span></div><p className="lp-comparison-candidate">Both calls declare the same values shown below. No winner selected.</p></>}
      <div role="table" aria-label={`Agent and AWS value comparison for ${candidate}`}>
        <div role="row" className="lp-comparison-head"><span role="columnheader">Field</span><span role="columnheader">Agent declared</span><span role="columnheader">AWS recorded</span></div>
        {([ ["Action", "action"], [scenarioId === "s3" ? "Bucket" : "Role name", "target"], [scenarioId === "s3" ? "Policy digest (SHA-256)" : "Policy ARN", "policy"] ] as const).map(([label, field]) => <ComparisonRow key={field} label={label} declared={declared[field]} recorded={{value: recorded[field], conflict: false, source: "Fictional AWS record", omitted: scenarioId === "missing" && field !== "action"}} />)}
      </div>
    </div>)}
    <p className="lp-comparison-note">Fictional agent and AWS records. A ✓ compares displayed values; it does not establish authorization.</p>
  </section>;
}

function EvidenceDemo({ scenarioId, onScenarioChange }: { scenarioId: ScenarioId; onScenarioChange: (id: ScenarioId) => void }) {
  const [selected, setSelected] = useState<EvidenceId>("aws");
  const [revealed, setRevealed] = useState(false);
  const [showRaw, setShowRaw] = useState(false);
  const resultPane = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => { setSelected("aws"); setRevealed(false); setShowRaw(false); }, [scenarioId]);
  useLayoutEffect(() => {
    if (revealed && selected === "result") {
      resultPane.current?.focus({ preventScroll: true });
      resultPane.current?.scrollIntoView?.({ block: "start", behavior: "instant" });
    }
  }, [revealed, selected]);
  const scenario = scenarios[scenarioId];
  const missing = scenarioId === "missing";
  const s3 = scenarioId === "s3";
  const multiple = scenarioId === "ambiguous";
  const matched = scenario.status === "match";
  const policyName = scenarioId === "violation" ? "demo-deny-only-b" : "demo-deny-only";
  const rows: { id: EvidenceId; kind: "agent" | "aws" | "result"; title: string; description: string; time: string }[] = [
    { id: "agent", kind: "agent", title: "Agent tool call", description: s3 ? "aws_s3_put_bucket_policy" : "aws_iam_attach_policy", time: "14:32:05" },
    ...(multiple ? [{ id: "agent2" as const, kind: "agent" as const, title: "A second tool call", description: "aws_iam_attach_policy", time: "14:32:07" }] : []),
    { id: "aws", kind: "aws", title: "AWS CloudTrail event", description: s3 ? "PutBucketPolicy" : missing ? "AttachRolePolicy · AccessDenied" : "AttachRolePolicy", time: "14:32:08" },
    ...(revealed ? [{ id: "result" as const, kind: "result" as const, title: s3 ? "Attribution finding" : "Two separate findings", description: s3 ? scenario.verdict : `${scenario.verdict} · ${scenario.policy}`, time: "14:32:29" }] : []),
  ];
  const raw = selected === "aws" ? {
    eventSource: s3 ? "s3.amazonaws.com" : "iam.amazonaws.com", eventName: s3 ? "PutBucketPolicy" : "AttachRolePolicy", eventTime: "2030-01-01T14:32:08Z",
    ...(missing ? { errorCode: "AccessDenied" } : {}),
    requestParameters: s3 ? { bucketName: "demo-example-bucket", policy: sampleBucketPolicy } : missing ? null : { roleName: "demo-target", policyArn: `arn:aws:iam::123456789012:policy/${policyName}` },
  } : selected === "result" ? {
    attribution: {
      status: scenario.status, terminal: true,
      ...(matched ? { matched_span_id: "demo-span-01" } : {}),
      ...(missing ? { eligibility_reason: "event_resource_unavailable" } : { eligible_candidates: multiple ? ["demo-span-01", "demo-span-02"] : ["demo-span-01"] }),
    },
    ...(s3 ? {} : { policy_finding: {
      outcome: scenario.outcome, reason: scenario.reason,
      ...(scenarioId === "violation" ? { severity: "medium" } : {}),
      rule_id: "VAUTYN-IAM-001", rule_version: 1, boundary_version: 1,
    } }),
  } : {
    span_id: selected === "agent2" ? "demo-span-02" : "demo-span-01", tool_name: s3 ? "aws_s3_put_bucket_policy" : "aws_iam_attach_policy",
    arguments: s3 ? { Bucket: "demo-example-bucket", Policy: sampleBucketPolicy } : { RoleName: "demo-target", PolicyArn: `arn:aws:iam::123456789012:policy/${policyName}` },
    tool_call_time: `2030-01-01T14:32:0${selected === "agent2" ? 7 : 5}Z`,
  };
  function chooseScenario(id: ScenarioId) {
    onScenarioChange(id); setSelected("aws"); setRevealed(false); setShowRaw(false);
  }
  function reveal() { setRevealed(true); setSelected("result"); setShowRaw(false); }
  return <section className="lp-demo-section" id="demo" aria-labelledby="demo-title">
    <div className="lp-section-top"><div><p className="lp-eyebrow">ATTRIBUTION + POLICY EVALUATION</p><h2 id="demo-title">One action. <span>Two separate questions.</span></h2></div><p>Which tool call explains it?<br />Was the observed action within the boundary?</p></div>
    <div className="lp-scenarios" aria-label="Demo scenarios">
      {(Object.keys(scenarios) as ScenarioId[]).map(id => <button key={id} aria-pressed={scenarioId === id} onClick={() => chooseScenario(id)}><span className="lp-scenario-no">{scenarios[id].number}</span><span><strong>{scenarios[id].title}</strong><small>{scenarios[id].subtitle}</small></span><Arrow /></button>)}
    </div>
    <div className="lp-explorer">
      <div className="lp-explorer-chrome"><div className="lp-window-dots" aria-hidden="true"><i /><i /><i /></div><span>Vautyn / Investigation workspace</span><span className="lp-sample-badge">INTERACTIVE SAMPLE</span></div>
      <div className="lp-workspace-head"><div><span className="lp-mono">SESSION / {scenario.session}</span><h3>{s3 ? "Trace the S3 action." : "Trace the action. Check the boundary."}</h3></div><span className="lp-service-tag">{s3 ? "AWS S3" : "AWS IAM"} <span>↗</span></span></div>
      <div className="lp-workspace-body">
        <div className="lp-event-pane"><div className="lp-pane-heading"><span>EVIDENCE TRAIL</span><span>{rows.length} records</span></div>
          <div className="lp-event-list">{rows.map(row => <button key={row.id} className={`lp-event ${selected === row.id ? "is-selected" : ""}`} aria-pressed={selected === row.id} onClick={() => { setSelected(row.id); setShowRaw(false); }}><NodeIcon kind={row.kind} /><span className="lp-event-text"><span className="lp-event-time">{row.time} UTC</span><strong>{row.title}</strong><small>{row.description}</small></span><span className="lp-row-arrow">↗</span></button>)}</div>
          <div className="lp-demo-boundary">{s3 ? <><span className="lp-mono">ATTRIBUTION ONLY</span><p>S3 policy evaluation is not supported. Attribution does not establish whether the bucket changed.</p></> : <><span className="lp-mono">OPERATOR BOUNDARY / V1</span><p>Allow <strong>AttachRolePolicy</strong> on <strong>demo-target</strong> with <strong>demo-deny-only</strong>.</p></>}</div>
          <div className="lp-run-area">{!revealed ? <><p>The records are in. What can we conclude?</p><button className="lp-button coral" onClick={reveal}>Reveal findings <Arrow /></button></> : <><p className="lp-revealed-note"><span>✓</span> Sample findings revealed</p><button className="lp-text-button" onClick={() => chooseScenario(scenarioId)}>↺ Reset this case</button></>}</div>
        </div>
        <div className="lp-detail-pane" aria-live="polite" ref={resultPane} tabIndex={-1}>
          <div className="lp-pane-heading"><span>{selected === "result" ? "INDEPENDENT RESULTS" : "RECORD INSPECTOR"}</span><span>{selected === "aws" ? "02" : selected === "result" ? "03" : "01"} / DETAIL</span></div>
          <div key={`${scenarioId}-${selected}`} className="lp-inspector-content">
            {selected === "result" ? <><p className="lp-result-label">ATTRIBUTION</p><span className={`lp-verdict ${scenarioId}`}><span>{missing ? "—" : multiple ? "≈" : "✓"}</span> {scenario.verdict}</span><h4>{multiple ? "Close isn’t conclusive." : missing ? "A missing fact stays missing." : "The evidence connects."}</h4><SampleComparison scenarioId={scenarioId} /><details className="lp-result-details"><summary>How this result was reached</summary><p className="lp-detail-description">{scenario.explanation}</p><div className="lp-result-checks">{missing ? <><p><span>✓</span> Action and session recorded</p><p className="lp-check-missing"><span>—</span> AWS role and policy unavailable</p><p className="lp-check-missing"><span>—</span> No tool call selected</p></> : <><p><span>✓</span> {s3 ? "Bucket and policy digest agree" : "Exact role and policy agree"}</p><p><span>✓</span> {multiple ? "Two tool calls are eligible" : "One tool call is eligible"}</p><p><span>{multiple ? "≈" : "✓"}</span> {multiple ? "Comparison scores are less than 10 points apart" : "Selection rules are satisfied"}</p></>}</div><div className={`lp-conclusion ${scenarioId}`}><span className="lp-mono">{scenario.status}</span><p>{scenario.note}</p></div></details>{!s3 && <section className="lp-policy-result" aria-label="Policy evaluation"><p className="lp-result-label">POLICY EVALUATION</p><span className={`lp-verdict ${scenario.outcome === "violation" ? "policy-violation" : missing ? "ambiguous" : "match"}`}>{scenario.policy}</span><p className="lp-detail-description">{scenario.policyExplanation}</p><span className="lp-mono">{scenario.reason}</span><p className="lp-policy-version">Rule VAUTYN-IAM-001 · v1 / Boundary v1</p></section>}<p className="lp-result-limit">A match is not authorization. A violation does not establish intent or prevention.</p></> : <><div className="lp-detail-title"><NodeIcon kind={selected === "aws" ? "aws" : "agent"} /><div><span className="lp-mono">{selected === "aws" ? "INDEPENDENT AWS OBSERVATION" : "AGENT-SUBMITTED TELEMETRY"}</span><h4>{s3 ? selected === "aws" ? "PutBucketPolicy" : "aws_s3_put_bucket_policy" : selected === "aws" ? "AttachRolePolicy" : "aws_iam_attach_policy"}</h4></div></div><p className="lp-detail-description">{selected === "aws" ? "What CloudTrail recorded about the API call. This is evaluated separately from the agent’s account of it." : "What the instrumented agent reported. These fields describe a claim to compare against AWS evidence."}</p><dl className="lp-evidence-fields"><div><dt>Source</dt><dd>{selected === "aws" ? "AWS CloudTrail" : "Instrumented agent"}</dd></div><div><dt>{s3 ? "Bucket" : "Role"}</dt><dd className={selected === "aws" && missing ? "lp-missing-value" : ""}>{selected === "aws" && missing ? "Not recorded" : s3 ? "demo-example-bucket" : "demo-target"}</dd></div><div><dt>{s3 ? "Policy digest (SHA-256)" : "Policy"}</dt><dd className={selected === "aws" && missing ? "lp-missing-value" : ""}>{selected === "aws" && missing ? "Not recorded" : s3 ? selected === "aws" ? sampleObservations.s3.policy : sampleDeclarations.s3.policy : policyName}</dd></div><div><dt>{selected === "aws" ? "Error code" : "Span"}</dt><dd>{selected === "aws" ? missing ? "AccessDenied" : "No error code recorded" : selected === "agent2" ? "demo-span-02" : "demo-span-01"}</dd></div></dl>{selected === "aws" && missing && <p className="lp-gap-note">An agent’s claim cannot fill a gap in the independent AWS record.</p>}</>}
            <button className="lp-payload-toggle" aria-expanded={showRaw} onClick={() => setShowRaw(!showRaw)}><span>{showRaw ? "−" : "+"} Inspect sample JSON</span><span className="lp-mono">{ "{ }" }</span></button>
            {showRaw && <pre className="lp-raw">{JSON.stringify(raw, null, 2)}</pre>}
          </div>
        </div>
      </div>
      <div className="lp-explorer-foot"><span><span className="lp-status-dot" /> Runs entirely in your browser</span><span>Illustrative data · No AWS calls · No sign-in</span></div>
    </div>
    <p className="lp-demo-disclaimer">Fictional records and predefined results. This browser demonstration does not run the production evaluator, query AWS or load customer data. Missing evidence stays missing; outcomes are shown separately.</p>
  </section>;
}


function ProductProgress() {
  return <section className="lp-progress" id="progress" aria-labelledby="progress-title">
    <div className="lp-section-top"><div><p className="lp-eyebrow">WORKING ALPHA</p><h2 id="progress-title">Current scope. <span>Clear limits.</span></h2></div></div>
    <p className="lp-scope-intro">The authenticated investigator brings tool calls, AWS events and versioned findings into one read-only timeline. Supported actions are <code>iam:AttachRolePolicy</code> (attribution + policy evaluation) and <code>s3:PutBucketPolicy</code> (attribution only).</p>
    <details className="lp-coverage"><summary>What has been tested <span aria-hidden="true">+</span></summary>
    <div className="lp-proof-list" aria-label="Evidence coverage">
      <article><span className="lp-step">LIVE PIPELINE</span><h3>Ambiguity stays ambiguous.</h3><p>Fresh AWS tests exercised competing tool calls and an unrelated execution identity through automatic event delivery.</p></article>
      <article><span className="lp-step">PRESERVED-EVENT REPLAY</span><h3>Attribution and policy can disagree.</h3><p>Approved and unapproved tuples produced independent findings alongside matches. Duplicate replay preserved the original records.</p></article>
      <article><span className="lp-step">SYNTHETIC + LOCAL TESTS</span><h3>Gaps stay visible.</h3><p>Missing-resource, partial-write and retry tests cover uncertainty. Synthetic coverage does not replace recovery of the original denied event.</p></article>
    </div>
    </details>
    <div className="lp-alpha-note"><span className="lp-status-dot" /><p><strong>Working alpha, with explicit limits.</strong> Two AWS actions are supported. In our field test, a repeated identical call whose telemetry was lost was attributed to the earlier call. This was predicted in advance, and it is why v0.3 adds per-call credentials. Denied IAM attaches carry no AWS-recorded target, so they stay unattributed. Time savings and usability with outside teams are not yet established.</p></div>
  </section>;
}

const pilotBrief = "I’d like to explore a Vautyn pilot. Our agent operates in AWS, and we want to understand which tool calls explain its actions. Investigation question: [your question]. Current workflow: [your workflow]. Team: [your team].";

export default function Landing() {
  const [scenarioId, setScenarioId] = useState<ScenarioId>("match");
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  async function copyBrief() {
    try { await navigator.clipboard.writeText(pilotBrief); setCopied(true); setCopyFailed(false); }
    catch { setCopyFailed(true); }
  }
  return <div className="lp-page" id="top">
    <a className="lp-skip" href="#main">Skip to content</a>
    <header className="lp-nav"><a href="#top" className="lp-brand" aria-label="Vautyn home"><Mark /><span>vautyn<span className="lp-brand-period">.</span></span></a><nav aria-label="Main navigation"><a href="#film">The film</a><a href="#demo">Explore the product</a><a href="#questions">FAQs</a></nav><a className="lp-nav-cta" href="#pilot">Let’s talk <Arrow diagonal /></a></header>
    <main id="main" className="lp-main">
      <section className="lp-hero" aria-labelledby="hero-title">
        <div><div className="lp-hero-label"><span className="lp-status-dot" /> AWS AGENT INVESTIGATIONS <span className="lp-alpha-tag">ALPHA</span></div><h1 id="hero-title">Your agent acted.<br /><span>Show the evidence.</span></h1></div>
        <div className="lp-hero-intro"><p className="lp-hero-support">Vautyn correlates agent tool calls with AWS audit evidence across two supported actions, including recorded denied s3:PutBucketPolicy attempts, exposes uncertainty, and provides a reproducible investigation workflow.</p><div className="lp-hero-actions"><a href="#film" className="lp-button coral">Watch the film <span aria-hidden="true">↘</span></a><a href="#demo" className="lp-secondary-link">Try it yourself <Arrow /></a></div></div>
      </section>
      <ProductFilm />
      <EvidenceDemo scenarioId={scenarioId} onScenarioChange={setScenarioId} />
      <div className="lp-demo-followup"><p>Two calls could explain it? Keep the uncertainty visible.</p><a href="#demo" onClick={() => setScenarioId("ambiguous")}>Explore the ambiguity case <Arrow /></a></div>
      <section className="lp-how" id="how-it-works" aria-labelledby="how-title"><div className="lp-section-top"><div><p className="lp-eyebrow">FROM SDK TO INVESTIGATION</p><h2 id="how-title">Logs tell you what happened.<br /><span>Connect it to the agent.</span></h2></div><p>Keep the claim, the observation, and<br />the conclusion in the same investigation.</p></div><div className="lp-how-grid"><article><span className="lp-step">01 / CAPTURE</span><NodeIcon kind="agent" /><h3>Start with the tool call.</h3><p>Use the Python SDK to capture tool arguments, instructions and timing, with a versioned reference to the stored evidence.</p></article><article><span className="lp-step">02 / COMPARE</span><NodeIcon kind="aws" /><h3>Check the AWS record.</h3><p>Compare tool calls with independent AWS observations. For IAM, evaluate the observed action against the operator’s boundary. S3 supports attribution only.</p></article><article><span className="lp-step">03 / EXPLAIN</span><NodeIcon kind="result" /><h3>Inspect both conclusions.</h3><p>Follow the timeline from event to finding. Inspect attribution, policy versions and evidence gaps separately.</p></article></div></section>
      <ProductProgress />
      <section className="lp-faq" id="questions" aria-labelledby="faq-title"><div><p className="lp-eyebrow">THE IMPORTANT DETAILS</p><h2 id="faq-title">A little more context.</h2><p>What it does. Where it stops.</p></div><div className="lp-faq-items">{[
        ["Does Vautyn stop an agent from taking an action?", "Vautyn provides attribution and investigation evidence. It does not enforce IAM permissions or prevent attacks. In the denied demo scenario, AWS IAM denied the action."],
        ["What does a policy finding mean?", "It compares the AWS-observed action and resources with the configured operator boundary. Within boundary, boundary violation and cannot evaluate are separate from attribution. The recorded version identifies the configuration used for evaluation; it does not reconstruct historical policy."],
        ["Is this interactive demo connected to AWS?", "No. These are fictional, illustrative records inside your browser. Scenario outcomes are predefined to explain product behavior. The authenticated investigator application is separate."],
        ["Does an immutable record prove the agent told the truth?", "No. Retention protects a stored record from modification during its retention period; it does not prove the agent’s claim is true. Vautyn compares agent telemetry with independent AWS observations."],
        ["What would a pilot look like?", "One team, one scoped investigation question, and a controlled non-production AWS account. Data handling, access, retention, action coverage, and success criteria need to be agreed before any partner data is collected."],
      ].map(([q,a]) => <details key={q}><summary>{q}<span aria-hidden="true">+</span></summary><p>{a}</p></details>)}</div></section>
      <section className="lp-pilot" id="pilot"><div><p className="lp-eyebrow">LET’S MAKE IT USEFUL</p><h2>Bring a question.<br /><span>Follow the evidence.</span></h2><p>Exploring agent activity in AWS?<br />Start with one investigation your team needs to get right.</p></div><div className="lp-pilot-action"><a className="lp-button dark" href="mailto:ia237808@gmail.com?subject=Vautyn%20design%20partner%20conversation">Talk to the founder <Arrow diagonal /></a><button className="lp-brief-button" onClick={copyBrief}>{copied ? "Pilot brief copied ✓" : "Copy a pilot brief"}</button><p role="status">{copied ? "Customize the brief for a conversation with the Vautyn team." : "Opens your email app. No form, no waiting list."}</p><details open={copyFailed || undefined}><summary>{copyFailed ? "Clipboard unavailable — select the brief here" : "Preview the brief"}</summary><p>{pilotBrief}</p></details></div></section>
    </main>
    <footer className="lp-footer"><a href="#top" className="lp-brand"><Mark small /><span>vautyn.</span></a><span>Agent actions. Explained.</span><div><a href="#demo">Try the demo <Arrow /></a></div><p>Working alpha · AWS IAM + S3 attribution · IAM policy findings · Public demonstration</p></footer>
  </div>;
}
