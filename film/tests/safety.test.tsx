import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { Comparison, recordedTarget } from "../../web/src/Comparison";
import { adaptCorrelation, loadFixture } from "../src/fixtures";
import { validateScript, validateTiming } from "../src/validation";
import { createTiming, timecode, toSrt } from "../src/timing";
import script from "../script.json";
import type { AudioLine, Script } from "../src/schema";
import { readFileSync, existsSync } from "node:fs";
import path from "node:path";
import { outputDir } from "../scripts/paths";

describe("film claims and provenance", () => {
  it("keeps every scene labelled and all narration within the approved narration budget", () => {
    expect(validateScript(script)).toBe(119);
    for (const scene of script.scenes)
      expect(scene.provenance.trim()).not.toBe("");
  });
  it.each([
    "prevent",
    "prove",
    "guarantee",
    "malicious",
    "closeout",
    "Scenario 1",
    "only",
    "best",
    "fastest",
    "never guesses",
    "trusted by",
    "teams choose",
    "customers",
  ])("rejects the prohibited term %s", (term) => {
    const changed = structuredClone(script);
    changed.scenes[0].onScreen.push(term);
    expect(() => validateScript(changed)).toThrow("prohibited");
  });
  it("rejects missing provenance and long narration", () => {
    const changed = structuredClone(script);
    changed.scenes[2].provenance = "";
    expect(() => validateScript(changed)).toThrow("provenance");
    changed.scenes[2].provenance = script.scenes[2].provenance;
    changed.scenes[0].lines = ["word ".repeat(script.maxNarrationWords + 1)];
    expect(() => validateScript(changed)).toThrow(
      String(script.maxNarrationWords),
    );
  });
  it("checks the property-card copy for banned marketing claims too", () => {
    const changed = structuredClone(script);
    changed.scenes.find((scene) => scene.id === "why")!.cards![0].body =
      "Trusted by customers.";
    expect(() => validateScript(changed)).toThrow("prohibited");
  });
});

describe("independent AWS evidence", () => {
  it("renders the real comparison from independently recorded match evidence", () => {
    const data = loadFixture("positive");
    expect(data.correlations[0].policy_findings!.findings).toHaveLength(1);
    expect(
      data.correlations[0].policy_findings!.findings[0].aws_observation.account,
    ).toBe("123456789012");
    const html = renderToStaticMarkup(
      <Comparison item={data.correlations[0]} span={data.spans[0]} />,
    );
    expect(html).toContain("Agent declared");
    expect(html).toContain("AWS recorded");
    expect(html.match(/>equal</g)).toHaveLength(3);
  });
  it("does not populate missing AWS fields from agent values, even if they change", () => {
    const data = loadFixture("denied");
    const before = recordedTarget(data.correlations[0]);
    data.spans[0].collector_owned.policy_arn = "AGENT_ONLY_CANARY";
    data.spans[0].collector_owned.primary_resource = "AGENT_TARGET_CANARY";
    const html = renderToStaticMarkup(
      <Comparison item={data.correlations[0]} span={data.spans[0]} />,
    );
    const awsCells = [
      ...html.matchAll(/data-testid="aws-value"[^>]*>([\s\S]*?)<\/div>/g),
    ].map((match) => match[1]);
    expect(awsCells).toHaveLength(3);
    expect(awsCells.join("")).not.toContain("CANARY");
    expect(
      awsCells.filter((cell) => cell.includes("not recorded")),
    ).toHaveLength(2);
    expect(recordedTarget(data.correlations[0])).toEqual(before);
  });
  it("ignores policy findings belonging to another AWS event", () => {
    const data = loadFixture("denied");
    const foreign =
      loadFixture("positive").correlations[0].policy_findings!.findings[0];
    data.correlations[0].policy_findings!.findings.push(foreign);
    expect(recordedTarget(data.correlations[0]).policy.value).toBeNull();
  });
  it("shows the sanitized F8 contradiction without selecting a call", () => {
    const data = loadFixture("field_v1_f8_iam");
    const event = data.correlations[0];
    expect(event.attribution.status).toBe("no_match");
    expect(event.attribution.matched_span_id).toBeNull();
    expect(event.attribution.candidates[0].eligibility_reason).toBe(
      "policy_identity",
    );
    expect(event.policy_findings!.findings[0]).toMatchObject({
      outcome: "violation",
      reason: "unapproved_tuple",
    });
    expect(recordedTarget(event).policy.value).toBe(
      "arn:aws:iam::123456789012:policy/vautyn-attribution-deny-only-b",
    );
    expect(data.spans[0].collector_owned.policy_arn).toBe(
      "arn:aws:iam::123456789012:policy/vautyn-attribution-deny-only",
    );
    const html = renderToStaticMarkup(
      <Comparison item={event} span={data.spans[0]} />,
    );
    expect(html).toContain(">differs<");
    expect(JSON.stringify(data)).not.toMatch(
      /arn:aws:iam::(?!123456789012)\d{12}:/,
    );
  });
  it("keeps all ambiguous fixture events unselected", () => {
    expect(
      loadFixture("field_v1_pipeline_ambiguity").correlations.every(
        (event) => event.attribution.matched_span_id === null,
      ),
    ).toBe(true);
  });
  it("rejects malformed ambiguous evidence that names a winner", () => {
    expect(() =>
      adaptCorrelation(
        { status: "ambiguous", matched_span_id: "forbidden-winner" },
        [],
      ),
    ).toThrow("cannot select a winner");
  });
});

describe("AWS omission wording across scenes", () => {
  it("does not claim omission for absent fields in the old ambiguity record", () => {
    const data = loadFixture("live_ambiguous");
    const html = renderToStaticMarkup(
      <Comparison item={data.correlations[0]} span={data.spans[0]} />,
    );
    expect(html).not.toContain("not recorded");
    expect(html.match(/<code>not in this record<\/code>/g)).toHaveLength(2);
  });
  it("shows both pipeline-ambiguity candidates agreeing with stored AWS facts and an independent boundary finding", () => {
    const data = loadFixture("field_v1_pipeline_ambiguity");
    const event = data.correlations[0];
    expect(event.policy_findings!.findings[0]).toMatchObject({
      outcome: "within_boundary",
      reason: "approved_tuple",
    });
    for (const candidate of event.attribution.candidates) {
      const span = data.spans.find(
        (span) => span.span_id === candidate.span_id,
      )!;
      const html = renderToStaticMarkup(
        <Comparison item={event} span={span} reference={span.span_id} />,
      );
      expect(html.match(/>equal</g)).toHaveLength(3);
      expect(html).not.toMatch(/not recorded|not in this record|>differs</);
    }
    expect(event.attribution.matched_span_id).toBeNull();
  });
  it("requires stored omission evidence for every not-recorded AWS cell in every scene", () => {
    for (const scene of script.scenes.filter((scene) => scene.fixture)) {
      const data = loadFixture(scene.fixture!);
      for (const event of data.correlations)
        for (const candidate of event.attribution.candidates) {
          const span = data.spans.find(
            (span) => span.span_id === candidate.span_id,
          );
          const html = renderToStaticMarkup(
            <Comparison item={event} span={span} />,
          );
          const cells = [
            ...html.matchAll(/data-testid="aws-value"[^>]*>([\s\S]*?)<\/div>/g),
          ].map((cell) => cell[1]);
          for (const [index, cell] of cells.entries()) {
            if (!cell.includes("not recorded")) continue;
            const reason =
              index === 1
                ? "event_resource_unavailable"
                : "event_policy_unavailable";
            const omitted =
              event.unavailable.includes("cloudtrail_request_parameters") ||
              event.attribution.candidates.some(
                (candidate) =>
                  !candidate.eligible &&
                  candidate.eligibility_reason === reason,
              ) ||
              event.policy_findings!.findings.some(
                (finding) =>
                  finding.reason === "required_aws_resource_missing" &&
                  finding.aws_observation.event_id === event.event_id,
              );
            expect(
              omitted,
              `${scene.id} AWS column ${index} lacks omission evidence`,
            ).toBe(true);
          }
        }
    }
  });
});

describe("measured timing", () => {
  const measuredPath = path.join(outputDir, "narration.json");
  it("requires real measurements before any render", () => {
    if (process.env.FILM_PRE_RENDER === "1")
      expect(existsSync(measuredPath)).toBe(true);
  });
  it("spells out AWS in speech while keeping the original captions", () => {
    expect(script.voice.pronunciations.AWS).toBe("A. W. S.");
    if (process.env.FILM_PRE_RENDER === "1") {
      const measured: AudioLine[] = JSON.parse(
        readFileSync(measuredPath, "utf8"),
      );
      for (const line of measured.filter((line) => line.text.includes("AWS"))) {
        expect(line.spokenText).toContain("A. W. S.");
        expect(line.spokenText).not.toContain("AWS");
        expect(line.text).not.toContain("A. W. S.");
      }
      expect(
        measured
          .map((line) => line.spokenText)
          .join(" ")
          .split(/\s+/),
      ).toHaveLength(129);
    }
  });
  it("keeps the runtime at most 75 seconds and caption durations equal to WAV samples", () => {
    // During ordinary source-only testing, exercise the timing algorithm with
    // known sample counts. The render gate requires actual generated WAV data.
    const audio: AudioLine[] = existsSync(measuredPath)
      ? JSON.parse(readFileSync(measuredPath, "utf8"))
      : script.scenes.flatMap((scene) =>
          scene.lines.map((text, lineIndex) => ({
            sceneId: scene.id,
            lineIndex,
            text,
            textHash: "test",
            path: "test.wav",
            durationSeconds: 2,
            sampleRate: 24000,
            sampleCount: 48000,
            engine: "test",
            voice: "test",
          })),
        );
    const timing = createTiming(script as Script, audio);
    expect(() => validateTiming(script, timing)).not.toThrow();
    expect(timing.durationSeconds).toBeLessThanOrEqual(75);
    if (process.env.FILM_PRE_RENDER === "1") {
      expect(timing.durationSeconds).toBeGreaterThanOrEqual(55);
      expect(timing.durationSeconds).toBeLessThanOrEqual(75);
    }
    const srt = toSrt(timing);
    for (const scene of timing.scenes)
      for (const line of scene.narration) {
        expect(line.endSeconds - line.startSeconds).toBeCloseTo(
          line.sampleCount / line.sampleRate,
          8,
        );
        expect(srt).toContain(
          `${timecode(line.startSeconds)} --> ${timecode(line.endSeconds)}`,
        );
        if (process.env.FILM_PRE_RENDER === "1") {
          const wav = readFileSync(path.join(outputDir, "assets", line.path));
          expect(wav.subarray(0, 4).toString()).toBe("RIFF");
          // Scan chunks: generated WAVs may carry metadata before the data block.
          let offset = 12,
            samples = 0,
            sampleRate = 0,
            blockAlign = 0;
          while (offset + 8 <= wav.length) {
            const id = wav.subarray(offset, offset + 4).toString();
            const size = wav.readUInt32LE(offset + 4);
            if (id === "fmt ") {
              sampleRate = wav.readUInt32LE(offset + 12);
              blockAlign = wav.readUInt16LE(offset + 20);
            }
            if (id === "data") samples = size / blockAlign;
            offset += 8 + size + (size % 2);
          }
          expect(samples).toBe(line.sampleCount);
          expect(sampleRate).toBe(line.sampleRate);
        }
      }
    const bad = structuredClone(timing);
    bad.durationSeconds = 75.1;
    expect(() => validateTiming(script, bad)).toThrow("exceeds 75");
  });
  it("rejects stale or fabricated narration measurements", () => {
    expect(() => createTiming(script, [])).toThrow("Missing or stale");
    expect(() =>
      createTiming(script, [
        {
          sceneId: "hook",
          lineIndex: 0,
          text: script.scenes[0].lines[0],
          durationSeconds: 1,
          sampleCount: 2,
          sampleRate: 1,
        } as AudioLine,
      ]),
    ).toThrow("sample count");
  });
});
