import { bundle } from "@remotion/bundler";
import {
  openBrowser,
  renderStill,
  renderMedia,
  selectComposition,
} from "@remotion/renderer";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
  readdirSync,
  rmSync,
} from "node:fs";
import path from "node:path";
import sharp, { type OverlayOptions } from "sharp";
import { filmDir, outputDir, assetDir } from "./paths";
import { prepare, sourceFingerprint } from "./prepare";
import { webpackOverride } from "./webpack";
import { spawnSync } from "node:child_process";
const escape = (text: string) =>
  text.replace(
    /[&<>"']/g,
    (char) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&apos;",
      })[char]!,
  );

async function main() {
  const mode = process.argv[2] ?? "checkpoint";
  if (!["checkpoint", "preview", "stills", "final"].includes(mode))
    throw new Error("Use checkpoint, preview, stills or final");
  const timing = prepare();
  const fingerprint = sourceFingerprint();
  if (mode === "final") {
    const reviewPath = path.join(outputDir, "review.json");
    const approved = existsSync(reviewPath)
      ? JSON.parse(readFileSync(reviewPath, "utf8"))
      : null;
    if (approved?.previewApprovedFingerprint !== fingerprint)
      throw new Error(
        "Final render requires the owner's preview approval for the current source. Stopped.",
      );
  }
  const serveUrl = await bundle({
    entryPoint: path.join(filmDir, "src/index.ts"),
    outDir: path.join(outputDir, "bundle"),
    publicDir: assetDir,
    webpackOverride,
  });
  const chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
  const browserExecutable =
    process.env.REMOTION_BROWSER_EXECUTABLE ||
    (existsSync(chrome) ? chrome : undefined);
  let browser = await openBrowser("chrome", { browserExecutable });
  try {
    if (mode === "checkpoint" || mode === "stills") {
      const directory = path.join(outputDir, "storyboard");
      mkdirSync(directory, { recursive: true });
      const expectedShots = new Set(
        timing.scenes.map(
          (scene, i) => `${String(i + 1).padStart(2, "0")}-${scene.id}.png`,
        ),
      );
      for (const file of readdirSync(directory))
        if (/^\d{2}-[a-z0-9-]+\.png$/.test(file) && !expectedShots.has(file))
          rmSync(path.join(directory, file));
      const shots: Buffer[] = [];
      const moments: Record<string, number> = {
        hook: 6.35,
        flow: 3.2,
        match: 4.8,
        contradiction: 6.6,
        missing: 4.2,
        ambiguity: 4.2,
        why: 6.5,
        close: 5,
      };
      for (const [i, scene] of timing.scenes.entries()) {
        const inputProps = {
          timing,
          sceneId: scene.id,
          renderFps: 60,
          audio: false,
        };
        const composition = await selectComposition({
          serveUrl,
          id: scene.composition,
          inputProps,
          puppeteerInstance: browser,
        });
        const output = path.join(
          directory,
          `${String(i + 1).padStart(2, "0")}-${scene.id}.png`,
        );
        await renderStill({
          serveUrl,
          composition,
          inputProps,
          frame: Math.min(
            scene.durationInFrames - 1,
            Math.round(
              (scene.id === "flow" && scene.narration[1]
                ? scene.narration[1].startSeconds - scene.startFrame / 60 + 1.4
                : moments[scene.id]) * 60,
            ),
          ),
          output,
          imageFormat: "png",
          puppeteerInstance: browser,
        });
        shots.push(await sharp(output).resize(640, 360).png().toBuffer());
        console.log(output);
      }
      // Additional interaction state and square stills make the storyboard reviewable.
      for (const [name, sceneId, seconds, id] of [
        ["close-reading", "close", 1.8, "Closing"],
        ["match-picker", "match", 0.9, "Match"],
        ["contradiction-square", "contradiction", 6.6, "VautynSquare"],
        ["why-square", "why", 6.5, "VautynSquare"],
      ] as const) {
        const scene = timing.scenes.find((s) => s.id === sceneId)!;
        const inputProps = {
          timing,
          sceneId: id === "VautynSquare" ? undefined : sceneId,
          renderFps: 60,
          audio: false,
        };
        const composition = await selectComposition({
          serveUrl,
          id,
          inputProps,
          puppeteerInstance: browser,
        });
        await renderStill({
          serveUrl,
          composition,
          inputProps,
          frame:
            Math.round(seconds * 60) +
            (id === "VautynSquare" ? scene.startFrame : 0),
          output: path.join(directory, `${name}.png`),
          imageFormat: "png",
          puppeteerInstance: browser,
        });
      }
      const tiles: OverlayOptions[] = [];
      for (let i = 0; i < shots.length; i++) {
        const x = 24 + (i % 2) * 664,
          y = 90 + Math.floor(i / 2) * 422;
        const scene = timing.scenes[i],
          label = `${String(i + 1).padStart(2, "0")} / ${scene.id.toUpperCase()}   ${(scene.startFrame / 60).toFixed(2)}–${((scene.startFrame + scene.durationInFrames) / 60).toFixed(2)} s`;
        tiles.push({ input: shots[i], left: x, top: y });
        tiles.push({
          input: Buffer.from(
            `<svg width="640" height="45"><text x="0" y="27" font-family="Arial" font-size="19" fill="#eceef2">${escape(label)}</text></svg>`,
          ),
          left: x,
          top: y + 365,
        });
      }
      tiles.push({
        input: Buffer.from(
          `<svg width="1328" height="75"><text x="24" y="43" font-family="Arial" font-size="27" fill="#f5f5f7">VAUTYN · STORYBOARD / ${timing.durationSeconds.toFixed(2)} seconds</text></svg>`,
        ),
        left: 0,
        top: 0,
      });
      await sharp({
        create: {
          width: 1352,
          height: 1780,
          channels: 4,
          background: "#0b0c0e",
        },
      })
        .composite(tiles)
        .png()
        .toFile(path.join(outputDir, "contact-sheet.png"));
      const posterProps = {
        timing,
        sceneId: "hook",
        renderFps: 60,
        audio: false,
        captions: false,
      };
      const poster = await selectComposition({
        serveUrl,
        id: "Opening",
        inputProps: posterProps,
        puppeteerInstance: browser,
      });
      await renderStill({
        serveUrl,
        composition: poster,
        inputProps: posterProps,
        frame: 381,
        output: path.join(outputDir, "poster.png"),
        imageFormat: "png",
        puppeteerInstance: browser,
      });
    }
    if (mode !== "stills") {
      const outputs =
        mode === "final"
          ? [
              {
                id: "VautynFilm",
                name: "vautyn-film-1080p60.mp4",
                fps: 60,
                scale: 1,
              },
              {
                id: "VautynSquare",
                name: "vautyn-film-square.mp4",
                fps: 60,
                scale: 1,
              },
            ]
          : [{ id: "VautynFilm", name: "preview.mp4", fps: 60, scale: 1 }];
      const selectedOutputs =
        mode === "final" && process.argv[3] === "square"
          ? outputs.filter((target) => target.id === "VautynSquare")
          : outputs;
      for (const target of selectedOutputs) {
        // Do not retain the wide export's browser state for the square export.
        await browser.close({ silent: true });
        browser = await openBrowser("chrome", { browserExecutable });
        const inputProps = { timing, renderFps: target.fps, audio: true };
        const composition = await selectComposition({
          serveUrl,
          id: target.id,
          inputProps,
          puppeteerInstance: browser,
        });
        let last = -1;
        const output = path.join(outputDir, target.name);
        await renderMedia({
          serveUrl,
          composition,
          inputProps,
          codec: "h264",
          audioCodec: "aac",
          outputLocation: output,
          scale: target.scale,
          crf: 18,
          x264Preset: mode === "final" ? "medium" : "veryfast",
          concurrency: mode === "final" ? 1 : 3,
          browserExecutable,
          puppeteerInstance: browser,
          onProgress: ({ progress }) => {
            const percent = Math.floor(progress * 10) * 10;
            if (percent !== last) {
              last = percent;
              console.log(`${target.name}: ${percent}%`);
            }
          },
        });
        console.log(output);
        if (process.platform === "darwin") {
          const opened = spawnSync("open", ["-n", output]);
          if (opened.status !== 0)
            throw new Error("Rendered video could not be opened by macOS");
        }
      }
      writeFileSync(
        path.join(
          outputDir,
          mode === "final" ? "final-render.json" : "preview-render.json",
        ),
        JSON.stringify(
          {
            fingerprint,
            durationSeconds: timing.durationSeconds,
            renderedAt: new Date().toISOString(),
          },
          null,
          2,
        ) + "\n",
      );
    }
  } finally {
    await browser.close({ silent: true });
  }
  console.log(
    mode === "final"
      ? "Final files rendered. STOP for owner review. Do not push."
      : "CHECKPOINT 2: STOP for storyboard and preview review. Do not render final files or push.",
  );
}
main().catch((error: Error) => {
  console.error(error.message);
  process.exitCode = 1;
});
