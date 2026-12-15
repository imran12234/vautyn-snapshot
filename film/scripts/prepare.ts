import {
  mkdirSync,
  copyFileSync,
  writeFileSync,
  readFileSync,
  readdirSync,
} from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import script from "../script.json";
import { filmDir, repoDir, outputDir, assetDir } from "./paths";
import { synthesize } from "./narration";
import { createTiming, toSrt } from "../src/timing";
import { validateScript, validateTiming } from "../src/validation";
import { mixAudio } from "./audio";
export function prepare() {
  validateScript(script);
  const audio = synthesize();
  const timing = createTiming(script, audio);
  validateTiming(script, timing);
  if (timing.durationSeconds < 55 || timing.durationSeconds > 75)
    throw new Error(
      `Review runtime must stay within 55–75 seconds; measured ${timing.durationSeconds}`,
    );
  mkdirSync(path.join(assetDir, "fonts"), { recursive: true });
  writeFileSync(
    path.join(assetDir, "product.css"),
    `@scope (.film-frame) {\n${readFileSync(path.join(repoDir, "web/src/App.css"), "utf8")}\n}`,
  );
  copyFileSync(
    path.join(repoDir, "web/public/fonts/inter-latin.woff2"),
    path.join(assetDir, "fonts/inter-latin.woff2"),
  );
  writeFileSync(
    path.join(outputDir, "timing.json"),
    JSON.stringify(timing, null, 2) + "\n",
  );
  copyFileSync(
    path.join(outputDir, "timing.json"),
    path.join(assetDir, "timing.json"),
  );
  writeFileSync(path.join(outputDir, "vautyn-film.srt"), toSrt(timing));
  writeFileSync(
    path.join(outputDir, "transcript.txt"),
    timing.scenes
      .map(
        (scene) =>
          `${(scene.startFrame / timing.fps).toFixed(3)}s — ${scene.title}\n${scene.provenance}\n${scene.lines.join(" ")}`,
      )
      .join("\n\n") + "\n",
  );
  for (const command of ["typecheck", "test"]) {
    const result = spawnSync("npm", ["run", command], {
      cwd: filmDir,
      stdio: "inherit",
      env: { ...process.env, FILM_PRE_RENDER: "1" },
    });
    if (result.status !== 0)
      throw new Error(`Pre-render ${command} failed; stopped.`);
  }
  mixAudio(timing);
  console.log(
    `Checks passed. Measured runtime: ${timing.durationSeconds.toFixed(3)}s.`,
  );
  return timing;
}
export function sourceFingerprint() {
  const hash = createHash("sha256");
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(p);
      else files.push(p);
    }
  };
  walk(path.join(filmDir, "src"));
  walk(path.join(filmDir, "scripts"));
  walk(path.join(repoDir, "web/src"));
  files.push(
    path.join(filmDir, "script.json"),
    path.join(filmDir, "package-lock.json"),
    path.join(outputDir, "timing.json"),
    path.join(assetDir, "mix.wav"),
    path.join(repoDir, "tests/fixtures/session_read/catalog.json"),
    path.join(repoDir, "tests/fixtures/session_read/policy_findings.json"),
  );
  for (const p of files.sort())
    hash.update(path.relative(repoDir, p)).update(readFileSync(p));
  return hash.digest("hex");
}
