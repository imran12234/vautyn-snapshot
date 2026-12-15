import { spawnSync } from "node:child_process";
import { mkdirSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { filmDir, outputDir } from "./paths";
import type { AudioLine } from "../src/schema";

export function synthesize(): AudioLine[] {
  mkdirSync(outputDir, { recursive: true });
  const requirements = path.join(filmDir, "requirements-tts.txt");
  const venv = path.join(filmDir, ".venv-tts");
  const python = path.join(venv, "bin/python");
  const stamp = path.join(venv, ".requirements-sha256");
  const digest = createHash("sha256")
    .update(readFileSync(requirements))
    .digest("hex");
  const env = {
    ...process.env,
    HF_HOME: path.join(outputDir, "cache/huggingface"),
    HF_HUB_DISABLE_IMPLICIT_TOKEN: "1",
    HF_HUB_DISABLE_TELEMETRY: "1",
    TOKENIZERS_PARALLELISM: "false",
    TORCH_HOME: path.join(outputDir, "cache/torch"),
    XDG_CACHE_HOME: path.join(outputDir, "cache"),
    PIP_CACHE_DIR: path.join(outputDir, "cache/pip"),
  };
  const run = (program: string, args: string[], quiet = false) =>
    spawnSync(program, args, {
      cwd: filmDir,
      env,
      stdio: quiet ? "pipe" : "inherit",
      timeout: 15 * 60 * 1000,
    });
  if (!existsSync(python)) {
    const interpreter = [
      process.env.VAUTYN_FILM_PYTHON,
      "python3.12",
      "python3.11",
      "python3.10",
    ]
      .filter((name): name is string => Boolean(name))
      .find(
        (name) =>
          run(
            name,
            [
              "-c",
              "import sys; assert (3,10) <= sys.version_info[:2] < (3,13)",
            ],
            true,
          ).status === 0,
      );
    if (interpreter) {
      console.log("Creating isolated film/.venv-tts...");
      run(interpreter, ["-m", "venv", venv]);
    }
  }
  let ready =
    existsSync(python) &&
    existsSync(stamp) &&
    readFileSync(stamp, "utf8") === digest;
  if (!ready && existsSync(python)) {
    console.log("Installing pinned Kokoro dependencies (first run only)...");
    const installation = run(python, [
      "-m",
      "pip",
      "install",
      "--disable-pip-version-check",
      "-r",
      requirements,
    ]);
    ready = installation.status === 0;
    if (ready) writeFileSync(stamp, digest);
  }
  if (
    ready &&
    run(python, [path.join(filmDir, "scripts/tts.py")]).status === 0
  ) {
    return JSON.parse(
      readFileSync(path.join(outputDir, "narration.json"), "utf8"),
    );
  }
  console.log(
    "Kokoro unavailable; using the configured macOS say voice for every line.",
  );
  const fallback = run(existsSync(python) ? python : "python3", [
    path.join(filmDir, "scripts/tts.py"),
    "--fallback",
  ]);
  if (fallback.status !== 0)
    throw new Error("Both local narration engines failed; render stopped.");
  return JSON.parse(
    readFileSync(path.join(outputDir, "narration.json"), "utf8"),
  );
}
