import path from "node:path";
import { existsSync } from "node:fs";
// npm --prefix film runs in the package directory. Avoid import.meta here:
// Remotion Studio compiles its configuration as CommonJS.
export const filmDir = process.cwd();
if (!existsSync(path.join(filmDir, "script.json")))
  throw new Error(
    "Run the film commands with npm --prefix film run <command>.",
  );
export const repoDir = path.dirname(filmDir);
export const outputDir = path.join(repoDir, "build/film");
export const assetDir = path.join(outputDir, "assets");
