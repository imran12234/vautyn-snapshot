import { copyFileSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const dist = resolve(dirname(fileURLToPath(import.meta.url)), "..", "dist");
const landing = resolve(dist, "landing.html");
const index = resolve(dist, "index.html");
const html = readFileSync(landing, "utf8");

if (!html.includes("Vautyn — Agent actions. Explained.")) {
  throw new Error("web/dist/landing.html is not the public landing page");
}

copyFileSync(landing, index);
