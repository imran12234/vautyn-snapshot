import {
  readFileSync,
  copyFileSync,
  mkdirSync,
  writeFileSync,
  existsSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const web = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const film = resolve(web, "public/media/product-film");
const manifest = JSON.parse(
  readFileSync(resolve(web, "src/landing/approvedFilm.json"), "utf8"),
);
const target = resolve(
  web,
  process.argv.includes("--dist")
    ? "dist/media/product-film"
    : "public/media/product-film",
);
for (const asset of Object.values(manifest.assets)) {
  const source = resolve(film, asset.filename);
  if (!existsSync(source))
    throw new Error(
      `Approved film asset missing: ${asset.filename}. Restore the approved landing media from Git.`,
    );
  const hash = createHash("sha256").update(readFileSync(source)).digest("hex");
  if (hash !== asset.sha256)
    throw new Error(
      `Approved film asset changed: ${asset.filename}. Review the film before updating its landing manifest.`,
    );
}
mkdirSync(target, { recursive: true });
if (target !== film)
  for (const asset of Object.values(manifest.assets))
    copyFileSync(resolve(film, asset.filename), resolve(target, asset.filename));
const captions = readFileSync(
  resolve(target, manifest.assets.srt.filename),
  "utf8",
);
writeFileSync(
  resolve(target, "captions.vtt"),
  "WEBVTT\n\n" + captions.replace(/(\d{2}:\d{2}:\d{2}),(\d{3})/g, "$1.$2"),
);
console.log(
  `Packaged approved ${manifest.width}×${manifest.height} / ${manifest.fps} fps film in ${target}`,
);
