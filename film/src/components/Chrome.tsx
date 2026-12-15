import { useEffect, useState, type ReactNode } from "react";
import {
  AbsoluteFill,
  cancelRender,
  continueRender,
  delayRender,
  staticFile,
  useCurrentFrame,
  useVideoConfig,
} from "remotion";
import { BrandMark } from "../../../web/src/BrandMark";
import type { TimedScene } from "../schema";

function FontGate() {
  const [handle] = useState(() => delayRender("Loading repository Inter font"));
  useEffect(() => {
    const style = document.createElement("style");
    const font = new FontFace(
      "Inter",
      `url(${staticFile("fonts/inter-latin.woff2")})`,
      { weight: "100 900" },
    );
    Promise.all([
      font.load(),
      fetch(staticFile("product.css")).then((response) => {
        if (!response.ok)
          throw new Error("Local product styles are unavailable");
        return response.text();
      }),
    ])
      .then(([loaded, css]) => {
        style.textContent = css;
        document.head.append(style);
        document.fonts.add(loaded);
        continueRender(handle);
      })
      .catch(cancelRender);
    return () => style.remove();
  }, [handle]);
  return null;
}

export function Chrome({
  scene,
  children,
  timeSeconds,
  captions = true,
}: {
  scene: TimedScene;
  children: ReactNode;
  timeSeconds?: number;
  captions?: boolean;
}) {
  const frame = useCurrentFrame();
  const { fps, width } = useVideoConfig();
  const time = timeSeconds ?? scene.startFrame / fps + frame / fps;
  const caption = scene.narration.find(
    (line) => time >= line.startSeconds && time < line.endSeconds,
  );
  return (
    <AbsoluteFill
      className={`film-frame film-${scene.id} ${width === 1080 ? "film-square" : ""}`}
    >
      <FontGate />
      <div className="film-grain" />
      <header className="film-header">
        <div className="film-brand">
          <BrandMark />
          vautyn<span>.</span>
        </div>
        <div className="film-series">
          AGENT ACTIONS, EXPLAINED <span>/</span> PRODUCT FILM
        </div>
      </header>
      <div className="film-content-safe">{children}</div>
      {captions ? (
        <div className="film-captions" aria-label="Narration captions">
          {caption ? <span>{caption.text}</span> : null}
        </div>
      ) : null}
      <footer className="film-footer">
        <span className="film-provenance">
          <i />
          {scene.provenance}
        </span>
        <span>VAUTYN / INVESTIGATOR</span>
      </footer>
    </AbsoluteFill>
  );
}
