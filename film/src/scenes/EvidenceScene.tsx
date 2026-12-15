import { AbsoluteFill, useCurrentFrame, useVideoConfig } from "remotion";
import { CameraMotionBlur } from "@remotion/motion-blur";
import { ProductApp } from "../product/ProductApp";
import { Pointer } from "../components/Pointer";
import { Reveal } from "../components/Reveal";
import { evidenceMotion, settle } from "../motion";
import type { TimedScene } from "../schema";
import type { CSSProperties } from "react";
function Camera({ scene }: { scene: TimedScene }) {
  const { fps } = useVideoConfig();
  const seconds = useCurrentFrame() / fps;
  const motion = evidenceMotion(
    scene.id,
    seconds,
    scene.durationInFrames / fps,
  );
  const entrance = settle(seconds, 0, false, 0.65);
  const style = {
    "--row-0": motion.marks[0],
    "--row-1": motion.marks[1],
    "--row-2": motion.marks[2],
    "--difference": motion.difference,
    "--card-entry": settle(seconds, 0.87, false, 0.5),
    opacity: entrance,
    transform: `perspective(1600px) translateY(${20 * (1 - entrance) + 110 * (motion.scale - 1) + (scene.id === "missing" ? (24 * motion.scroll) / 108 : 0)}px) rotateX(${6 * (1 - entrance)}deg) scale(${motion.scale})`,
    transformOrigin:
      scene.id === "contradiction"
        ? "50% 72%"
        : scene.id === "match"
          ? "50% 66%"
          : "50% 48%",
  } as CSSProperties;
  return (
    <AbsoluteFill>
      <div
        className={`film-product-camera film-evidence-card ${scene.id === "ambiguity" ? "film-product-ambiguous" : ""}`}
        style={style}
      >
        <ProductApp scene={scene} />
      </div>
    </AbsoluteFill>
  );
}
export function EvidenceScene({ scene }: { scene: TimedScene }) {
  const { fps, width } = useVideoConfig();
  const seconds = useCurrentFrame() / fps;
  const motion = evidenceMotion(
    scene.id,
    seconds,
    scene.durationInFrames / fps,
  );
  const labels: Record<string, string> = {
    match: "01 / THE AGREEMENT",
    contradiction: "02 / THE CONTRADICTION",
    missing: "03 / THE MISSING RECORD",
    ambiguity: "04 / THE LIMIT",
  };
  return (
    <>
      <div className="film-scene-heading">
        <p className="film-eyebrow">
          <Reveal text={labels[scene.id]} />
        </p>
        <h1>
          <Reveal text={scene.title} delay={0.05} />
        </h1>
        <p className="film-scene-deck">
          <Reveal text={scene.onScreen[0]} delay={0.12} />
        </p>
      </div>
      <div className="film-product-window">
        <CameraMotionBlur samples={motion.moving ? 3 : 1} shutterAngle={120}>
          <Camera scene={scene} />
        </CameraMotionBlur>
      </div>
      <Pointer square={width === 1080} />
    </>
  );
}
