import { useEffect, useRef } from "react";
import {
  continueRender,
  delayRender,
  useCurrentFrame,
  useVideoConfig,
} from "remotion";
import { HowToRead } from "../../../web/src/HowToRead";
import { BrandMark } from "../../../web/src/BrandMark";
import { toggleReading } from "../product/interactions";
import { Pointer } from "../components/Pointer";
import { Reveal } from "../components/Reveal";
import { settle } from "../motion";
import type { TimedScene } from "../schema";
export function Closing({ scene }: { scene: TimedScene }) {
  const { fps, width } = useVideoConfig();
  const t = useCurrentFrame() / fps;
  const root = useRef<HTMLDivElement>(null);
  const open = t >= 0.9;
  useEffect(() => {
    const handle = delayRender("Opening the real reading panel");
    const button = root.current!.querySelector<HTMLButtonElement>("button")!;
    toggleReading(button, open);
    const raf = requestAnimationFrame(() => continueRender(handle));
    return () => {
      cancelAnimationFrame(raf);
      continueRender(handle);
    };
  }, [open]);
  const closing = settle(t, 3.0, false, 0.7);
  return (
    <>
      <div
        ref={root}
        className="film-reading-stage"
        style={{
          opacity: 1 - closing,
          transform: `scale(${1 - 0.02 * closing})`,
          filter: `blur(${8 * closing}px)`,
        }}
      >
        <p className="film-eyebrow">
          <Reveal text="HOW TO READ THE RESULT" />
        </p>
        <HowToRead />
      </div>
      <div
        className="film-closing-brand"
        style={{
          opacity: closing,
          transform: `translateY(${20 * (1 - closing)}px) scale(${0.98 + 0.02 * closing})`,
          filter: `blur(${8 * (1 - closing)}px)`,
        }}
      >
        <div className="film-end-mark">
          <BrandMark />
          vautyn<span>.</span>
        </div>
        <h1>
          <Reveal text={scene.onScreen[0]} delay={3.1} />
        </h1>
        <p>{scene.onScreen[1]}</p>
        <div className="film-cta">
          {scene.onScreen[2]} <span>↗</span>
        </div>
      </div>
      <Pointer close square={width === 1080} />
    </>
  );
}
