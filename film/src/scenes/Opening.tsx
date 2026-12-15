import { useCurrentFrame, useVideoConfig } from "remotion";
import { Reveal } from "../components/Reveal";
import { settle } from "../motion";
import type { TimedScene } from "../schema";
export function Opening({ scene }: { scene: TimedScene }) {
  const { fps, width } = useVideoConfig();
  const t = useCurrentFrame() / fps;
  const questionAt =
    scene.narration[1].startSeconds - scene.startFrame / fps - 0.12;
  const focus = settle(t, questionAt, false, 0.7);
  const card = settle(t, 0.3, false, 0.65),
    node = settle(t, questionAt + 0.12, true, 0.6);
  return (
    <>
      <div
        className="film-opening-rule"
        style={{ transform: `scaleX(${settle(t)})` }}
      />
      <div className="film-opening-copy">
        <p className="film-eyebrow">
          <Reveal text="THE ACTION IS RECORDED. THE QUESTION REMAINS." />
        </p>
        {scene.onScreen.slice(0, 2).map((text, index) => (
          <div key={text} className="film-type-window">
            <h1 style={{ color: index ? "#ed876f" : "#f5f5f7" }}>
              <Reveal text={text} delay={0.12 + index * 0.32} />
            </h1>
          </div>
        ))}
        <p className="film-opening-question">
          <Reveal text={scene.onScreen[2]} delay={questionAt + 0.05} />
        </p>
      </div>
      <div
        className="film-orbit"
        style={{
          transform: `translateY(${-8 * focus}px) scale(${(width === 1080 ? 0.7 : 1) * (1 + 0.045 * focus)})`,
        }}
      >
        <div className="film-orbit-grid" />
        <div className="film-orbit-square one" />
        <div className="film-orbit-square two" />
        <div
          className="film-event-chip"
          style={{
            opacity: card,
            transform: `perspective(1000px) translateY(${20 * (1 - card)}px) rotateX(${6 * (1 - card)}deg)`,
          }}
        >
          <span className="film-chip-dot" />
          <span>
            AWS CLOUDTRAIL<code>AttachRolePolicy</code>
          </span>
          <span className="film-chip-arrow">↗</span>
        </div>
        <div
          className="film-event-stem"
          style={{
            transform: `scaleY(${settle(t, 1.1)})`,
            transformOrigin: "top",
          }}
        />
        <div
          className="film-question-node"
          style={{
            opacity: Math.min(node, 1),
            transform: `translateY(${18 * (1 - node)}px) scale(${0.8 + 0.2 * node})`,
          }}
        >
          ?
        </div>
        <span className="film-orbit-label">
          <Reveal text="THE RECORD → THE EXPLANATION" delay={1.8} />
        </span>
      </div>
    </>
  );
}
