import { Cloud, FileCheck, Lock, Search } from "lucide-react";
import { useCurrentFrame, useVideoConfig } from "remotion";
import { Reveal } from "../components/Reveal";
import { settle } from "../motion";
import type { TimedScene } from "../schema";

const icons: Record<string, typeof Cloud> = {
  record: FileCheck,
  gap: Search,
  lock: Lock,
  account: Cloud,
};
export function Why({ scene }: { scene: TimedScene }) {
  const fps = useVideoConfig().fps;
  const t = useCurrentFrame() / fps;
  return (
    <>
      <div className="film-why-heading">
        <p className="film-eyebrow">
          <Reveal text="PRODUCT PROPERTIES" />
        </p>
        <h1>
          <Reveal text={scene.title} delay={0.06} />
        </h1>
      </div>
      <div className="film-why-cards">
        {scene.cards?.map((card, i) => {
          const delay = 0.3 + i * 0.06;
          const p = settle(t, delay, false, 0.65);
          const start =
            scene.narration[i + 1]?.startSeconds ??
            scene.narration[0].startSeconds;
          const end = scene.narration[i + 2]?.startSeconds;
          const focus =
            settle(t, start - scene.startFrame / fps, false, 0.6) *
            (end ? 1 - settle(t, end - scene.startFrame / fps, false, 0.6) : 1);
          const Icon = icons[card.icon];
          return (
            <article
              key={card.title}
              className="film-why-card"
              style={{
                opacity: p * (0.78 + 0.22 * focus),
                borderColor: `rgba(237, 135, 111, ${0.14 + 0.46 * focus})`,
                filter: `blur(${8 * (1 - p)}px)`,
                transform: `perspective(1400px) translateY(${22 * (1 - p) - 5 * focus}px) rotateX(${6 * (1 - p)}deg) scale(${0.98 + 0.02 * p})`,
              }}
            >
              <header>
                <Icon aria-hidden="true" />
                <h2>
                  <Reveal text={card.title} delay={delay + 0.05} />
                </h2>
              </header>
              <p>
                <Reveal
                  text={card.body.replace(/filled in\.$/, "filled\u00a0in.")}
                  delay={delay + 0.12}
                />
              </p>
              <span className="film-property-number" aria-hidden="true">
                {String(i + 1).padStart(2, "0")}
              </span>
            </article>
          );
        })}
      </div>
    </>
  );
}
