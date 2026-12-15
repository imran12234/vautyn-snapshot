import { useEffect, useRef } from "react";
import {
  continueRender,
  delayRender,
  useCurrentFrame,
  useVideoConfig,
} from "remotion";
import App from "../../../web/src/App";
import { loadFixture } from "../fixtures";
import { decorateDifference, selectDemo } from "./interactions";
import { evidenceMotion } from "../motion";
import type { TimedScene } from "../schema";

export function ProductApp({ scene }: { scene: TimedScene }) {
  const seconds = useCurrentFrame() / useVideoConfig().fps;
  const selected = seconds >= 0.85;
  return (
    <ProductState
      key={`${scene.id}-${selected}`}
      scene={scene}
      selected={selected}
      seconds={seconds}
    />
  );
}
function ProductState({
  scene,
  selected,
  seconds,
}: {
  scene: TimedScene;
  selected: boolean;
  seconds: number;
}) {
  const root = useRef<HTMLDivElement>(null);
  const { fps } = useVideoConfig();
  const motion = evidenceMotion(
    scene.id,
    seconds,
    scene.durationInFrames / fps,
  );
  useEffect(() => {
    const handle = delayRender("Replaying actual investigator selection");
    let cancelled = false;
    let raf = 0;
    const wait = () => {
      if (cancelled) return;
      const host = root.current!;
      const select = host.querySelector<HTMLSelectElement>(
        "select[aria-label='Example session']",
      );
      if (!select) {
        raf = requestAnimationFrame(wait);
        return;
      }
      const data = loadFixture(scene.fixture!);
      if (selected && select.value !== data.demo.session_id)
        selectDemo(select, data.demo.session_id);
      const busy =
        host
          .querySelector("#investigation-results")
          ?.getAttribute("aria-busy") === "true";
      if (
        selected &&
        (busy ||
          !host.querySelector(
            ".correlation-card, [data-testid='correlation-card']",
          ))
      ) {
        raf = requestAnimationFrame(wait);
        return;
      }
      host.scrollTop = motion.scroll;
      if (scene.id === "contradiction" && selected) decorateDifference(host);
      host.dataset.ready = "true";
      continueRender(handle);
    };
    // Allow App's mount/restore effect to run before sending the genuine change.
    raf = requestAnimationFrame(wait);
    return () => {
      cancelled = true;
      cancelAnimationFrame(raf);
      continueRender(handle);
    };
  }, [scene.fixture, scene.id, selected, motion.scroll]);
  return (
    <div
      ref={root}
      className="film-product-scroll"
      data-testid="film-product-scroll"
    >
      <App />
    </div>
  );
}
