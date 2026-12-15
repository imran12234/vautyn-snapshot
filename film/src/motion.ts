import { Easing, spring } from "remotion";
export const ease = Easing.bezier(0.22, 1, 0.36, 1);
export const clamp = (n: number) => Math.max(0, Math.min(1, n));
export const smooth = (seconds: number, start: number, duration = 0.6) =>
  ease(clamp((seconds - start) / duration));
export function settle(
  seconds: number,
  start = 0,
  badge = false,
  duration = 0.6,
) {
  return spring({
    frame: (seconds - start) * 60,
    fps: 60,
    durationInFrames: Math.round(duration * 60),
    config: {
      damping: badge ? 18 : 200,
      stiffness: 150,
      mass: 1,
      overshootClamping: !badge,
    },
  });
}
export function evidenceMotion(id: string, seconds: number, duration: number) {
  const focusAt = id === "contradiction" ? 5.35 : 2.08;
  const returnAt = id === "match" ? 5.2 : duration - 1.65;
  const zoom =
    settle(seconds, focusAt, false, 0.7) *
    (1 - settle(seconds, returnAt, false, 0.65));
  return {
    scale: 1 + (id === "missing" || id === "ambiguity" ? 0.08 : 0.4) * zoom,
    scroll: (id === "missing" ? 108 : 76) * smooth(seconds, 1.12, 0.72),
    marks: [0, 1, 2].map((i) =>
      settle(
        seconds,
        id === "contradiction" && i === 2 ? 5.7 : 2.28 + i * 0.68,
        true,
        0.48,
      ),
    ),
    difference: settle(seconds, 5.7, false, 0.5),
    moving:
      (seconds > focusAt && seconds < focusAt + 0.75) ||
      (seconds > returnAt && seconds < returnAt + 0.7),
  };
}
export function bezierPoint(t: number, p: [number, number][]) {
  const u = 1 - t;
  return {
    x:
      u * u * u * p[0][0] +
      3 * u * u * t * p[1][0] +
      3 * u * t * t * p[2][0] +
      t * t * t * p[3][0],
    y:
      u * u * u * p[0][1] +
      3 * u * u * t * p[1][1] +
      3 * u * t * t * p[2][1] +
      t * t * t * p[3][1],
  };
}
