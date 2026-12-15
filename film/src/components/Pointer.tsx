import { useCurrentFrame, useVideoConfig } from "remotion";
import { bezierPoint, clamp, settle, smooth } from "../motion";

// Original arrow geometry, inspired by desktop pointers. No OS assets or marks.
export function Pointer({
  close = false,
  square = false,
}: {
  close?: boolean;
  square?: boolean;
}) {
  const t = useCurrentFrame() / useVideoConfig().fps;
  const click = close ? 0.9 : 0.85;
  const destination: [number, number] = close
    ? [square ? 720 : 1450, 341]
    : [square ? 704 : 1360, 354];
  const start: [number, number] = [destination[0] + 150, destination[1] + 230];
  const p = bezierPoint(smooth(t, 0.12, 0.7), [
    start,
    [start[0] - 95, start[1] - 50],
    [destination[0] - 40, destination[1] + 65],
    destination,
  ]);
  const leave = smooth(t, click + 0.25, 0.65);
  const press =
    settle(t, click, true, 0.22) * (1 - settle(t, click + 0.13, true, 0.4));
  const ring = clamp((t - click) / 0.48);
  return (
    <div
      className="film-pointer"
      style={{
        left: p.x + leave * 125,
        top: p.y + leave * 115,
        opacity: 1 - smooth(t, click + 0.65, 0.35),
        transform: `scale(${1 - 0.1 * press})`,
      }}
    >
      {t >= click && t < click + 0.48 ? (
        <i
          style={{
            opacity: (1 - ring) * 0.5,
            transform: `translate(-50%,-50%) scale(${0.35 + ring})`,
          }}
        />
      ) : null}
      <svg width="39" height="48" viewBox="0 0 30 38">
        <path
          d="M3 2v28l7-7 5 12 5-2-5-12h10L3 2Z"
          fill="#0b0c0e"
          stroke="#fff"
          strokeWidth="1.8"
          strokeLinejoin="round"
        />
      </svg>
    </div>
  );
}
