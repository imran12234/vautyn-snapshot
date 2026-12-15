import { Code2, Layers, FileText } from "lucide-react";
import { BrandMark } from "../../../web/src/BrandMark";
import { useCurrentFrame, useVideoConfig } from "remotion";
import { Reveal } from "../components/Reveal";
import { settle, bezierPoint, clamp } from "../motion";
import type { TimedScene } from "../schema";

export function Flow({ scene }: { scene: TimedScene }) {
  const { fps } = useVideoConfig();
  const t = useCurrentFrame() / fps;
  const icons = [
    <Code2 />,
    <FileText />,
    <Layers />,
    <FileText />,
    <BrandMark />,
  ];
  const notes = [
    "Agent declaration",
    "Submitted tool-call record",
    "Observed activity",
    "Independent AWS record",
    "Attribution + policy evaluation",
  ];
  const classes = [
    "agent-call",
    "telemetry",
    "aws-call",
    "cloudtrail",
    "convergence",
  ];
  const phase = (Math.max(0, t - 1.2) % 3.5) / 3.5;
  const signal = (y: number) =>
    phase < 0.65
      ? { x: 350 + (660 * phase) / 0.65, y }
      : phase < 0.9
        ? bezierPoint((phase - 0.65) / 0.25, [
            [1010, y],
            [1090, y],
            [1090, 200],
            [1160, 200],
          ])
        : { x: 1160 + (90 * (phase - 0.9)) / 0.1, y: 200 };
  const upper = signal(90),
    lower = signal(310);
  return (
    <>
      <div className="film-flow-heading">
        <p className="film-eyebrow">
          <Reveal text="TWO INDEPENDENT EVIDENCE LANES" />
        </p>
        <h1>
          <Reveal text={scene.title} />
        </h1>
      </div>
      <div
        className="film-flow-paths"
        aria-label="Independent agent telemetry and AWS CloudTrail records meet at Vautyn"
      >
        <svg
          className="film-flow-connectors"
          viewBox="0 0 1600 400"
          preserveAspectRatio="none"
          aria-hidden="true"
          style={{ opacity: settle(t, 0.6) }}
        >
          <defs>
            <mask
              id="flow-signal-mask"
              maskUnits="userSpaceOnUse"
              x="0"
              y="0"
              width="1600"
              height="400"
            >
              <rect width="1600" height="400" fill="white" />
              <rect x="530" y="0" width="350" height="180" fill="black" />
              <rect x="530" y="220" width="350" height="180" fill="black" />
            </mask>
            <marker
              id="agent-arrow"
              markerWidth="9"
              markerHeight="9"
              refX="8"
              refY="4.5"
              orient="auto"
            >
              <path d="M0 0 8 4.5 0 9" fill="#adc7b1" />
            </marker>
            <marker
              id="aws-arrow"
              markerWidth="9"
              markerHeight="9"
              refX="8"
              refY="4.5"
              orient="auto"
            >
              <path d="M0 0 8 4.5 0 9" fill="#ed876f" />
            </marker>
            <marker
              id="merge-arrow"
              markerWidth="9"
              markerHeight="9"
              refX="8"
              refY="4.5"
              orient="auto"
            >
              <path d="M0 0 8 4.5 0 9" fill="#c2c6ce" />
            </marker>
          </defs>
          <g fill="none" strokeWidth="2.5">
            <path
              d="M350 90 H530"
              stroke="#adc7b1"
              markerEnd="url(#agent-arrow)"
            />
            <path
              d="M350 310 H530"
              stroke="#ed876f"
              markerEnd="url(#aws-arrow)"
            />
            <path
              d="M880 90 H1010 C1090 90 1090 200 1160 200"
              stroke="#adc7b1"
            />
            <path
              d="M880 310 H1010 C1090 310 1090 200 1160 200"
              stroke="#ed876f"
            />
            <path
              d="M1160 200 H1250"
              stroke="#c2c6ce"
              markerEnd="url(#merge-arrow)"
            />
          </g>
          <circle cx="1160" cy="200" r="5" fill="#c2c6ce" />
          <g mask="url(#flow-signal-mask)" opacity={clamp((t - 1.2) / 0.3)}>
            {[
              { ...upper, color: "#adc7b1" },
              { ...lower, color: "#ed876f" },
            ].map((point, i) => (
              <g key={i}>
                <circle
                  cx={point.x}
                  cy={point.y}
                  r="14"
                  fill={point.color}
                  opacity="0.08"
                />
                <circle
                  cx={point.x}
                  cy={point.y}
                  r="9"
                  fill={point.color}
                  opacity="0.18"
                />
                <circle cx={point.x} cy={point.y} r="5" fill={point.color} />
              </g>
            ))}
          </g>
        </svg>
        {scene.onScreen.map((title, i) => {
          const p = settle(
            t,
            0.3 + (i === 4 ? 0.8 : (i % 2) * 0.24),
            false,
            0.65,
          );
          return (
            <div
              key={title}
              className={`film-flow-node ${classes[i]}`}
              style={{
                opacity: p,
                transform: `perspective(1200px) translateY(${22 * (1 - p)}px) rotateX(${6 * (1 - p)}deg)`,
              }}
            >
              <div className="film-flow-icon">{icons[i]}</div>
              <h2>{title}</h2>
              <p>{notes[i]}</p>
            </div>
          );
        })}
      </div>
    </>
  );
}
