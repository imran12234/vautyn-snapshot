import { useCurrentFrame, useVideoConfig } from "remotion";
import { settle } from "../motion";
export function Reveal({
  text,
  delay = 0,
  className = "",
}: {
  text: string;
  delay?: number;
  className?: string;
}) {
  const seconds = useCurrentFrame() / useVideoConfig().fps;
  return (
    <span className={className} aria-label={text}>
      {text.split(" ").map((word, index) => {
        const p = settle(seconds, delay + index * 0.05, false, 0.55);
        return (
          <span
            key={index}
            aria-hidden="true"
            style={{
              display: "inline-block",
              whiteSpace: "pre",
              opacity: p,
              transform: `translateY(${22 * (1 - p)}px)`,
              filter: `blur(${8 * (1 - p)}px)`,
            }}
          >
            {word}
            {index < text.split(" ").length - 1 ? " " : ""}
          </span>
        );
      })}
    </span>
  );
}
