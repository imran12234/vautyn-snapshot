import {
  AbsoluteFill,
  Audio,
  Sequence,
  staticFile,
  useCurrentFrame,
  useVideoConfig,
} from "remotion";
import { Chrome } from "./components/Chrome";
import { Opening } from "./scenes/Opening";
import { Flow } from "./scenes/Flow";
import { EvidenceScene } from "./scenes/EvidenceScene";
import { Ambiguity } from "./scenes/Ambiguity";
import { Closing } from "./scenes/Closing";
import { Why } from "./scenes/Why";
import { settle } from "./motion";
import type { TimedScene, Timing } from "./schema";
export const scenes = {
  Opening,
  EvidenceFlow: Flow,
  Match: EvidenceScene,
  Contradiction: EvidenceScene,
  Missing: EvidenceScene,
  Ambiguity,
  Why,
  Closing,
};
export type FilmProps = {
  timing: Timing | null;
  renderFps: number;
  sceneId?: string;
  audio?: boolean;
  captions?: boolean;
};
function Content({ scene }: { scene: TimedScene }) {
  const Component = scenes[scene.composition as keyof typeof scenes];
  if (!Component)
    throw new Error(`Unregistered scene composition: ${scene.composition}`);
  return <Component scene={scene} />;
}
function Dissolve({ scene, first }: { scene: TimedScene; first: boolean }) {
  const { fps } = useVideoConfig();
  const t = useCurrentFrame() / fps;
  const duration = scene.durationInFrames / fps;
  const incoming = first ? 1 : settle(t, 0, false, 0.55),
    outgoing = settle(t, duration, false, 0.55);
  return (
    <AbsoluteFill
      style={{
        opacity: incoming * (1 - outgoing),
        transform: `scale(${0.98 + 0.02 * incoming - 0.02 * outgoing})`,
        filter: `blur(${8 * (1 - incoming + outgoing)}px)`,
      }}
    >
      <Content scene={scene} />
    </AbsoluteFill>
  );
}
export function Film({ timing, audio = true, captions = true }: FilmProps) {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  if (!timing) return null;
  const active =
    [...timing.scenes].reverse().find((scene) => frame >= scene.startFrame) ??
    timing.scenes[0];
  return (
    <Chrome scene={active} timeSeconds={frame / fps} captions={captions}>
      {timing.scenes.map((scene, i) => (
        <Sequence
          key={scene.id}
          from={scene.startFrame}
          durationInFrames={scene.durationInFrames + Math.ceil(0.55 * fps)}
          name={scene.title}
        >
          <Dissolve scene={scene} first={i === 0} />
        </Sequence>
      ))}
      {audio ? <Audio src={staticFile("mix.wav")} /> : null}
    </Chrome>
  );
}
export function SingleScene({ timing, sceneId, captions = true }: FilmProps) {
  if (!timing) return null;
  const scene = timing.scenes.find((value) => value.id === sceneId)!;
  return (
    <Chrome scene={scene} captions={captions}>
      <Content scene={scene} />
    </Chrome>
  );
}
