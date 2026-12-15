import {
  Composition,
  staticFile,
  type CalculateMetadataFunction,
} from "remotion";
import { Film, SingleScene, type FilmProps } from "./Film";
import script from "../script.json";
import type { Timing } from "./schema";
import "./film.css";
import "./presentation.css";
export function atFps(timing: Timing, fps: number): Timing {
  const starts = timing.scenes.map((scene) =>
    Math.round((scene.startFrame / timing.fps) * fps),
  );
  const end = Math.ceil(timing.durationSeconds * fps);
  return {
    ...timing,
    fps,
    durationInFrames: end,
    scenes: timing.scenes.map((scene, i) => ({
      ...scene,
      startFrame: starts[i],
      durationInFrames: (starts[i + 1] ?? end) - starts[i],
    })),
  };
}
const metadata: CalculateMetadataFunction<FilmProps> = async ({ props }) => {
  const measured =
    props.timing ??
    ((await (await fetch(staticFile("timing.json"))).json()) as Timing);
  const timing = atFps(measured, props.renderFps);
  const duration = props.sceneId
    ? timing.scenes.find((scene) => scene.id === props.sceneId)!
        .durationInFrames
    : timing.durationInFrames;
  return {
    durationInFrames: duration,
    fps: props.renderFps,
    props: { ...props, timing },
  };
};
export function Root() {
  const defaults: FilmProps = { timing: null, renderFps: 60 };
  return (
    <>
      <Composition
        id="VautynFilm"
        component={Film}
        width={1920}
        height={1080}
        fps={60}
        durationInFrames={1}
        defaultProps={defaults}
        calculateMetadata={metadata}
      />
      <Composition
        id="VautynSquare"
        component={Film}
        width={1080}
        height={1080}
        fps={60}
        durationInFrames={1}
        defaultProps={defaults}
        calculateMetadata={metadata}
      />
      {script.scenes.map((scene) => (
        <Composition
          key={scene.id}
          id={scene.composition}
          component={SingleScene}
          width={1920}
          height={1080}
          fps={60}
          durationInFrames={1}
          defaultProps={{ ...defaults, sceneId: scene.id }}
          calculateMetadata={metadata}
        />
      ))}
    </>
  );
}
