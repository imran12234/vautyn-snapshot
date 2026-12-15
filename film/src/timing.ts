import type { AudioLine, Script, Timing, TimedLine } from "./schema";

export function createTiming(script: Script, audio: AudioLine[]): Timing {
  let frame = 0;
  const scenes = script.scenes.map((scene) => {
    let seconds = frame / script.fps + scene.padding.before;
    const narration: TimedLine[] = scene.lines.map((text, index) => {
      const line = audio.find(
        (value) => value.sceneId === scene.id && value.lineIndex === index,
      );
      if (
        !line ||
        line.text !== text ||
        line.durationSeconds <= 0 ||
        !Number.isFinite(line.durationSeconds)
      )
        throw new Error(
          `Missing or stale measured narration for ${scene.id}:${index}`,
        );
      if (line.durationSeconds !== line.sampleCount / line.sampleRate)
        throw new Error(
          `WAV duration does not agree with sample count for ${scene.id}:${index}`,
        );
      const result = {
        ...line,
        startSeconds: seconds,
        endSeconds: seconds + line.durationSeconds,
      };
      seconds =
        result.endSeconds +
        (index < scene.lines.length - 1 ? scene.padding.between : 0);
      return result;
    });
    const startFrame = frame;
    frame = Math.ceil((seconds + scene.padding.after) * script.fps - 1e-8);
    return {
      ...scene,
      startFrame,
      durationInFrames: frame - startFrame,
      narration,
    };
  });
  return {
    fps: script.fps,
    durationInFrames: frame,
    durationSeconds: frame / script.fps,
    scenes,
  };
}

export function timecode(seconds: number) {
  const ms = Math.round(seconds * 1000);
  return `${String(Math.floor(ms / 3600000)).padStart(2, "0")}:${String(Math.floor(ms / 60000) % 60).padStart(2, "0")}:${String(Math.floor(ms / 1000) % 60).padStart(2, "0")},${String(ms % 1000).padStart(3, "0")}`;
}
export function toSrt(timing: Timing) {
  return timing.scenes
    .flatMap((scene) => scene.narration)
    .map(
      (line, index) =>
        `${index + 1}\n${timecode(line.startSeconds)} --> ${timecode(line.endSeconds)}\n${line.text}\n`,
    )
    .join("\n");
}
