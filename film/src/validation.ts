import type { Script, Timing } from "./schema";

export function validateScript(script: Script) {
  if (
    !script.scenes.length ||
    new Set(script.scenes.map((scene) => scene.id)).size !==
      script.scenes.length
  )
    throw new Error("Scenes must exist and have unique ids");
  const forbidden =
    /\b(prevent|prove|guarantee|malicious|closeout|Scenario\s+1|only|best|fastest|never\s+guesses|trusted\s+by|teams\s+choose|customers)\b/i;
  if (forbidden.test(JSON.stringify(script)))
    throw new Error(
      "Script contains a prohibited claim or internal demo label",
    );
  if (
    /AKIA[A-Z0-9]{12,}|ASIA[A-Z0-9]{12,}|X-Amz-(Signature|Credential)|https?:\/\//i.test(
      JSON.stringify(script),
    )
  )
    throw new Error(
      "Script contains a credential, signed URL, or external link",
    );
  const words = script.scenes
    .flatMap((scene) => scene.lines)
    .join(" ")
    .trim()
    .split(/\s+/).length;
  if (words > script.maxNarrationWords)
    throw new Error(
      `Narration exceeds ${script.maxNarrationWords} words (${words})`,
    );
  if (script.fps !== 60) throw new Error("Film must render at 60 fps");
  if (!/^[0-9a-f]{40}$/.test(script.voice.revision))
    throw new Error("Kokoro requires a pinned model revision");
  for (const scene of script.scenes) {
    if (
      scene.narrationSpeed !== undefined &&
      (!Number.isFinite(scene.narrationSpeed) ||
        scene.narrationSpeed < 0.8 ||
        scene.narrationSpeed > 1.5)
    )
      throw new Error(`${scene.id} has invalid narration speed`);
    if (
      scene.cards?.some(
        (card) =>
          !card.title.trim() ||
          !card.body.trim() ||
          !["record", "gap", "lock", "account"].includes(card.icon),
      )
    )
      throw new Error(`${scene.id} has an invalid property card`);
    if (!scene.provenance.trim())
      throw new Error(`${scene.id} is missing provenance`);
    if (!scene.lines.length || scene.lines.some((line) => !line.trim()))
      throw new Error(`${scene.id} is missing narration`);
    if (
      Object.values(scene.padding).some(
        (number) => !Number.isFinite(number) || number < 0,
      )
    )
      throw new Error(`${scene.id} has invalid padding`);
    if (
      scene.fixture &&
      !/fixture data|local test data/i.test(scene.provenance)
    )
      throw new Error(`${scene.id} must identify fixture data`);
  }
  return words;
}

export function validateTiming(script: Script, timing: Timing) {
  if (timing.durationSeconds > Math.min(script.maxSeconds, 75))
    throw new Error(`Film exceeds 75 seconds (${timing.durationSeconds})`);
  for (const scene of timing.scenes) {
    const end = (scene.startFrame + scene.durationInFrames) / timing.fps;
    for (const line of scene.narration) {
      if (
        Math.abs(line.endSeconds - line.startSeconds - line.durationSeconds) >
        1e-9
      )
        throw new Error("Caption does not equal measured narration duration");
      if (
        line.startSeconds < scene.startFrame / timing.fps ||
        line.endSeconds > end
      )
        throw new Error("Narration extends beyond its scene");
    }
  }
}
