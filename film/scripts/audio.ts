import { readFileSync, writeFileSync, existsSync } from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import { assetDir, filmDir, outputDir } from "./paths";
import type { Timing } from "../src/schema";
import script from "../script.json";
const RATE = 48000;

function ambientMusic(count: number) {
  const samples = new Float32Array(count * 2);
  const chords = [
    [110, 130.8128, 164.8138, 220],
    [87.3071, 130.8128, 174.6141, 220],
    [130.8128, 164.8138, 195.9977, 261.6256],
    [97.9989, 123.4708, 146.8324, 195.9977],
  ];
  const beat = 60 / 92;
  const bar = beat * 8;
  for (let i = 0; i < count; i++) {
    const t = i / RATE;
    const chordIndex = Math.floor(t / bar) % chords.length;
    const current = chords[chordIndex];
    const previous = chords[(chordIndex + chords.length - 1) % chords.length];
    const blend = Math.min(1, (t % bar) / 0.65);
    const beatAge = t % beat;
    const pluckEnvelope =
      (1 - Math.exp(-beatAge * 90)) * Math.exp(-beatAge * 7);
    const pluckFrequency =
      current[[0, 2, 1, 3, 2, 1, 3, 2][Math.floor(t / beat) % 8]] * 4;
    for (let channel = 0; channel < 2; channel++) {
      const phase = channel * 0.23;
      let pad = 0;
      for (let n = 0; n < 4; n++) {
        const tone = (frequency: number) =>
          Math.sin(2 * Math.PI * frequency * t + phase) +
          0.14 * Math.sin(2 * Math.PI * frequency * 2 * t - phase);
        pad += (tone(previous[n]) * (1 - blend) + tone(current[n]) * blend) / 4;
      }
      const pluck =
        Math.sin(2 * Math.PI * pluckFrequency * t + phase) * pluckEnvelope;
      const pulse =
        Math.sin(2 * Math.PI * current[0] * 0.5 * t) *
        (1 - Math.exp(-beatAge * 90)) *
        Math.exp(-beatAge * 5);
      samples[i * 2 + channel] = pad * 0.65 + pluck * 0.12 + pulse * 0.12;
    }
  }
  return samples;
}
export function readWave(buffer: Buffer, expectedChannels = 1) {
  if (buffer.toString("ascii", 0, 4) !== "RIFF")
    throw new Error("Expected PCM WAV");
  let offset = 12,
    rate = 0,
    channels = 0,
    bits = 0;
  let data: Buffer = Buffer.alloc(0);
  while (offset + 8 <= buffer.length) {
    const id = buffer.toString("ascii", offset, offset + 4),
      size = buffer.readUInt32LE(offset + 4);
    if (id === "fmt ") {
      if (buffer.readUInt16LE(offset + 8) !== 1)
        throw new Error("Expected PCM16 narration");
      channels = buffer.readUInt16LE(offset + 10);
      rate = buffer.readUInt32LE(offset + 12);
      bits = buffer.readUInt16LE(offset + 22);
    }
    if (id === "data") data = buffer.subarray(offset + 8, offset + 8 + size);
    offset += 8 + size + (size % 2);
  }
  if (bits !== 16 || channels !== expectedChannels || !rate || !data.length)
    throw new Error("Invalid measured narration WAV");
  const samples = new Float32Array(data.length / 2);
  for (let i = 0; i < samples.length; i++)
    samples[i] = data.readInt16LE(i * 2) / 32768;
  return { samples, rate };
}
export function writeWave(
  destination: string,
  samples: Float32Array,
  rate = RATE,
  channels = 2,
) {
  const b = Buffer.alloc(44 + samples.length * 2);
  b.write("RIFF", 0);
  b.writeUInt32LE(b.length - 8, 4);
  b.write("WAVEfmt ", 8);
  b.writeUInt32LE(16, 16);
  b.writeUInt16LE(1, 20);
  b.writeUInt16LE(channels, 22);
  b.writeUInt32LE(rate, 24);
  b.writeUInt32LE(rate * channels * 2, 28);
  b.writeUInt16LE(channels * 2, 32);
  b.writeUInt16LE(16, 34);
  b.write("data", 36);
  b.writeUInt32LE(samples.length * 2, 40);
  for (let i = 0; i < samples.length; i++)
    b.writeInt16LE(
      Math.round(Math.max(-1, Math.min(1, samples[i])) * 32767),
      44 + i * 2,
    );
  writeFileSync(destination, b);
}
export function mixAudio(timing: Timing) {
  const count = Math.ceil(timing.durationSeconds * RATE),
    mix = new Float32Array(count * 2),
    voice = new Float32Array(count);
  const narration = timing.scenes.flatMap((scene) => scene.narration);
  for (const line of narration) {
    const wav = readWave(readFileSync(path.join(assetDir, line.path)));
    if (wav.samples.length !== line.sampleCount || wav.rate !== line.sampleRate)
      throw new Error("Narration changed after measurement");
    const rms = Math.sqrt(
        wav.samples.reduce((sum, value) => sum + value * value, 0) /
          wav.samples.length,
      ),
      gain = Math.min(3, 0.145 / Math.max(0.001, rms));
    const start = Math.round(line.startSeconds * RATE),
      length = Math.round(line.durationSeconds * RATE);
    for (let i = 0; i < length; i++) {
      const source = (i * wav.rate) / RATE,
        low = Math.floor(source),
        part = source - low;
      voice[start + i] +=
        ((wav.samples[low] ?? 0) * (1 - part) +
          (wav.samples[low + 1] ?? 0) * part) *
        gain;
    }
  }
  const custom = path.join(filmDir, "audio/music.mp3");
  let supplied: Float32Array | null = null;
  if (existsSync(custom)) {
    const require = createRequire(import.meta.url);
    let ffmpeg = "ffmpeg";
    try {
      ffmpeg = path.join(
        path.dirname(
          require.resolve(
            `@remotion/compositor-${process.platform}-${process.arch}/package.json`,
          ),
        ),
        "ffmpeg",
      );
    } catch {}
    const decoded = path.join(outputDir, "music-decoded.wav");
    const result = spawnSync(
      ffmpeg,
      [
        "-v",
        "error",
        "-y",
        "-stream_loop",
        "-1",
        "-i",
        custom,
        "-t",
        String(timing.durationSeconds),
        "-ar",
        String(RATE),
        "-ac",
        "2",
        "-c:a",
        "pcm_s16le",
        "-f",
        "wav",
        decoded,
      ],
      {
        stdio: "inherit",
        env: {
          ...process.env,
          ...(process.platform === "darwin" && path.isAbsolute(ffmpeg)
            ? { DYLD_LIBRARY_PATH: path.dirname(ffmpeg) }
            : {}),
        },
      },
    );
    if (result.status !== 0)
      throw new Error("Could not decode film/audio/music.mp3");
    supplied = readWave(readFileSync(decoded), 2).samples;
  }
  const music = supplied ?? ambientMusic(count);
  const musicRms = Math.sqrt(
    music.reduce((sum, value) => sum + value * value, 0) / music.length,
  );
  for (let i = 0; i < count; i++) {
    const t = i / RATE,
      fade = Math.min(1, t / 1.3, (timing.durationSeconds - t) / 1.4);
    const activity = narration.reduce((level, line) => {
      const ramp = Math.max(
        0,
        Math.min(
          1,
          (t - line.startSeconds + 0.18) / 0.18,
          (line.endSeconds + 0.32 - t) / 0.32,
        ),
      );
      return Math.max(level, ramp * ramp * (3 - 2 * ramp));
    }, 0);
    const duck = 1 - activity * (1 - script.audio.narrationDuck);
    for (let channel = 0; channel < 2; channel++) {
      const bed =
        (music[i * 2 + channel] ?? 0) *
        (script.audio.musicRms / Math.max(0.001, musicRms));
      mix[i * 2 + channel] = voice[i] + bed * fade * duck;
    }
  }
  const clicks = timing.scenes
    .filter((scene) => scene.fixture || scene.id === "close")
    .map(
      (scene) =>
        scene.startFrame / timing.fps + (scene.id === "close" ? 0.9 : 0.85),
    );
  for (const at of clicks) {
    const start = Math.round(at * RATE);
    let seed = 21937;
    for (let i = 0; i < Math.round(0.055 * RATE); i++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      const noise = seed / 4294967296 - 0.5;
      const t = i / RATE,
        amplitude =
          (Math.sin(2 * Math.PI * 1050 * t) + noise * 0.22) *
          script.audio.clickGain *
          Math.exp(-t * 130) *
          Math.min(1, t / 0.002);
      if (start + i < count)
        for (let channel = 0; channel < 2; channel++)
          mix[(start + i) * 2 + channel] += amplitude;
    }
  }
  const scrolls = timing.scenes
    .filter((scene) => scene.fixture)
    .map((scene) => ({
      start: scene.startFrame / timing.fps + 1.12,
      duration: 0.72,
    }));
  for (const scroll of scrolls) {
    const start = Math.round(scroll.start * RATE);
    let seed = 43921,
      fast = 0,
      slow = 0;
    const length = Math.round(scroll.duration * RATE);
    for (let i = 0; i < length; i++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      const noise = (seed / 4294967296) * 2 - 1;
      fast += 0.28 * (noise - fast);
      slow += 0.035 * (noise - slow);
      const position = i / length;
      const envelope =
        Math.pow(Math.sin(Math.PI * position), 1.8) * Math.exp(-position * 1.4);
      const sound = (fast - slow) * script.audio.scrollGain * envelope;
      if (start + i < count) {
        mix[(start + i) * 2] += sound * (1 - 0.15 * position);
        mix[(start + i) * 2 + 1] += sound * (0.85 + 0.15 * position);
      }
    }
  }
  let peak = 0;
  for (const value of mix) peak = Math.max(peak, Math.abs(value));
  const limiter = Math.min(1, 0.93 / peak);
  if (limiter < 1) for (let i = 0; i < mix.length; i++) mix[i] *= limiter;
  writeWave(path.join(assetDir, "mix.wav"), mix);
  writeFileSync(
    path.join(outputDir, "audio-report.json"),
    JSON.stringify(
      {
        sampleRate: RATE,
        channels: 2,
        durationSeconds: count / RATE,
        peak: peak * limiter,
        clicks,
        scrolls,
        musicRms: script.audio.musicRms * limiter,
        musicRmsUnderNarration:
          script.audio.musicRms * script.audio.narrationDuck * limiter,
        music: supplied
          ? "film/audio/music.mp3"
          : "procedural 92 BPM ambient score: warm chords, soft arpeggio and pulse",
        voices: [
          ...new Set(narration.map((line) => `${line.engine}/${line.voice}`)),
        ],
      },
      null,
      2,
    ) + "\n",
  );
}
