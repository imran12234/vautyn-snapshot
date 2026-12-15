export type Scene = {
  id: string;
  composition: string;
  fixture?: string;
  targetSeconds: number;
  narrationSpeed?: number;
  title: string;
  onScreen: string[];
  benefitText?: string;
  cards?: {
    title: string;
    body: string;
    icon: string;
  }[];
  provenance: string;
  lines: string[];
  padding: { before: number; between: number; after: number };
};
export type Script = {
  title: string;
  fps: number;
  maxSeconds: number;
  maxNarrationWords: number;
  voice: {
    engine: string;
    packageVersion: string;
    model: string;
    revision: string;
    name: string;
    language: string;
    speed: number;
    pronunciations?: Record<string, string>;
    fallback: { engine: string; voice: string; wordsPerMinute: number };
  };
  audio: {
    musicRms: number;
    narrationDuck: number;
    clickGain: number;
    scrollGain: number;
  };
  scenes: Scene[];
};
export type AudioLine = {
  sceneId: string;
  lineIndex: number;
  text: string;
  spokenText?: string;
  textHash: string;
  path: string;
  durationSeconds: number;
  sampleRate: number;
  sampleCount: number;
  engine: string;
  voice: string;
};
export type TimedLine = AudioLine & {
  startSeconds: number;
  endSeconds: number;
};
export type TimedScene = Scene & {
  startFrame: number;
  durationInFrames: number;
  narration: TimedLine[];
};
export type Timing = {
  fps: number;
  durationInFrames: number;
  durationSeconds: number;
  scenes: TimedScene[];
};
