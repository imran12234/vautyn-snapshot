# Vautyn product film

Self-contained Remotion package. React components are imported from `web/src`;
the landing page is unchanged. The separately committed investigator fix distinguishes
documented AWS omission from fields absent in a loaded record. Every render is local.
Use Node 22 LTS or Node 24+ for the pinned test runner.

```sh
npm --prefix film ci
npm --prefix film run film
```

The default command stops at **checkpoint 2**: it produces the eight-scene
storyboard, contact sheet, poster, captions, transcript and a native 1920×1080 / 60 fps
`build/film/preview.mp4`, then opens the preview on macOS. It does not render final
files or push. Review the preview before continuing.

```sh
npm --prefix film run studio   # live Remotion scrubbing, localhost:4176
npm --prefix film run preview  # 1080p60 review render, then macOS open
npm --prefix film run film -- stills # storyboard without video
```

After the owner approves the current preview, record its fingerprint from
`build/film/preview-render.json` as `previewApprovedFingerprint` in the ignored
`build/film/review.json`. Then `npm --prefix film run film -- final` renders
`vautyn-film-1080p60.mp4` and `vautyn-film-square.mp4`, opens both, and stops for
another review. A source, fixture, narration, or soundtrack change invalidates the
approval. Only an explicit owner “push” authorizes a Git push; no script pushes.
Final exports use a fresh browser per aspect ratio and one render tab for stability.
If the wide export completed before a square-export failure, resume just the square
with `npm --prefix film run film -- final square` after preserving current approval.

## Source and timing

- `script.json` owns narration, screen text, scene padding, provenance and voice.
- The first run creates `film/.venv-tts` using Python 3.10–3.12 and installs
  `requirements-tts.txt`. Override interpreter discovery with
  `VAUTYN_FILM_PYTHON`. The repository's project `.venv` is never used.
- Kokoro 0.9.4 loads the exact model revision in the script, including its config,
  weights and voice file. If setup or synthesis fails, all lines use the configured
  macOS `say` voice. No API keys are required.
- Narration WAVs are cached by SHA-256 of the text under a separate hash of voice,
  speed, package and model settings. Scene-specific narration speed has its own cache
  key. Durations come from PCM sample counts.
- Scene timing is narration plus configured padding, rounded up to the next
  60 fps frame. SRT boundaries use those same measurements, rounded to milliseconds.
- The current measured cut is 69.17 seconds. Preparation enforces 55–75 seconds;
  the script's independent hard maximum remains 75 seconds.
- `voice.pronunciations` spells AWS as “A. W. S.” for speech only; captions retain
  the original text. The pronunciation map is part of the narration cache key.
- The audio mixer creates an audible 92 BPM stereo score with warm chords, a soft
  arpeggio and pulse. It smoothly ducks under narration and places generated clicks
  and scrolling sounds at the same times as the actual interactions. An optional
  MP3 replaces only the bed. `audio-report.json` records mix settings and peak.
- All generated assets, caches and bundles go to the gitignored `build/film/`.
  An optional soundtrack belongs in ignored `film/audio/music.mp3`.
- Remotion uses installed Google Chrome on macOS; set
  `REMOTION_BROWSER_EXECUTABLE` to use another compatible Chromium executable.

## Evidence and reuse

The real investigator `App`, `Comparison`, `Verdict`, `PolicyEvaluation`,
`HowToRead` and `BrandMark` are reused. Film-only module adapters replace the
network transport, runtime configuration, URL handling and demo list. The actual
controlled picker changes App state, the actual scroll container scrolls, and the
actual Radix disclosure opens through its button. All film presentation stays in this package.
Frame-derived replay supports random scrubbing without invented selected states.

Product CSS is scoped to the film frame so it cannot affect Studio controls.
`src/presentation.css` supplies the review art direction: larger evidence text,
clean captions, moving flow signals, and narration-timed property highlights.
`src/film.css` supplies film-only dark styling and hides technical disclosure
details. It preserves provenance and AWS/agent column labels. The differing AWS
substring is wrapped for highlighting without changing its recorded text. Camera
springs, word reveals, curved cursor paths and motion blur are local film effects.
Captions have a reserved region below the clipped content viewport. Inter is
copied at build time from `web/public/fonts`; its OFL license remains there.

The adapter reads raw catalog records and stored policy-finding fixtures. Findings
are scoped by account, event, source and available region. It never fills AWS
fields from spans or runs attribution/policy processing. The positive and denied
policy findings are local test data and are labelled accordingly.

The new `field_v1_f8_iam` catalog entry projects the locally recorded field-v1
F8-IAM CloudTrail request parameters, telemetry declaration, and observed outcomes.
Account and record identifiers are sanitized. Its metadata records the source
journal digest and public result reference. Scores are omitted because the source
projection does not include them. The raw journal is neither copied nor committed.

`field_v1_pipeline_ambiguity` projects the recorded F3b-2 IAM ambiguity: two
candidate references, independently recorded AWS role/policy, and a separate
within-boundary finding. Original telemetry times are preserved; scores are omitted.
The prior partial ambiguity fixture remains unchanged and reads “not in this record”.
Every rendered “not recorded” AWS cell must have stored omission evidence.

## Checks

```sh
npm --prefix film test
npm --prefix film run typecheck
```

The film command runs both before rendering and additionally checks the measured
WAV samples. Failures stop the renderer. Tests cover provenance, prohibited wording,
119-word caption text (129 spoken tokens with spelled acronyms), within the expanded
130-word budget for the approved property scene, runtime limits,
independent AWS values, F8-IAM outcomes,
ambiguity without a winner, exact measured caption boundaries, genuine picker and
disclosure interactions, and substring highlighting without evidence changes.
