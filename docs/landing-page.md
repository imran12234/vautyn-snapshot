# Public landing page

The public landing page is a separate Vite entry at `/landing.html`,
with separate CSS and no investigator authentication or API imports.
The investigator application continues to use `/` and its Cognito
callback on the AWS CloudFront host. Do not put FastAPI, the
collector, or the investigator API on Vercel.

Vercel, if used, must build the Vite app in `web/` as a static site.
See the repository-root `vercel.json`. That file overrides the FastAPI
preset Vercel infers from `pyproject.toml`. Do not add
`[tool.vercel] entrypoint` for any Python `app`.

## Preview

```sh
npm --prefix web ci
npm --prefix web run landing
```

Open http://127.0.0.1:4175/landing.html. The script is `landing` in
[`web/package.json`](../web/package.json). The page source is
[`web/landing.html`](../web/landing.html) and
[`web/src/landing/`](../web/src/landing/). Investigator preview stays
`npm --prefix web run dev` on port 4173.

## Product film and September 22 redesign

The public page now uses the teaser’s dark, coral and white palette, with responsive
layouts and a video-first opening. The refined hero restores “Your agent acted.
Show the evidence.” The desktop film is capped at 960px wide, the repeated illustrative
finding section is removed, and test provenance lives in an expandable “What has been
tested” section. Alpha limitations stay visible. The FAQ is reduced to five questions.
The investigator’s styles and behavior are unchanged.

- `web/public/media/vautyn-teaser-1080p60.mp4` is the approved 75-second desktop
  render with soundtrack B, the cleaner scroll texture and crisper clicks. It is copied
  unchanged from the video project, not re-encoded for the site.
- `web/public/media/vautyn-poster.png` is the approved 16:9 cover.
- Playback begins only after a visitor presses play. The video uses native playback,
  volume, seeking and fullscreen controls with `playsInline` and `preload="none"`.
- A download link, readable visual walkthrough and playback-error fallback accompany
  the film. Its sanitized-replay provenance and the local boundary-test scene are disclosed.
- The film’s real UI capture and the browser’s fictional interactive sample remain
  separately labeled. There is no connection to AWS from this page.
- Inter is served locally from `web/public/fonts/`, with its OFL license; no Google Fonts
  request is needed. The unchanged 29 MB video is fetched only when requested by the visitor.

Local QA artifacts go to ignored `build/landing-qa/`. Production validation can build
into `build/frontend/landing-video-refresh/` without replacing the investigator’s dist.
Validation passed: 50 frontend tests, TypeScript, and the isolated production build.
Chromium playback and scenario interactions were checked at 1440, 768, 390 and 320px;
no horizontal overflow, clipped text, broken anchors or page errors were found. The
film stays unloaded before play and reports 75 seconds at 1920×1080 after loading.
The copied video’s SHA-256 matches the approved source. Safari/iOS hardware playback
and published-host behavior were not tested.

The site is ready for publishing through the existing Vercel setup; local editing and
preview do not publish it.

## Experience

- Select an approved match, matched boundary violation, competing calls, or missing evidence.
- Click individual agent and AWS records to inspect their different origins.
- Reveal separate predefined attribution and policy results; expand their sample JSON or reset.
- Inspect the illustrative operator boundary to see why the second policy violates it.
- Read the SDK-to-investigator workflow and the coverage notes separating fresh live tests,
  preserved-event replay, and synthetic/local testing. Alpha completion and investigation-time
  benefits are not claimed.
- The ambiguity section link selects the competing-call scenario.
- FAQs use native keyboard-accessible disclosure controls.
- Contact opens an email draft to `ia237808@gmail.com`. It does not send mail.
- A copyable pilot brief includes a visible manual-copy fallback.

The interactive sample identities are fictional. That part of the page is an explicitly labeled guided
simulation: it does not run the production scorer, query AWS, or collect
visitor records. The denied-path match limitation remains disclosed.
Fonts are served locally with system sans-serif fallbacks.
No signup service, embedded credentials, or customer investigation
data are added. Vercel Web Analytics (`@vercel/analytics/react`) is
mounted on this landing entry only, for page views on the Vercel
host. It is not Next.js, not attached to the investigator app, and
does not query AWS.

## Validation

```sh
npm --prefix web test
cd web
npx tsc --noEmit
npx vite build --outDir ../build/frontend/website-refresh-20260919 --emptyOutDir
cd ..
git diff --check
```

This isolated build emits both `index.html` (investigator) and
`landing.html` (landing page), plus their hashed assets and shared React
runtime, without overwriting the Terraform-managed `web/dist`. Tests cover scenario reset, match and ambiguity results, matched policy violations, absent AWS
resources, no API fetches during demo use, contact destination, FAQ disclosure,
and clipboard failure. The September 19 refresh was visually inspected at desktop and
390px mobile widths. The investigator uses the same original logo and cream/sage/coral
palette; its API, authentication and stored-record contracts are unchanged.

## Investigator refresh

The signed-in app links to the recorded SDK approved/violation sessions, live-pipeline
ambiguity, and synthetic missing-resource session. Each has a provenance note; an empty
API response never becomes a pass based on that note. Original demo links and the denied
Scenario 1 banner remain. Local-only fixture buttons are hidden in hosted mode. Events
without SourceIdentity have no session correlation and are not represented by invented
session links.

Preview the built investigator against an owned local fixture API:

For this local build only, place a comment-only `config.js` in the isolated output
directory. The local launcher otherwise serves its HTML fallback for that missing
runtime file. Never upload this preview file over the hosted Cognito configuration.

```sh
VAUTYN_UI_DIST=build/frontend/website-refresh-20260919 \
  VAUTYN_API_PORT=8137 VAUTYN_UI_PORT=4198 \
  .venv/bin/python scripts/run_milestone3_local.py
```

Open `http://127.0.0.1:4198/` for the investigator or `/landing.html` for the public
page. Local preview uses existing fixtures; the newer hosted session shortcuts are
verified with mocked authenticated reads, not live AWS calls. This refresh is local
until separately published to the two existing hosts.

## Later publishing

### Vercel (public landing only)

The GitHub import failed because Vercel selected the FastAPI preset and
looked for a single `app` entrypoint. This repository has several
FastAPI objects for AWS Lambda. None of them is a Vercel backend.

Redeploy the same project after `vercel.json` is on the connected
branch (`framework`: Vite, install/build in `web/`, output
`web/dist`). Keep the Vercel root directory as `./`. If the dashboard
preset is still FastAPI, the repo file overrides it; you can also set
the preset to Vite. Do not set an Application Preset of FastAPI, and
do not point an entrypoint at `src.vautyn.api:app`.

Vercel serves static `index.html` at `/` before rewrites, so a rewrite
to `/landing.html` never wins. `build:vercel` copies `dist/landing.html`
over `dist/index.html` after the ordinary multi-entry build. Local
`npm run build` is unchanged: `/` stays the investigator app.
Investigator sign-in stays on CloudFront; this landing does not link
to it.

This publishes the public page, recorded product film and labeled browser simulation. It does not
activate AWS processing, create accounts, or host session reads.

### CloudFront investigator

Multi-entry builds change emitted asset names. A later AWS UI deploy
must publish each HTML entry with its matching assets, retain
previously deployed hashed files for cached tabs, and review the exact
S3 object changes. `npm run build` clears `dist`, so it does not
retain previously deployed assets on its own.

Keep `/` as the investigator callback on the existing CloudFront
distribution. Do not overwrite that Cognito callback with the
marketing page.
