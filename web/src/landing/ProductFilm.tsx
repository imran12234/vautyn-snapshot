import { useRef, useState } from "react";
import manifestText from "./approvedFilm.json?raw";

type FilmAsset = { filename: string; sha256: string };
type ApprovedFilm = {
  durationSeconds: number;
  assets: Record<"video" | "poster" | "srt" | "transcript", FilmAsset>;
  scenes: {
    id: string;
    title: string;
    startSeconds: number;
    narration: string;
    provenance: string;
  }[];
};
const film: ApprovedFilm = JSON.parse(manifestText);
const assetUrl = (kind: keyof ApprovedFilm["assets"]) =>
  `/media/product-film/${film.assets[kind].filename}?v=${film.assets[kind].sha256.slice(0, 12)}`;
const seconds = Math.round(film.durationSeconds);
const time = (value: number) =>
  `${String(Math.floor(value / 60)).padStart(2, "0")}:${String(Math.floor(value) % 60).padStart(2, "0")}`;

export function ProductFilm() {
  const video = useRef<HTMLVideoElement>(null);
  const [started, setStarted] = useState(false);
  const [failed, setFailed] = useState(false);
  async function play() {
    setStarted(true);
    setFailed(false);
    try {
      await video.current?.play();
      video.current?.focus();
    } catch {
      setFailed(true);
    }
  }
  return (
    <section className="lp-film" id="film" aria-labelledby="film-title">
      <div className="lp-film-heading">
        <h2 id="film-title">See the evidence unfold.</h2>
        <span>
          THE PRODUCT FILM <b>{time(seconds)}</b>
        </span>
      </div>
      <div className="lp-film-frame">
        <video
          ref={video}
          controls={started}
          playsInline
          preload="none"
          poster={assetUrl("poster")}
          aria-label="Vautyn product film"
          aria-describedby="film-provenance"
          tabIndex={started ? 0 : -1}
          onError={() => setFailed(true)}
        >
          <source src={assetUrl("video")} type="video/mp4" />
          <track
            kind="captions"
            src="/media/product-film/captions.vtt"
            srcLang="en"
            label="English"
          />
          Your browser cannot play this video. Use the download link below.
        </video>
        {!started && (
          <button
            className="lp-film-play"
            onClick={play}
            aria-label={`Play the ${seconds}-second product film`}
          >
            <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true">
              <path d="M7 4v16l13-8Z" fill="currentColor" />
            </svg>{" "}
            Watch the film <span>{seconds} sec</span>
          </button>
        )}
      </div>
      {failed && (
        <p className="lp-film-error" role="status">
          Playback couldn’t start. Try the player controls, or{" "}
          <a href={assetUrl("video")} download>
            download the film
          </a>
          .
        </p>
      )}
      <div className="lp-film-notes">
        <p id="film-provenance">
          Real investigator UI. Local fixture replay.
          <br />
          <span>
            Contradiction and ambiguity use sanitized projections of earlier
            live runs. The match and denied-policy findings use local test data.
          </span>
        </p>
        <a href={assetUrl("video")} download>
          Download film <span aria-hidden="true">↗</span>
        </a>
      </div>
      <details className="lp-transcript">
        <summary>
          Read the film transcript <span>+</span>
        </summary>
        <div>
          <p>
            Narrated 1080p60 film with music and UI sound effects. Captions are
            built into the video.
          </p>
          <ol>
            {film.scenes.map((scene) => (
              <li key={scene.id}>
                <strong>
                  {time(scene.startSeconds)} — {scene.title}
                </strong>
                <p>{scene.narration}</p>
                <span>{scene.provenance}</span>
              </li>
            ))}
          </ol>
          <p>
            <a href={assetUrl("transcript")} download>
              Download transcript
            </a>{" "}
            ·{" "}
            <a href={assetUrl("srt")} download>
              Download captions (SRT)
            </a>
          </p>
        </div>
      </details>
    </section>
  );
}
