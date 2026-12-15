"""Local, content-addressed narration. All generated files stay in build/film."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import wave

FILM = Path(__file__).resolve().parents[1]
OUT = FILM.parent / "build" / "film"


def wav_info(path):
    with wave.open(str(path), "rb") as audio:
        if audio.getnchannels() != 1 or audio.getsampwidth() != 2:
            raise ValueError("Narration must be mono PCM16")
        return audio.getnframes(), audio.getframerate()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fallback", action="store_true")
    args = parser.parse_args()
    script = json.loads((FILM / "script.json").read_text())
    settings = script["voice"]
    engine = "say" if args.fallback else "kokoro"
    voice = settings["fallback"]["voice"] if args.fallback else settings["name"]
    configuration = {"engine": engine, "voice": settings, "platform": platform.platform() if args.fallback else "cpu"}
    settings_hash = hashlib.sha256(json.dumps(configuration, sort_keys=True).encode()).hexdigest()[:16]
    directory = OUT / "assets" / "narration" / settings_hash
    directory.mkdir(parents=True, exist_ok=True)
    pipeline = None
    voice_pack = None
    lines = []
    for scene in script["scenes"]:
        scene_speed = scene.get("narrationSpeed", settings["speed"])
        if scene_speed != settings["speed"]:
            scene_hash = hashlib.sha256(json.dumps({"settings": configuration, "speed": scene_speed}, sort_keys=True).encode()).hexdigest()[:16]
            directory = OUT / "assets" / "narration" / scene_hash
        else:
            directory = OUT / "assets" / "narration" / settings_hash
        directory.mkdir(parents=True, exist_ok=True)
        for index, text in enumerate(scene["lines"]):
            spoken_text = text
            for written, spoken in settings.get("pronunciations", {}).items():
                spoken_text = re.sub(r"\b" + re.escape(written) + r"\b", lambda _: spoken, spoken_text)
            digest = hashlib.sha256(text.encode()).hexdigest()
            destination = directory / f"{digest}.wav"
            if not destination.exists():
                temporary = directory / f"{digest}.partial.wav"
                if args.fallback:
                    if sys.platform != "darwin":
                        raise RuntimeError("macOS say fallback is unavailable")
                    text_file = directory / f"{digest}.txt"
                    text_file.write_text(spoken_text)
                    subprocess.run(["say", "-v", voice, "-r", str(round(settings["fallback"]["wordsPerMinute"] * scene_speed / settings["speed"])),
                                    "-f", str(text_file), "-o", str(temporary),
                                    "--file-format=WAVE", "--data-format=LEI16@24000"], check=True)
                else:
                    if pipeline is None:
                        import numpy as np
                        import soundfile as sf
                        import torch
                        from huggingface_hub import hf_hub_download
                        from kokoro import KModel, KPipeline
                        torch.set_num_threads(4)
                        torch.manual_seed(0)
                        def download(filename):
                            return hf_hub_download(repo_id=settings["model"], revision=settings["revision"], filename=filename, token=False)
                        model = KModel(repo_id=settings["model"], config=download("config.json"), model=download("kokoro-v1_0.pth"))
                        voice_pack = torch.load(download(f"voices/{voice}.pt"), map_location="cpu", weights_only=True)
                        pipeline = KPipeline(lang_code=settings["language"], repo_id=settings["model"], model=model, device="cpu")
                    chunks = [result.audio.numpy() for result in pipeline(spoken_text, voice=voice_pack, speed=scene_speed)]
                    if not chunks:
                        raise RuntimeError("TTS produced no audio")
                    sf.write(str(temporary), np.concatenate(chunks), 24000, subtype="PCM_16")
                samples, rate = wav_info(temporary)
                if samples <= 0:
                    raise ValueError("TTS produced an empty WAV")
                temporary.replace(destination)
            samples, rate = wav_info(destination)
            lines.append({"sceneId": scene["id"], "lineIndex": index, "text": text, "spokenText": spoken_text, "textHash": digest,
                          "path": str(destination.relative_to(OUT / "assets")), "durationSeconds": samples / rate,
                          "sampleRate": rate, "sampleCount": samples, "engine": engine, "voice": voice})
            print(f"{scene['id']}:{index + 1} {engine}/{voice} {samples / rate:.3f}s", flush=True)
    (OUT / "narration.json").write_text(json.dumps(lines, indent=2) + "\n")


if __name__ == "__main__":
    # Model download errors can contain signed CDN URLs. Never print exception text.
    try:
        main()
    except Exception as error:
        print(f"Local narration unavailable ({type(error).__name__}).", file=sys.stderr)
        sys.exit(1)
