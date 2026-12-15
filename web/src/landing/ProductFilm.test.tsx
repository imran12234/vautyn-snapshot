import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ProductFilm } from "./ProductFilm";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("product film", () => {
  it("uses the approved film and poster for playback and downloads", () => {
    render(<ProductFilm />);
    const film = screen.getByLabelText("Vautyn product film");
    expect(film.querySelector("source")).toHaveAttribute(
      "src", "/media/product-film/video.mp4?v=30bf3f2f63b6",
    );
    expect(film).toHaveAttribute(
      "poster", "/media/product-film/poster.png?v=93df98b07af9",
    );
    expect(screen.getByRole("link", { name: /Download film/ })).toHaveAttribute(
      "href", "/media/product-film/video.mp4?v=30bf3f2f63b6",
    );
    expect(screen.getByRole("link", { name: "Download captions (SRT)" })).toHaveAttribute(
      "href", "/media/product-film/captions.srt?v=0bf3ea00a40f",
    );
    expect(film.querySelector("track")).toHaveAttribute("src", "/media/product-film/captions.vtt");
  });

  it("waits for a visitor to start playback and then exposes native controls", async () => {
    const play = vi
      .spyOn(HTMLMediaElement.prototype, "play")
      .mockResolvedValue();
    const user = userEvent.setup();
    render(<ProductFilm />);
    const film = screen.getByLabelText("Vautyn product film");
    expect(film).toHaveAttribute("preload", "none");
    expect(play).not.toHaveBeenCalled();
    await user.click(
      screen.getByRole("button", { name: "Play the 69-second product film" }),
    );
    await waitFor(() => expect(play).toHaveBeenCalledOnce());
    expect(film).toHaveAttribute("controls");
    expect(film).toHaveFocus();
    expect(
      screen.queryByRole("button", { name: "Play the 69-second product film" }),
    ).not.toBeInTheDocument();
  });

  it("provides recovery and a readable walkthrough if playback fails", async () => {
    vi.spyOn(HTMLMediaElement.prototype, "play").mockRejectedValue(
      new Error("codec unavailable"),
    );
    const user = userEvent.setup();
    render(<ProductFilm />);
    await user.click(
      screen.getByRole("button", { name: "Play the 69-second product film" }),
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Playback couldn’t start",
    );
    expect(
      screen.getByRole("link", { name: "download the film" }),
    ).toHaveAttribute("download");
    await user.click(screen.getByText("Read the film transcript"));
    expect(screen.getByText(/Narrated 1080p60 film/)).toBeVisible();
    expect(
      screen.getByText(/Both calls agree. Too close to call. No winner./),
    ).toBeVisible();
    expect(
      screen.getByText(/Product properties · current architecture/),
    ).toBeVisible();
  });
});
