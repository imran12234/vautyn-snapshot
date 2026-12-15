/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss()],
  publicDir: mode === "investigator" ? "public-investigator" : "public",
  build: {
    outDir:
      mode === "investigator"
        ? "../build/frontend/investigator-deploy"
        : "dist",
    emptyOutDir: true,
    rollupOptions: {
      input:
        mode === "investigator"
          ? { investigator: "index.html" }
          : { investigator: "index.html", landing: "landing.html" },
    },
  },
  server: {
    port: 4173,
    strictPort: true,
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: "./src/setupTests.ts",
  },
}));
