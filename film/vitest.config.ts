import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const dependency = (name: string) =>
  fileURLToPath(new URL(`./node_modules/${name}`, import.meta.url));
export default defineConfig({
  plugins: [
    {
      name: "film-only-product-transport",
      enforce: "pre",
      resolveId(source, importer) {
        const replacements: Record<string, string> = {
          "./api": "fixtureApi",
          "./config": "localRuntime",
          "./investigatorAuth": "localRuntime",
          "./investigationLocation": "location",
          "./demos": "demos",
        };
        if (importer?.includes("/web/src/") && replacements[source])
          return fileURLToPath(
            new URL(
              `./src/product/${replacements[source]}.ts`,
              import.meta.url,
            ),
          );
      },
    },
  ],
  resolve: {
    dedupe: ["react", "react-dom"],
    alias: Object.fromEntries(
      [
        "react",
        "react-dom",
        "lucide-react",
        "@radix-ui/react-accordion",
        "@radix-ui/react-slot",
        "class-variance-authority",
        "clsx",
        "tailwind-merge",
      ].map((name) => [name, dependency(name)]),
    ),
  },
  test: {
    include: ["tests/**/*.test.{ts,tsx}"],
    environment: "node",
    pool: "threads",
    maxWorkers: 2,
  },
});
