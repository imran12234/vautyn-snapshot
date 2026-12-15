import path from "node:path";
import webpack from "webpack";
import type { WebpackOverrideFn } from "@remotion/bundler";
import { filmDir, repoDir } from "./paths";

export const replacements: Record<string, string> = {
  api: "fixtureApi",
  config: "localRuntime",
  investigatorAuth: "localRuntime",
  investigationLocation: "location",
  demos: "demos",
};
export const webpackOverride: WebpackOverrideFn = (config) => ({
  ...config,
  plugins: [
    ...(config.plugins ?? []),
    // App imports its stylesheet directly. The film loads an @scope-wrapped
    // copy instead, so product element styles cannot alter Studio's controls.
    new webpack.NormalModuleReplacementPlugin(/^\.\/App\.css$/, (resource) => {
      if (path.resolve(resource.context) === path.join(repoDir, "web/src"))
        resource.request = path.join(filmDir, "src/product/styles.css");
    }),
    new webpack.NormalModuleReplacementPlugin(
      /^\.\/(api|config|investigatorAuth|investigationLocation|demos)$/,
      (resource) => {
        if (path.resolve(resource.context) === path.join(repoDir, "web/src"))
          resource.request = path.join(
            filmDir,
            "src/product",
            `${replacements[resource.request.slice(2)]}.ts`,
          );
      },
    ),
  ],
  resolve: {
    ...config.resolve,
    alias: {
      ...config.resolve?.alias,
      ...Object.fromEntries(
        [
          "react",
          "react-dom",
          "lucide-react",
          "@radix-ui/react-accordion",
          "@radix-ui/react-slot",
          "class-variance-authority",
          "clsx",
          "tailwind-merge",
        ].map((name) => [name, path.join(filmDir, "node_modules", name)]),
      ),
    },
  },
});
