import { Config } from "@remotion/cli/config";
import { assetDir } from "./scripts/paths";
import { webpackOverride } from "./scripts/webpack";
Config.setEntryPoint("src/index.ts");
Config.setPublicDir(assetDir);
Config.overrideWebpackConfig(webpackOverride);
Config.setStudioPort(4176);
