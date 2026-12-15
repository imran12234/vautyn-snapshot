import { spawn } from "node:child_process";
import path from "node:path";
import { prepare } from "./prepare";
import { filmDir } from "./paths";
prepare();
const child = spawn(
  path.join(filmDir, "node_modules/.bin/remotion"),
  ["studio", "src/index.ts", "--port=4176", "--no-open"],
  { cwd: filmDir, stdio: "inherit" },
);
for (const signal of ["SIGINT", "SIGTERM"] as const)
  process.on(signal, () => child.kill(signal));
child.on("exit", (code) => {
  process.exitCode = code ?? 1;
});
