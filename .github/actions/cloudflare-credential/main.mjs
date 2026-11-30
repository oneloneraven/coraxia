// Runs request.sh, which keeps the identity token and the credential out of this process's output.
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("request.sh", import.meta.url));
const run = spawnSync("bash", [script], {
  stdio: "inherit",
  env: { ...process.env, CORAXIA_URL: process.env.INPUT_URL ?? "" },
});
process.exit(run.status ?? 1);
