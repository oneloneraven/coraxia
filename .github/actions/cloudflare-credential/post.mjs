// Runs revoke.sh when the job ends, to delete the credential main.mjs was issued.
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("revoke.sh", import.meta.url));
const run = spawnSync("bash", [script], {
  stdio: "inherit",
  env: { ...process.env, CORAXIA_URL: process.env.INPUT_URL ?? "", TOKEN_ID: process.env.STATE_token_id ?? "" },
});
process.exit(run.status ?? 0);
