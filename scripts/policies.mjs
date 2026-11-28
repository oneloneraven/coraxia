// Checks a broker policy file and prints the command that stores it. Prints problems by path, never the file's contents.
import { validatePolicies } from "../src/broker/policies.js";

/**
 * @param {string} text the policy file's text
 * @param {string} file where the file is, for the command
 * @returns {{ lines: string[], exitCode: number }}
 */
export function run(text, file) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { lines: ["The file isn't valid JSON."], exitCode: 1 };
  }
  const problems = validatePolicies(parsed);
  if (problems.length > 0) return { lines: problems, exitCode: 1 };
  return { lines: ["valid", `pnpm exec wrangler secret put BROKER_POLICIES --env production < ${file}`], exitCode: 0 };
}

async function main() {
  const file = process.argv[2];
  if (!file) {
    console.error("Usage: node scripts/policies.mjs <policy file>");
    process.exit(2);
  }
  const { readFile } = await import("node:fs/promises");
  let text;
  try {
    text = await readFile(file, "utf8");
  } catch {
    console.error("Couldn't read the file.");
    process.exit(2);
  }
  const { lines, exitCode } = run(text, file);
  for (const line of lines) console.log(line);
  process.exit(exitCode);
}

const { pathToFileURL } = await import("node:url").catch(() => ({ pathToFileURL: undefined }));
if (pathToFileURL && process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
