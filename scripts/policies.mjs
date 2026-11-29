// Checks a broker policy file and prints the commands that store each repository's policy. Prints problems by path, never
// the file's contents. `--encode <owner/repo>` prints only that repository's encoded secret value.
import { encodePolicy, MAX_ENCODED_BYTES, secretNameFor, validatePolicies } from "../src/broker/policies.js";

/**
 * @param {string} text the policy file's text
 * @param {string} file where the file is, for the commands
 * @param {{ encode?: string }} [options]
 * @returns {Promise<{ lines: string[], exitCode: number }>}
 */
export async function run(text, file, { encode } = {}) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { lines: ["The file isn't valid JSON."], exitCode: 1 };
  }
  const problems = validatePolicies(parsed);
  if (problems.length > 0) return { lines: problems, exitCode: 1 };

  /** @type {Map<string, string>} */
  const encoded = new Map();
  for (const [repo, environments] of Object.entries(parsed)) {
    const value = await encodePolicy(environments);
    if (value.length > MAX_ENCODED_BYTES) {
      return {
        lines: [`${repo}: the encoded policy is ${value.length} bytes, over ${MAX_ENCODED_BYTES}`],
        exitCode: 1,
      };
    }
    encoded.set(repo, value);
  }

  if (encode !== undefined) {
    const repo = [...encoded.keys()].find(key => key.toLowerCase() === encode.toLowerCase());
    if (repo === undefined) return { lines: [`${encode}: not in the file`], exitCode: 1 };
    return { lines: [/** @type {string} */ (encoded.get(repo))], exitCode: 0 };
  }
  return {
    lines: [
      "valid",
      ...[...encoded.keys()].map(
        repo =>
          `node scripts/policies.mjs ${file} --encode ${repo} | pnpm exec wrangler secret put ${secretNameFor(repo)} --env production`,
      ),
    ],
    exitCode: 0,
  };
}

async function main() {
  const [file, flag, repo, ...extra] = process.argv.slice(2);
  const encoding = flag === "--encode";
  if (!file || (flag !== undefined && (!encoding || !repo)) || extra.length > 0) {
    console.error("Usage: node scripts/policies.mjs <policy file> [--encode <owner/repo>]");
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
  const { lines, exitCode } = await run(text, file, { encode: encoding ? repo : undefined });
  for (const line of lines) console.log(line);
  process.exit(exitCode);
}

const { pathToFileURL } = await import("node:url").catch(() => ({ pathToFileURL: undefined }));
if (pathToFileURL && process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
