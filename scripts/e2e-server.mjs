// Serves the built app for the end-to-end tests, with a stand-in for GitHub's API and a throwaway App key.
import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { encodePolicy, secretNameFor } from "../src/broker/policies.js";

const GITHUB_PORT = 4174;
const REPO = "oneloneraven/example-app";

const run = (id, overrides = {}) => ({
  id,
  run_number: 7,
  run_attempt: 1,
  status: "waiting",
  event: "push",
  path: ".github/workflows/deploy.yml",
  head_branch: "v1.2.3",
  head_sha: "0123456789abcdef0123456789abcdef01234567",
  display_title: "Release v1.2.3",
  html_url: `https://github.com/${REPO}/actions/runs/${id}`,
  repository: { full_name: REPO },
  head_commit: {
    message: "Add the thing\n\nMore detail.",
    timestamp: new Date(Date.now() - 5 * 60_000).toISOString(),
    author: { name: "Pat Example" },
  },
  ...overrides,
});

const runs = {
  1: run(1),
  2: run(2, { status: "completed" }),
  3: run(3, {
    event: "workflow_dispatch",
    path: ".github/workflows/promote.yml",
    head_branch: "main",
    display_title: "Promote v1.2.0",
  }),
};

const json = (response, status, body) => {
  response.writeHead(status, { "Content-Type": "application/json" });
  response.end(JSON.stringify(body));
};

const github = createServer((request, response) => {
  const { pathname } = new URL(request.url, "http://localhost");
  if (pathname === "/orgs/oneloneraven/installation") return json(response, 200, { id: 42 });
  if (pathname === "/app/installations/42/access_tokens") {
    return json(response, 201, { token: "stub", expires_at: new Date(Date.now() + 3_600_000).toISOString() });
  }
  const runMatch = pathname.match(/^\/repos\/oneloneraven\/example-app\/actions\/runs\/(\d+)$/);
  if (runMatch) return runs[runMatch[1]] ? json(response, 200, runs[runMatch[1]]) : json(response, 404, {});
  const refMatch = pathname.match(/^\/repos\/oneloneraven\/example-app\/git\/ref\/(tags|heads)\/(.+)$/);
  if (refMatch) {
    const found =
      (refMatch[1] === "tags" && refMatch[2] === "v1.2.3") || (refMatch[1] === "heads" && refMatch[2] === "main");
    return json(response, found ? 200 : 404, {});
  }
  return json(response, 404, {});
});
await new Promise(resolve => github.listen(GITHUB_PORT, resolve));

const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const pem = privateKey.export({ type: "pkcs8", format: "pem" });
const fixture = JSON.parse(readFileSync("test/fixtures/policies.json", "utf8"));
const policyVars = await Promise.all(
  Object.entries(fixture).map(async ([repo, environments]) => [secretNameFor(repo), await encodePolicy(environments)]),
);

const wrangler = spawn(
  "pnpm",
  [
    "exec",
    "wrangler",
    "dev",
    "--env",
    "e2e",
    "--port",
    "4173",
    "--var",
    `GITHUB_APP_PRIVATE_KEY:${pem}`,
    ...policyVars.flatMap(([name, value]) => ["--var", `${name}:${value}`]),
  ],
  { stdio: "inherit" },
);
wrangler.on("exit", code => {
  github.close();
  process.exit(code ?? 1);
});
