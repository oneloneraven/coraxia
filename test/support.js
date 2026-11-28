import { clearAccessKeyCache } from "../src/lib/access.js";

export const TEAM = "example.cloudflareaccess.com";
export const AUD = "approve-audience";
export const SHA = "0123456789abcdef0123456789abcdef01234567";
export const REPO = "example-owner/example-app";

const b64url = value =>
  btoa(String.fromCharCode(...(typeof value === "string" ? new TextEncoder().encode(value) : value)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

const rsa = {
  name: "RSASSA-PKCS1-v1_5",
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
};

export async function createSigner() {
  clearAccessKeyCache();
  const pair = await crypto.subtle.generateKey(rsa, true, ["sign", "verify"]);
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "RS256", use: "sig" };
  return async (claims = {}) => {
    const now = Math.floor(Date.now() / 1000);
    const header = b64url(JSON.stringify({ alg: "RS256", kid: "k1" }));
    const payload = b64url(
      JSON.stringify({
        aud: [AUD],
        iss: `https://${TEAM}`,
        iat: now - 5,
        exp: now + 300,
        email: "owner@example.test",
        ...claims,
      }),
    );
    const signature = new Uint8Array(
      await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, new TextEncoder().encode(`${header}.${payload}`)),
    );
    return { token: `${header}.${payload}.${b64url(signature)}`, jwk };
  };
}

export async function appPrivateKey() {
  const pair = await crypto.subtle.generateKey(rsa, true, ["sign", "verify"]);
  const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const lines = btoa(String.fromCharCode(...der)).match(/.{1,64}/g) ?? [];
  return `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

export const runFixture = (overrides = {}) => ({
  id: 1,
  run_number: 7,
  run_attempt: 1,
  status: "waiting",
  event: "push",
  path: ".github/workflows/deploy.yml",
  head_branch: "v1.2.3",
  head_sha: SHA,
  display_title: "Release v1.2.3",
  html_url: `https://github.com/${REPO}/actions/runs/1`,
  repository: { full_name: REPO },
  head_commit: {
    message: "Add the thing\n\nA longer description.",
    timestamp: new Date(Date.now() - 3 * 60_000).toISOString(),
    author: { name: "Pat Example" },
  },
  ...overrides,
});

/**
 * @param {{ run?: object | null, tags?: string[], branches?: string[], jwk?: object, githubStatus?: number }} [options]
 */
export function stubFetch({ run = runFixture(), tags = ["v1.2.3"], branches = [], jwk, githubStatus } = {}) {
  /** @type {string[]} */
  const calls = [];
  /** @type {typeof fetch} */
  const fetchImpl = async (input, init) => {
    const url = new URL(String(input));
    calls.push(`${init?.method ?? "GET"} ${url.host}${url.pathname}`);
    if (url.pathname === "/cdn-cgi/access/certs") return Response.json({ keys: jwk ? [jwk] : [] });
    if (githubStatus) return new Response("no", { status: githubStatus });
    if (url.pathname === "/orgs/example-owner/installation") return Response.json({ id: 42 });
    if (url.pathname === "/app/installations/42/access_tokens") {
      return Response.json({ token: "installation-token", expires_at: new Date(Date.now() + 3_600_000).toISOString() });
    }
    const runMatch = url.pathname.match(/^\/repos\/example-owner\/example-app\/actions\/runs\/(\d+)$/);
    if (runMatch)
      return run && Number(runMatch[1]) === run.id ? Response.json(run) : new Response("no", { status: 404 });
    const refMatch = url.pathname.match(/^\/repos\/example-owner\/example-app\/git\/ref\/(tags|heads)\/(.+)$/);
    if (refMatch) {
      const known = refMatch[1] === "tags" ? tags : branches;
      return known.includes(decodeURIComponent(refMatch[2]))
        ? Response.json({ ref: "x" })
        : new Response("no", { status: 404 });
    }
    return new Response("unexpected", { status: 599 });
  };
  return { calls, fetchImpl };
}
