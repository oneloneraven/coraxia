export const API = "https://api.github.com";
const HEADERS = {
  Accept: "application/vnd.github+json",
  "X-GitHub-Api-Version": "2022-11-28",
  "User-Agent": "oneloneraven-coraxia",
};
const TOKEN_MARGIN_MS = 5 * 60 * 1000;
const OWNER = /^[A-Za-z0-9-]{1,39}$/;

/** @typedef {{ GITHUB_APP_CLIENT_ID?: string, GITHUB_APP_PRIVATE_KEY?: string, GITHUB_API_URL?: string }} GithubEnv */

export class GithubUnavailable extends Error {}

/** @type {Map<string, { token: string, expiresAt: number }>} */
const cached = new Map();

/** @param {GithubEnv} env */
export const apiBase = env => env.GITHUB_API_URL || API;

/** @param {Uint8Array | string} value */
function base64url(value) {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/** @param {string} pem a PKCS#8 private key */
async function importKey(pem) {
  const body = pem.replace(/-----(BEGIN|END) PRIVATE KEY-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(body), char => char.charCodeAt(0));
  return crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
}

/**
 * A short-lived JWT that authenticates as the App itself.
 * @param {string} clientId
 * @param {string} pem a PKCS#8 private key
 * @param {number} [nowS]
 */
export async function appJwt(clientId, pem, nowS = Math.floor(Date.now() / 1000)) {
  const unsigned = `${base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${base64url(
    JSON.stringify({ iat: nowS - 60, exp: nowS + 540, iss: clientId }),
  )}`;
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    await importKey(pem),
    new TextEncoder().encode(unsigned),
  );
  return `${unsigned}.${base64url(new Uint8Array(signature))}`;
}

/**
 * @param {typeof fetch} fetchImpl
 * @param {string} method
 * @param {string} url
 * @param {string} jwt
 */
async function appCall(fetchImpl, method, url, jwt) {
  const response = await fetchImpl(url, {
    method,
    headers: { ...HEADERS, Authorization: `Bearer ${jwt}` },
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new GithubUnavailable(`github-${response.status}`);
  return response.json();
}

/**
 * An installation token for an owner's installation, cached until five minutes before it expires.
 * @param {GithubEnv} env
 * @param {string} owner the account the App is installed on
 * @param {typeof fetch} [fetchImpl]
 * @returns {Promise<string>}
 */
export async function installationToken(env, owner, fetchImpl = fetch) {
  const { GITHUB_APP_CLIENT_ID: clientId, GITHUB_APP_PRIVATE_KEY: pem } = env;
  if (!clientId || !pem || !OWNER.test(owner ?? "")) throw new GithubUnavailable("github-app-not-configured");
  const key = `${clientId}/${owner.toLowerCase()}`;
  const hit = cached.get(key);
  if (hit && hit.expiresAt - TOKEN_MARGIN_MS > Date.now()) return hit.token;
  try {
    const jwt = await appJwt(clientId, pem);
    const base = apiBase(env);
    const installation = await appCall(fetchImpl, "GET", `${base}/orgs/${owner}/installation`, jwt);
    const granted = await appCall(fetchImpl, "POST", `${base}/app/installations/${installation.id}/access_tokens`, jwt);
    cached.set(key, { token: granted.token, expiresAt: Date.parse(granted.expires_at) });
    return granted.token;
  } catch (error) {
    if (error instanceof GithubUnavailable) throw error;
    throw new GithubUnavailable("github-unreachable");
  }
}

export function clearInstallationToken() {
  cached.clear();
}

/**
 * Reads one GitHub API path with an installation token.
 * @param {GithubEnv} env
 * @param {string} token
 * @param {string} path
 * @param {typeof fetch} fetchImpl
 * @returns {Promise<any | null>} the JSON, or null when GitHub has no such thing
 */
export async function githubGet(env, token, path, fetchImpl) {
  let response;
  try {
    response = await fetchImpl(`${apiBase(env)}${path}`, {
      headers: { ...HEADERS, Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    throw new GithubUnavailable("github-unreachable");
  }
  if (response.status === 404) return null;
  if (!response.ok) throw new GithubUnavailable(`github-${response.status}`);
  return response.json();
}
