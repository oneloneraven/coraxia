import { audit } from "../lib/audit.js";
import { log } from "../lib/log.js";
import { clientIp, isLimited } from "../lib/rate-limit.js";
import { verifyActionsToken } from "./oidc.js";

const AUDIENCE = "coraxia";
const OWNER = "oneloneraven";
const CLOUDFLARE_API = "https://api.cloudflare.com/client/v4";
const COUNTER = /^[1-9][0-9]{0,14}$/;
const TOKEN_ID = /^[A-Za-z0-9-]{1,64}$/;
const SWEEP_GRACE_MS = 60 * 60 * 1000;
const SWEEP_BATCH = 200;

/** @param {number} at */
const isoSeconds = at => new Date(at).toISOString().replace(/\.\d{3}Z$/, "Z");
/** @param {number | null} status */
const reply = status => new Response(null, { status: status ?? 204, headers: { "Cache-Control": "no-store" } });

/**
 * Deletes a token Coraxia minted. A token Cloudflare no longer has counts as deleted.
 * @param {import("./credentials.js").CredentialsEnv} env
 * @param {string} tokenId
 * @param {typeof fetch} fetchImpl
 * @returns {Promise<boolean>}
 */
export async function deleteToken(env, tokenId, fetchImpl) {
  try {
    const response = await fetchImpl(
      `${CLOUDFLARE_API}/accounts/${env.CLOUDFLARE_ACCOUNT_ID}/tokens/${encodeURIComponent(tokenId)}`,
      { method: "DELETE", headers: { Authorization: `Bearer ${env.CLOUDFLARE_BROKER_TOKEN}` } },
    );
    return response.ok || response.status === 404;
  } catch {
    return false;
  }
}

/**
 * Claims an unrevoked mint, deletes its token and records it; a failed deletion releases the claim for the sweep.
 * @param {import("./credentials.js").CredentialsEnv} env
 * @param {Record<string, unknown>} row the mint's sequence, token_id, repo, environment, run_id and run_attempt
 * @param {"job" | "sweep"} by
 * @param {typeof fetch} fetchImpl
 */
async function revokeMint(env, row, by, fetchImpl) {
  const tokenId = String(row.token_id);
  if (!(await deleteToken(env, tokenId, fetchImpl))) {
    await env.DB.prepare("UPDATE mints SET revoked_at = NULL WHERE sequence = ?").bind(row.sequence).run();
    log(env, "warn", "broker.revoke-failed", { repo: row.repo, environment: row.environment, reason: by });
    return false;
  }
  await audit(env.DB, "credential.revoked", {
    repo: String(row.repo),
    environment: String(row.environment),
    runId: Number(row.run_id),
    runAttempt: Number(row.run_attempt),
    tokenId,
    by,
  });
  return true;
}

/**
 * A job deletes the token it was issued, proving it is the same run attempt with a fresh GitHub Actions OIDC token.
 * @param {Request} request
 * @param {import("./credentials.js").CredentialsEnv} env
 * @param {string} tokenId
 * @param {{ fetchJwks?: () => Promise<{ keys: import("./oidc.js").Jwk[] }>, fetchImpl?: typeof fetch, now?: number }} [options]
 * @returns {Promise<Response>}
 */
export async function handleRevokeCredential(request, env, tokenId, options = {}) {
  const fetchImpl = options.fetchImpl ?? fetch;
  if (await isLimited(env.BROKER_LIMITER, `broker:${clientIp(request)}`)) return reply(429);
  if (!env.CLOUDFLARE_BROKER_TOKEN || !env.CLOUDFLARE_ACCOUNT_ID) return reply(503);

  const presented = /^Bearer (.+)$/.exec(request.headers.get("Authorization") ?? "")?.[1];
  if (!presented) return reply(401);
  /** @type {import("./oidc.js").ActionsClaims} */
  let claims;
  try {
    claims = await verifyActionsToken(presented, {
      audience: AUDIENCE,
      now: options.now,
      fetchJwks: options.fetchJwks,
    });
  } catch {
    return reply(401);
  }
  if (claims.repository_owner !== OWNER || !claims.repository.startsWith(`${OWNER}/`)) return reply(403);
  if (!TOKEN_ID.test(tokenId) || !COUNTER.test(claims.run_id) || !COUNTER.test(claims.run_attempt)) return reply(404);

  const now = options.now ?? Date.now();
  const row = await env.DB.prepare(
    "UPDATE mints SET revoked_at = ? WHERE token_id = ? AND repo = ? COLLATE NOCASE AND run_id = ? AND run_attempt = ? AND revoked_at IS NULL RETURNING sequence, token_id, repo, environment, run_id, run_attempt",
  )
    .bind(isoSeconds(now), tokenId, claims.repository, Number(claims.run_id), Number(claims.run_attempt))
    .first();
  if (!row) return reply(404);
  return reply((await revokeMint(env, row, "job", fetchImpl)) ? 204 : 502);
}

/**
 * Deletes the tokens of mints that expired over an hour ago and that no job revoked.
 * @param {import("./credentials.js").CredentialsEnv} env
 * @param {{ fetchImpl?: typeof fetch, now?: number }} [options]
 * @returns {Promise<{ revoked: number, failed: number }>}
 */
export async function sweepExpiredMints(env, options = {}) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = options.now ?? Date.now();
  const counts = { revoked: 0, failed: 0 };
  if (!env.CLOUDFLARE_BROKER_TOKEN || !env.CLOUDFLARE_ACCOUNT_ID) return counts;

  const { results } = await env.DB.prepare(
    "UPDATE mints SET revoked_at = ? WHERE sequence IN (SELECT sequence FROM mints WHERE revoked_at IS NULL AND expires_at < ? ORDER BY sequence LIMIT ?) RETURNING sequence, token_id, repo, environment, run_id, run_attempt",
  )
    .bind(isoSeconds(now), isoSeconds(now - SWEEP_GRACE_MS), SWEEP_BATCH)
    .all();
  for (const row of results) {
    if (await revokeMint(env, row, "sweep", fetchImpl)) counts.revoked += 1;
    else counts.failed += 1;
  }
  log(env, counts.failed ? "warn" : "info", "broker.swept", {
    status: `${counts.revoked} revoked, ${counts.failed} failed`,
  });
  return counts;
}
