import { guard, reply, refuse } from "./guard.js";

const COUNT = /^[0-9]{1,15}$/;
const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 500;

/**
 * @typedef {{
 *   DB: import("../lib/db.js").Database,
 *   ACCESS_TEAM_DOMAIN?: string,
 *   ACCESS_MINTS_AUD?: string,
 *   MINTS_CLIENT_ID?: string,
 * }} MintsEnv
 */

/**
 * Mint records in the order they were made, after a cursor, for Guardian to match against Cloudflare's audit log.
 * @param {Request} request
 * @param {MintsEnv} env
 * @param {{ fetchImpl?: typeof fetch, nowS?: number }} [options]
 * @returns {Promise<Response>}
 */
export async function routeMints(request, env, options) {
  const refused = await guard(request, env, { aud: env.ACCESS_MINTS_AUD, clientId: env.MINTS_CLIENT_ID }, options);
  if (refused) return refused;
  const query = new URL(request.url).searchParams;
  const afterText = query.get("after") ?? "0";
  const limitText = query.get("limit") ?? String(DEFAULT_LIMIT);
  const after = COUNT.test(afterText) ? Number(afterText) : null;
  const limit = COUNT.test(limitText) ? Number(limitText) : null;
  if (after === null || limit === null || limit < 1 || limit > MAX_LIMIT) return refuse("bad-request", 400);
  const { results } = await env.DB.prepare(
    "SELECT sequence, approval_id, repo, environment, run_id, run_attempt, token_id, created_at, expires_at FROM mints WHERE sequence > ? ORDER BY sequence ASC LIMIT ?",
  )
    .bind(after, limit)
    .all();
  const mints = results.map(row => ({
    sequence: row.sequence,
    tokenId: row.token_id,
    repo: row.repo,
    environment: row.environment,
    runId: row.run_id,
    runAttempt: row.run_attempt,
    approvalId: row.approval_id,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
  }));
  return reply({ mints, next: mints.length > 0 ? mints[mints.length - 1].sequence : after });
}
