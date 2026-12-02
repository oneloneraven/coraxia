import { guard, reply, refuse } from "./guard.js";
import { APPROVED_ENVIRONMENTS } from "../broker/policies.js";

const REPO = /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/;
const ID = /^[1-9][0-9]{0,14}$/;

/**
 * @typedef {{
 *   DB: import("../lib/db.js").Database,
 *   ACCESS_TEAM_DOMAIN?: string,
 *   ACCESS_APPROVALS_AUD?: string,
 *   APPROVALS_CLIENT_ID?: string,
 * }} ApprovalsEnv
 */

/**
 * Whether a run attempt has an unexpired approval, and the commit it covers. A spent approval inside its expiry still
 * reads approved, so Engage sees it while the job mints.
 * @param {Request} request
 * @param {ApprovalsEnv} env
 * @param {{ fetchImpl?: typeof fetch, nowS?: number }} [options]
 * @returns {Promise<Response>}
 */
export async function routeApprovals(request, env, options) {
  const refused = await guard(
    request,
    env,
    { aud: env.ACCESS_APPROVALS_AUD, clientId: env.APPROVALS_CLIENT_ID },
    options,
  );
  if (refused) return refused;
  const query = new URL(request.url).searchParams;
  const repo = query.get("repo") ?? "";
  const environment = query.get("environment") ?? "";
  const runId = query.get("run_id") ?? "";
  const runAttempt = query.get("run_attempt") ?? "";
  if (!REPO.test(repo) || !APPROVED_ENVIRONMENTS.includes(environment) || !ID.test(runId) || !ID.test(runAttempt)) {
    return refuse("bad-request", 400);
  }
  const row = await env.DB.prepare(
    "SELECT sha, expires_at FROM approvals WHERE repo = ? COLLATE NOCASE AND environment = ? AND run_id = ? AND run_attempt = ? AND expires_at > ?",
  )
    .bind(repo, environment, Number(runId), Number(runAttempt), new Date().toISOString())
    .first();
  return reply(
    row ? { approved: true, sha: row.sha, expiresAt: row.expires_at } : { approved: false, sha: null, expiresAt: null },
  );
}
