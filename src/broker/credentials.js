import { audit } from "../lib/audit.js";
import { log } from "../lib/log.js";
import { clientIp, isLimited } from "../lib/rate-limit.js";
import { verifyActionsToken } from "./oidc.js";
import {
  allowsWorkflow,
  APPROVED_ENVIRONMENTS,
  ENVIRONMENTS,
  entryFor,
  InvalidPolicy,
  loadRepositoryPolicy,
  RELEASE_TAG_REF,
  refMatches,
} from "./policies.js";

const AUDIENCE = "coraxia";
const OWNER = "oneloneraven";
const TOKEN_LIFETIME_MS = 30 * 60 * 1000;
const CLOUDFLARE_API = "https://api.cloudflare.com/client/v4";
const COUNTER = /^[1-9][0-9]{0,14}$/;
const NEEDS_APPROVAL = APPROVED_ENVIRONMENTS;
const UNATTENDED_ENVIRONMENTS = ENVIRONMENTS.filter(name => !APPROVED_ENVIRONMENTS.includes(name));
const MAIN_REF = "refs/heads/main";

/**
 * @typedef {{
 *   DB: import("../lib/db.js").Database,
 *   BROKER_LIMITER?: import("../lib/rate-limit.js").RateLimiter,
 *   CLOUDFLARE_BROKER_TOKEN?: string,
 *   CLOUDFLARE_ACCOUNT_ID?: string,
 *   APP_ENV?: string,
 *   RELEASE_VERSION?: string,
 * }} CredentialsEnv
 */

/** @param {unknown} body @param {number} status */
const reply = (body, status) => Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
/** @param {string} error @param {number} status */
const refuse = (error, status) => reply({ error }, status);

/** @param {string} jobWorkflowRef the ref after the last @ */
const refOf = jobWorkflowRef => jobWorkflowRef.slice(jobWorkflowRef.lastIndexOf("@") + 1);

/**
 * The environment a job asks for: its token's own, or else the one environment without an approval whose policy for this
 * repository allows its workflow. No match, or more than one, is null.
 * @param {import("./oidc.js").ActionsClaims} claims
 * @param {Awaited<ReturnType<typeof loadRepositoryPolicy>>} policy
 * @returns {string | null}
 */
function pickEnvironment(claims, policy) {
  if (claims.environment) return claims.environment;
  const matches = UNATTENDED_ENVIRONMENTS.filter(name => {
    const entry = entryFor(policy, name);
    return entry !== null && allowsWorkflow(entry, claims.job_workflow_ref, claims.event_name);
  });
  return matches.length === 1 ? matches[0] : null;
}

/**
 * A job with no approval runs for a pull request, or from main by push or by hand. Beta, which deploys a release, takes
 * main or a release tag by push or by hand, and never a pull request.
 * @param {import("./oidc.js").ActionsClaims} claims
 * @param {string} environment
 */
function unattendedEventAllowed(claims, environment) {
  const ref = refOf(claims.job_workflow_ref);
  const byPushOrHand = ["push", "workflow_dispatch"].includes(claims.event_name);
  if (environment === "beta") return byPushOrHand && (ref === MAIN_REF || refMatches(RELEASE_TAG_REF, ref));
  return claims.event_name === "pull_request" || (byPushOrHand && ref === MAIN_REF);
}

/**
 * Exchanges a GitHub Actions OIDC token for a 30-minute Cloudflare token, for a run the policy allows. A production or
 * infra run needs its approval, which is spent in one statement before the mint and restored if the mint fails.
 * @param {Request} request
 * @param {CredentialsEnv} env
 * @param {{ fetchJwks?: () => Promise<{ keys: import("./oidc.js").Jwk[] }>, fetchImpl?: typeof fetch, now?: number }} [options]
 * @returns {Promise<Response>}
 */
export async function handleDeployCredentials(request, env, options = {}) {
  const fetchImpl = options.fetchImpl ?? fetch;
  if (await isLimited(env.BROKER_LIMITER, `broker:${clientIp(request)}`)) return refuse("rate-limited", 429);

  if (!env.CLOUDFLARE_BROKER_TOKEN || !env.CLOUDFLARE_ACCOUNT_ID) {
    log(env, "error", "broker.not-configured");
    return refuse("the broker is not configured", 503);
  }

  const presented = /^Bearer (.+)$/.exec(request.headers.get("Authorization") ?? "")?.[1];
  if (!presented) return refuse("unauthorised", 401);
  /** @type {import("./oidc.js").ActionsClaims} */
  let claims;
  try {
    claims = await verifyActionsToken(presented, {
      audience: AUDIENCE,
      now: options.now,
      fetchJwks: options.fetchJwks,
    });
  } catch (error) {
    log(env, "warn", "broker.token-refused", {
      reason: /** @type {{ reason?: string }} */ (error).reason ?? "unknown",
    });
    return refuse("unauthorised", 401);
  }

  /** @type {Awaited<ReturnType<typeof loadRepositoryPolicy>>} */
  let policy;
  try {
    policy = await loadRepositoryPolicy(env, claims.repository);
  } catch (error) {
    if (!(error instanceof InvalidPolicy)) throw error;
    log(env, "error", "broker.invalid-policy", { repo: claims.repository });
    return refuse("the broker's policy for this repository is invalid", 503);
  }

  const runId = COUNTER.test(claims.run_id) ? Number(claims.run_id) : null;
  const runAttempt = COUNTER.test(claims.run_attempt) ? Number(claims.run_attempt) : null;
  const environment = pickEnvironment(claims, policy);
  const detail = { repo: claims.repository, environment, runId, runAttempt };
  /** @param {string} reason @param {number} status @param {string} [message] */
  const refused = async (reason, status, message = "forbidden") => {
    await audit(env.DB, "credential.refused", {
      ...detail,
      reason,
      ref: refOf(String(claims.job_workflow_ref ?? "")),
      event: claims.event_name,
    });
    log(env, "warn", "broker.refused", { ...detail, reason });
    return refuse(message, status);
  };

  if (claims.repository_owner !== OWNER || !claims.repository.startsWith(`${OWNER}/`)) return refused("owner", 403);
  if (claims.runner_environment !== "github-hosted") return refused("runner", 403);
  if (runId === null || runAttempt === null) return refused("run", 403);
  if (!environment) return refused("environment", 403);
  if (!NEEDS_APPROVAL.includes(environment) && !unattendedEventAllowed(claims, environment))
    return refused("event", 403);

  const entry = entryFor(policy, environment);
  if (!entry) return refused("no-policy", 403);
  if (!allowsWorkflow(entry, claims.job_workflow_ref, claims.event_name)) return refused("workflow", 403);

  /** @type {string | null} */
  let approvalId = null;
  if (NEEDS_APPROVAL.includes(environment)) {
    const now = new Date(options.now ?? Date.now()).toISOString();
    const spent = await env.DB.prepare(
      "UPDATE approvals SET spent_at = ? WHERE repo = ? COLLATE NOCASE AND environment = ? AND sha = ? AND run_id = ? AND run_attempt = ? AND spent_at IS NULL AND expires_at > ? RETURNING id",
    )
      .bind(now, claims.repository, environment, claims.sha, runId, runAttempt, now)
      .first();
    if (!spent) {
      const issued = await env.DB.prepare(
        "SELECT 1 FROM approvals WHERE repo = ? COLLATE NOCASE AND environment = ? AND sha = ? AND run_id = ? AND run_attempt = ? AND spent_at IS NOT NULL",
      )
        .bind(claims.repository, environment, claims.sha, runId, runAttempt)
        .first();
      return issued
        ? refused("already-issued", 409, "already-issued")
        : refused("no-approval", 403, "no approval found for this run: approve it in Engage");
    }
    approvalId = String(spent.id);
  }

  const expiresAt = new Date((options.now ?? Date.now()) + TOKEN_LIFETIME_MS).toISOString().replace(/\.\d{3}Z$/, "Z");
  /** @param {string} reason @param {string | null} [tokenId] */
  const failMint = async (reason, tokenId = null) => {
    if (approvalId) await env.DB.prepare("UPDATE approvals SET spent_at = NULL WHERE id = ?").bind(approvalId).run();
    await audit(env.DB, "credential.mint-failed", { ...detail, reason, ...(tokenId && { tokenId }) });
    log(env, "error", "broker.mint-failed", { ...detail, reason });
    return refuse("mint-failed", 502);
  };

  /** @type {{ id: string, value: string }} */
  let minted;
  try {
    const response = await fetchImpl(`${CLOUDFLARE_API}/accounts/${env.CLOUDFLARE_ACCOUNT_ID}/tokens`, {
      method: "POST",
      headers: { Authorization: `Bearer ${env.CLOUDFLARE_BROKER_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        name: `Coraxia: ${claims.repository} ${environment} run ${runId}`,
        policies: entry.policies,
        expires_on: expiresAt,
      }),
    });
    const body = /** @type {{ success?: boolean, result?: { id?: string, value?: string } }} */ (await response.json());
    if (!response.ok || !body.success || !body.result?.id || !body.result.value)
      throw new Error(`cloudflare-${response.status}`);
    minted = { id: body.result.id, value: body.result.value };
  } catch (error) {
    return failMint(error instanceof Error && /^cloudflare-\d+$/.test(error.message) ? error.message : "unreachable");
  }

  try {
    await env.DB.prepare(
      "INSERT INTO mints (approval_id, repo, environment, run_id, run_attempt, token_id, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
      .bind(approvalId, claims.repository, environment, runId, runAttempt, minted.id, expiresAt)
      .run();
  } catch {
    let revoked = false;
    try {
      const response = await fetchImpl(
        `${CLOUDFLARE_API}/accounts/${env.CLOUDFLARE_ACCOUNT_ID}/tokens/${encodeURIComponent(minted.id)}`,
        {
          method: "DELETE",
          headers: { Authorization: `Bearer ${env.CLOUDFLARE_BROKER_TOKEN}` },
        },
      );
      revoked = response.ok;
    } catch {}
    return failMint(revoked ? "record-failed-revoked" : "record-failed-not-revoked", minted.id);
  }

  await audit(env.DB, "credential.minted", { ...detail, tokenId: minted.id, approvalId });
  return reply({ token: minted.value, expiresAt }, 200);
}
