import { ownerIdentity } from "../lib/access.js";
import { audit } from "../lib/audit.js";
import { log } from "../lib/log.js";
import { inspectRun, parseParams } from "./inspect.js";
import { approvedPage, notFoundPage, refusedPage, reopenLink, runPage, signInAgainPage } from "./render.js";

const ENGAGE_APP = "com.oneloneraven.engage:";
/** @param {string} formAction */
const csp = formAction =>
  `default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`;
const MAX_AGE_SECONDS = 60;
const APPROVAL_LIFETIME_MS = 30 * 60 * 1000;

/**
 * @typedef {{
 *   DB: import("../lib/db.js").Database,
 *   APP_ENV?: string,
 *   ADMIN_ACCESS_CHECK?: string,
 *   ACCESS_TEAM_DOMAIN?: string,
 *   ACCESS_APPROVE_AUD?: string,
 *   OWNER_EMAIL?: string,
 *   ENGAGE_RELEASES_URL?: string,
 *   GITHUB_APP_CLIENT_ID?: string,
 *   GITHUB_APP_PRIVATE_KEY?: string,
 *   GITHUB_API_URL?: string,
 * }} ApproveEnv
 */

/** @param {BodyInit | null} body @param {number} status @param {Record<string, string>} [headers] */
const reply = (body, status, headers = {}) =>
  new Response(body, { status, headers: { "Cache-Control": "no-store", ...headers } });
/** @param {string} html @param {number} [status] @param {string} [formAction] */
const html = (html, status = 200, formAction = "'self'") =>
  reply(html, status, { "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": csp(formAction) });

/**
 * The release in Engage: its website, or its Android app when the link came from there.
 * @param {ApproveEnv} env
 * @param {import("./inspect.js").Params} params
 */
function releaseAddress(env, { release, fromApp }) {
  if (!release || !env.ENGAGE_RELEASES_URL) return null;
  return fromApp ? `${ENGAGE_APP}/releases/${release}` : `${env.ENGAGE_RELEASES_URL}/${release}`;
}

/**
 * @param {Request} request
 * @param {ApproveEnv} env
 * @param {{ fetchImpl?: typeof fetch, nowS?: number }} [options]
 * @returns {Promise<Response>}
 */
export async function routeApprove(request, env, options = {}) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const url = new URL(request.url);
  const posting = request.method === "POST";
  const access = { fetchImpl, nowS: options.nowS };
  const identity = await ownerIdentity(request, env, env.ACCESS_APPROVE_AUD, {
    ...access,
    ...(posting && { maxAgeSeconds: MAX_AGE_SECONDS }),
  });
  if (!identity && posting && (await ownerIdentity(request, env, env.ACCESS_APPROVE_AUD, access))) {
    const parsed = parseParams(new URLSearchParams(await readForm(request.clone())));
    return html(signInAgainPage("params" in parsed ? reopenLink(parsed.params) : "/approve"), 401);
  }
  if (!identity) return reply(null, 403);
  if (env.APP_ENV === "production") log(env, "info", "approve.claims", { claims: identity.claimNames });

  if (url.pathname !== "/approve") return html(notFoundPage(), 404);
  if (request.method === "GET") return showRun(env, url, fetchImpl);
  if (posting) return approve(request, env, url, identity, fetchImpl);
  return reply(null, 405);
}

/** @param {Request} request */
async function readForm(request) {
  try {
    const form = await request.formData();
    const values = new URLSearchParams();
    for (const [name, value] of form) if (typeof value === "string") values.append(name, value);
    return values;
  } catch {
    return new URLSearchParams();
  }
}

/** @param {ApproveEnv} env @param {URL} url @param {typeof fetch} fetchImpl */
async function showRun(env, url, fetchImpl) {
  const parsed = parseParams(url.searchParams);
  if ("error" in parsed) return html(refusedPage(parsed.error), 400);
  const inspected = await inspectRun(env, parsed.params, fetchImpl);
  if (!inspected.ok) return html(refusedPage(inspected.message), inspected.status);
  const address = releaseAddress(env, parsed.params);
  const formAction = address?.startsWith(ENGAGE_APP) ? `'self' ${ENGAGE_APP}` : "'self'";
  return html(runPage(parsed.params, inspected.run, address), 200, formAction);
}

/**
 * @param {Request} request
 * @param {ApproveEnv} env
 * @param {URL} url
 * @param {{ iat: number }} identity
 * @param {typeof fetch} fetchImpl
 */
async function approve(request, env, url, identity, fetchImpl) {
  if (
    request.headers.get("Origin") !== `https://${url.host}` ||
    request.headers.get("Sec-Fetch-Site") !== "same-origin"
  ) {
    return reply(null, 403);
  }
  const type = request.headers.get("Content-Type") ?? "";
  if (!type.startsWith("application/x-www-form-urlencoded") && !type.startsWith("multipart/form-data")) {
    return html(refusedPage("That wasn't a form."), 400);
  }
  const parsed = parseParams(await readForm(request), { withSha: true });
  if ("error" in parsed) return html(refusedPage(parsed.error), 400);
  const { params } = parsed;
  const detail = {
    repo: params.repo,
    environment: params.environment,
    runId: params.runId,
    runAttempt: params.runAttempt,
  };

  const inspected = await inspectRun(env, params, fetchImpl);
  if (!inspected.ok) {
    await audit(env.DB, "approval.refused", { ...detail, reason: inspected.reason });
    return html(refusedPage(inspected.message), inspected.status);
  }
  if (inspected.run.sha !== params.sha) {
    await audit(env.DB, "approval.refused", { ...detail, reason: "sha-changed" });
    return html(refusedPage("The commit changed since you opened the page: open it again.", reopenLink(params)), 409);
  }

  const now = Date.now();
  const { meta } = await env.DB.prepare(
    "INSERT INTO approvals (id, repo, environment, sha, run_id, run_attempt, access_iat, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (repo, environment, run_id, run_attempt) DO NOTHING",
  )
    .bind(
      crypto.randomUUID(),
      params.repo,
      params.environment,
      inspected.run.sha,
      params.runId,
      params.runAttempt,
      identity.iat,
      new Date(now + APPROVAL_LIFETIME_MS).toISOString(),
    )
    .run();

  if (meta.changes === 0) {
    const existing = await env.DB.prepare(
      "SELECT expires_at, spent_at FROM approvals WHERE repo = ? AND environment = ? AND run_id = ? AND run_attempt = ?",
    )
      .bind(params.repo, params.environment, params.runId, params.runAttempt)
      .first();
    const usable = existing && existing.spent_at === null && String(existing.expires_at) > new Date(now).toISOString();
    await audit(env.DB, usable ? "approval.repeated" : "approval.refused", {
      ...detail,
      ...(usable ? {} : { reason: "attempt-used" }),
    });
    if (!usable) {
      return html(
        refusedPage("This attempt's approval is already used or has expired: re-run the job to start a new attempt."),
        409,
      );
    }
  } else {
    await audit(env.DB, "approval.created", detail);
  }

  const address = releaseAddress(env, params);
  if (address) return reply(null, 303, { Location: address });
  return html(approvedPage(params.repo));
}
