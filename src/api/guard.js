import { serviceIdentity } from "../lib/access.js";

const headers = { "Cache-Control": "no-store" };

/** @param {unknown} body @param {number} status */
export const reply = (body, status = 200) => Response.json(body, { status, headers });
/** @param {string} error @param {number} status */
export const refuse = (error, status) => reply({ error }, status);

/**
 * Lets only one Access service token through to a read API: 503 until the application is configured, then 405 for
 * anything but GET and 403 for any other caller.
 * @param {Request} request
 * @param {{ ACCESS_TEAM_DOMAIN?: string }} env
 * @param {{ aud?: string, clientId?: string }} target
 * @param {{ fetchImpl?: typeof fetch, nowS?: number }} [options]
 * @returns {Promise<Response | null>} a refusal, or null to carry on
 */
export async function guard(request, env, target, options) {
  if (!env.ACCESS_TEAM_DOMAIN || !target.aud || !target.clientId) return refuse("not-configured", 503);
  if (!(await serviceIdentity(request, env, target, options))) return refuse("Forbidden", 403);
  if (request.method !== "GET") return reply(null, 405);
  return null;
}
