import { routeApprovals } from "./api/approvals.js";
import { routeMints } from "./api/mints.js";
import { handleDeployCredentials } from "./broker/credentials.js";
import { routeApprove } from "./approve/routes.js";
import { handleRevokeCredential, sweepExpiredMints } from "./broker/revoke.js";
import { withErrorBoundary } from "./lib/log.js";

/**
 * @typedef {import("./approve/routes.js").ApproveEnv & import("./broker/credentials.js").CredentialsEnv & import("./api/approvals.js").ApprovalsEnv & import("./api/mints.js").MintsEnv & import("./lib/log.js").LogEnv & { ASSETS: { fetch: (request: Request) => Promise<Response> }, APP_ENV: string, RELEASE_VERSION?: string }} Env
 */

/** @param {URL} url */
export function routeOf({ pathname }) {
  if (["/api/health", "/approve", "/v1/deploy-credentials", "/v1/approvals", "/v1/mints"].includes(pathname))
    return pathname;
  if (pathname.startsWith("/approve/")) return "/approve/:param";
  if (pathname.startsWith("/v1/deploy-credentials/")) return "/v1/deploy-credentials/:param";
  return "other";
}

/**
 * @param {Request} request
 * @param {Env} env
 * @returns {Promise<Response>}
 */
async function handle(request, env) {
  const { pathname } = new URL(request.url);
  if (pathname === "/api/health") {
    return Response.json(
      { ok: true, environment: env.APP_ENV, version: env.RELEASE_VERSION ?? "unreleased" },
      { headers: { "Cache-Control": "no-store" } },
    );
  }
  if (pathname === "/approve" || pathname.startsWith("/approve/")) return routeApprove(request, env);
  if (pathname === "/v1/deploy-credentials") {
    if (request.method !== "POST")
      return new Response(null, { status: 405, headers: { Allow: "POST", "Cache-Control": "no-store" } });
    return handleDeployCredentials(request, env);
  }
  if (pathname.startsWith("/v1/deploy-credentials/")) {
    if (request.method !== "DELETE")
      return new Response(null, { status: 405, headers: { Allow: "DELETE", "Cache-Control": "no-store" } });
    return handleRevokeCredential(request, env, pathname.slice("/v1/deploy-credentials/".length));
  }
  if (pathname === "/v1/approvals") return routeApprovals(request, env);
  if (pathname === "/v1/mints") return routeMints(request, env);
  return env.ASSETS.fetch(request);
}

export default {
  fetch: withErrorBoundary(handle, routeOf),

  /**
   * @param {unknown} _controller
   * @param {import("./broker/credentials.js").CredentialsEnv} env
   * @param {{ waitUntil: (promise: Promise<unknown>) => void }} ctx
   */
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(sweepExpiredMints(env));
  },
};
