import { handleDeployCredentials } from "./broker/credentials.js";
import { routeApprove } from "./approve/routes.js";

export default {
  /**
   * @param {Request} request
   * @param {import("./approve/routes.js").ApproveEnv & import("./broker/credentials.js").CredentialsEnv & { ASSETS: { fetch: (request: Request) => Promise<Response> }, APP_ENV: string, RELEASE_VERSION?: string }} env
   * @returns {Promise<Response>}
   */
  async fetch(request, env) {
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
    return env.ASSETS.fetch(request);
  },
};
