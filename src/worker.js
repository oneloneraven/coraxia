import { routePasskeys } from "./passkeys/routes.js";

export default {
  /**
   * @param {Request} request
   * @param {import("./passkeys/routes.js").PasskeyEnv & { RELEASE_VERSION?: string }} env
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
    if (pathname === "/passkeys" || pathname.startsWith("/passkeys/")) return routePasskeys(request, env);
    return env.ASSETS.fetch(request);
  },
};
