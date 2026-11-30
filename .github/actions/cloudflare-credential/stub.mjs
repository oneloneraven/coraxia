// A stand-in for GitHub's identity-token service and Coraxia's credential endpoint, for the action's test workflow.
import { createServer } from "node:http";

const OIDC = "stub-identity-token";
const CREDENTIAL = "stub-credential-value-0123456789";

const send = (response, status, body, type = "application/json") => {
  response.writeHead(status, { "Content-Type": type });
  response.end(body);
};

createServer((request, response) => {
  const url = new URL(request.url, "http://localhost");
  if (url.pathname === "/oidc") {
    const ok =
      request.headers.authorization === "Bearer stub-request-token" && url.searchParams.get("audience") === "coraxia";
    return ok ? send(response, 200, JSON.stringify({ value: OIDC })) : send(response, 400, "{}");
  }
  if (request.headers.authorization !== `Bearer ${OIDC}`) return send(response, 401, "{}");
  if (request.method === "DELETE") {
    if (url.pathname === "/issue/stub-token-id") return send(response, 204, "");
    if (url.pathname === "/issue/revoked-token-id") return send(response, 404, "{}");
    return send(response, 500, "{}");
  }
  if (request.method !== "POST") return send(response, 401, "{}");
  switch (url.pathname) {
    case "/refuse":
      return send(response, 403, JSON.stringify({ error: "no approval found for this run: approve it in Engage" }));
    case "/issue":
      return send(
        response,
        200,
        JSON.stringify({ token: CREDENTIAL, tokenId: "stub-token-id", expiresAt: "2030-01-01T00:00:00Z" }),
      );
    case "/leak":
      return send(response, 500, `internal error holding ${CREDENTIAL}`, "text/plain");
    case "/newline":
      return send(response, 200, JSON.stringify({ token: `${CREDENTIAL}\nINJECTED=1` }));
    case "/empty":
      return send(response, 200, JSON.stringify({ expiresAt: "2030-01-01T00:00:00Z" }));
    default:
      return send(response, 404, "{}");
  }
}).listen(8787, "127.0.0.1");
