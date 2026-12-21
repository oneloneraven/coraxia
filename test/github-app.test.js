import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { appJwt, clearInstallationToken, GithubUnavailable, installationToken } from "../src/github/app.js";
import { appPrivateKey } from "./support.js";

const pem = await appPrivateKey();
const ENV = { GITHUB_APP_CLIENT_ID: "123", GITHUB_APP_PRIVATE_KEY: pem };

beforeEach(() => clearInstallationToken());
afterEach(() => vi.useRealTimers());

test("appJwt signs a token with the App's client ID", async () => {
  const jwt = await appJwt("98765", pem, 1_800_000_000);
  const [header, claims] = jwt.split(".");
  const decode = part => JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/")));
  expect(decode(header)).toEqual({ alg: "RS256", typ: "JWT" });
  expect(decode(claims)).toEqual({ iss: "98765", iat: 1_800_000_000 - 60, exp: 1_800_000_000 + 540 });
});

const stub = expiresAt => {
  const calls = [];
  const fetchImpl = async (input, init) => {
    const url = String(input);
    calls.push(`${init?.method ?? "GET"} ${url}`);
    if (url.endsWith("/installation")) return Response.json({ id: 42 });
    return Response.json({ token: `token-${calls.length}`, expires_at: expiresAt }, { status: 201 });
  };
  return { calls, fetchImpl };
};

test("the installation is resolved for the repository's owner", async () => {
  const { calls, fetchImpl } = stub(new Date(Date.now() + 3_600_000).toISOString());
  await installationToken(ENV, "oneloneraven", fetchImpl);
  expect(calls).toEqual([
    "GET https://api.github.com/orgs/oneloneraven/installation",
    "POST https://api.github.com/app/installations/42/access_tokens",
  ]);
});

test("the token is cached per owner until five minutes before it expires", async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  const start = Date.now();
  const { calls, fetchImpl } = stub(new Date(start + 60 * 60 * 1000).toISOString());
  const first = await installationToken(ENV, "oneloneraven", fetchImpl);
  vi.setSystemTime(start + 54 * 60 * 1000);
  expect(await installationToken(ENV, "oneloneraven", fetchImpl)).toBe(first);
  expect(calls).toHaveLength(2);
  await installationToken(ENV, "other-owner", fetchImpl);
  expect(calls).toHaveLength(4);
  vi.setSystemTime(start + 55 * 60 * 1000 + 1);
  expect(await installationToken(ENV, "oneloneraven", fetchImpl)).not.toBe(first);
});

test("an unconfigured App or an odd owner throws GithubUnavailable without calling GitHub", async () => {
  const fetchImpl = vi.fn();
  for (const [env, owner] of [
    [{}, "oneloneraven"],
    [{ ...ENV, GITHUB_APP_CLIENT_ID: "" }, "oneloneraven"],
    [{ ...ENV, GITHUB_APP_PRIVATE_KEY: "" }, "oneloneraven"],
    [ENV, ""],
    [ENV, "../evil"],
  ]) {
    await expect(installationToken(env, owner, fetchImpl)).rejects.toBeInstanceOf(GithubUnavailable);
  }
  expect(fetchImpl).not.toHaveBeenCalled();
});

test("a refusal by GitHub throws GithubUnavailable", async () => {
  await expect(
    installationToken(ENV, "oneloneraven", async () => new Response("no", { status: 404 })),
  ).rejects.toBeInstanceOf(GithubUnavailable);
});

test("the API base can be pointed elsewhere for end-to-end tests", async () => {
  const { calls, fetchImpl } = stub(new Date(Date.now() + 3_600_000).toISOString());
  await installationToken({ ...ENV, GITHUB_API_URL: "http://localhost:9" }, "oneloneraven", fetchImpl);
  expect(calls[0]).toBe("GET http://localhost:9/orgs/oneloneraven/installation");
});
