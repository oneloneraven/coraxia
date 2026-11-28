import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { clearAccessKeyCache, ownerIdentity, serviceIdentity, verifyAccessJwt } from "../src/lib/access.js";

const TEAM = "example.cloudflareaccess.com";
const AUD = "test-audience";
const NOW = 1_800_000_000;
const IDENTITY = { email: "owner@example.test", iat: NOW - 10, exp: NOW + 300 };

/** @type {CryptoKeyPair} */
let keys;
/** @type {JsonWebKey} */
let publicJwk;

/** @param {object} value */
const b64url = value =>
  btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(value))))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

/**
 * @param {object} [claims]
 * @param {string} [kid]
 * @param {string} [alg]
 */
async function sign(claims = {}, kid = "k1", alg = "RS256") {
  const header = b64url({ alg, kid });
  const payload = b64url({
    aud: [AUD],
    iss: `https://${TEAM}`,
    iat: NOW - 10,
    exp: NOW + 300,
    email: "owner@example.test",
    ...claims,
  });
  const signature = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", keys.privateKey, new TextEncoder().encode(`${header}.${payload}`)),
  );
  const sig = btoa(String.fromCharCode(...signature))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  return `${header}.${payload}.${sig}`;
}

const certs = () => vi.fn(async () => Response.json({ keys: [{ ...publicJwk, kid: "k1", alg: "RS256", use: "sig" }] }));

beforeAll(async () => {
  keys = /** @type {CryptoKeyPair} */ (
    await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    )
  );
  publicJwk = /** @type {JsonWebKey} */ (await crypto.subtle.exportKey("jwk", keys.publicKey));
});

beforeEach(clearAccessKeyCache);

describe("verifyAccessJwt", () => {
  const verify = async (/** @type {string} */ token, fetchImpl = certs()) =>
    verifyAccessJwt(token, { teamDomain: TEAM, aud: AUD, fetchImpl, nowS: NOW });

  it("returns the email for a valid token", async () => {
    expect(await verify(await sign())).toMatchObject(IDENTITY);
  });

  it("refuses the wrong audience", async () => {
    expect(await verify(await sign({ aud: ["someone-else"] }))).toBeNull();
  });

  it("refuses the wrong issuer", async () => {
    expect(await verify(await sign({ iss: "https://evil.cloudflareaccess.com" }))).toBeNull();
  });

  it("refuses a token expired by 61 seconds", async () => {
    expect(await verify(await sign({ exp: NOW - 61 }))).toBeNull();
  });

  it("refuses a token that isn't valid yet, beyond the clock skew", async () => {
    expect(await verify(await sign({ nbf: NOW + 61 }))).toBeNull();
    expect(await verify(await sign({ nbf: NOW + 59 }))).toMatchObject(IDENTITY);
  });

  it("accepts an audience given as a string and refuses one that doesn't include it", async () => {
    expect(await verify(await sign({ aud: AUD }))).toMatchObject(IDENTITY);
    expect(await verify(await sign({ aud: "someone-else" }))).toBeNull();
  });

  it("refuses an algorithm other than RS256, whatever the signature", async () => {
    expect(await verify(await sign({}, "k1", "HS256"))).toBeNull();
    expect(await verify(await sign({}, "k1", "none"))).toBeNull();
  });

  it("a fresh token is accepted", async () => {
    const options = { teamDomain: TEAM, aud: AUD, fetchImpl: certs(), nowS: NOW, maxAgeSeconds: 60 };
    expect(await verifyAccessJwt(await sign({ iat: NOW - 30 }), options)).toMatchObject({ iat: NOW - 30 });
    expect(await verifyAccessJwt(await sign({ iat: NOW - 60 }), options)).toMatchObject({ iat: NOW - 60 });
  });

  it("a token older than the maximum age is refused", async () => {
    const options = { teamDomain: TEAM, aud: AUD, fetchImpl: certs(), nowS: NOW, maxAgeSeconds: 60 };
    expect(await verifyAccessJwt(await sign({ iat: NOW - 61 }), options)).toBeNull();
  });

  it("without a maximum age an old token is accepted until it expires", async () => {
    expect(await verify(await sign({ iat: NOW - 86_400 }))).toMatchObject({ iat: NOW - 86_400 });
  });

  it("a token with no issue time is refused", async () => {
    expect(await verify(await sign({ iat: undefined }))).toBeNull();
  });

  it("a token issued in the future is refused", async () => {
    expect(await verify(await sign({ iat: NOW + 61 }))).toBeNull();
  });

  it("refuses a token with no email", async () => {
    expect(await verify(await sign({ email: undefined }))).toBeNull();
  });

  it("refuses a tampered payload", async () => {
    const [header, , signature] = (await sign()).split(".");
    const forged = b64url({
      aud: [AUD],
      iss: `https://${TEAM}`,
      iat: NOW - 10,
      exp: NOW + 300,
      email: "attacker@example.test",
    });
    expect(await verify(`${header}.${forged}.${signature}`)).toBeNull();
  });

  it("refetches the keys once for an unknown kid, then refuses", async () => {
    const fetchImpl = certs();
    await verify(await sign(), fetchImpl);
    expect(await verify(await sign({}, "k2"), fetchImpl)).toBeNull();
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });
});

describe("ownerIdentity", () => {
  const request = (/** @type {string} */ token) =>
    new Request("https://admin.example.test/", { headers: { "Cf-Access-Jwt-Assertion": token } });

  it("refuses everything when no audience is given, even a valid token", async () => {
    const env = { APP_ENV: "production", ACCESS_TEAM_DOMAIN: TEAM };
    expect(await ownerIdentity(request(await sign()), env, "", { fetchImpl: certs(), nowS: NOW })).toBeNull();
  });

  const owned = { APP_ENV: "production", ACCESS_TEAM_DOMAIN: TEAM, OWNER_EMAIL: "Owner@Example.test" };

  it("accepts a valid token for the owner, matching the email case-insensitively", async () => {
    expect(await ownerIdentity(request(await sign()), owned, AUD, { fetchImpl: certs(), nowS: NOW })).toMatchObject(
      IDENTITY,
    );
  });

  it("refuses a valid token for another application's audience", async () => {
    const token = await sign({ aud: ["another-app"] });
    expect(await ownerIdentity(request(token), owned, AUD, { fetchImpl: certs(), nowS: NOW })).toBeNull();
  });

  it("passes the maximum age through to the owner check", async () => {
    const token = await sign({ iat: NOW - 120 });
    expect(
      await ownerIdentity(request(token), owned, AUD, { fetchImpl: certs(), nowS: NOW, maxAgeSeconds: 60 }),
    ).toBeNull();
    expect(await ownerIdentity(request(token), owned, AUD, { fetchImpl: certs(), nowS: NOW })).toMatchObject({
      iat: NOW - 120,
    });
  });

  it("refuses a valid token for anyone other than the owner", async () => {
    const token = await sign({ email: "someone@example.test" });
    expect(await ownerIdentity(request(token), owned, AUD, { fetchImpl: certs(), nowS: NOW })).toBeNull();
  });

  it("refuses even the owner when the owner email isn't configured", async () => {
    const env = { ...owned, OWNER_EMAIL: "" };
    expect(await ownerIdentity(request(await sign()), env, AUD, { fetchImpl: certs(), nowS: NOW })).toBeNull();
  });

  it("refuses a request with no token", async () => {
    const env = { APP_ENV: "production", ACCESS_TEAM_DOMAIN: TEAM, ACCESS_PASSKEYS_AUD: AUD };
    expect(await ownerIdentity(new Request("https://admin.example.test/"), env, AUD)).toBeNull();
  });

  it("only skips the check in e2e and local development", async () => {
    const off = { ADMIN_ACCESS_CHECK: "off", ACCESS_TEAM_DOMAIN: "", ACCESS_PASSKEYS_AUD: "" };
    const bare = new Request("https://localhost/");
    expect(await ownerIdentity(bare, { ...off, APP_ENV: "e2e" }, undefined)).toMatchObject({ email: "dev@localhost" });
    expect(await ownerIdentity(bare, { ...off, APP_ENV: "development" }, undefined)).toMatchObject({
      email: "dev@localhost",
    });
    expect(await ownerIdentity(bare, { ...off, APP_ENV: "production" }, undefined)).toBeNull();
    expect(await ownerIdentity(bare, { ...off, APP_ENV: "preview" }, undefined)).toBeNull();
  });
});

describe("serviceIdentity", () => {
  const CLIENT = "engage-client.access";
  const AUDIENCE = "results-audience";
  const target = { aud: AUDIENCE, clientId: CLIENT };
  const env = { ACCESS_TEAM_DOMAIN: TEAM };
  const options = () => ({ fetchImpl: certs(), nowS: NOW });
  const request = token =>
    new Request("https://api.example.test/v1/approvals", { headers: { "Cf-Access-Jwt-Assertion": token } });
  const serviceToken = (claims = {}) =>
    sign({ aud: [AUDIENCE], email: undefined, common_name: CLIENT, type: "app", ...claims });

  it("a service token for the application is accepted", async () => {
    expect(await serviceIdentity(request(await serviceToken()), env, target, options())).toEqual({ clientId: CLIENT });
  });

  it("the owner's JWT is refused", async () => {
    expect(await serviceIdentity(request(await sign({ aud: [AUDIENCE] })), env, target, options())).toBeNull();
  });

  it("a token carrying an email is refused even with the client's common name", async () => {
    const token = await serviceToken({ email: "owner@example.test" });
    expect(await serviceIdentity(request(token), env, target, options())).toBeNull();
  });

  it("another audience or another client is refused", async () => {
    expect(await serviceIdentity(request(await serviceToken({ aud: [AUD] })), env, target, options())).toBeNull();
    expect(
      await serviceIdentity(
        request(await serviceToken({ common_name: "someone-else.access" })),
        env,
        target,
        options(),
      ),
    ).toBeNull();
  });

  it("anything missing from the configuration refuses everything", async () => {
    const token = await serviceToken();
    for (const [environment, wanted] of [
      [env, { aud: "", clientId: CLIENT }],
      [env, { aud: AUDIENCE, clientId: "" }],
      [{}, target],
    ]) {
      expect(await serviceIdentity(request(token), environment, wanted, options())).toBeNull();
    }
  });

  it("no token or an expired one is refused", async () => {
    expect(await serviceIdentity(new Request("https://api.example.test/v1/approvals"), env, target)).toBeNull();
    expect(await serviceIdentity(request(await serviceToken({ exp: NOW - 61 })), env, target, options())).toBeNull();
  });

  it("never skips the check, even in e2e", async () => {
    const bypass = { ...env, APP_ENV: "e2e", ADMIN_ACCESS_CHECK: "off" };
    expect(await serviceIdentity(new Request("https://localhost/v1/approvals"), bypass, target)).toBeNull();
  });
});
