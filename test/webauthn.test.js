import { env } from "cloudflare:test";
import { describe, expect, test } from "vitest";
import { registrationOptions, verifyAssertion, verifyRegistration } from "../src/passkeys/webauthn.js";
import { createAuthenticator, FLAGS, toBase64Url } from "./software-authenticator.js";

const RP_ID = "coraxia.oneloneraven.com";
const broker = { RP_ID };
const challenge = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));

const enrol = async (options, challengeValue = challenge) => {
  const authenticator = await createAuthenticator({ rpId: RP_ID, ...options });
  const registered = await verifyRegistration(broker, await authenticator.register(challengeValue), challengeValue);
  return {
    authenticator,
    passkey: {
      credential_id: registered.credentialId,
      public_key: registered.publicKey,
      algorithm: registered.algorithm,
    },
  };
};

describe("registration", () => {
  test("options name the relying party and demand user verification", () => {
    const options = registrationOptions(broker, challenge);
    expect(options.challenge).toBe(challenge);
    expect(options.rp.id).toBe(RP_ID);
    expect(options.authenticatorSelection.userVerification).toBe("required");
    expect(options.pubKeyCredParams.map(param => param.alg)).toEqual([-7, -8]);
  });

  test("a registration round trip stores a key that verifies the next assertion", async () => {
    const { authenticator, passkey } = await enrol();
    expect(passkey.credential_id).toBe(authenticator.credentialId);
    expect(passkey.algorithm).toBe(-7);
    expect(await verifyAssertion(broker, await authenticator.assert(challenge), challenge, passkey)).toEqual({
      signCount: 0,
    });
  });

  test("a registration without UV is refused", async () => {
    const authenticator = await createAuthenticator({ rpId: RP_ID });
    const response = await authenticator.register(challenge, { flags: FLAGS.UP | FLAGS.AT });
    expect(await verifyRegistration(broker, response, challenge)).toBeNull();
  });

  test("a registration over another challenge is refused", async () => {
    const authenticator = await createAuthenticator({ rpId: RP_ID });
    expect(await verifyRegistration(broker, await authenticator.register("other"), challenge)).toBeNull();
  });

  test("a registration from another origin is refused", async () => {
    const authenticator = await createAuthenticator({ rpId: RP_ID, origin: "https://evil.example" });
    expect(await verifyRegistration(broker, await authenticator.register(challenge), challenge)).toBeNull();
  });

  test("garbage is refused without throwing", async () => {
    expect(
      await verifyRegistration(broker, { response: { clientDataJSON: "!", attestationObject: "!" } }, challenge),
    ).toBeNull();
    expect(await verifyRegistration(broker, null, challenge)).toBeNull();
    expect(await verifyAssertion(broker, "nope", challenge, {})).toBeNull();
  });
});

describe("assertions", () => {
  test("a valid ES256 assertion verifies", async () => {
    const { authenticator, passkey } = await enrol();
    expect(await verifyAssertion(broker, await authenticator.assert(challenge), challenge, passkey)).toEqual({
      signCount: 0,
    });
  });

  test("a valid EdDSA assertion verifies", async () => {
    const { authenticator, passkey } = await enrol({ algorithm: -8 });
    expect(passkey.algorithm).toBe(-8);
    expect(await verifyAssertion(broker, await authenticator.assert(challenge), challenge, passkey)).toEqual({
      signCount: 0,
    });
  });

  test("an assertion without UV is refused", async () => {
    const { authenticator, passkey } = await enrol();
    const response = await authenticator.assert(challenge, { flags: FLAGS.UP });
    expect(await verifyAssertion(broker, response, challenge, passkey)).toBeNull();
  });

  test("an assertion without UP is refused", async () => {
    const { authenticator, passkey } = await enrol();
    const response = await authenticator.assert(challenge, { flags: FLAGS.UV });
    expect(await verifyAssertion(broker, response, challenge, passkey)).toBeNull();
  });

  test("an assertion over another challenge is refused", async () => {
    const { authenticator, passkey } = await enrol();
    const response = await authenticator.assert("another-challenge");
    expect(await verifyAssertion(broker, response, challenge, passkey)).toBeNull();
  });

  test("an assertion from another origin is refused", async () => {
    const { authenticator, passkey } = await enrol();
    const response = await authenticator.assert(challenge, { clientOverrides: { origin: "https://evil.example" } });
    expect(await verifyAssertion(broker, response, challenge, passkey)).toBeNull();
  });

  test("a registration type used as an assertion is refused", async () => {
    const { authenticator, passkey } = await enrol();
    const response = await authenticator.assert(challenge, { type: "webauthn.create" });
    expect(await verifyAssertion(broker, response, challenge, passkey)).toBeNull();
  });

  test("an assertion for another relying party is refused", async () => {
    const { authenticator, passkey } = await enrol();
    const response = await authenticator.assert(challenge);
    expect(await verifyAssertion({ RP_ID: "other.example" }, response, challenge, passkey)).toBeNull();
  });

  test("a signature over different client data is refused", async () => {
    const { authenticator, passkey } = await enrol();
    const response = await authenticator.assert(challenge, { signedChallenge: "forged" });
    expect(await verifyAssertion(broker, response, challenge, passkey)).toBeNull();
  });

  test("another passkey's assertion is refused", async () => {
    const { passkey } = await enrol();
    const { authenticator: other } = await enrol();
    expect(await verifyAssertion(broker, await other.assert(challenge), challenge, passkey)).toBeNull();
  });

  test("a backed-up credential is accepted", async () => {
    const { authenticator, passkey } = await enrol();
    const flags = FLAGS.UP | FLAGS.UV | FLAGS.BE | FLAGS.BS;
    expect(await verifyAssertion(broker, await authenticator.assert(challenge, { flags }), challenge, passkey)).toEqual(
      { signCount: 0 },
    );
  });
});

describe("migrations", () => {
  test("the broker's tables exist", async () => {
    const { results } = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_%' ESCAPE '\\' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'd1_%'",
    ).all();
    expect(results.map(row => row.name).sort()).toEqual(["approvals", "audit", "challenges", "mints", "passkeys"]);
  });

  test("an approval is unique per run attempt", async () => {
    const insert = id =>
      env.DB.prepare(
        "INSERT INTO approvals (id, repo, environment, sha, run_id, run_attempt, credential_id, expires_at) VALUES (?, 'o/r', 'production', 'abc', 1, 1, 'c', '2030-01-01T00:00:00Z')",
      )
        .bind(id)
        .run();
    await insert("a");
    await expect(insert("b")).rejects.toThrow();
  });
});
