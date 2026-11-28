import { env as testEnv } from "cloudflare:test";
import { beforeEach, describe, expect, test } from "vitest";
import { routePasskeys } from "../src/passkeys/routes.js";
import { createAuthenticator } from "./software-authenticator.js";

const RP_ID = "coraxia.oneloneraven.com";
const CODE = "correct-horse-battery-staple";
const page = "<!doctype html><title>Passkeys</title>";

const env = {
  DB: testEnv.DB,
  APP_ENV: "e2e",
  ADMIN_ACCESS_CHECK: "off",
  RP_ID,
  PASSKEY_REGISTRATION_CODE: CODE,
  ASSETS: { fetch: async () => new Response(page, { headers: { "Content-Type": "text/html" } }) },
};

const call = (method, path, body, environment = env) =>
  routePasskeys(
    new Request(`https://${RP_ID}${path}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : {},
      body: body ? JSON.stringify(body) : undefined,
    }),
    environment,
  );

const rows = async table => (await env.DB.prepare(`SELECT * FROM ${table}`).all()).results;

beforeEach(async () => {
  for (const table of ["passkeys", "challenges", "audit"]) await env.DB.prepare(`DELETE FROM ${table}`).run();
});

const seed = async (authenticator, label = "seeded") => {
  await env.DB.prepare("INSERT INTO passkeys (credential_id, public_key, algorithm, label) VALUES (?, ?, ?, ?)")
    .bind(authenticator.credentialId, authenticator.publicKey, authenticator.algorithm, label)
    .run();
  return authenticator;
};

const options = async body => (await call("POST", "/passkeys/options", body)).json();

const registerFirst = async (authenticator, { code = CODE } = {}) => {
  const { challengeId } = await options({ purpose: "register", code });
  return call("POST", "/passkeys", {
    challengeId,
    label: "Laptop",
    response: await authenticator.register(challengeId),
  });
};

const sameAuthenticator = () => createAuthenticator({ rpId: RP_ID });

describe("access", () => {
  test("the owner's identity is required", async () => {
    const locked = { ...env, APP_ENV: "production", ADMIN_ACCESS_CHECK: undefined };
    for (const [method, path] of [
      ["GET", "/passkeys"],
      ["GET", "/passkeys/list"],
      ["POST", "/passkeys/options"],
      ["POST", "/passkeys"],
      ["POST", "/passkeys/abc/remove"],
    ]) {
      const response = await call(method, path, method === "POST" ? {} : undefined, locked);
      expect(response.status).toBe(403);
      expect(await response.text()).toBe("");
      expect(response.headers.get("Cache-Control")).toBe("no-store");
    }
  });

  test("the page carries the security headers", async () => {
    const response = await call("GET", "/passkeys");
    expect(response.status).toBe(200);
    expect(await response.text()).toBe(page);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("Content-Security-Policy")).toBe(
      "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    );
  });
});

describe("the first passkey", () => {
  test("the first passkey registers with the code", async () => {
    const authenticator = await sameAuthenticator();
    const response = await registerFirst(authenticator);
    expect(response.status).toBe(201);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    const [stored] = await rows("passkeys");
    expect(stored).toMatchObject({ credential_id: authenticator.credentialId, label: "Laptop", algorithm: -7 });
    const listed = await (await call("GET", "/passkeys/list")).json();
    expect(listed.passkeys).toEqual([
      { id: authenticator.credentialId, label: "Laptop", createdAt: stored.created_at, lastUsedAt: null },
    ]);
  });

  test("a wrong code is refused and audited", async () => {
    const response = await call("POST", "/passkeys/options", { purpose: "register", code: "wrong-code-value" });
    expect(response.status).toBe(403);
    expect(await rows("challenges")).toEqual([]);
    const audit = await rows("audit");
    expect(audit).toHaveLength(1);
    expect(audit[0].action).toBe("passkey.register.refused");
    expect(JSON.stringify(audit)).not.toContain("wrong-code-value");
    expect(JSON.stringify(audit)).not.toContain(CODE);
  });

  test("a missing registration code in the environment refuses everything", async () => {
    const response = await call(
      "POST",
      "/passkeys/options",
      { purpose: "register", code: "" },
      { ...env, PASSKEY_REGISTRATION_CODE: "" },
    );
    expect(response.status).toBe(403);
  });

  test("with a passkey present the code alone registers nothing", async () => {
    await seed(await sameAuthenticator());
    const response = await call("POST", "/passkeys/options", { purpose: "register", code: CODE });
    expect(response.status).toBe(403);
    expect((await rows("passkeys")).length).toBe(1);
    expect((await rows("audit"))[0].action).toBe("passkey.register.refused");
  });

  test("two first registrations at once register one", async () => {
    const [first, second] = [await sameAuthenticator(), await sameAuthenticator()];
    const challenges = [
      await options({ purpose: "register", code: CODE }),
      await options({ purpose: "register", code: CODE }),
    ];
    const responses = await Promise.all(
      [first, second].map(async (authenticator, index) =>
        call("POST", "/passkeys", {
          challengeId: challenges[index].challengeId,
          label: `Key ${index}`,
          response: await authenticator.register(challenges[index].challengeId),
        }),
      ),
    );
    expect(responses.map(response => response.status).sort()).toEqual([201, 403]);
    expect((await rows("passkeys")).length).toBe(1);
  });

  test("a registration that doesn't verify stores nothing and is audited", async () => {
    const authenticator = await sameAuthenticator();
    const { challengeId } = await options({ purpose: "register", code: CODE });
    const response = await call("POST", "/passkeys", {
      challengeId,
      label: "Laptop",
      response: await authenticator.register("some-other-challenge"),
    });
    expect(response.status).toBe(400);
    expect(await rows("passkeys")).toEqual([]);
    expect((await rows("audit")).map(row => row.action)).toContain("passkey.register.failed");
  });

  test("a label is required and kept short", async () => {
    const authenticator = await sameAuthenticator();
    const { challengeId } = await options({ purpose: "register", code: CODE });
    const response = await call("POST", "/passkeys", {
      challengeId,
      label: "x".repeat(81),
      response: await authenticator.register(challengeId),
    });
    expect(response.status).toBe(400);
    expect(await rows("passkeys")).toEqual([]);
  });
});

describe("challenges", () => {
  test("a challenge expires after five minutes", async () => {
    const authenticator = await sameAuthenticator();
    const { challengeId } = await options({ purpose: "register", code: CODE });
    await env.DB.prepare("UPDATE challenges SET expires_at = ? WHERE id = ?")
      .bind(new Date(Date.now() - 1000).toISOString(), challengeId)
      .run();
    const response = await call("POST", "/passkeys", {
      challengeId,
      label: "Laptop",
      response: await authenticator.register(challengeId),
    });
    expect(response.status).toBe(400);
    expect(await rows("passkeys")).toEqual([]);
  });

  test("a challenge is issued for five minutes", async () => {
    const before = Date.now();
    const { challengeId } = await options({ purpose: "register", code: CODE });
    const [stored] = await rows("challenges");
    expect(stored.id).toBe(challengeId);
    expect(stored.purpose).toBe("register");
    const lifetime = Date.parse(stored.expires_at) - before;
    expect(lifetime).toBeGreaterThan(5 * 60 * 1000 - 5000);
    expect(lifetime).toBeLessThanOrEqual(5 * 60 * 1000 + 5000);
  });

  test("a reused challenge is refused", async () => {
    const first = await sameAuthenticator();
    const { challengeId } = await options({ purpose: "register", code: CODE });
    const body = async authenticator => ({
      challengeId,
      label: "Laptop",
      response: await authenticator.register(challengeId),
    });
    expect((await call("POST", "/passkeys", await body(first))).status).toBe(201);
    await env.DB.prepare("DELETE FROM passkeys").run();
    expect((await call("POST", "/passkeys", await body(first))).status).toBe(400);
    expect(await rows("passkeys")).toEqual([]);
  });

  test("a challenge of the wrong purpose is refused", async () => {
    const existing = await seed(await sameAuthenticator());
    const other = await sameAuthenticator();
    const { challengeId } = await options({ purpose: "remove-passkey", credentialId: existing.credentialId });
    const response = await call("POST", "/passkeys", {
      challengeId,
      label: "Backup",
      response: await other.register(challengeId),
      assertion: await existing.assert(challengeId),
    });
    expect(response.status).toBe(400);
    expect((await rows("passkeys")).length).toBe(1);
  });
});

describe("more passkeys", () => {
  test("a second passkey needs an assertion from the first", async () => {
    const first = await seed(await sameAuthenticator());
    const second = await sameAuthenticator();
    const { challengeId, options: issued } = await options({ purpose: "add-passkey" });
    expect(issued.allowCredentials.map(credential => credential.id)).toEqual([first.credentialId]);

    const without = await call("POST", "/passkeys", {
      challengeId,
      label: "Backup",
      response: await second.register(challengeId),
    });
    expect(without.status).toBe(400);
    expect((await rows("passkeys")).length).toBe(1);

    const again = await options({ purpose: "add-passkey" });
    const added = await call("POST", "/passkeys", {
      challengeId: again.challengeId,
      label: "Backup",
      response: await second.register(again.challengeId),
      assertion: await first.assert(again.challengeId),
    });
    expect(added.status).toBe(201);
    expect((await rows("passkeys")).length).toBe(2);
    expect((await rows("passkeys")).find(row => row.credential_id === first.credentialId).last_used_at).not.toBeNull();
  });

  test("an add with a stranger's assertion is refused", async () => {
    await seed(await sameAuthenticator());
    const stranger = await sameAuthenticator();
    const { challengeId } = await options({ purpose: "add-passkey" });
    const response = await call("POST", "/passkeys", {
      challengeId,
      label: "Backup",
      response: await stranger.register(challengeId),
      assertion: await stranger.assert(challengeId),
    });
    expect(response.status).toBe(400);
    expect((await rows("passkeys")).length).toBe(1);
  });

  test("a passkey is removed with an assertion from a different one", async () => {
    const first = await seed(await sameAuthenticator());
    const second = await seed(await sameAuthenticator(), "second");
    const { challengeId, options: issued } = await options({
      purpose: "remove-passkey",
      credentialId: first.credentialId,
    });
    expect(issued.allowCredentials.map(credential => credential.id)).toEqual([second.credentialId]);
    const response = await call("POST", `/passkeys/${first.credentialId}/remove`, {
      challengeId,
      response: await second.assert(challengeId),
    });
    expect(response.status).toBe(200);
    expect((await rows("passkeys")).map(row => row.credential_id)).toEqual([second.credentialId]);
  });

  test("a passkey can't approve its own removal", async () => {
    const first = await seed(await sameAuthenticator());
    await seed(await sameAuthenticator(), "second");
    const { challengeId } = await options({ purpose: "remove-passkey", credentialId: first.credentialId });
    const response = await call("POST", `/passkeys/${first.credentialId}/remove`, {
      challengeId,
      response: await first.assert(challengeId),
    });
    expect(response.status).toBe(400);
    expect((await rows("passkeys")).length).toBe(2);
  });

  test("a removal challenge only works for the passkey it was issued for", async () => {
    const first = await seed(await sameAuthenticator());
    const second = await seed(await sameAuthenticator(), "second");
    const third = await seed(await sameAuthenticator(), "third");
    const { challengeId } = await options({ purpose: "remove-passkey", credentialId: first.credentialId });
    const response = await call("POST", `/passkeys/${third.credentialId}/remove`, {
      challengeId,
      response: await second.assert(challengeId),
    });
    expect(response.status).toBe(400);
    expect((await rows("passkeys")).length).toBe(3);
  });

  test("the last passkey can't be removed", async () => {
    const only = await seed(await sameAuthenticator());
    const response = await call("POST", "/passkeys/options", {
      purpose: "remove-passkey",
      credentialId: only.credentialId,
    });
    expect(response.status).toBe(403);
    expect((await rows("passkeys")).length).toBe(1);
    expect((await rows("audit"))[0].action).toBe("passkey.remove.refused");
  });

  test("the last passkey survives two removals at once", async () => {
    const first = await seed(await sameAuthenticator());
    const second = await seed(await sameAuthenticator(), "second");
    const removeFirst = await options({ purpose: "remove-passkey", credentialId: first.credentialId });
    const removeSecond = await options({ purpose: "remove-passkey", credentialId: second.credentialId });
    const responses = await Promise.all([
      call("POST", `/passkeys/${first.credentialId}/remove`, {
        challengeId: removeFirst.challengeId,
        response: await second.assert(removeFirst.challengeId),
      }),
      call("POST", `/passkeys/${second.credentialId}/remove`, {
        challengeId: removeSecond.challengeId,
        response: await first.assert(removeSecond.challengeId),
      }),
    ]);
    const statuses = responses.map(response => response.status).sort();
    expect(statuses[0]).toBe(200);
    expect(statuses[1]).toBeGreaterThanOrEqual(400);
    expect((await rows("passkeys")).length).toBe(1);
  });

  test("outcomes are audited without keys or raw responses", async () => {
    const first = await seed(await sameAuthenticator());
    const second = await sameAuthenticator();
    const { challengeId } = await options({ purpose: "add-passkey" });
    await call("POST", "/passkeys", {
      challengeId,
      label: "Backup",
      response: await second.register(challengeId),
      assertion: await first.assert(challengeId),
    });
    const audit = JSON.stringify(await rows("audit"));
    expect(audit).toContain("passkey.add");
    for (const secret of [second.publicKey, first.publicKey, challengeId, "clientDataJSON", "dev@localhost"]) {
      expect(audit).not.toContain(secret);
    }
  });
});

describe("bad input", () => {
  test("an unknown purpose, bad JSON and unknown paths are refused", async () => {
    expect((await call("POST", "/passkeys/options", { purpose: "approve" })).status).toBe(400);
    const badJson = await routePasskeys(
      new Request(`https://${RP_ID}/passkeys/options`, { method: "POST", body: "{" }),
      env,
    );
    expect(badJson.status).toBe(400);
    expect((await call("GET", "/passkeys/nope")).status).toBe(404);
    expect((await call("DELETE", "/passkeys")).status).toBe(405);
  });
});
