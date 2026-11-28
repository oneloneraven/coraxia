import { audit } from "../lib/audit.js";
import { ownerIdentity } from "../lib/access.js";
import { consumeChallenge, issueChallenge } from "./challenges.js";
import { assertionOptions, registrationOptions, verifyAssertion, verifyRegistration } from "./webauthn.js";

const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const MAX_LABEL = 80;
const CREDENTIAL_ID = /^[A-Za-z0-9_-]{1,1024}$/;
const DID_NOT_VERIFY = "That didn't verify: start again.";

/**
 * @typedef {{
 *   DB: import("../lib/db.js").Database,
 *   ASSETS: { fetch: (request: Request) => Promise<Response> },
 *   APP_ENV?: string,
 *   ADMIN_ACCESS_CHECK?: string,
 *   ACCESS_TEAM_DOMAIN?: string,
 *   ACCESS_PASSKEYS_AUD?: string,
 *   OWNER_EMAIL?: string,
 *   PASSKEY_REGISTRATION_CODE?: string,
 *   RP_ID: string,
 * }} PasskeyEnv
 */

/** @param {BodyInit | null} body @param {number} status @param {Record<string, string>} [headers] */
const reply = (body, status, headers = {}) =>
  new Response(body, { status, headers: { "Cache-Control": "no-store", ...headers } });
/** @param {unknown} value @param {number} [status] */
const json = (value, status = 200) => reply(JSON.stringify(value), status, { "Content-Type": "application/json" });
/** @param {string} error @param {number} status */
const refuse = (error, status) => json({ error }, status);

/** @param {string} a @param {string} b */
async function sameSecret(a, b) {
  const [left, right] = await Promise.all(
    [a, b].map(async value => new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)))),
  );
  let difference = 0;
  for (let index = 0; index < left.length; index++) difference |= left[index] ^ right[index];
  return difference === 0;
}

/** @param {PasskeyEnv} env */
async function passkeyRows(env) {
  const { results } = await env.DB.prepare(
    "SELECT credential_id, public_key, algorithm, label, created_at, last_used_at FROM passkeys ORDER BY created_at, credential_id",
  ).all();
  return results;
}

/** @param {Request} request */
async function readBody(request) {
  try {
    const body = await request.json();
    return body && typeof body === "object" ? /** @type {Record<string, any>} */ (body) : null;
  } catch {
    return null;
  }
}

/** @param {PasskeyEnv} env @param {any} assertion @param {string} challenge @param {string[]} excluding */
async function verifiedPasskey(env, assertion, challenge, excluding = []) {
  const id = assertion?.id;
  if (typeof id !== "string" || excluding.includes(id)) return null;
  const passkey = await env.DB.prepare(
    "SELECT credential_id, public_key, algorithm FROM passkeys WHERE credential_id = ?",
  )
    .bind(id)
    .first();
  if (!passkey) return null;
  const verified = await verifyAssertion(env, assertion, challenge, /** @type {any} */ (passkey));
  if (!verified) return null;
  await env.DB.prepare("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE credential_id = ?")
    .bind(verified.signCount, new Date().toISOString(), id)
    .run();
  return id;
}

/** @param {PasskeyEnv} env @param {Request} request */
async function showPage(env, request) {
  const asset = await env.ASSETS.fetch(request);
  return reply(asset.body, asset.status, {
    "Content-Type": asset.headers.get("Content-Type") ?? "text/html; charset=utf-8",
    "Content-Security-Policy": CSP,
  });
}

/** @param {PasskeyEnv} env */
async function listPasskeys(env) {
  const rows = await passkeyRows(env);
  return json({
    passkeys: rows.map(row => ({
      id: row.credential_id,
      label: row.label,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
    })),
  });
}

/** @param {PasskeyEnv} env @param {Record<string, any>} body */
async function issueOptions(env, body) {
  const rows = await passkeyRows(env);
  const ids = rows.map(row => /** @type {string} */ (row.credential_id));
  if (body.purpose === "register") {
    const expected = env.PASSKEY_REGISTRATION_CODE;
    const codeMatches =
      Boolean(expected) && typeof body.code === "string" && (await sameSecret(body.code, expected ?? ""));
    if (rows.length > 0 || !codeMatches) {
      await audit(env.DB, "passkey.register.refused", { reason: rows.length > 0 ? "passkeys-exist" : "wrong-code" });
      return refuse("That can't be done.", 403);
    }
    const challengeId = await issueChallenge(env.DB, "register");
    return json({ challengeId, options: registrationOptions(env, challengeId) });
  }
  if (body.purpose === "add-passkey") {
    if (rows.length === 0) return refuse("Register the first passkey with the code.", 403);
    const challengeId = await issueChallenge(env.DB, "add-passkey");
    return json({
      challengeId,
      options: assertionOptions(env, challengeId, ids),
      creation: {
        ...registrationOptions(env, challengeId),
        excludeCredentials: ids.map(id => ({ type: "public-key", id })),
      },
    });
  }
  if (body.purpose === "remove-passkey") {
    const target = body.credentialId;
    if (typeof target !== "string" || !ids.includes(target)) return refuse("There's no such passkey.", 404);
    if (ids.length < 2) {
      await audit(env.DB, "passkey.remove.refused", { reason: "last-passkey", credentialId: target });
      return refuse("The last passkey can't be removed.", 403);
    }
    const challengeId = await issueChallenge(env.DB, "remove-passkey", target);
    return json({
      challengeId,
      options: assertionOptions(
        env,
        challengeId,
        ids.filter(id => id !== target),
      ),
    });
  }
  return refuse("Unknown purpose.", 400);
}

/** @param {PasskeyEnv} env @param {Record<string, any>} body */
async function storePasskey(env, body) {
  const label = typeof body.label === "string" ? body.label.trim() : "";
  if (!label || label.length > MAX_LABEL)
    return refuse(`Give the passkey a name of up to ${MAX_LABEL} characters.`, 400);
  const existing = await passkeyRows(env);
  const adding = existing.length > 0;
  const action = adding ? "passkey.add" : "passkey.register";
  const challengeId = body.challengeId;
  if (!(await consumeChallenge(env.DB, challengeId, adding ? "add-passkey" : "register"))) {
    await audit(env.DB, `${action}.failed`, { reason: "challenge" });
    return refuse(DID_NOT_VERIFY, 400);
  }
  const registered = await verifyRegistration(env, body.response, challengeId);
  if (!registered) {
    await audit(env.DB, `${action}.failed`, { reason: "registration" });
    return refuse(DID_NOT_VERIFY, 400);
  }
  if (adding && !(await verifiedPasskey(env, body.assertion, challengeId))) {
    await audit(env.DB, `${action}.failed`, { reason: "assertion" });
    return refuse(DID_NOT_VERIFY, 400);
  }
  const insert = adding
    ? "INSERT INTO passkeys (credential_id, public_key, algorithm, label) VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING"
    : "INSERT INTO passkeys (credential_id, public_key, algorithm, label) SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS (SELECT 1 FROM passkeys)";
  const { meta } = await env.DB.prepare(insert)
    .bind(registered.credentialId, registered.publicKey, registered.algorithm, label)
    .run();
  if (meta.changes === 0) {
    await audit(env.DB, `${action}.refused`, { reason: adding ? "duplicate" : "passkeys-exist" });
    return refuse("That can't be done.", adding ? 400 : 403);
  }
  await audit(env.DB, action, { credentialId: registered.credentialId });
  return json({ id: registered.credentialId, label }, 201);
}

/** @param {PasskeyEnv} env @param {string} target @param {Record<string, any>} body */
async function removePasskey(env, target, body) {
  if (!(await consumeChallenge(env.DB, body.challengeId, "remove-passkey", target))) {
    await audit(env.DB, "passkey.remove.failed", { reason: "challenge", credentialId: target });
    return refuse(DID_NOT_VERIFY, 400);
  }
  if (!(await verifiedPasskey(env, body.response, body.challengeId, [target]))) {
    await audit(env.DB, "passkey.remove.failed", { reason: "assertion", credentialId: target });
    return refuse(DID_NOT_VERIFY, 400);
  }
  const { meta } = await env.DB.prepare(
    "DELETE FROM passkeys WHERE credential_id = ? AND (SELECT COUNT(*) FROM passkeys) > 1",
  )
    .bind(target)
    .run();
  if (meta.changes === 0) {
    await audit(env.DB, "passkey.remove.refused", { reason: "last-passkey", credentialId: target });
    return refuse("The last passkey can't be removed.", 403);
  }
  await audit(env.DB, "passkey.remove", { credentialId: target });
  return json({ removed: target });
}

/**
 * @param {Request} request
 * @param {PasskeyEnv} env
 * @param {{ fetchImpl?: typeof fetch, nowS?: number }} [options]
 * @returns {Promise<Response>}
 */
export async function routePasskeys(request, env, options) {
  if (!(await ownerIdentity(request, env, env.ACCESS_PASSKEYS_AUD, options))) return reply(null, 403);
  const { pathname } = new URL(request.url);
  const method = request.method;
  if (pathname === "/passkeys") {
    if (method === "GET") return showPage(env, request);
    if (method === "POST") {
      const body = await readBody(request);
      return body ? storePasskey(env, body) : refuse("That wasn't understood.", 400);
    }
    return reply(null, 405);
  }
  if (pathname === "/passkeys/list") return method === "GET" ? listPasskeys(env) : reply(null, 405);
  const post = method === "POST";
  const body = post ? await readBody(request) : null;
  if (pathname === "/passkeys/options") {
    if (!post) return reply(null, 405);
    return body ? issueOptions(env, body) : refuse("That wasn't understood.", 400);
  }
  const removal = pathname.match(/^\/passkeys\/([^/]+)\/remove$/);
  if (removal && CREDENTIAL_ID.test(removal[1])) {
    if (!post) return reply(null, 405);
    return body ? removePasskey(env, removal[1], body) : refuse("That wasn't understood.", 400);
  }
  return reply("Not found", 404);
}
