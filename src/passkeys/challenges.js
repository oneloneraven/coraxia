export const CHALLENGE_TTL_MS = 5 * 60 * 1000;

/** @param {Uint8Array} bytes */
const toBase64Url = bytes =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");

/**
 * @param {import("../lib/db.js").Database} db
 * @param {"register" | "add-passkey" | "remove-passkey"} purpose
 * @param {string | null} [subject]
 * @returns {Promise<string>} the challenge, which is also its id
 */
export async function issueChallenge(db, purpose, subject = null) {
  const id = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const expiresAt = new Date(Date.now() + CHALLENGE_TTL_MS).toISOString();
  await db
    .prepare("INSERT INTO challenges (id, purpose, subject, expires_at) VALUES (?, ?, ?, ?)")
    .bind(id, purpose, subject, expiresAt)
    .run();
  return id;
}

/**
 * Spends a challenge in one statement, so it can't be used twice, after it expires or for another purpose.
 * @param {import("../lib/db.js").Database} db
 * @param {unknown} id
 * @param {string} purpose
 * @param {string | null} [subject]
 * @returns {Promise<boolean>}
 */
export async function consumeChallenge(db, id, purpose, subject = null) {
  if (typeof id !== "string") return false;
  const now = new Date().toISOString();
  const spent = await db
    .prepare(
      "UPDATE challenges SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ? AND purpose = ? AND subject IS ? RETURNING id",
    )
    .bind(now, id, now, purpose, subject)
    .first();
  return spent !== null;
}
