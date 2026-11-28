/**
 * @param {import("./db.js").Database} db
 * @param {string} action
 * @param {Record<string, string | number | null>} [detail] ids and reasons only, never secrets, keys, emails or raw responses
 */
export async function audit(db, action, detail = {}) {
  await db.prepare("INSERT INTO audit (action, detail) VALUES (?, ?)").bind(action, JSON.stringify(detail)).run();
}
