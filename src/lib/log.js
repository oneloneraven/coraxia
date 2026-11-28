const ALLOWED_FIELDS = ["status", "reason", "repo", "environment", "runId", "runAttempt"];

/**
 * One JSON object per event. Only allowlisted fields get through, so a token or any other content can't reach the logs.
 * @param {{ APP_ENV?: string, RELEASE_VERSION?: string }} env
 * @param {"info" | "warn" | "error"} level
 * @param {string} event
 * @param {Record<string, unknown>} [fields]
 */
export function log(env, level, event, fields = {}) {
  const allowed = Object.fromEntries(Object.entries(fields).filter(([key]) => ALLOWED_FIELDS.includes(key)));
  console[level](
    JSON.stringify({ event, environment: env.APP_ENV, release: env.RELEASE_VERSION ?? "unreleased", ...allowed }),
  );
}
