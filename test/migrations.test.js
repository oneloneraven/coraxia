import { env } from "cloudflare:test";
import { expect, test } from "vitest";

test("the broker's tables exist", async () => {
  const { results } = await env.DB.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_%' ESCAPE '\\' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'd1_%'",
  ).all();
  expect(results.map(row => row.name).sort()).toEqual(["approvals", "audit", "mints"]);
});

test("an approval records the issue time of the Access sign-in", async () => {
  const columns = (await env.DB.prepare("PRAGMA table_info(approvals)").all()).results;
  const iat = columns.find(column => column.name === "access_iat");
  expect(iat).toMatchObject({ type: "INTEGER", notnull: 1 });
  expect(columns.map(column => column.name)).not.toContain("credential_id");
});

const approve = (id, attempt = 1, iat = 1_800_000_000) =>
  env.DB.prepare(
    "INSERT INTO approvals (id, repo, environment, sha, run_id, run_attempt, access_iat, expires_at) VALUES (?, 'o/r', 'production', 'abc', 1, ?, ?, '2030-01-01T00:00:00Z')",
  )
    .bind(id, attempt, iat)
    .run();

test("an approval is unique per run attempt", async () => {
  await approve("a");
  await expect(approve("b")).rejects.toThrow();
  await approve("c", 2);
});

test("an approval needs the Access sign-in's issue time", async () => {
  await expect(approve("d", 3, null)).rejects.toThrow();
});
