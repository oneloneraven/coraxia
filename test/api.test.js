import { env as testEnv } from "cloudflare:test";
import { beforeEach, describe, expect, test } from "vitest";
import { routeApprovals } from "../src/api/approvals.js";
import { routeMints } from "../src/api/mints.js";
import { createSigner, SHA, stubFetch, TEAM } from "./support.js";

const ORIGIN = "https://coraxia.example.test";
const REPO = "oneloneraven/example-app";
const APPROVALS_AUD = "approvals-audience";
const MINTS_AUD = "mints-audience";
const ENGAGE = "engage-client.access";
const GUARDIAN = "guardian-client.access";

const env = {
  DB: testEnv.DB,
  APP_ENV: "production",
  ACCESS_TEAM_DOMAIN: TEAM,
  OWNER_EMAIL: "owner@example.test",
  ACCESS_APPROVALS_AUD: APPROVALS_AUD,
  ACCESS_MINTS_AUD: MINTS_AUD,
  APPROVALS_CLIENT_ID: ENGAGE,
  MINTS_CLIENT_ID: GUARDIAN,
};

let sign;
let jwks;
beforeEach(async () => {
  sign = await createSigner();
  jwks = (await sign()).jwk;
  for (const table of ["mints", "approvals", "audit"]) await testEnv.DB.prepare(`DELETE FROM ${table}`).run();
});

const asService = (aud, clientId) => sign({ aud: [aud], email: undefined, common_name: clientId, type: "app" });
const asOwner = aud => sign({ aud: [aud] });

const request = async (handler, path, who, environment = env) => {
  const { token } = await who;
  const { fetchImpl } = stubFetch({ jwk: jwks });
  return handler(
    new Request(`${ORIGIN}${path}`, { headers: token ? { "Cf-Access-Jwt-Assertion": token } : {} }),
    environment,
    { fetchImpl },
  );
};
const approvals = (query, who, environment) =>
  request(routeApprovals, `/v1/approvals?${new URLSearchParams(query)}`, who, environment);
const mints = (query, who, environment) =>
  request(routeMints, `/v1/mints?${new URLSearchParams(query)}`, who, environment);
const engage = () => asService(APPROVALS_AUD, ENGAGE);
const guardian = () => asService(MINTS_AUD, GUARDIAN);

const approvalQuery = (overrides = {}) => ({
  repo: REPO,
  environment: "production",
  run_id: "4242",
  run_attempt: "1",
  ...overrides,
});

const approve = ({ run_attempt = 1, expires = Date.now() + 1_800_000, spent = null, repo = REPO, sha = SHA } = {}) => {
  const id = crypto.randomUUID();
  return testEnv.DB.prepare(
    "INSERT INTO approvals (id, repo, environment, sha, run_id, run_attempt, access_iat, expires_at, spent_at) VALUES (?, ?, 'production', ?, 4242, ?, 1700000000, ?, ?)",
  )
    .bind(id, repo, sha, run_attempt, new Date(expires).toISOString(), spent)
    .run()
    .then(() => id);
};

const mint = (n, approvalId = null) =>
  testEnv.DB.prepare(
    "INSERT INTO mints (approval_id, repo, environment, run_id, run_attempt, token_id, created_at, expires_at) VALUES (?, ?, 'production', ?, 1, ?, '2026-11-28T10:00:00.000Z', '2026-11-28T10:30:00.000Z')",
  )
    .bind(approvalId, REPO, 4000 + n, `token-${n}`)
    .run();

describe("approvals", () => {
  test("Engage's token reads an approval and Guardian's is refused", async () => {
    await approve();
    const read = await approvals(approvalQuery(), engage());
    expect(read.status).toBe(200);
    expect(read.headers.get("Cache-Control")).toBe("no-store");
    const body = await read.json();
    expect(body).toEqual({ approved: true, sha: SHA, expiresAt: expect.stringMatching(/^\d{4}-\d\d-\d\dT/) });
    expect(Object.keys(body).sort()).toEqual(["approved", "expiresAt", "sha"]);

    const refused = await approvals(approvalQuery(), guardian());
    expect(refused.status).toBe(403);
    expect(await refused.text()).not.toContain(SHA);
    const wrongApp = await approvals(approvalQuery(), asService(MINTS_AUD, ENGAGE));
    expect(wrongApp.status).toBe(403);
  });

  test("an approval is read for exactly the four values", async () => {
    await approve();
    const none = { approved: false, sha: null, expiresAt: null };
    for (const overrides of [
      { run_attempt: "2" },
      { run_id: "4243" },
      { environment: "infra" },
      { repo: "oneloneraven/other" },
    ]) {
      expect(await (await approvals(approvalQuery(overrides), engage())).json()).toEqual(none);
    }
    expect(
      (await (await approvals(approvalQuery({ repo: "OneLoneRaven/Example-App" }), engage())).json()).approved,
    ).toBe(true);
  });

  test("a release approval is read like a production one", async () => {
    await testEnv.DB.prepare(
      "INSERT INTO approvals (id, repo, environment, sha, run_id, run_attempt, access_iat, expires_at) VALUES (?, ?, 'release', ?, 4242, 1, 1700000000, ?)",
    )
      .bind(crypto.randomUUID(), REPO, SHA, new Date(Date.now() + 1_800_000).toISOString())
      .run();
    const response = await approvals(approvalQuery({ environment: "release" }), engage());
    expect(response.status).toBe(200);
    expect((await response.json()).approved).toBe(true);
  });

  test("an expired approval is not approved", async () => {
    await approve({ expires: Date.now() - 1000 });
    expect(await (await approvals(approvalQuery(), engage())).json()).toEqual({
      approved: false,
      sha: null,
      expiresAt: null,
    });
  });

  test("a spent approval inside its expiry still reads approved", async () => {
    await approve({ spent: new Date().toISOString() });
    expect((await (await approvals(approvalQuery(), engage())).json()).approved).toBe(true);
  });

  test("the owner's JWT is refused", async () => {
    await approve();
    for (const [handler, path, aud] of [
      [routeApprovals, `/v1/approvals?${new URLSearchParams(approvalQuery())}`, APPROVALS_AUD],
      [routeMints, "/v1/mints", MINTS_AUD],
    ]) {
      const response = await request(handler, path, asOwner(aud));
      expect(response.status).toBe(403);
      expect(await response.text()).toBe('{"error":"Forbidden"}');
    }
  });

  test("a request with no token is refused", async () => {
    expect((await approvals(approvalQuery(), Promise.resolve({}))).status).toBe(403);
    expect((await mints({}, Promise.resolve({}))).status).toBe(403);
  });

  test("malformed parameters are 400", async () => {
    const bad = [
      { repo: "no-slash" },
      { repo: "a/b/c" },
      { repo: "" },
      { environment: "preview" },
      { environment: "staging" },
      { run_id: "0" },
      { run_id: "-1" },
      { run_id: "1.5" },
      { run_id: "abc" },
      { run_attempt: "0" },
      { run_attempt: "x" },
      { run_id: "9".repeat(20) },
    ];
    for (const overrides of bad) expect((await approvals(approvalQuery(overrides), engage())).status).toBe(400);
    for (const missing of ["repo", "environment", "run_id", "run_attempt"]) {
      const query = approvalQuery();
      delete query[missing];
      expect((await approvals(query, engage())).status).toBe(400);
    }
  });
});

describe("mints", () => {
  test("Guardian's token pages mints by sequence and Engage's is refused", async () => {
    const approvalId = await approve();
    for (const n of [1, 2, 3, 4, 5]) await mint(n, n === 1 ? approvalId : null);

    const first = await mints({ limit: "2" }, guardian());
    expect(first.status).toBe(200);
    expect(first.headers.get("Cache-Control")).toBe("no-store");
    const page = await first.json();
    expect(page.mints.map(row => row.sequence)).toEqual([1, 2]);
    expect(page.next).toBe(2);
    expect(page.mints[0]).toEqual({
      sequence: 1,
      tokenId: "token-1",
      repo: REPO,
      environment: "production",
      runId: 4001,
      runAttempt: 1,
      approvalId,
      createdAt: "2026-11-28T10:00:00.000Z",
      expiresAt: "2026-11-28T10:30:00.000Z",
    });
    expect(page.mints[1].approvalId).toBeNull();

    const second = await (await mints({ after: String(page.next), limit: "2" }, guardian())).json();
    expect(second.mints.map(row => row.sequence)).toEqual([3, 4]);
    const third = await (await mints({ after: String(second.next) }, guardian())).json();
    expect(third.mints.map(row => row.sequence)).toEqual([5]);
    expect(third.next).toBe(5);
    const empty = await (await mints({ after: "5" }, guardian())).json();
    expect(empty).toEqual({ mints: [], next: 5 });

    expect((await mints({}, engage())).status).toBe(403);
    expect((await mints({}, asService(APPROVALS_AUD, GUARDIAN))).status).toBe(403);
  });

  test("a missing cursor starts at the beginning and the limit defaults to 100", async () => {
    for (let n = 1; n <= 101; n += 1) await mint(n);
    const page = await (await mints({}, guardian())).json();
    expect(page.mints).toHaveLength(100);
    expect(page.next).toBe(page.mints[99].sequence);
  });

  test("the limit is at most 500", async () => {
    expect((await mints({ limit: "500" }, guardian())).status).toBe(200);
    expect((await mints({ limit: "501" }, guardian())).status).toBe(400);
  });

  test("mints never carry emails, sign-in details or token values", async () => {
    await mint(1);
    const text = await (await mints({}, guardian())).text();
    expect(text).not.toContain("@");
    expect(Object.keys(JSON.parse(text).mints[0]).sort()).toEqual(
      [
        "approvalId",
        "createdAt",
        "environment",
        "expiresAt",
        "repo",
        "runAttempt",
        "runId",
        "sequence",
        "tokenId",
      ].sort(),
    );
  });

  test("malformed parameters are 400", async () => {
    for (const query of [
      { after: "-1" },
      { after: "x" },
      { after: "1.5" },
      { after: "9".repeat(20) },
      { limit: "0" },
      { limit: "-5" },
      { limit: "abc" },
      { limit: "" },
    ]) {
      expect((await mints(query, guardian())).status).toBe(400);
    }
  });
});

describe("configuration and methods", () => {
  test("an endpoint answers 503 until its audience and client id are configured", async () => {
    for (const override of [
      { ACCESS_APPROVALS_AUD: "" },
      { APPROVALS_CLIENT_ID: undefined },
      { ACCESS_TEAM_DOMAIN: "" },
    ]) {
      const response = await approvals(approvalQuery(), engage(), { ...env, ...override });
      expect(response.status).toBe(503);
    }
    for (const override of [{ ACCESS_MINTS_AUD: "" }, { MINTS_CLIENT_ID: "" }]) {
      expect((await mints({}, guardian(), { ...env, ...override })).status).toBe(503);
    }
  });

  test("only GET is allowed", async () => {
    const { token } = await engage();
    const response = await routeApprovals(
      new Request(`${ORIGIN}/v1/approvals`, { method: "POST", headers: { "Cf-Access-Jwt-Assertion": token } }),
      env,
      {
        fetchImpl: stubFetch({ jwk: jwks }).fetchImpl,
      },
    );
    expect(response.status).toBe(405);
  });

  test("the local bypass never opens these endpoints", async () => {
    const bypass = { ...env, APP_ENV: "e2e", ADMIN_ACCESS_CHECK: "off" };
    expect((await approvals(approvalQuery(), Promise.resolve({}), bypass)).status).toBe(403);
    expect((await mints({}, Promise.resolve({}), bypass)).status).toBe(403);
  });
});
